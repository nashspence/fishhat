"""Linear metadata admission for producer-ordered, single-volume stored ZIPs.

Check physical directory order before ZipFile constructs its sorted metadata.
Fields follow PKWARE APPNOTE sections 4.3.12, 4.3.14-16 and 4.5.3. ZIP64 keeps
counts, extents and offsets uncapped by this component. This is a preflight for
the evidence writer's format; the archive reader still owns member validation.
"""

from __future__ import annotations

import struct

from scripts.native_evidence_io import EvidenceBytes, EvidenceError

_END = struct.Struct("<4s4H2IH")
_LOCATOR = struct.Struct("<4sIQI")
_END64 = struct.Struct("<4sQ2H2I4Q")
_CENTRAL = struct.Struct("<4s6H3I5H2I")
_MAX16 = (1 << 16) - 1
_MAX32 = (1 << 32) - 1


def _read(source: EvidenceBytes, offset: int, size: int) -> bytes:
    if offset < 0 or offset + size > source.byte_count:
        raise EvidenceError("incomplete archive directory")
    result = source.read_at(offset, size)
    if len(result) != size:
        raise EvidenceError("incomplete archive directory")
    return result


def _directory(source: EvidenceBytes) -> tuple[int, int, int]:
    start = max(0, source.byte_count - _END.size - _MAX16)
    tail = source.read_at(start, source.byte_count - start)
    found = tail.rfind(b"PK\x05\x06")
    if found < 0 or found + _END.size > len(tail):
        raise EvidenceError("missing archive directory end")
    end = _END.unpack_from(tail, found)
    position = start + found
    if end[1] != 0 or end[2] != 0 or found + _END.size + end[7] != len(tail):
        raise EvidenceError("unsupported archive directory end")
    count, size, offset = end[4], end[5], end[6]
    locator_position = position - _LOCATOR.size
    locator = _read(source, locator_position, _LOCATOR.size) if locator_position >= 0 else b""
    if locator.startswith(b"PK\x06\x07"):
        disk, record_offset, disks = _LOCATOR.unpack(locator)[1:]
        record = _END64.unpack(_read(source, record_offset, _END64.size))
        if (
            disk != 0
            or disks != 1
            or record[0] != b"PK\x06\x06"
            or record[1] != _END64.size - 12
            or record_offset + _END64.size != locator_position
            or record[4] != 0
            or record[5] != 0
            or record[6] != record[7]
            or any(
                small not in (large, sentinel)
                for small, large, sentinel in (
                    (end[3], record[6], _MAX16),
                    (count, record[7], _MAX16),
                    (size, record[8], _MAX32),
                    (offset, record[9], _MAX32),
                )
            )
        ):
            raise EvidenceError("unsupported ZIP64 directory end")
        count, size, offset = record[7], record[8], record[9]
        position = record_offset
    elif end[3] != count:
        raise EvidenceError("missing ZIP64 directory end")
    if offset + size != position:
        raise EvidenceError("archive directory extent mismatch")
    return offset, size, count


def _offset(extra: bytes, size: int, compressed: int, offset: int, disk: int) -> int:
    if offset != _MAX32 and disk != _MAX16:
        if disk != 0:
            raise EvidenceError("split archive member")
        return offset
    position = 0
    extended: bytes | None = None
    while position < len(extra):
        if position + 4 > len(extra):
            raise EvidenceError("incomplete ZIP64 member field")
        kind, length = struct.unpack_from("<HH", extra, position)
        position += 4
        if position + length > len(extra):
            raise EvidenceError("incomplete ZIP64 member field")
        if kind == 1:
            if extended is not None:
                raise EvidenceError("duplicate ZIP64 member field")
            extended = extra[position : position + length]
        position += length
    skip = 8 * (int(size == _MAX32) + int(compressed == _MAX32))
    required = skip + (8 if offset == _MAX32 else 0) + (4 if disk == _MAX16 else 0)
    if extended is None or len(extended) < required:
        raise EvidenceError("missing ZIP64 member offset")
    if offset == _MAX32:
        offset = struct.unpack_from("<Q", extended, skip)[0]
        skip += 8
    if disk == _MAX16:
        disk = struct.unpack_from("<I", extended, skip)[0]
    if disk != 0:
        raise EvidenceError("split archive member")
    return offset


def ordered_directory(source: EvidenceBytes) -> int:
    """Check each central record once; require strictly increasing local offsets."""
    position, size, count = _directory(source)
    end = position + size
    previous = -1
    for _ in range(count):
        if position + _CENTRAL.size > end:
            raise EvidenceError("incomplete central directory member")
        row = _CENTRAL.unpack(_read(source, position, _CENTRAL.size))
        following = position + _CENTRAL.size + row[10] + row[11] + row[12]
        if row[0] != b"PK\x01\x02" or following > end:
            raise EvidenceError("invalid central directory member")
        extra = _read(source, position + _CENTRAL.size + row[10], row[11])
        offset = _offset(extra, row[9], row[8], row[16], row[13])
        if offset <= previous or offset >= end - size:
            raise EvidenceError("archive members are not in physical order")
        previous = offset
        position = following
    if position != end:
        raise EvidenceError("archive directory count mismatch")
    return count
