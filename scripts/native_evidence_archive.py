"""Direct original-byte access to caller-pinned stored ZIP evidence.

The caller owns the wire file. This component never extracts members or assigns
native meaning to their bytes. ZIP directory metadata and admitted member
identities remain in memory; original payloads stay in the wire file. Stored
members permit positional queries without repeated decompression of prefixes.
"""

from __future__ import annotations

import hashlib
import stat
import struct
import zipfile
import zlib
from collections.abc import Collection, Generator
from typing import Never

from scripts.native_evidence_io import EvidenceError, VerifiedFile
from scripts.native_evidence_zip_order import ordered_directory

_HEADER = struct.Struct("<4s5H3I2H")
_CHUNK = 65536


class StoredMember:
    """Borrow an admitted member's exact wire range and original identity."""

    def __init__(self, owner: StoredArchive, offset: int, size: int, digest: str) -> None:
        self._owner = owner
        self._offset = offset
        self._bytes = size
        self._sha256 = digest

    @property
    def byte_count(self) -> int:
        return self._bytes

    @property
    def sha256(self) -> str:
        return self._sha256

    def read_at(self, offset: int, size: int) -> bytes:
        self._owner._active()
        if type(offset) is not int or offset < 0 or type(size) is not int or size < 0:
            raise EvidenceError("invalid member byte range")
        count = max(0, min(size, self.byte_count - offset))
        return self._owner._wire.read_at(self._offset + min(offset, self.byte_count), count)

    def verify_range(self, offset: int, size: int) -> None:
        self._owner._active()
        if type(offset) is not int or offset < 0 or type(size) is not int or size < 0:
            raise EvidenceError("invalid member byte range")
        count = max(0, min(size, self.byte_count - offset))
        self._owner._wire.verify_range(self._offset + min(offset, self.byte_count), count)

    def chunks(self) -> Generator[bytes, None, None]:
        current: tuple[int, int] | None = None
        try:
            for offset in range(0, self.byte_count, _CHUNK):
                block = self.read_at(offset, min(_CHUNK, self.byte_count - offset))
                current = (offset, len(block))
                yield block
                current = None
        finally:
            if current is not None:
                self.verify_range(*current)
            self._owner._active()

    def verify(self) -> None:
        """Freshly authenticate every wire chunk touched by this member."""
        self.verify_range(0, self.byte_count)


class StoredArchive:
    """Borrow a pinned wire; admit complete members before positional access.

    Member SHA-256 identities describe the observed pinned bytes. Their expected
    identities, records, domain association and interpretation belong to the
    caller. ``verify`` requires its exact expected member inventory and a fresh
    complete wire check; it does not qualify any native operation or cleanup.
    """

    def __init__(self, wire: VerifiedFile) -> None:
        self._wire = wire
        self._closed = False
        self._invalid = False
        self._archive: zipfile.ZipFile | None = None
        self._admitted: dict[str, StoredMember] = {}
        try:
            count = ordered_directory(wire)
            self._archive = zipfile.ZipFile(wire)
            infos = self._archive.infolist()
            if len(infos) != count:
                self._fail("archive directory count changed")
            self._infos = {info.filename: info for info in infos}
            if len(self._infos) != len(infos):
                self._fail("duplicate archive member")
            if any(
                not info.filename
                or info.orig_filename != info.filename
                or info.is_dir()
                or info.flag_bits & 1
                or info.compress_type != zipfile.ZIP_STORED
                or info.compress_size != info.file_size
                or stat.S_IFMT(info.external_attr >> 16) not in (0, stat.S_IFREG)
                for info in infos
            ):
                self._fail("unsupported stored archive member")
            self._active()
        except (zipfile.BadZipFile, OSError, EOFError, NotImplementedError) as error:
            self.close()
            raise EvidenceError("invalid stored archive") from error
        except EvidenceError as error:
            self.close()
            raise EvidenceError("invalid stored archive: " + str(error)) from error
        except BaseException:
            self.close()
            raise

    def __enter__(self) -> StoredArchive:
        self._active()
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    def close(self) -> None:
        self._closed = True
        if self._archive is not None:
            self._archive.close()
            self._archive = None

    def _fail(self, reason: str) -> Never:
        self._invalid = True
        raise EvidenceError(reason)

    def _active(self) -> zipfile.ZipFile:
        if self._closed or self._archive is None:
            raise EvidenceError("archive is closed")
        if self._invalid:
            raise EvidenceError("archive is invalid")
        self._wire.read_at(0, 0)
        return self._archive

    @property
    def names(self) -> tuple[str, ...]:
        self._active()
        return tuple(self._infos)

    def member(self, name: str) -> StoredMember:
        archive = self._active()
        if not isinstance(name, str) or name not in self._infos:
            raise EvidenceError("unknown archive member")
        if name in self._admitted:
            return self._admitted[name]
        info = self._infos[name]
        header = self._wire.read_at(info.header_offset, _HEADER.size)
        if len(header) != _HEADER.size:
            self._fail("incomplete archive member header")
        fields = _HEADER.unpack(header)
        if (
            fields[0] != b"PK\x03\x04"
            or fields[2] != info.flag_bits
            or fields[3] != zipfile.ZIP_STORED
        ):
            self._fail("invalid stored member header")
        offset = info.header_offset + _HEADER.size + fields[-2] + fields[-1]
        if offset + info.file_size > self._wire.byte_count:
            self._fail("incomplete archive member")
        checksum = hashlib.sha256()
        crc = 0
        try:
            # ZipFile.open validates the local/central header relationship.
            # Read the stored payload positionally, retaining no whole member.
            with archive.open(info):
                for position in range(0, info.file_size, _CHUNK):
                    block = self._wire.read_at(
                        offset + position, min(_CHUNK, info.file_size - position)
                    )
                    checksum.update(block)
                    crc = zlib.crc32(block, crc)
        except (zipfile.BadZipFile, OSError, EOFError, NotImplementedError) as error:
            self._invalid = True
            raise EvidenceError("invalid stored member") from error
        if crc != info.CRC:
            self._fail("archive member CRC mismatch")
        self._active()
        result = StoredMember(self, offset, info.file_size, checksum.hexdigest())
        self._admitted[name] = result
        return result

    def verify(self, expected_names: Collection[str]) -> None:
        """Check complete inventory, every member, and fresh complete wire bytes."""
        self._active()
        if (
            isinstance(expected_names, str | bytes)
            or any(not isinstance(name, str) for name in expected_names)
            or len(set(expected_names)) != len(expected_names)
            or set(expected_names) != set(self._infos)
        ):
            self._fail("archive member inventory mismatch")
        for name in self._infos:
            self.member(name)
        self._wire.verify()
        self._active()
