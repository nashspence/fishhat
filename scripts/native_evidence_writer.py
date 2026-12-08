"""Write complete pinned originals to an explicit stored-ZIP output stream.

Payload buffers are fixed size. Member identities, ZIP directory metadata and
borrowed source handles grow with member count. The caller owns all source and
output lifetimes, expected identities, domain meaning and failure cleanup. A
failed call may leave output bytes; only a successful return supplies an index.
"""

from __future__ import annotations

import hashlib
import io
import re
import stat
import zipfile
from collections.abc import Iterable
from typing import TYPE_CHECKING, BinaryIO

from scripts.native_evidence_io import EvidenceBytes, EvidenceError

if TYPE_CHECKING:
    from _typeshed import ReadableBuffer

_CHUNK = 65536


class _Output(io.BufferedIOBase):
    """Complete each ZIP write without taking the caller's output lifetime."""

    def __init__(self, target: BinaryIO) -> None:
        self._target = target
        super().__init__()

    def writable(self) -> bool:
        return True

    def seekable(self) -> bool:
        return False

    def write(self, data: ReadableBuffer, /) -> int:
        with memoryview(data) as view:
            position = 0
            while position < len(view):
                count = self._target.write(view[position:])
                if type(count) is not int or not 0 < count <= len(view) - position:
                    raise EvidenceError("incomplete archive output write")
                position += count
            return position

    def flush(self) -> None:
        if not self.closed:
            self._target.flush()


def write_stored_archive(
    output: BinaryIO, originals: Iterable[tuple[str, EvidenceBytes]]
) -> dict[str, dict[str, int | str]]:
    """Return complete byte identities only after final source verification.

    Sources remain borrowed and must stay admitted through this entire call.
    No member is extracted, compressed, truncated or given semantic authority.
    The output is sequential, including ZIP64 members and directory accounting.
    """
    if isinstance(originals, str | bytes):
        raise EvidenceError("explicit original members required")
    identities: dict[str, dict[str, int | str]] = {}
    sources = []
    with _Output(output) as wire:
        with zipfile.ZipFile(wire, "w", compression=zipfile.ZIP_STORED, allowZip64=True) as target:
            for name, source in originals:
                if not isinstance(name, str) or not name:
                    raise EvidenceError("invalid original member name")
                info = zipfile.ZipInfo(name)
                if info.filename != name or info.is_dir() or name in identities:
                    raise EvidenceError("invalid or repeated original member name")
                expected_bytes, expected_sha256 = source.byte_count, source.sha256
                if type(expected_bytes) is not int or expected_bytes < 0:
                    raise EvidenceError("invalid original member extent")
                if (
                    not isinstance(expected_sha256, str)
                    or re.fullmatch(r"[0-9a-f]{64}", expected_sha256) is None
                ):
                    raise EvidenceError("invalid original member digest")
                info.create_system = 3
                info.external_attr = (stat.S_IFREG | 0o600) << 16
                info.compress_type = zipfile.ZIP_STORED
                info.file_size = expected_bytes
                digest = hashlib.sha256()
                source.read_at(0, 0)
                with target.open(info, "w", force_zip64=True) as member:
                    for position in range(0, expected_bytes, _CHUNK):
                        count = min(_CHUNK, expected_bytes - position)
                        block = source.read_at(position, count)
                        if not isinstance(block, bytes) or len(block) != count:
                            raise EvidenceError("incomplete original member read")
                        digest.update(block)
                        member.write(block)
                if (
                    source.read_at(expected_bytes, 1) != b""
                    or digest.hexdigest() != expected_sha256
                ):
                    raise EvidenceError("original member identity mismatch")
                identities[name] = {"bytes": expected_bytes, "sha256": expected_sha256}
                sources.append(source)
    for source in sources:
        source.verify()
    return identities
