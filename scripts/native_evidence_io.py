"""Seekable access to caller-pinned evidence bytes, authenticated before exposure.

Admission hashes the complete original once and retains fixed-chunk digests only
after the caller's length and digest match. Each later read checks a complete
chunk against that immutable index before returning any part of it. A single
verified chunk may be cached; short queries do not rescan the complete original.

Memory consists of chunk-index metadata, one cached chunk and the explicitly
requested result. The surrounding owner retains responsibility for the file,
its cleanup, transport identity and independent semantic verification.
"""

from __future__ import annotations

import errno
import hashlib
import os
import re
import stat
from collections.abc import Generator
from pathlib import Path
from typing import Never, Protocol


class EvidenceError(ValueError):
    """Evidence is invalid, changed, unreadable or outside its open lifetime."""


def _identity(value: os.stat_result) -> tuple[int, ...]:
    return (
        value.st_dev,
        value.st_ino,
        value.st_mode,
        value.st_uid,
        value.st_gid,
        value.st_nlink,
        value.st_size,
        value.st_mtime_ns,
        value.st_ctime_ns,
    )


class EvidenceBytes(Protocol):
    """Positional caller-pinned bytes; the surrounding owner retains custody."""

    @property
    def byte_count(self) -> int: ...

    @property
    def sha256(self) -> str: ...

    def read_at(self, offset: int, size: int) -> bytes: ...

    def verify_range(self, offset: int, size: int) -> None: ...

    def chunks(self) -> Generator[bytes, None, None]: ...

    def verify(self) -> None: ...


class VerifiedFile:
    """An owned descriptor and immutable byte index, with a binary file interface.

    ``read_at`` is positional; ``read``/``seek`` provide the explicit interface
    needed by archive readers. Asking for an entire result allocates that result.
    No successful byte read establishes actor identity or native correctness.
    """

    def __init__(
        self,
        path: str | os.PathLike[str],
        *,
        expected_bytes: int,
        expected_sha256: str,
        chunk_bytes: int = 65536,
    ) -> None:
        if type(expected_bytes) is not int or expected_bytes < 0:
            raise EvidenceError("invalid original byte count")
        if (
            not isinstance(expected_sha256, str)
            or re.fullmatch(r"[0-9a-f]{64}", expected_sha256) is None
        ):
            raise EvidenceError("invalid original digest")
        if type(chunk_bytes) is not int or chunk_bytes < 1:
            raise EvidenceError("invalid read chunk size")
        self.path = Path(path).absolute()
        self._bytes = expected_bytes
        self._sha256 = expected_sha256
        self._chunk_bytes = chunk_bytes
        self._descriptor: int | None = None
        self._invalid = False
        self._position = 0
        self._cached: tuple[int, bytes] | None = None
        try:
            descriptor = os.open(
                self.path, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK
            )
            self._descriptor = descriptor
            observed = os.fstat(descriptor)
            if not stat.S_ISREG(observed.st_mode):
                raise EvidenceError("original is not a regular file")
            self._identity = _identity(observed)
            self._digests = self._admit()
        except OSError as error:
            self.close()
            raise EvidenceError("original cannot be opened or read") from error
        except BaseException:
            self.close()
            raise

    def __enter__(self) -> VerifiedFile:
        self._check_state()
        return self

    @property
    def byte_count(self) -> int:
        return self._bytes

    @property
    def sha256(self) -> str:
        return self._sha256

    def __exit__(self, *exc: object) -> None:
        self.close()

    def close(self) -> None:
        descriptor, self._descriptor = self._descriptor, None
        self._cached = None
        if descriptor is not None:
            os.close(descriptor)

    def _fail(self, reason: str) -> Never:
        self._invalid = True
        self._cached = None
        raise EvidenceError(reason)

    def _check_state(self) -> int:
        descriptor = self._descriptor
        if descriptor is None:
            raise EvidenceError("original is closed")
        if self._invalid:
            raise EvidenceError("original is invalid")
        try:
            opened = os.fstat(descriptor)
            named = self.path.lstat()
        except OSError as error:
            self._invalid = True
            raise EvidenceError("original is unavailable") from error
        if (
            _identity(opened) != self._identity
            or _identity(named) != self._identity
            or opened.st_size != self.byte_count
        ):
            self._fail("original changed")
        return descriptor

    def _read_chunk(self, index: int) -> bytes:
        descriptor = self._check_state()
        offset = index * self._chunk_bytes
        required = min(self._chunk_bytes, self.byte_count - offset)
        pieces = bytearray()
        try:
            while len(pieces) < required:
                block = os.pread(descriptor, required - len(pieces), offset + len(pieces))
                if not block:
                    self._fail("original is truncated")
                pieces.extend(block)
        except OSError as error:
            self._invalid = True
            raise EvidenceError("original read failed") from error
        self._check_state()
        return bytes(pieces)

    def _admit(self) -> tuple[bytes, ...]:
        descriptor = self._check_state()
        whole = hashlib.sha256()
        digests = []
        for index in range((self.byte_count + self._chunk_bytes - 1) // self._chunk_bytes):
            block = self._read_chunk(index)
            whole.update(block)
            digests.append(hashlib.sha256(block).digest())
        try:
            if os.pread(descriptor, 1, self.byte_count):
                self._fail("original has additional bytes")
        except OSError as error:
            self._invalid = True
            raise EvidenceError("original read failed") from error
        self._check_state()
        if whole.hexdigest() != self.sha256:
            self._fail("original digest mismatch")
        return tuple(digests)

    def _chunk(self, index: int, *, fresh: bool = False) -> bytes:
        self._check_state()
        if not fresh and self._cached is not None and self._cached[0] == index:
            return self._cached[1]
        block = self._read_chunk(index)
        if hashlib.sha256(block).digest() != self._digests[index]:
            self._fail("original chunk mismatch")
        self._cached = (index, block)
        return block

    def read_at(self, offset: int, size: int) -> bytes:
        """Return a byte range after authenticating every complete touched chunk."""
        if type(offset) is not int or offset < 0 or type(size) is not int or size < 0:
            raise EvidenceError("invalid original byte range")
        self._check_state()
        end = min(self.byte_count, offset + size)
        pieces = []
        while offset < end:
            index, start = divmod(offset, self._chunk_bytes)
            block = self._chunk(index)
            stop = min(len(block), start + end - offset)
            pieces.append(block[start:stop])
            offset += stop - start
        self._check_state()
        return b"".join(pieces)

    def verify_range(self, offset: int, size: int) -> None:
        """Freshly authenticate complete chunks touched by an explicit range."""
        if type(offset) is not int or offset < 0 or type(size) is not int or size < 0:
            raise EvidenceError("invalid original byte range")
        self._check_state()
        end = min(self.byte_count, offset + size)
        while offset < end:
            index = offset // self._chunk_bytes
            self._chunk(index, fresh=True)
            offset = (index + 1) * self._chunk_bytes
        self._check_state()

    def chunks(self) -> Generator[bytes, None, None]:
        """Iterate complete verified buffers without materializing the original."""
        self._check_state()
        current: int | None = None
        try:
            for index in range(len(self._digests)):
                block = self._chunk(index)
                self._check_state()
                current = index
                yield block
                current = None
        finally:
            if not self._invalid:
                # An early close ends the consumer's use of the yielded buffer.
                # Recheck those bytes even when stat timestamps did not change;
                # this touches one chunk, not the unconsumed original suffix.
                if current is not None:
                    self._chunk(current, fresh=True)
                self._check_state()

    def verify(self) -> None:
        """Reread the complete original; never replace its admitted chunk index."""
        self._cached = None
        if self._admit() != self._digests:
            self._fail("original chunk index changed")

    def tell(self) -> int:
        self._check_state()
        return self._position

    def seek(self, offset: int, whence: int = os.SEEK_SET) -> int:
        self._check_state()
        if type(offset) is not int or type(whence) is not int:
            raise EvidenceError("invalid original position")
        if whence == os.SEEK_SET:
            position = offset
        elif whence == os.SEEK_CUR:
            position = self._position + offset
        elif whence == os.SEEK_END:
            position = self.byte_count + offset
        else:
            raise EvidenceError("invalid original position")
        if position < 0:
            raise OSError(errno.EINVAL, "invalid original position")
        self._position = position
        return position

    def read(self, size: int = -1) -> bytes:
        if type(size) is not int or size < -1:
            raise EvidenceError("invalid original read size")
        if size == -1:
            size = max(0, self.byte_count - self._position)
        block = self.read_at(self._position, size)
        self._position += len(block)
        return block

    def seekable(self) -> bool:
        self._check_state()
        return True
