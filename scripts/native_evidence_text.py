"""Explicit indexed UTF-8 line access to caller-pinned original evidence.

The complete text must validate before queries are admitted. Index construction
uses fixed-size original buffers; queries read only the requested line bytes.
Memory comprises two byte offsets per line, the underlying chunk index/cache,
and the requested line. A large line remains complete rather than being capped.
The caller owns the underlying file and its final complete verification.
"""

from __future__ import annotations

import codecs
import re
from array import array
from collections.abc import Iterator
from contextlib import closing

from scripts.native_evidence_io import EvidenceBytes, EvidenceError

_BREAK = re.compile(r"\r\n|[\n\r\v\f\x1c-\x1e\x85\u2028\u2029]")


class TextLines:
    """Borrow one admitted binary original, retaining compact line boundaries.

    Line numbers are zero-based. Windows have an exclusive stop and must fit
    within the complete line collection; queries never silently clip a window.
    Separators match Python's UTF-8-decoded ``str.splitlines`` behavior.
    """

    def __init__(self, source: EvidenceBytes) -> None:
        self._source = source
        boundaries = array("Q")
        cursor = 0
        decoder = codecs.getincrementaldecoder("utf-8")("strict")
        pending_cr = False

        def index(text: str) -> None:
            nonlocal cursor
            previous = 0
            for match in _BREAK.finditer(text):
                cursor += len(text[previous : match.start()].encode("utf-8"))
                end = cursor
                cursor += len(match[0].encode("utf-8"))
                boundaries.extend((end, cursor))
                previous = match.end()
            cursor += len(text[previous:].encode("utf-8"))

        try:
            with closing(source.chunks()) as blocks:
                for block in blocks:
                    text = ("\r" if pending_cr else "") + decoder.decode(block)
                    pending_cr = text.endswith("\r")
                    index(text[:-1] if pending_cr else text)
            index(("\r" if pending_cr else "") + decoder.decode(b"", final=True))
        except UnicodeDecodeError as error:
            raise EvidenceError("original is not complete UTF-8") from error
        if cursor != source.byte_count:
            raise EvidenceError("text index does not cover the original")
        if cursor > (boundaries[-1] if boundaries else 0):
            boundaries.extend((cursor, cursor))
        source.read_at(0, 0)
        self._boundaries = boundaries

    def __len__(self) -> int:
        self._source.read_at(0, 0)
        return len(self._boundaries) // 2

    def line(self, number: int, *, keepends: bool = False) -> str:
        """Read one complete original line, authenticating its touched chunks."""
        if type(number) is not int or not 0 <= number < len(self):
            raise EvidenceError("invalid original line number")
        if type(keepends) is not bool:
            raise EvidenceError("invalid original separator selection")
        start = self._boundaries[2 * number - 1] if number else 0
        end = self._boundaries[2 * number + int(keepends)]
        return self._source.read_at(start, end - start).decode("utf-8")

    def lines(
        self, start: int = 0, stop: int | None = None, *, keepends: bool = False
    ) -> Iterator[str]:
        """Iterate an explicit window without retaining all decoded lines."""
        count = len(self)
        if stop is None:
            stop = count
        if (
            type(start) is not int
            or type(stop) is not int
            or not 0 <= start <= stop <= count
            or type(keepends) is not bool
        ):
            raise EvidenceError("invalid original line window")
        for number in range(start, stop):
            yield self.line(number, keepends=keepends)
