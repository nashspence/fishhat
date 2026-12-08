"""Indexed per-process trace normalization over complete original text lines.

Resumed calls occupy the unfinished call's original logical position; the raw
resumption row contributes no additional logical row. The index retains two raw
line numbers per logical row, rather than normalized strings. Construction needs
one current raw line and at most one pending prefix. A query allocates its complete
requested row, including both original pieces when a call was resumed.

The source retains original-byte custody and final verification responsibility.
Normalization assigns no syscall meaning, actor authority or cleanup result.
"""

from __future__ import annotations

from array import array
from collections.abc import Iterator

from scripts.native_evidence_io import EvidenceError
from scripts.native_evidence_text import TextLines

_UNFINISHED = " <unfinished ...>"
_KILLED = "+++ killed by SIGKILL +++"


class ProcessTraceLines:
    """Borrow complete original lines and expose explicit normalized windows."""

    def __init__(self, source: TextLines) -> None:
        positions = array("Q")
        pending: tuple[str, int] | None = None
        killed_tail = False
        for number, line in enumerate(source.lines()):
            trimmed = line.rstrip()
            if trimmed:
                killed_tail = trimmed.endswith(_KILLED)
            if line.startswith("<... ") and " resumed>" in line:
                name, _, _tail = line[5:].partition(" resumed>")
                if pending is None or not pending[0].startswith(name + "("):
                    raise EvidenceError("orphan-resumption")
                positions[2 * pending[1] + 1] = number
                pending = None
            elif line.endswith(_UNFINISHED):
                if pending is not None:
                    raise EvidenceError("overlapping-operations")
                pending = (line.removesuffix(_UNFINISHED), len(positions) // 2)
                positions.extend((number, number))
            else:
                positions.extend((number, number))
        if pending is not None and not killed_tail:
            raise EvidenceError("unfinished-original")
        len(source)
        self._source = source
        self._positions = positions

    def __len__(self) -> int:
        len(self._source)
        return len(self._positions) // 2

    def line(self, number: int) -> str:
        """Read one complete normalized row without scanning its predecessors."""
        if type(number) is not int or not 0 <= number < len(self):
            raise EvidenceError("invalid trace line number")
        first, resumed = self._positions[2 * number : 2 * number + 2]
        prefix = self._source.line(first)
        if first == resumed:
            return prefix
        tail = self._source.line(resumed)[5:].partition(" resumed>")[2]
        return prefix.removesuffix(_UNFINISHED) + tail

    def lines(self, start: int = 0, stop: int | None = None) -> Iterator[str]:
        """Iterate an explicit complete logical window; never clip its extent."""
        count = len(self)
        if stop is None:
            stop = count
        if type(start) is not int or type(stop) is not int or not 0 <= start <= stop <= count:
            raise EvidenceError("invalid trace line window")
        for number in range(start, stop):
            yield self.line(number)
