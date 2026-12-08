"""Inert decoder-input controls; no traced program or native fixture executes."""

import hashlib
import re
import weakref

import pytest

from scripts import native_checkpoint_observation as checkpoint
from scripts.native_evidence_io import EvidenceError, VerifiedFile
from scripts.native_evidence_text import TextLines
from scripts.native_evidence_trace import ProcessTraceLines
from scripts.native_linux_guest import GuestBootError

CHECK_PURPOSE = {
    "purpose": "validation-tooling",
    "authority": [
        "scripts/native_checkpoint_observation.py",
        "scripts/native_evidence_io.py",
        "scripts/native_evidence_text.py",
        "scripts/native_evidence_trace.py",
    ],
    "scope": "single-pass complete-row checkpoint decoding, fixed event indices and values, refusal before suffix consumption, authenticated original lifetime, complete extent, and linear decoder work/input retention",
    "relationship": "no-product-claim",
    "reason": "Fixed invented rows, explicit failures and measured decoder work protect an input seam of native validation tooling. Event/path/stdout results retain their explicit size costs; these controls do not establish a bounded complete native verifier or qualify native semantics, cleanup or performance.",
    "claims": [],
}

AUTHORITY = "/fixture/checkpoint"


def quoted(raw):
    return '"' + "".join("\\x" + format(byte, "02x") for byte in raw) + '"'


def original(tmp_path, rows, chunk_bytes):
    payload = "\r\n".join(rows).encode()
    path = tmp_path / "original"
    path.write_bytes(payload)
    return VerifiedFile(
        path,
        expected_bytes=len(payload),
        expected_sha256=hashlib.sha256(payload).hexdigest(),
        chunk_bytes=chunk_bytes,
    )


def test_single_pass_input_preserves_fixed_results_and_raw_indices():
    flags = "O_RDONLY|O_NOFOLLOW|O_CLOEXEC"
    rows = [
        "ignored original row",
        f"openat(AT_FDCWD, {quoted(AUTHORITY.encode())}, {flags}|O_DIRECTORY) = 4",
        f"openat(4, {quoted(b'current')}, {flags}) = 6",
        f"read(6, {quoted(b'abc')}, 8) = 3",
        "dup(6) = 7",
        "close(6) = 0",
        f"write(7, {quoted(b'XY')}, 2) = 1",
        "fsync(7) = 0",
        f"write(1, {quoted(b'ok' + bytes([10]))}, 3) = 3",
    ]
    seen = []

    def once():
        for number, row in enumerate(rows):
            seen.append(number)
            yield row

    current = AUTHORITY + "/current"
    assert checkpoint.trace_events(once(), AUTHORITY) == {
        "events": [
            {
                "kind": "open",
                "path": AUTHORITY,
                "flags": flags + "|O_DIRECTORY",
                "mode": None,
                "index": 1,
                "fd": 4,
            },
            {"kind": "open", "path": current, "flags": flags, "mode": None, "index": 2, "fd": 6},
            {"kind": "read", "path": current, "data": b"abc", "index": 3},
            {"kind": "write", "path": current, "data": b"X", "index": 6},
            {"kind": "sync", "path": current, "success": True, "index": 7},
            {"kind": "reply", "path": "<stdout>", "data": b"ok\n", "index": 8},
        ],
        "opened": [AUTHORITY, current],
        "opened_rows": [{"path": AUTHORITY, "index": 1}, {"path": current, "index": 2}],
        "stdout": b"ok\n",
    }
    assert seen == list(range(len(rows)))


def test_decoder_refuses_bad_row_before_requesting_the_suffix():
    def rows():
        yield "ignored"
        yield f"openat(AT_FDCWD, {quoted(AUTHORITY.encode())}, O_RDONLY|O_CLOEXEC) = 4"
        raise AssertionError("decoder requested input after a decisive refusal")

    with pytest.raises(GuestBootError, match="unprotected-checkpoint-open"):
        checkpoint.trace_events(rows(), AUTHORITY)


def test_incomplete_input_cannot_return_partial_results():
    def rows():
        yield f"write(1, {quoted(b'a')}, 1) = 1"
        raise EvidenceError("incomplete original")

    returned = []
    with pytest.raises(EvidenceError, match="incomplete original"):
        returned.append(checkpoint.trace_events(rows(), AUTHORITY))
    assert returned == []


@pytest.mark.parametrize("chunk_bytes", [1, 7, 64])
def test_authenticated_normalized_rows_preserve_logical_event_positions(tmp_path, chunk_bytes):
    flags = "O_WRONLY|O_NOFOLLOW|O_CLOEXEC"
    rows = [
        f"openat(AT_FDCWD, {quoted(AUTHORITY.encode())}, {flags} <unfinished ...>",
        "--- SIGCHLD {si_signo=SIGCHLD} ---",
        "<... openat resumed>) = 4",
        f"write(4, {quoted(b'x')}, 1) = 1",
        "fsync(4) = 0",
    ]
    with original(tmp_path, rows, chunk_bytes) as source:
        result = checkpoint.trace_events(ProcessTraceLines(TextLines(source)).lines(), AUTHORITY)
        assert result == {
            "events": [
                {
                    "kind": "open",
                    "path": AUTHORITY,
                    "flags": flags,
                    "mode": None,
                    "index": 0,
                    "fd": 4,
                },
                {"kind": "write", "path": AUTHORITY, "data": b"x", "index": 2},
                {"kind": "sync", "path": AUTHORITY, "success": True, "index": 3},
            ],
            "opened": [AUTHORITY],
            "opened_rows": [{"path": AUTHORITY, "index": 0}],
            "stdout": b"",
        }
        source.verify()


def test_original_closure_during_consumption_cannot_return_partial_results(tmp_path):
    with original(tmp_path, [f"write(1, {quoted(b'a')}, 1) = 1", "tail"], 7) as source:
        view = TextLines(source)

        def rows():
            for row in view.lines():
                yield row
                source.close()

        returned = []
        with pytest.raises(EvidenceError, match="closed"):
            returned.append(checkpoint.trace_events(rows(), AUTHORITY))
        assert returned == []


@pytest.mark.parametrize("extent", [16, 64, 256])
def test_decoder_work_and_live_input_rows_are_linear(monkeypatch, extent):
    work = 0
    active = 0
    peak = 0
    consumed = 0
    references = []

    class Row(str):
        pass

    def released(_reference):
        nonlocal active
        active -= 1

    def rows():
        nonlocal active, peak, consumed
        for _ in range(extent):
            row = Row("--- SIGCHLD {si_signo=SIGCHLD} ---")
            active += 1
            peak = max(peak, active)
            references.append(weakref.ref(row, released))
            consumed += 1
            yield row

    class Expressions:
        def __init__(self, target):
            self.target = target

        def fullmatch(self, *args, **kwargs):
            nonlocal work
            work += 1
            return self.target.fullmatch(*args, **kwargs)

    for name in ("_OPEN", "_IO", "_CHANGE", "_UNLINK"):
        monkeypatch.setattr(checkpoint, name, Expressions(getattr(checkpoint, name)))
    monkeypatch.setattr(checkpoint, "re", Expressions(re))
    assert checkpoint.trace_events(rows(), AUTHORITY) == {
        "events": [],
        "opened": [],
        "opened_rows": [],
        "stdout": b"",
    }
    assert consumed == extent and len(references) == extent
    assert extent <= work <= 16 * extent
    assert peak <= 2 and active == 0


def test_complete_long_row_and_requested_results_are_not_truncated():
    payload = b"a" * 65_537
    row = f"write(1, {quoted(payload)}, {len(payload)}) = {len(payload)}"
    result = checkpoint.trace_events(iter([row]), AUTHORITY)
    assert result["stdout"] == payload
    assert result["events"] == [{"kind": "reply", "path": "<stdout>", "data": payload, "index": 0}]


@pytest.mark.parametrize("value", ["row", b"row"], ids=["text", "bytes"])
def test_complete_text_is_not_an_implicit_row_iterator(value):
    with pytest.raises(GuestBootError, match="trace-lines-required"):
        checkpoint.trace_events(value, AUTHORITY)


@pytest.mark.parametrize(
    "value", [None, False, 1, b"row"], ids=["none", "boolean", "number", "bytes"]
)
def test_row_values_must_be_text(value):
    with pytest.raises(GuestBootError, match="trace-line-type"):
        checkpoint.trace_events(iter([value]), AUTHORITY)
