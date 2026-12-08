"""Inert normalized-line controls; no native actor or transport is executed."""

import hashlib
import os

import pytest

from scripts import native_evidence_io as binary
from scripts import native_process_scope_observation as buffered
from scripts.native_evidence_text import TextLines
from scripts.native_evidence_trace import ProcessTraceLines
from scripts.native_linux_guest import GuestBootError

CHECK_PURPOSE = {
    "purpose": "validation-tooling",
    "authority": [
        "scripts/native_evidence_trace.py",
        "scripts/native_evidence_text.py",
        "scripts/native_process_scope_observation.py",
    ],
    "scope": "complete per-process trace normalization at original logical row positions, malformed resumption refusal, killed-tail preservation, authenticated query lifetime, and linear construction/query work",
    "relationship": "no-product-claim",
    "reason": "Fixed expected inert rows and explicit refusal/work observations verify this indexed normalization interface. Agreement with the maintained buffered decoder supplements those controls and establishes no native semantic or cleanup qualification.",
    "claims": [],
}


def original(tmp_path, text, chunk_bytes=16):
    payload = text.encode("utf-8")
    path = tmp_path / "trace"
    path.write_bytes(payload)
    return binary.VerifiedFile(
        path,
        expected_bytes=len(payload),
        expected_sha256=hashlib.sha256(payload).hexdigest(),
        chunk_bytes=chunk_bytes,
    )


@pytest.mark.parametrize("chunk_bytes", [1, 7, 64])
def test_fixed_rows_preserve_original_positions_and_complete_windows(tmp_path, chunk_bytes):
    fixtures = [
        ([], []),
        (["one", "", "three"], ["one", "", "three"]),
        (
            [
                "vfork( <unfinished ...>",
                "--- SIGCHLD {si_signo=SIGCHLD} ---",
                "<... vfork resumed>) = 42",
                "+++ exited with 0 +++",
            ],
            ["vfork() = 42", "--- SIGCHLD {si_signo=SIGCHLD} ---", "+++ exited with 0 +++"],
        ),
        (
            [
                'write(1, "\\x61", <unfinished ...>',
                "signal",
                "<... write resumed> 1) = 1",
                "read(4, <unfinished ...>",
                '<... read resumed> "\\x62", 1) = 1',
                "tail",
            ],
            ['write(1, "\\x61", 1) = 1', "signal", 'read(4, "\\x62", 1) = 1', "tail"],
        ),
        (
            ["pause( <unfinished ...>", "+++ killed by SIGKILL +++", " \t\u00a0"],
            ["pause( <unfinished ...>", "+++ killed by SIGKILL +++", " \t\u00a0"],
        ),
    ]
    for separator in ("\n", "\r\n", "\u2028"):
        for raw_rows, expected in fixtures:
            text = "\n".join(raw_rows).replace("\n", separator)
            with original(tmp_path, text, chunk_bytes) as source:
                raw = TextLines(source)
                view = ProcessTraceLines(raw)
                assert len(view) == len(expected)
                assert list(view.lines()) == expected
                for number in reversed(range(len(expected))):
                    assert view.line(number) == expected[number]
                for start in range(len(expected) + 1):
                    assert list(view.lines(start, len(expected))) == expected[start:]
                assert buffered.lines(text) == expected
                source.verify()


@pytest.mark.parametrize(
    ("text", "reason"),
    [
        ("<... read resumed>) = 1", "orphan-resumption"),
        ("vfork( <unfinished ...>\n<... fork resumed>) = 1", "orphan-resumption"),
        ("read( <unfinished ...>\n<... write resumed>) = 1", "orphan-resumption"),
        (
            "read( <unfinished ...>\n<... read resumed>) = 1\n<... read resumed>) = 2",
            "orphan-resumption",
        ),
        ("read( <unfinished ...>\nwrite( <unfinished ...>", "overlapping-operations"),
        ("read( <unfinished ...>", "unfinished-original"),
        ("read( <unfinished ...>\n+++ killed by SIGTERM +++", "unfinished-original"),
        ("read( <unfinished ...>\n+++ killed by SIGKILL ++", "unfinished-original"),
        ("read( <unfinished ...>\n+++ killed by SIGKILL +++\nlater", "unfinished-original"),
        ("read( <unfinished ...>\n+++ killed by SIGKILL +++x", "unfinished-original"),
    ],
    ids=[
        "orphan",
        "wrong-fork",
        "wrong-call",
        "duplicate-resume",
        "overlap",
        "unfinished",
        "wrong-signal",
        "partial-kill",
        "kill-not-tail",
        "kill-suffix",
    ],
)
def test_fixed_invalid_resumptions_and_incomplete_tails_are_refused(tmp_path, text, reason):
    with original(tmp_path, text, 7) as source:
        raw = TextLines(source)
        with pytest.raises(binary.EvidenceError, match=reason):
            ProcessTraceLines(raw)
        with pytest.raises(GuestBootError, match=reason):
            buffered.lines(text)
        # Failed interpretation retains the caller's original and complete text.
        assert list(raw.lines()) == text.splitlines()
        source.verify()


@pytest.mark.parametrize("extent", [16, 64, 256])
def test_complete_normalization_and_queries_have_linear_raw_line_work(
    tmp_path, monkeypatch, extent
):
    block = "vfork( <unfinished ...>\nsignal\n<... vfork resumed>) = 42\nplain\ntail\n"
    with original(tmp_path, block * extent, 16) as source:
        raw = TextLines(source)
        actual = raw.line
        calls = []

        def counted(number, *, keepends=False):
            calls.append(number)
            return actual(number, keepends=keepends)

        monkeypatch.setattr(raw, "line", counted)
        view = ProcessTraceLines(raw)
        assert calls == list(range(5 * extent))
        assert len(view) == 4 * extent
        assert len(view._positions) == 2 * len(view) and view._positions.itemsize == 8
        calls.clear()
        for _ in range(100):
            assert view.line(0) == "vfork() = 42"
        assert calls == [0, 2] * 100
        for _ in range(2):
            calls.clear()
            assert list(view.lines()) == ["vfork() = 42", "signal", "plain", "tail"] * extent
            assert len(calls) == 5 * extent
        source.verify()


def test_complete_large_resumed_row_and_pending_prefix_are_not_capped(tmp_path):
    large = "\u03b1" * 65537
    text = "write(" + large + " <unfinished ...>\nsignal\n<... write resumed>" + large
    with original(tmp_path, text, 65536) as source:
        source.seek(3)
        view = ProcessTraceLines(TextLines(source))
        assert list(view.lines()) == ["write(" + large + large, "signal"]
        assert source.tell() == 3
        source.verify()


def test_logical_queries_reject_changed_original_before_exposing_a_result(tmp_path, monkeypatch):
    text = "vfork( <unfinished ...>\nsignal\n<... vfork resumed>) = 42\ntail"
    actual = os.pread
    with original(tmp_path, text, 8) as source:
        view = ProcessTraceLines(TextLines(source))

        def changed(descriptor, size, offset):
            block = actual(descriptor, size, offset)
            return b"!" + block[1:] if offset == 0 and block else block

        monkeypatch.setattr(binary.os, "pread", changed)
        exposed = []
        with pytest.raises(binary.EvidenceError, match="chunk mismatch"):
            exposed.append(view.line(0))
        assert exposed == []
        with pytest.raises(binary.EvidenceError, match="invalid"):
            view.line(1)


def test_logical_windows_keep_exact_extent_and_borrow_original_lifetime(tmp_path):
    with original(tmp_path, "one\ntwo\n", 3) as source:
        view = ProcessTraceLines(TextLines(source))
        for number in (-1, 2, False, 1.0):
            with pytest.raises(binary.EvidenceError, match="line number"):
                view.line(number)
        for start, stop in ((-1, 1), (0, 3), (2, 1), (False, 1), (0, True)):
            with pytest.raises(binary.EvidenceError, match="line window"):
                list(view.lines(start, stop))
        assert list(view.lines(2, 2)) == []
        source.close()
        for query in (lambda: len(view), lambda: view.line(0), lambda: list(view.lines())):
            with pytest.raises(binary.EvidenceError, match="closed"):
                query()
