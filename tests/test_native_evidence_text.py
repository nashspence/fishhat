"""Inert indexed text controls; no native workload or transport is executed."""

import hashlib
import os

import pytest

from scripts import native_evidence_io as binary
from scripts.native_evidence_text import TextLines

CHECK_PURPOSE = {
    "purpose": "validation-tooling",
    "authority": ["scripts/native_evidence_text.py", "scripts/native_evidence_io.py"],
    "scope": "complete strict UTF-8 admission, explicit original line windows, exact separators and byte positions, changed-byte refusal and linear indexing/query byte work",
    "relationship": "no-product-claim",
    "reason": "Fixed inert text originals and controlled read observations establish the indexed text interface; no native semantic, actor, transport, cleanup or production performance qualification is inferred.",
    "claims": [],
}


def original(tmp_path, payload, chunk_bytes):
    path = tmp_path / "original"
    path.write_bytes(payload)
    return binary.VerifiedFile(
        path,
        expected_bytes=len(payload),
        expected_sha256=hashlib.sha256(payload).hexdigest(),
        chunk_bytes=chunk_bytes,
    )


@pytest.mark.parametrize("chunk_bytes", [1, 2, 3, 4, 7, 16])
def test_line_boundaries_preserve_fixed_expected_text_and_separators(tmp_path, chunk_bytes):
    all_breaks = "\u03b1\r\n\u03b2\r\u03b3\n\u03b4\v\u03b5\f\u03b6\x1c\u03b7\x1d\u03b8\x1e\u03b9\x85\u03ba\u2028\u03bb\u2029\U0001f642"
    fixtures = [
        ("", [], []),
        ("\n", [""], ["\n"]),
        ("\r", [""], ["\r"]),
        ("\r\n", [""], ["\r\n"]),
        ("\n\n", ["", ""], ["\n", "\n"]),
        ("a", ["a"], ["a"]),
        ("a\r\nb\n", ["a", "b"], ["a\r\n", "b\n"]),
        (
            all_breaks,
            list("\u03b1\u03b2\u03b3\u03b4\u03b5\u03b6\u03b7\u03b8\u03b9\u03ba\u03bb\U0001f642"),
            [
                "\u03b1\r\n",
                "\u03b2\r",
                "\u03b3\n",
                "\u03b4\v",
                "\u03b5\f",
                "\u03b6\x1c",
                "\u03b7\x1d",
                "\u03b8\x1e",
                "\u03b9\x85",
                "\u03ba\u2028",
                "\u03bb\u2029",
                "\U0001f642",
            ],
        ),
    ]
    for text, expected, retained in fixtures:
        with original(tmp_path, text.encode(), chunk_bytes) as source:
            rows = TextLines(source)
            assert len(rows) == len(expected)
            assert list(rows.lines()) == expected
            assert list(rows.lines(keepends=True)) == retained
            assert "".join(rows.lines(keepends=True)) == text
            # Differential agreement supplements these fixed expected values.
            assert expected == text.splitlines()
            assert retained == text.splitlines(keepends=True)
            for start in range(len(expected) + 1):
                assert list(rows.lines(start, len(expected))) == expected[start:]
            source.verify()


@pytest.mark.parametrize(
    "payload",
    [b"\xff\nvalid", b"valid\n\xff", b"valid\n\xe2\x80"],
    ids=["invalid-prefix", "invalid-tail", "incomplete-tail"],
)
def test_invalid_utf8_anywhere_prevents_admission_of_even_a_prefix(tmp_path, payload):
    with original(tmp_path, payload, 2) as source:
        admitted = []
        with pytest.raises(binary.EvidenceError, match="complete UTF-8"):
            admitted.append(TextLines(source))
        assert admitted == []
        # Failed text interpretation does not take ownership of the binary file.
        assert source.read_at(0, len(payload)) == payload
        source.verify()


@pytest.mark.parametrize("extent", [2, 8, 32])
def test_complete_index_and_line_queries_have_linear_byte_work(tmp_path, monkeypatch, extent):
    payload = b"abc\n" * (4 * extent)
    actual = os.pread
    reads = []

    def counted(descriptor, size, offset):
        block = actual(descriptor, size, offset)
        reads.append(len(block))
        return block

    with original(tmp_path, payload, 16) as source:
        monkeypatch.setattr(binary.os, "pread", counted)
        rows = TextLines(source)
        assert sum(reads) == len(payload)
        assert len(rows._boundaries) == 2 * len(rows)
        assert rows._boundaries.itemsize == 8
        for _ in range(2):
            reads.clear()
            assert list(rows.lines()) == ["abc"] * (4 * extent)
            assert sum(reads) <= len(payload)
        reads.clear()
        for _ in range(100):
            assert rows.line(0) == "abc"
        assert sum(reads) <= 16
        reads.clear()
        source.verify()
        assert sum(reads) == len(payload)


def test_large_line_remains_complete_and_positions_are_independent(tmp_path):
    large = "\U0001f642" * 4097
    payload = (large + "\r\ntail").encode()
    with original(tmp_path, payload, 17) as source:
        source.seek(5)
        rows = TextLines(source)
        assert rows.line(0) == large
        assert rows.line(0, keepends=True) == large + "\r\n"
        assert rows.line(1) == "tail"
        assert source.tell() == 5
        source.verify()


def test_line_queries_reject_changed_original_bytes_before_exposure(tmp_path, monkeypatch):
    payload = b"first\n" + b"later\n" * 9
    actual = os.pread
    with original(tmp_path, payload, 8) as source:
        rows = TextLines(source)

        def changed(descriptor, size, offset):
            block = actual(descriptor, size, offset)
            return b"!" + block[1:] if offset == 0 and block else block

        monkeypatch.setattr(binary.os, "pread", changed)
        exposed = []
        with pytest.raises(binary.EvidenceError, match="chunk mismatch"):
            exposed.append(rows.line(0))
        assert exposed == []
        with pytest.raises(binary.EvidenceError, match="invalid"):
            rows.line(1)


def test_text_index_borrows_file_lifetime_and_never_clips_invalid_queries(tmp_path):
    with original(tmp_path, b"one\ntwo\n", 3) as source:
        rows = TextLines(source)
        for number in (-1, 2, False, 1.0):
            with pytest.raises(binary.EvidenceError, match="line number"):
                rows.line(number)
        for start, stop in ((-1, 1), (0, 3), (2, 1), (False, 1), (0, True)):
            with pytest.raises(binary.EvidenceError, match="line window"):
                list(rows.lines(start, stop))
        with pytest.raises(binary.EvidenceError, match="separator selection"):
            rows.line(0, keepends=1)
        with pytest.raises(binary.EvidenceError, match="line window"):
            list(rows.lines(0, 0, keepends=1))
        assert list(rows.lines(2, 2)) == []
        source.close()
        for access in (lambda: len(rows), lambda: rows.line(0), lambda: list(rows.lines())):
            with pytest.raises(binary.EvidenceError, match="closed"):
                access()
