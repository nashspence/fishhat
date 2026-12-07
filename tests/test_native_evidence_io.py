"""Controlled evidence byte custody; no native payload or transport is executed."""

import hashlib
import io
import os
import zipfile

import pytest

from scripts import native_evidence_io as reader

CHECK_PURPOSE = {
    "purpose": "validation-tooling",
    "authority": ["scripts/native_evidence_io.py"],
    "scope": "caller-pinned complete binary originals, fragmented reads, authenticate-before-exposure ranges and archive access, file lifetime and descriptor cleanup, complete linear byte work with chunk-index metadata",
    "relationship": "no-product-claim",
    "reason": "Temporary inert byte files and substituted read faults establish byte-reader behavior only; native semantics, actor custody, transport and cleanup require their separate owning evidence.",
    "claims": [],
}


def original(tmp_path, payload, *, chunk_bytes=16, **overrides):
    path = tmp_path / "original"
    path.write_bytes(payload)
    options = {
        "expected_bytes": len(payload),
        "expected_sha256": hashlib.sha256(payload).hexdigest(),
        "chunk_bytes": chunk_bytes,
        **overrides,
    }
    return reader.VerifiedFile(path, **options)


@pytest.mark.parametrize("length", [0, 1, 15, 16, 17, 67])
def test_complete_original_and_positional_reads_match_bytes(tmp_path, length):
    payload = bytes(range(length))
    with original(tmp_path, payload) as source:
        assert b"".join(source.chunks()) == payload
        for offset in range(length + 3):
            for size in (0, 1, 7, 21):
                assert source.read_at(offset, size) == payload[offset : offset + size]
        assert source.tell() == 0
        assert source.read() == payload
        assert source.tell() == length
        assert source.read(1) == b""
        source.verify()


def test_seek_and_positional_access_keep_separate_positions(tmp_path):
    payload = b"0123456789abcdefghijklmnop"
    with original(tmp_path, payload) as source:
        assert source.seek(3) == 3
        assert source.read(2) == b"34"
        assert source.read_at(10, 3) == b"abc"
        assert source.tell() == 5
        assert source.seek(-2, os.SEEK_CUR) == 3
        assert source.seek(-3, os.SEEK_END) == len(payload) - 3
        assert source.read() == b"nop"
        assert source.seek(len(payload) + 20) == len(payload) + 20
        assert source.read() == b""
        assert source.seekable()


@pytest.mark.parametrize("fragment", [1, 3, 7])
def test_short_reads_fill_original_chunk_boundaries(tmp_path, monkeypatch, fragment):
    payload = bytes(range(71))
    actual = os.pread
    requests = []

    def fragmented(descriptor, size, offset):
        requests.append((size, offset))
        return actual(descriptor, min(size, fragment), offset)

    monkeypatch.setattr(reader.os, "pread", fragmented)
    with original(tmp_path, payload) as source:
        assert b"".join(source.chunks()) == payload
        assert source.read_at(11, 48) == payload[11:59]
        source.verify()
    assert max(size for size, _ in requests) <= 16


@pytest.mark.parametrize("access", ["range", "read", "iterator"])
@pytest.mark.parametrize("changed_offset", [5, 18])
def test_changed_buffer_is_rejected_before_even_a_prefix_is_exposed(
    tmp_path, monkeypatch, access, changed_offset
):
    payload = b"0123456789abcdefXYZ"
    actual = os.pread
    with original(tmp_path, payload) as source:
        # Substitute only bytes read after admission. Real file metadata stays
        # unchanged; this isolates the byte-check requirement from stat checks.
        def changed(descriptor, size, offset):
            block = bytearray(actual(descriptor, size, offset))
            if offset <= changed_offset < offset + len(block):
                block[changed_offset - offset] ^= 1
            return bytes(block)

        monkeypatch.setattr(reader.os, "pread", changed)
        start = changed_offset // 16 * 16
        exposed = []
        with pytest.raises(reader.EvidenceError, match="chunk mismatch"):
            if access == "range":
                exposed.append(source.read_at(start, 1))
            elif access == "read":
                source.seek(start)
                exposed.append(source.read(1))
            else:
                rows = source.chunks()
                if start:
                    assert next(rows) == payload[:16]
                try:
                    exposed.append(next(rows))
                finally:
                    rows.close()
        assert exposed == []
        monkeypatch.setattr(reader.os, "pread", actual)
        with pytest.raises(reader.EvidenceError, match="invalid"):
            source.read_at(0, 1)


def test_failed_complete_verification_cannot_reseed_the_index(tmp_path, monkeypatch):
    payload = b"accepted original bytes"
    actual = os.pread
    with original(tmp_path, payload) as source:
        admitted = source._digests

        def changed(descriptor, size, offset):
            block = actual(descriptor, size, offset)
            return b"!" + block[1:] if offset == 0 and block else block

        monkeypatch.setattr(reader.os, "pread", changed)
        with pytest.raises(reader.EvidenceError, match="digest mismatch"):
            source.verify()
        assert source._digests is admitted
        monkeypatch.setattr(reader.os, "pread", actual)
        with pytest.raises(reader.EvidenceError, match="invalid"):
            source.verify()


@pytest.mark.parametrize("failure", ["read-error", "premature-eof"])
def test_failed_read_exposes_nothing_and_invalidates_the_original(tmp_path, monkeypatch, failure):
    with original(tmp_path, b"accepted original bytes") as source:

        def fail_read(descriptor, size, offset):
            if failure == "read-error":
                raise OSError("controlled input failure")
            return b""

        monkeypatch.setattr(reader.os, "pread", fail_read)
        exposed = []
        with pytest.raises(reader.EvidenceError):
            exposed.append(source.read_at(0, 1))
        assert exposed == []
        with pytest.raises(reader.EvidenceError, match="invalid"):
            source.read_at(0, 0)


@pytest.mark.parametrize("change", ["rewrite", "replace", "remove"])
def test_file_lifetime_changes_are_rejected_including_iterator_close(tmp_path, change):
    payload = b"accepted original with two chunks"
    with original(tmp_path, payload) as source:
        chunks = source.chunks()
        assert next(chunks) == payload[:16]
        path = tmp_path / "original"
        if change == "rewrite":
            path.write_bytes(b"x" * len(payload))
        elif change == "replace":
            path.rename(tmp_path / "prior")
            path.write_bytes(payload)
        else:
            path.unlink()
        with pytest.raises(reader.EvidenceError):
            chunks.close()
        with pytest.raises(reader.EvidenceError):
            source.read_at(0, 1)


@pytest.mark.parametrize("failure", ["digest", "extent", "read-error", "premature-eof"])
def test_failed_admission_closes_its_descriptor(tmp_path, monkeypatch, failure):
    payload = b"original bytes"
    actual_close, actual_read = os.close, os.pread
    closed = []

    def close(descriptor):
        closed.append(descriptor)
        actual_close(descriptor)

    def fail_read(descriptor, size, offset):
        if failure == "read-error":
            raise OSError("controlled input failure")
        if failure == "premature-eof":
            return b""
        return actual_read(descriptor, size, offset)

    monkeypatch.setattr(reader.os, "close", close)
    monkeypatch.setattr(reader.os, "pread", fail_read)
    changes = {}
    if failure == "digest":
        changes["expected_sha256"] = "0" * 64
    if failure == "extent":
        changes["expected_bytes"] = len(payload) + 1
    with pytest.raises(reader.EvidenceError):
        original(tmp_path, payload, **changes)
    assert len(closed) == 1
    with pytest.raises(OSError):
        os.fstat(closed[0])


def test_closed_original_and_repeated_close(tmp_path):
    source = original(tmp_path, b"payload")
    descriptor = source._descriptor
    source.close()
    source.close()
    with pytest.raises(OSError):
        os.fstat(descriptor)
    for access in (lambda: source.read_at(0, 0), source.tell, source.verify):
        with pytest.raises(reader.EvidenceError, match="closed"):
            access()


@pytest.mark.parametrize("kind", ["symlink", "directory", "missing"])
def test_nonregular_or_missing_original_is_not_admitted(tmp_path, kind):
    path = tmp_path / "input"
    if kind == "symlink":
        (tmp_path / "target").write_bytes(b"")
        path.symlink_to(tmp_path / "target")
    elif kind == "directory":
        path.mkdir()
    with pytest.raises(reader.EvidenceError):
        reader.VerifiedFile(path, expected_bytes=0, expected_sha256=hashlib.sha256(b"").hexdigest())


@pytest.mark.parametrize(
    "change",
    [
        {"expected_bytes": True},
        {"expected_bytes": -1},
        {"expected_sha256": "not a digest"},
        {"chunk_bytes": True},
        {"chunk_bytes": 0},
    ],
)
def test_invalid_admission_arguments_fail(tmp_path, change):
    with pytest.raises(reader.EvidenceError):
        original(tmp_path, b"", **change)


def test_invalid_access_arguments_fail_without_poisoning_valid_bytes(tmp_path):
    with original(tmp_path, b"accepted") as source:
        for access in (
            lambda: source.read_at(-1, 1),
            lambda: source.read_at(0, True),
            lambda: source.read(-2),
            lambda: source.seek(0, 77),
            lambda: source.seek(True),
        ):
            with pytest.raises(reader.EvidenceError):
                access()
        with pytest.raises(OSError):
            source.seek(-1)
        assert source.read_at(0, 8) == b"accepted"


@pytest.mark.parametrize("compression", [zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED])
def test_archive_members_are_read_through_verified_wire_bytes(tmp_path, compression):
    payload = bytes(range(256)) * 7
    wire = io.BytesIO()
    with zipfile.ZipFile(wire, "w", compression=compression) as archive:
        archive.writestr("originals/domain/0", payload)
        archive.writestr("common.json", b'{"complete":true}')
    with original(tmp_path, wire.getvalue(), chunk_bytes=64) as source:
        with zipfile.ZipFile(source) as archive:
            with archive.open("originals/domain/0") as member:
                pieces = iter(lambda: member.read(19), b"")
                assert b"".join(pieces) == payload
            assert archive.read("common.json") == b'{"complete":true}'
        source.verify()


def test_archive_early_return_cannot_expose_changed_member_bytes(tmp_path, monkeypatch):
    wire = io.BytesIO()
    with zipfile.ZipFile(wire, "w", compression=zipfile.ZIP_STORED) as archive:
        archive.writestr("original", b"accepted member bytes" * 20)
    actual = os.pread
    with original(tmp_path, wire.getvalue(), chunk_bytes=16) as source:
        with zipfile.ZipFile(source) as archive:
            info = archive.getinfo("original")
            changed_offset = info.header_offset + 30 + len(info.filename) + 6

            def changed(descriptor, size, offset):
                block = bytearray(actual(descriptor, size, offset))
                if offset <= changed_offset < offset + len(block):
                    block[changed_offset - offset] ^= 1
                return bytes(block)

            monkeypatch.setattr(reader.os, "pread", changed)
            exposed = []
            with pytest.raises(reader.EvidenceError):
                with archive.open("original") as member:
                    exposed.append(member.read(1))
            assert exposed == []


@pytest.mark.parametrize("chunks", [2, 8, 32])
def test_complete_and_repeated_short_reads_have_linear_byte_work(tmp_path, monkeypatch, chunks):
    payload = b"0123456789abcdef" * chunks + b"final"
    actual = os.pread
    consumed = 0
    requests = []

    def measured(descriptor, size, offset):
        nonlocal consumed
        block = actual(descriptor, size, offset)
        consumed += len(block)
        requests.append(size)
        return block

    monkeypatch.setattr(reader.os, "pread", measured)
    with original(tmp_path, payload) as source:
        assert consumed == len(payload)
        assert b"".join(source.chunks()) == payload
        assert consumed == 2 * len(payload)
        before = consumed
        for offset, expected in enumerate(payload):
            assert source.read_at(offset, 1) == bytes([expected])
        assert consumed - before <= len(payload)
        before = consumed
        for _ in range(9):
            assert source.read_at(0, 1) == payload[:1]
        assert consumed - before <= 16
        before = consumed
        for _ in range(4):
            assert source.read_at(0, 1) == payload[:1]
            assert source.read_at(len(payload) - 1, 1) == payload[-1:]
        assert consumed - before <= 8 * 16
    assert max(requests) <= 16


@pytest.mark.parametrize("extent", [2, 8, 32])
@pytest.mark.parametrize("stop", ["first", "final"])
def test_early_close_authenticates_the_yielded_buffer_without_a_whole_rescan(
    tmp_path, monkeypatch, extent, stop
):
    payload = b"0123456789abcdef" * extent + b"final"
    actual = os.pread
    changed = False
    reads = []
    changed_offset = 5 if stop == "first" else len(payload) - 1

    def controlled(descriptor, size, offset):
        block = bytearray(actual(descriptor, size, offset))
        reads.append((offset, len(block)))
        if changed and offset <= changed_offset < offset + len(block):
            block[changed_offset - offset] ^= 1
        return bytes(block)

    monkeypatch.setattr(reader.os, "pread", controlled)
    with original(tmp_path, payload) as source:
        chunks = source.chunks()
        if stop == "first":
            assert next(chunks) == payload[:16]
        else:
            for index in range(extent + 1):
                assert next(chunks) == payload[index * 16 : (index + 1) * 16]
        before = len(reads)
        changed = True
        with pytest.raises(reader.EvidenceError, match="chunk mismatch"):
            chunks.close()
        expected_offset = 0 if stop == "first" else extent * 16
        assert reads[before:] == [(expected_offset, 16 if stop == "first" else 5)]
        with pytest.raises(reader.EvidenceError, match="invalid"):
            source.read_at(0, 0)


@pytest.mark.parametrize("extent", [2, 8, 32])
def test_fresh_range_verification_authenticates_only_complete_touched_chunks(
    tmp_path, monkeypatch, extent
):
    payload = b"a" * (extent * 16)
    actual = os.pread
    reads = []
    changed = False

    def observed(descriptor, size, offset):
        block = bytearray(actual(descriptor, size, offset))
        reads.append(len(block))
        if changed and offset <= 27 < offset + len(block):
            block[27 - offset] ^= 1
        return bytes(block)

    with original(tmp_path, payload) as source:
        assert source.read_at(17, 1) == b"a"
        monkeypatch.setattr(reader.os, "pread", observed)
        source.verify_range(17, 1)
        assert sum(reads) == 16
        changed = True
        with pytest.raises(reader.EvidenceError, match="chunk mismatch"):
            source.verify_range(17, 1)
        assert sum(reads) == 32
        with pytest.raises(reader.EvidenceError, match="invalid"):
            source.read_at(17, 1)


@pytest.mark.parametrize(
    "whence", [os.SEEK_SET, os.SEEK_CUR, os.SEEK_END], ids=["absolute", "relative", "end"]
)
def test_negative_file_position_refusal_matches_an_ordinary_binary_file(tmp_path, whence):
    with original(tmp_path, b"") as source, source.path.open("rb") as ordinary:
        with pytest.raises(OSError) as expected:
            ordinary.seek(-1, whence)
        with pytest.raises(OSError) as observed:
            source.seek(-1, whence)
        assert observed.value.errno == expected.value.errno
        assert source.tell() == ordinary.tell() == 0
        source.verify()
