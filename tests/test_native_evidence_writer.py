"""Controlled original-writer checks; no native operation or fixture executes."""

import hashlib
import io
import zipfile

import pytest

from scripts import native_evidence_writer as writer
from scripts.native_evidence_archive import StoredArchive
from scripts.native_evidence_io import EvidenceError, VerifiedFile

CHECK_PURPOSE = {
    "purpose": "validation-tooling",
    "authority": [
        "scripts/native_evidence_writer.py",
        "scripts/native_evidence_archive.py",
        "scripts/native_evidence_io.py",
    ],
    "scope": "complete streamed stored-original output, independent fixed bytes and member identities, borrowed original/output lifetimes, interrupted and short I/O, complete extent and linear payload/member work",
    "relationship": "no-product-claim",
    "reason": "Small repository-owned originals and controlled I/O outcomes establish a serialization primitive only. Its output index supplies no domain semantics, actor authority, independent cleanup, complete native verifier or production-performance qualification.",
    "claims": [],
}


class PartialOutput(io.BytesIO):
    def __init__(self, limit=7):
        super().__init__()
        self.limit = limit
        self.writes = 0

    def write(self, payload):
        self.writes += 1
        return super().write(payload[: self.limit])


def admitted(tmp_path, name, raw):
    path = tmp_path / name
    path.write_bytes(raw)
    return VerifiedFile(
        path,
        expected_bytes=len(raw),
        expected_sha256=hashlib.sha256(raw).hexdigest(),
        chunk_bytes=17,
    )


def test_complete_sequential_output_has_fixed_bytes_and_independent_member_identities(tmp_path):
    expected = {"record.json": b'{"complete":true}', "original": b"first\r\nlast\x00", "empty": b""}
    sources = [admitted(tmp_path, str(number), raw) for number, raw in enumerate(expected.values())]
    output = PartialOutput()
    try:
        result = writer.write_stored_archive(output, zip(expected, sources, strict=True))
        assert result == {
            name: {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}
            for name, raw in expected.items()
        }
        assert not output.closed
        with zipfile.ZipFile(io.BytesIO(output.getvalue())) as standard:
            assert standard.namelist() == list(expected)
            assert {name: standard.read(name) for name in standard.namelist()} == expected
            assert all(info.compress_type == zipfile.ZIP_STORED for info in standard.infolist())
        with admitted(tmp_path, "wire", output.getvalue()) as wire, StoredArchive(wire) as bundle:
            assert bundle.names == tuple(expected)
            for name, raw in expected.items():
                assert bundle.member(name).read_at(0, len(raw) + 1) == raw
            bundle.verify(tuple(expected))
        for source, raw in zip(sources, expected.values(), strict=True):
            assert source.read_at(0, len(raw) + 1) == raw
            source.verify()
    finally:
        for source in sources:
            source.close()


@pytest.mark.parametrize("members", ["original", b"original"], ids=["text", "bytes"])
def test_implicit_member_iterators_refuse_before_writing_output(members):
    output = io.BytesIO()
    with pytest.raises(EvidenceError, match="explicit original members"):
        writer.write_stored_archive(output, members)
    assert output.getvalue() == b"" and not output.closed


def test_empty_member_collection_is_complete_and_independently_readable(tmp_path):
    output = io.BytesIO()
    assert writer.write_stored_archive(output, iter(())) == {}
    with admitted(tmp_path, "wire", output.getvalue()) as wire, StoredArchive(wire) as bundle:
        assert bundle.names == ()
        bundle.verify(())


def test_zip64_directory_keeps_the_complete_member_collection(tmp_path, monkeypatch):
    monkeypatch.setattr(zipfile, "ZIP_FILECOUNT_LIMIT", 3)
    with admitted(tmp_path, "original", b"complete") as source:
        output = io.BytesIO()
        names = ["original-" + str(number) for number in range(9)]
        result = writer.write_stored_archive(output, ((name, source) for name in names))
        assert list(result) == names
        assert b"PK\x06\x06" in output.getvalue()
        with admitted(tmp_path, "wire", output.getvalue()) as wire, StoredArchive(wire) as bundle:
            assert bundle.names == tuple(names)
            for name in names:
                assert bundle.member(name).read_at(0, 100) == b"complete"
            bundle.verify(names)


@pytest.mark.parametrize(
    "name",
    ["", "a/", "a\x00tail", None, 7],
    ids=["empty", "directory", "nul", "nontext", "integer"],
)
def test_changed_or_unrepresentable_member_name_never_returns_an_index(tmp_path, name):
    output = io.BytesIO()
    with admitted(tmp_path, "original", b"abc") as source:
        with pytest.raises(EvidenceError, match="member name"):
            writer.write_stored_archive(output, [(name, source)])
        assert source.read_at(0, 3) == b"abc" and not output.closed


def test_duplicate_names_refuse_before_consuming_the_following_member(tmp_path):
    with admitted(tmp_path, "original", b"abc") as source:

        def members():
            yield "original", source
            yield "original", source
            raise AssertionError("writer continued after a decisive refusal")

        with pytest.raises(EvidenceError, match="repeated"):
            writer.write_stored_archive(io.BytesIO(), members())


def test_interrupted_member_collection_never_returns_a_partial_index(tmp_path):
    with admitted(tmp_path, "original", b"abc") as source:

        def members():
            yield "original", source
            raise OSError("controlled collection interruption")

        returned = []
        with pytest.raises(OSError, match="collection interruption"):
            returned.append(writer.write_stored_archive(io.BytesIO(), members()))
        assert returned == []


@pytest.mark.parametrize("outcome", [None, 0, -1, True, "extra", "raise"])
def test_incomplete_output_never_supplies_a_completed_index(tmp_path, outcome):
    class Incomplete(io.BytesIO):
        def write(self, payload):
            if outcome == "raise":
                raise OSError("controlled output failure")
            return len(payload) + 1 if outcome == "extra" else outcome

    with admitted(tmp_path, "original", b"abc") as source:
        output = Incomplete()
        returned = []
        with pytest.raises((EvidenceError, OSError)):
            returned.append(writer.write_stored_archive(output, [("original", source)]))
        assert returned == [] and not output.closed


def test_final_verification_rechecks_earlier_sources_after_later_members(tmp_path):
    with (
        admitted(tmp_path, "first", b"first bytes") as first,
        admitted(tmp_path, "second", b"second bytes") as second,
    ):

        def members():
            yield "first", first
            first.path.write_bytes(b"other bytes")
            yield "second", second

        returned = []
        with pytest.raises(EvidenceError):
            returned.append(writer.write_stored_archive(io.BytesIO(), members()))
        assert returned == []
        second.verify()


def test_final_original_check_follows_output_flush(tmp_path):
    with admitted(tmp_path, "original", b"abc") as source:

        class ClosingOutput(io.BytesIO):
            def flush(self):
                source.close()
                super().flush()

        returned = []
        with pytest.raises(EvidenceError, match="closed"):
            returned.append(writer.write_stored_archive(ClosingOutput(), [("original", source)]))
        assert returned == []


def test_output_flush_failure_cannot_complete_an_index(tmp_path):
    class Incomplete(io.BytesIO):
        def flush(self):
            raise OSError("controlled flush failure")

    with admitted(tmp_path, "original", b"abc") as source:
        output = Incomplete()
        returned = []
        with pytest.raises(OSError, match="flush failure"):
            returned.append(writer.write_stored_archive(output, [("original", source)]))
        assert returned == [] and not output.closed


@pytest.mark.parametrize("failure", ["short", "long", "nonbinary", "digest", "extra", "closed"])
def test_incomplete_or_changed_original_never_returns_success(tmp_path, monkeypatch, failure):
    with admitted(tmp_path, "original", b"complete original") as source:
        read = source.read_at

        def changed(offset, size):
            raw = read(offset, size)
            if not size:
                return raw
            if failure == "short":
                return raw[:-1]
            if failure == "long":
                return raw + b"!"
            if failure == "nonbinary":
                return "text"
            if failure == "digest" and raw:
                return b"!" + raw[1:]
            if failure == "extra" and offset == source.byte_count:
                return b"!"
            return raw

        if failure == "closed":
            source.close()
        else:
            monkeypatch.setattr(source, "read_at", changed)
        returned = []
        with pytest.raises(EvidenceError):
            returned.append(writer.write_stored_archive(io.BytesIO(), [("original", source)]))
        assert returned == []


@pytest.mark.parametrize("axis", ["bytes", "members"])
@pytest.mark.parametrize("extent", [2, 8, 32])
def test_complete_output_and_original_verification_use_linear_bounded_work(
    tmp_path, monkeypatch, axis, extent
):
    monkeypatch.setattr(writer, "_CHUNK", 31)
    count, size = (2, extent * 97) if axis == "bytes" else (extent, 97)
    sources = [
        admitted(tmp_path, str(number), bytes([number % 256]) * size) for number in range(count)
    ]
    reads = []
    verified = []
    try:
        for number, source in enumerate(sources):
            read, verify = source.read_at, source.verify

            def counted(offset, amount, *, read=read):
                reads.append(amount)
                return read(offset, amount)

            def final(*, number=number, verify=verify):
                verified.append(number)
                verify()

            monkeypatch.setattr(source, "read_at", counted)
            monkeypatch.setattr(source, "verify", final)
        output = PartialOutput(limit=3)
        result = writer.write_stored_archive(
            output, (("original-" + str(number), source) for number, source in enumerate(sources))
        )
        assert len(result) == count and verified == list(range(count))
        assert max(reads) <= 31 and sum(reads) == count * (size + 1)
        assert output.writes <= len(output.getvalue())
        with zipfile.ZipFile(io.BytesIO(output.getvalue())) as independent:
            assert independent.namelist() == list(result)
            for number, name in enumerate(independent.namelist()):
                assert independent.read(name) == bytes([number % 256]) * size
    finally:
        for source in sources:
            source.close()
