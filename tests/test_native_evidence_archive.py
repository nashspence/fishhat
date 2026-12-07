"""Repository-owned inert archive controls, separate from native acceptance."""

import hashlib
import io
import os
import stat
import zipfile

import pytest

from scripts import native_evidence_archive as archive
from scripts import native_evidence_io as binary
from scripts.native_evidence_text import TextLines

CHECK_PURPOSE = {
    "purpose": "validation-tooling",
    "authority": ["scripts/native_evidence_archive.py", "scripts/native_evidence_io.py"],
    "scope": "caller-pinned stored archive bytes, full member CRC and digest admission, complete caller-selected inventory, positional original/text access, open lifetime, early-close refusal and linear member/payload work",
    "relationship": "no-product-claim",
    "reason": "Small inert ZIP files and controlled byte changes establish archive-reader behavior only. Member identities do not prove domain meaning, actor custody, native cleanup or production performance.",
    "claims": [],
}


class StreamOnly(io.BytesIO):
    def seek(self, *args):
        raise io.UnsupportedOperation("sequential output")


def wire_bytes(members, *, zip64=False, stream=False):
    output = StreamOnly() if stream else io.BytesIO()
    with zipfile.ZipFile(output, "w", compression=zipfile.ZIP_STORED) as target:
        for name, payload in members.items():
            with target.open(name, "w", force_zip64=zip64) as member:
                member.write(payload)
    return output.getvalue()


def original(tmp_path, payload, *, chunk_bytes=32):
    path = tmp_path / "wire"
    path.write_bytes(payload)
    return binary.VerifiedFile(
        path,
        expected_bytes=len(payload),
        expected_sha256=hashlib.sha256(payload).hexdigest(),
        chunk_bytes=chunk_bytes,
    )


@pytest.mark.parametrize("kind", ["plain", "zip64", "stream"])
def test_stored_members_preserve_complete_bytes_and_explicit_text_access(tmp_path, kind):
    members = {
        "index.json": b'{"complete":true}',
        "original": "first\r\n\U0001f642\nlast".encode(),
        "empty": b"",
    }
    payload = wire_bytes(members, zip64=kind != "plain", stream=kind == "stream")
    with original(tmp_path, payload, chunk_bytes=17) as source:
        with archive.StoredArchive(source) as bundle:
            assert bundle.names == tuple(members)
            for name, expected in members.items():
                member = bundle.member(name)
                assert member.byte_count == len(expected)
                assert member.sha256 == hashlib.sha256(expected).hexdigest()
                assert b"".join(member.chunks()) == expected
                for offset in (0, 1, len(expected), len(expected) + 10):
                    assert member.read_at(offset, 7) == expected[offset : offset + 7]
                member.verify()
                assert bundle.member(name) is member
            assert list(TextLines(bundle.member("original")).lines()) == [
                "first",
                "\U0001f642",
                "last",
            ]
            bundle.verify(tuple(members))
        # Closing the archive does not close its caller-owned wire descriptor.
        assert source.read_at(0, 4) == b"PK\x03\x04"
        source.verify()


@pytest.mark.parametrize("kind", ["compressed", "directory", "symlink", "duplicate"])
def test_unsupported_or_ambiguous_member_inventory_refuses(tmp_path, kind):
    output = io.BytesIO()
    with zipfile.ZipFile(output, "w") as target:
        if kind == "compressed":
            target.writestr("original", b"bytes", compress_type=zipfile.ZIP_DEFLATED)
        elif kind == "directory":
            target.writestr("directory/", b"")
        elif kind == "symlink":
            info = zipfile.ZipInfo("original")
            info.create_system = 3
            info.external_attr = (stat.S_IFLNK | 0o777) << 16
            target.writestr(info, b"other")
        else:
            target.writestr("original", b"first")
            with pytest.warns(UserWarning, match="Duplicate name"):
                target.writestr("original", b"second")
    with original(tmp_path, output.getvalue()) as source:
        with pytest.raises(binary.EvidenceError):
            archive.StoredArchive(source)
        source.verify()


def test_incomplete_zip_refuses_without_taking_the_wire_lifetime(tmp_path):
    payload = wire_bytes({"original": b"bytes"})[:-4]
    with original(tmp_path, payload) as source:
        with pytest.raises(binary.EvidenceError, match="invalid stored archive"):
            archive.StoredArchive(source)
        source.verify()


@pytest.mark.parametrize(
    "names",
    [[], ["original", "extra"], ["original", "original"]],
    ids=["missing", "extra", "duplicate"],
)
def test_final_verification_requires_exact_complete_caller_inventory(tmp_path, names):
    with original(tmp_path, wire_bytes({"original": b"bytes"})) as source:
        with archive.StoredArchive(source) as bundle:
            member = bundle.member("original")
            with pytest.raises(binary.EvidenceError, match="inventory mismatch"):
                bundle.verify(names)
            with pytest.raises(binary.EvidenceError, match="invalid"):
                member.read_at(0, 1)


def test_member_crc_is_checked_before_an_original_handle_is_admitted(tmp_path):
    expected = b"complete original bytes with a unique payload"
    payload = bytearray(wire_bytes({"original": expected}))
    payload[payload.index(expected) + 7] ^= 1
    with original(tmp_path, bytes(payload)) as source:
        with archive.StoredArchive(source) as bundle:
            admitted = []
            with pytest.raises(binary.EvidenceError, match="CRC mismatch"):
                admitted.append(bundle.member("original"))
            assert admitted == []
            with pytest.raises(binary.EvidenceError, match="invalid"):
                bundle.member("original")


@pytest.mark.parametrize("access", ["prefix", "early-close"])
def test_member_prefix_and_early_close_reject_changed_wire_buffers(tmp_path, monkeypatch, access):
    monkeypatch.setattr(archive, "_CHUNK", 16)
    expected = b"original line\n" * 30
    payload = wire_bytes({"original": expected})
    position = payload.index(expected)
    actual = os.pread
    with original(tmp_path, payload, chunk_bytes=17) as source:
        with archive.StoredArchive(source) as bundle:
            member = bundle.member("original")
            chunks = member.chunks() if access == "early-close" else None
            if chunks is not None:
                assert next(chunks) == expected[:16]

            def changed(descriptor, size, offset):
                block = bytearray(actual(descriptor, size, offset))
                if offset <= position + 8 < offset + len(block):
                    block[position + 8 - offset] ^= 1
                return bytes(block)

            monkeypatch.setattr(binary.os, "pread", changed)
            with pytest.raises(binary.EvidenceError, match="chunk mismatch"):
                if chunks is None:
                    member.read_at(0, 1)
                else:
                    chunks.close()
            with pytest.raises(binary.EvidenceError, match="invalid"):
                member.read_at(0, 1)


def test_member_lifetime_and_final_fresh_wire_verification_are_distinct(tmp_path, monkeypatch):
    expected = b"unchanged cached original\n"
    payload = wire_bytes({"original": expected, "another": b"later bytes"})
    actual = os.pread
    with original(tmp_path, payload) as source:
        with archive.StoredArchive(source) as bundle:
            member = bundle.member("original")
            assert member.read_at(0, 1) == expected[:1]

            def changed(descriptor, size, offset):
                block = actual(descriptor, size, offset)
                return (
                    block[:-1] + bytes([block[-1] ^ 1])
                    if block and offset + len(block) == len(payload)
                    else block
                )

            monkeypatch.setattr(binary.os, "pread", changed)
            with pytest.raises(binary.EvidenceError):
                bundle.verify(("original", "another"))
        with pytest.raises(binary.EvidenceError, match="closed"):
            member.read_at(0, 1)


@pytest.mark.parametrize("axis", ["members", "bytes"])
@pytest.mark.parametrize("extent", [2, 8, 32])
def test_complete_archive_and_repeated_queries_have_linear_byte_work(
    tmp_path, monkeypatch, axis, extent
):
    count = extent if axis == "members" else 2
    size = extent * 128 if axis == "bytes" else 128
    members = {f"original-{number}": b"abc\n" * (size // 4) for number in range(count)}
    payload = wire_bytes(members)
    actual = os.pread
    reads = []

    def counted(descriptor, size, offset):
        block = actual(descriptor, size, offset)
        reads.append(len(block))
        return block

    with original(tmp_path, payload) as source:
        monkeypatch.setattr(binary.os, "pread", counted)
        with archive.StoredArchive(source) as bundle:
            bundle.verify(tuple(members))
            assert sum(reads) <= 16 * len(payload)
            member = bundle.member("original-0")
            rows = TextLines(member)
            assert list(rows.lines()) == ["abc"] * (size // 4)
            reads.clear()
            for _ in range(100):
                assert member.read_at(0, 1) == b"a"
            assert sum(reads) <= 32
            bundle.verify(tuple(members))
