"""Independent metadata work controls for stored evidence directory admission."""

import io
import os
import random
import struct
import zipfile

import pytest

from scripts import native_evidence_archive as archive
from scripts.native_evidence_io import EvidenceError
from tests.test_native_evidence_archive import original, wire_bytes

CHECK_PURPOSE = {
    "purpose": "validation-tooling",
    "authority": ["scripts/native_evidence_zip_order.py", "scripts/native_evidence_archive.py"],
    "scope": "linear complete central-record admission and delegated metadata comparisons, refusal before sorting for nonphysical order, ZIP64 count/offset fields, sequential output and malformed metadata",
    "relationship": "no-product-claim",
    "reason": "Independent comparison/read observations on inert archives cover metadata work that payload byte-count controls omit. They establish no domain, native cleanup or production performance qualification.",
    "claims": [],
}


@pytest.mark.parametrize("extent", [16, 64, 256])
def test_complete_metadata_admission_has_linear_comparisons_and_byte_work(
    tmp_path, monkeypatch, extent
):
    payload = wire_bytes({f"original-{i}": b"bytes" for i in range(extent)})
    comparisons = []
    reads = []
    actual_pread = os.pread

    actual_sorted = sorted

    def counted_sort(values, *, key, reverse=False):
        class Key:
            def __init__(self, value):
                self.value = key(value)

            def __lt__(self, other):
                comparisons.append(1)
                return self.value < other.value

        return actual_sorted(values, key=Key, reverse=reverse)

    def counted(descriptor, size, offset):
        block = actual_pread(descriptor, size, offset)
        reads.append(len(block))
        return block

    with original(tmp_path, payload, chunk_bytes=256) as source:
        monkeypatch.setattr(zipfile, "sorted", counted_sort, raising=False)
        monkeypatch.setattr(os, "pread", counted)
        with archive.StoredArchive(source) as bundle:
            bundle.verify(tuple(f"original-{i}" for i in range(extent)))
            assert extent - 1 <= len(comparisons) <= 4 * extent
            assert sum(reads) <= 24 * len(payload)


@pytest.mark.parametrize("extent", [16, 64, 256])
def test_nonphysical_directory_refuses_before_delegated_metadata_sort(
    tmp_path, monkeypatch, extent
):
    output = io.BytesIO()
    members = {f"original-{i}": b"bytes" for i in range(extent)}
    with zipfile.ZipFile(output, "w", compression=zipfile.ZIP_STORED) as writer:
        for name, payload in members.items():
            writer.writestr(name, payload)
        # This changes only directory order, leaving every stored member valid.
        random.Random(13).shuffle(writer.filelist)
    payload = output.getvalue()
    with zipfile.ZipFile(io.BytesIO(payload)) as ordinary:
        assert ordinary.namelist() != list(members)
        assert {name: ordinary.read(name) for name in members} == members
    calls = []
    reads = []
    actual_pread = os.pread

    def forbidden(*args, **kwargs):
        calls.append(1)
        raise AssertionError("nonphysical directory reached delegated sorting")

    def counted(descriptor, size, offset):
        block = actual_pread(descriptor, size, offset)
        reads.append(len(block))
        return block

    with original(tmp_path, payload, chunk_bytes=256) as source:
        monkeypatch.setattr(zipfile, "ZipFile", forbidden)
        monkeypatch.setattr(os, "pread", counted)
        with pytest.raises(EvidenceError, match="physical order"):
            archive.StoredArchive(source)
        assert calls == []
        assert sum(reads) <= 8 * len(payload)


@pytest.mark.parametrize("stream", [False, True], ids=["seekable", "sequential"])
def test_zip64_directory_counts_and_member_offsets_preserve_complete_extent(
    tmp_path, monkeypatch, stream
):
    # The standard writer emits real ZIP64 end/offset records at small extents.
    monkeypatch.setattr(zipfile, "ZIP_FILECOUNT_LIMIT", 1)
    monkeypatch.setattr(zipfile, "ZIP64_LIMIT", 128)
    members = {f"original-{i}": b"bytes" * 40 for i in range(3)}
    payload = wire_bytes(members, zip64=True, stream=stream)
    assert b"PK\x06\x06" in payload and b"PK\x06\x07" in payload
    with original(tmp_path, payload) as source:
        with archive.StoredArchive(source) as bundle:
            assert bundle.names == tuple(members)
            for name, expected in members.items():
                assert b"".join(bundle.member(name).chunks()) == expected
            bundle.verify(tuple(members))


@pytest.mark.parametrize(
    "field", ["count", "extent", "disk", "locator", "zip64-size", "missing-offset"]
)
def test_inconsistent_directory_metadata_refuses_before_member_use(tmp_path, monkeypatch, field):
    if field in {"locator", "zip64-size"}:
        monkeypatch.setattr(zipfile, "ZIP_FILECOUNT_LIMIT", 1)
    payload = bytearray(wire_bytes({"first": b"a", "second": b"b"}, zip64=True))
    end = payload.rfind(b"PK\x05\x06")
    if field == "count":
        struct.pack_into("<H", payload, end + 10, 3)
    elif field == "extent":
        offset = struct.unpack_from("<I", payload, end + 16)[0]
        struct.pack_into("<I", payload, end + 16, offset + 1)
    elif field == "disk":
        struct.pack_into("<H", payload, end + 4, 1)
    elif field == "locator":
        struct.pack_into("<Q", payload, end - 12, len(payload))
    elif field == "zip64-size":
        record = payload.index(b"PK\x06\x06")
        struct.pack_into("<Q", payload, record + 4, 45)
    else:
        record = payload.index(b"PK\x01\x02")
        struct.pack_into("<I", payload, record + 42, (1 << 32) - 1)
    with original(tmp_path, bytes(payload)) as source:
        with pytest.raises(EvidenceError):
            archive.StoredArchive(source)
        source.verify()


def test_empty_directory_is_a_complete_empty_collection(tmp_path):
    with original(tmp_path, wire_bytes({})) as source:
        with archive.StoredArchive(source) as bundle:
            assert bundle.names == ()
            bundle.verify(())
