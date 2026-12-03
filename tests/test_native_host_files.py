"""Inert controls for canonical file data and independent readback comparisons."""

import base64
from copy import deepcopy
from dataclasses import replace

import pytest

from scripts import native_host_files as fixture

CHECK_PURPOSE = {
    "purpose": "validation-tooling",
    "authority": [
        "scripts/native_host_files.py",
        "tests/fixtures/native-host-files/manifest.json",
    ],
    "scope": "fixed canonical file material, exact original readback, complete selected namespace and unmanaged canaries",
    "relationship": "no-product-claim",
    "reason": "Invented native metadata/original-byte records challenge the readback checker. No native provider, privileged fixture, owner Operation or production performance qualification executes.",
    "claims": [],
}


def observation(images):
    return {
        path: {
            "kind": "regular",
            "mode": image.mode,
            "uid": 0,
            "gid": 0,
            "device": 10,
            "inode": index + 100,
            "links": 1,
            "bytes": len(image.original),
            "sha256": image.sha256,
            "original_base64": base64.b64encode(image.original).decode(),
            "mtime_ns": 1000,
            "ctime_ns": 2000,
            "file_capability": None,
        }
        for index, (path, image) in enumerate(images.items())
    }


def records():
    point = fixture.load_fixture()
    before = observation(point.before)
    after = observation(point.after)
    for path in point.after.keys() - point.unmanaged:
        after[path]["inode"] += 100
        after[path]["mtime_ns"] += 100
        after[path]["ctime_ns"] += 100
    return point, before, after


def test_exact_file_changes_and_unmanaged_canaries():
    point, before, after = records()
    fixture.check_readback(point, before, after)
    managed = point.before.keys() - point.unmanaged
    assert len(managed) == 8
    assert sum(len(point.after[path].original) for path in managed) == 65536
    assert all(
        before[path]["original_base64"] != after[path]["original_base64"] for path in managed
    )
    assert all(before[path] == after[path] for path in point.unmanaged)


@pytest.mark.parametrize(
    "fault",
    [
        "missing-target",
        "extra-target",
        "digest-without-original",
        "changed-bytes",
        "wrong-mode",
        "wrong-owner",
        "hardlink",
        "alias",
        "symlink",
        "capability",
        "changed-canary-identity",
        "missing-canary",
        "wrong-preimage",
        "boolean-uid",
        "changed-device",
        "extended-original",
    ],
)
def test_readback_refuses_missing_changed_or_foreign_evidence(fault):
    point, before, after = records()
    selected = sorted(point.after.keys() - point.unmanaged)
    row = after[selected[-1]]
    if fault == "missing-target":
        del after[selected[-1]]
    elif fault == "extra-target":
        after["/etc/fishhat-qualification/unreviewed.conf"] = deepcopy(row)
    elif fault == "digest-without-original":
        del row["original_base64"]
    elif fault == "changed-bytes":
        row["original_base64"] = base64.b64encode(b"different original bytes").decode()
    elif fault == "wrong-mode":
        row["mode"] = 0o666
    elif fault == "wrong-owner":
        row["uid"] = 1
    elif fault == "hardlink":
        row["links"] = 2
    elif fault == "alias":
        row["inode"] = after[selected[0]]["inode"]
    elif fault == "symlink":
        row["kind"] = "symlink"
    elif fault == "capability":
        row["file_capability"] = "original-capability"
    elif fault == "changed-canary-identity":
        after[sorted(point.unmanaged)[-1]]["inode"] += 1000
    elif fault == "missing-canary":
        del after[sorted(point.unmanaged)[-1]]
    elif fault == "wrong-preimage":
        before[selected[-1]]["original_base64"] = row["original_base64"]
    elif fault == "boolean-uid":
        row["uid"] = False
    elif fault == "changed-device":
        row["device"] = 20
    elif fault == "extended-original":
        row["original_base64"] *= 2
    else:
        raise AssertionError(fault)
    with pytest.raises(ValueError):
        fixture.check_readback(point, before, after)


def test_readback_requires_complete_extent_beyond_the_canonical_point():
    point, before, after = records()
    managed = sorted(point.before.keys() - point.unmanaged)
    expected_before = dict(point.before)
    expected_after = dict(point.after)
    for index in range(64):
        path = f"/etc/fishhat-qualification/extent-{index:03}.conf"
        original = managed[index % len(managed)]
        expected_before[path] = point.before[original]
        expected_after[path] = point.after[original]
        before[path] = {**before[original], "inode": 1000 + index}
        after[path] = {**after[original], "inode": 2000 + index}
    expanded = replace(point, before=expected_before, after=expected_after)
    fixture.check_readback(expanded, before, after)
    del after[path]
    with pytest.raises(ValueError, match="incomplete or extra namespace"):
        fixture.check_readback(expanded, before, after)
