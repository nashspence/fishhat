"""Inert controls for original account bytes; no native effects or authority."""

import json
from dataclasses import replace
from functools import partial

import pytest
from fishhat_contracts.host_intent import validate_supplementary_patch

from scripts import native_host_accounts as fixture
from tests.linear_support import assert_linear, measure

CHECK_PURPOSE = {
    "purpose": "validation-tooling",
    "authority": [
        "scripts/native_host_accounts.py",
        "tests/fixtures/native-host-accounts/manifest.json",
    ],
    "scope": "canonical account preimages and source patches, complete supplied original account files, unchanged unrelated identities and membership outcomes",
    "relationship": "no-product-claim",
    "reason": "Invented original-byte observations challenge an inert checker. Neither these comparisons nor reference source validation establishes native NSS identity, effects, authenticated observation, authority, custody or production performance qualification.",
    "claims": [],
}


def records():
    point = fixture.load_fixture()
    return point, dict(point.before), dict(point.after)


def edit_record(images, path, name, field, value):
    rows = [line.split(b":") for line in images[path].splitlines()]
    row = next(row for row in rows if row[0] == name)
    row[field] = value
    images[path] = b"".join(b":".join(row) + b"\n" for row in rows)


def test_exact_memberships_source_patches_and_unmanaged_preimages():
    point, before, after = records()
    fixture.check_readback(point, before, after)
    patches = json.loads(point.source_groups)
    pairs = []
    for patch in patches.values():
        validate_supplementary_patch(patch)
        assert not patch["supplementary"]["remove"]
        pairs.extend(
            (patch["user"].encode(), group.encode()) for group in patch["supplementary"]["add"]
        )
    expected = {(user, group) for group, members in point.managed.items() for user in members}
    assert len(patches) == len(pairs) == len(set(pairs)) == 8
    assert set(pairs) == expected
    assert {user for user, _ in pairs} == point.users
    assert len(point.managed) == 4 and all(len(members) == 2 for members in point.managed.values())
    assert {path for path in before if before[path] != after[path]} == {
        "/etc/group",
        "/etc/gshadow",
    }


@pytest.mark.parametrize(
    "fault",
    [
        "missing-original",
        "extra-file",
        "nonbytes",
        "truncated-original",
        "duplicate-user",
        "uid-alias",
        "primary-alias",
        "wrong-uid-preimage",
        "wrong-primary-preimage",
        "changed-login",
        "changed-password",
        "wrong-password-preimage",
        "duplicate-allocation-preimage",
        "changed-allocation",
        "wrong-allocation-preimage",
    ],
)
def test_account_checker_refuses_identity_and_original_faults(fault):
    point, before, after = records()
    user = b"fhq-user08"
    if fault == "missing-original":
        del after["/etc/subgid"]
    elif fault == "extra-file":
        after["/etc/extra-account-file"] = b""
    elif fault == "nonbytes":
        after["/etc/group"] = "not original bytes"
    elif fault == "truncated-original":
        before["/etc/passwd"] = after["/etc/passwd"] = before["/etc/passwd"][:-1]
    elif fault in ("uid-alias", "duplicate-user"):
        name = user if fault == "duplicate-user" else b"unrelated-alias"
        row = name + b":x:21508:22508:Unrelated:/nonexistent:/usr/sbin/nologin\n"
        before["/etc/passwd"] += row
        after["/etc/passwd"] += row
    elif fault == "primary-alias":
        for images in (before, after):
            images["/etc/group"] += b"unrelated-alias:x:22508:\n"
            images["/etc/gshadow"] += b"unrelated-alias:!::\n"
    elif fault in ("wrong-uid-preimage", "wrong-primary-preimage"):
        field = 2 if fault == "wrong-uid-preimage" else 3
        for images in (before, after):
            edit_record(images, "/etc/passwd", user, field, b"99999")
    elif fault == "changed-login":
        edit_record(after, "/etc/passwd", user, 6, b"/bin/sh")
    elif fault == "changed-password":
        edit_record(after, "/etc/shadow", user, 1, b"unreviewed")
    elif fault == "wrong-password-preimage":
        for images in (before, after):
            edit_record(images, "/etc/shadow", user, 1, b"unreviewed")
    elif fault == "duplicate-allocation-preimage":
        before["/etc/subgid"] *= 2
        after["/etc/subgid"] *= 2
    elif fault == "changed-allocation":
        after["/etc/subuid"] += b"fhq-user08:900000:65536\n"
    elif fault == "wrong-allocation-preimage":
        before["/etc/subgid"] = after["/etc/subgid"] = b""
    else:
        raise AssertionError(fault)
    with pytest.raises(ValueError):
        fixture.check_readback(point, before, after)


@pytest.mark.parametrize(
    "fault",
    [
        "missing-group",
        "extra-group",
        "missing-member",
        "extra-member",
        "duplicate-member",
        "protected-membership",
        "protected-admin",
        "protected-primary-preimage",
        "unmanaged-group",
        "unmanaged-user",
        "wrong-group-preimage",
        "missing-protected-group",
    ],
)
def test_account_checker_refuses_membership_and_unmanaged_faults(fault):
    point, before, after = records()
    group = b"fhq-managed04"
    if fault in ("missing-group", "missing-protected-group"):
        path = "/etc/group" if fault == "missing-group" else "/etc/gshadow"
        after[path] = b"".join(
            line + b"\n" for line in after[path].splitlines() if line.split(b":")[0] != group
        )
    elif fault == "extra-group":
        after["/etc/group"] += b"unreviewed:x:99999:\n"
    elif fault in ("missing-member", "extra-member", "duplicate-member", "protected-membership"):
        path = "/etc/gshadow" if fault == "protected-membership" else "/etc/group"
        value = {
            "missing-member": b"fhq-user07",
            "extra-member": b"fhq-user07,fhq-user08,fhq-user01",
            "duplicate-member": b"fhq-user07,fhq-user08,fhq-user08",
            "protected-membership": b"fhq-user07",
        }[fault]
        edit_record(after, path, group, 3, value)
    elif fault == "protected-admin":
        edit_record(after, "/etc/gshadow", group, 2, b"fhq-user01")
    elif fault == "protected-primary-preimage":
        for images in (before, after):
            edit_record(images, "/etc/gshadow", b"fhq-primary08", 2, b"fhq-user01")
    elif fault == "unmanaged-group":
        edit_record(after, "/etc/group", b"fhq-unmanaged-b", 3, b"")
    elif fault == "unmanaged-user":
        for images in (before, after):
            images["/etc/passwd"] += (
                b"outside:x:27000:27000:Untouched:/nonexistent:/usr/sbin/nologin\n"
            )
        edit_record(after, "/etc/passwd", b"outside", 5, b"/changed")
    elif fault == "wrong-group-preimage":
        edit_record(before, "/etc/group", group, 3, b"fhq-user01")
    else:
        raise AssertionError(fault)
    with pytest.raises(ValueError):
        fixture.check_readback(point, before, after)


def expanded(count):
    point, before, after = records()
    users = set(point.users)
    managed = dict(point.managed)
    for index in range(count):
        group = f"extent-group{index:04}".encode()
        members = [f"extent-user{index * 2 + n:04}".encode() for n in (0, 1)]
        managed[group] = frozenset(members)
        for n, user in enumerate(members):
            uid = 50000 + index * 2 + n
            row = user + f":x:{uid}:22501:Extent:/nonexistent:/usr/sbin/nologin\n".encode()
            for images in (before, after):
                images["/etc/passwd"] += row
                images["/etc/shadow"] += user + b":!:20000:0:99999:7:::\n"
            users.add(user)
        before["/etc/group"] += group + f":x:{60000 + index}:\n".encode()
        after["/etc/group"] += group + f":x:{60000 + index}:".encode() + b",".join(members) + b"\n"
        before["/etc/gshadow"] += group + b":!::\n"
        after["/etc/gshadow"] += group + b":!::" + b",".join(members) + b"\n"
    return (
        replace(
            point, before=dict(before), after=dict(after), users=frozenset(users), managed=managed
        ),
        before,
        after,
    )


def test_account_readback_preserves_complete_extent_beyond_the_canonical_point():
    point, before, after = expanded(64)
    for index in range(128):
        row = f"unmanaged{index:03}:x:{80000 + index}:\n".encode()
        before["/etc/group"] += row
        after["/etc/group"] += row
    fixture.check_readback(point, before, after)
    edit_record(after, "/etc/group", b"extent-group0063", 3, b"extent-user0126")
    with pytest.raises(ValueError, match="membership outcome differs"):
        fixture.check_readback(point, before, after)
    after["/etc/group"] = point.after["/etc/group"] + b"".join(
        f"unmanaged{index:03}:x:{80000 + index}:\n".encode() for index in range(128)
    )
    edit_record(after, "/etc/group", b"unmanaged127", 2, b"99999")
    with pytest.raises(ValueError, match="unmanaged account record changed"):
        fixture.check_readback(point, before, after)


def test_complete_account_checker_has_linear_work():
    samples = []
    for count in (16, 64, 512):
        point, before, after = expanded(count)
        _, work = measure(partial(fixture.check_readback, point, before, after), modules=(fixture,))
        samples.append((sum(map(len, before.values())) + sum(map(len, after.values())), work))
    assert_linear(samples)
