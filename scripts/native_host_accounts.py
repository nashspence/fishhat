"""Inert local-account fixture and complete original-byte readback comparisons.

No host files are opened or changed. Supplied bytes do not establish native NSS
resolution, authenticated observation, file custody, current authority or effects.
The native runner must independently establish those obligations and provenance.
"""

from __future__ import annotations

import hashlib
import json
from collections import Counter
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import Any

FIXTURE = Path(__file__).resolve().parents[1] / "tests/fixtures/native-host-accounts"


@dataclass(frozen=True)
class AccountFixture:
    before: dict[str, bytes]
    after: dict[str, bytes]
    users: frozenset[bytes]
    managed: dict[bytes, frozenset[bytes]]
    unmanaged: frozenset[bytes]
    source_groups: bytes


def _require(condition: bool, reason: str) -> None:
    if not condition:
        raise ValueError(reason)


def _rows(raw: bytes, fields: int) -> dict[bytes, tuple[bytes, ...]]:
    _require(
        isinstance(raw, bytes) and (not raw or raw.endswith(b"\n")), "incomplete original bytes"
    )
    result: dict[bytes, tuple[bytes, ...]] = {}
    for line in raw.split(b"\n")[:-1]:
        row = tuple(line.split(b":"))
        _require(len(row) == fields and bool(row[0]), "invalid account record")
        _require(row[0] not in result, "duplicate account name")
        result[row[0]] = row
    return result


def _number(raw: bytes) -> int:
    _require(raw.isdigit(), "invalid account number")
    return int(raw)


def _members(raw: bytes) -> frozenset[bytes]:
    names = raw.split(b",") if raw else []
    _require(all(names) and len(names) == len(set(names)), "invalid member set")
    return frozenset(names)


def load_fixture(root: Path = FIXTURE) -> AccountFixture:
    """Load the canonical point; these counts are not production extent caps."""
    manifest = json.loads((root / "manifest.json").read_bytes())
    _require(manifest["format"] == "fishhat-native-account-fixture/v1", "fixture format")
    users = frozenset(name.encode("ascii") for name in manifest["users"])
    managed = {
        name.encode("ascii"): frozenset(user.encode("ascii") for user in members)
        for name, members in manifest["managed_groups"].items()
    }
    unmanaged = frozenset(name.encode("ascii") for name in manifest["unmanaged_groups"])
    _require(len(users) == len(manifest["users"]) == 8, "canonical user extent")
    _require(
        len(managed) == 4 and all(len(v) == 2 for v in managed.values()), "canonical group extent"
    )
    _require(
        sum(len(v) for v in managed.values()) == len(set().union(*managed.values())) == len(users),
        "canonical membership extent",
    )
    _require(set().union(*managed.values()) == users, "canonical membership users")
    _require(len(unmanaged) == 2 and not unmanaged & managed.keys(), "canonical group canaries")

    def image(value: dict[str, Any]) -> bytes:
        path = PurePosixPath(value["material"])
        _require(
            not path.is_absolute() and str(path) == value["material"] and ".." not in path.parts,
            "fixture material path",
        )
        raw = (root / path).read_bytes()
        _require(
            len(raw) == value["bytes"] and hashlib.sha256(raw).hexdigest() == value["sha256"],
            "fixture material bytes",
        )
        return raw

    before, after = {}, {}
    for path, values in manifest["materials"].items():
        before[path], after[path] = image(values["before"]), image(values["after"])
    _require(
        set(before)
        == {
            "/etc/" + name for name in ("passwd", "shadow", "group", "gshadow", "subuid", "subgid")
        },
        "canonical account files",
    )
    canonical_groups = _rows(before["/etc/group"], 4)
    _require(all(not canonical_groups[name][3] for name in managed), "canonical groups must change")
    result = AccountFixture(
        before, after, users, managed, unmanaged, image(manifest["source_groups"])
    )
    check_readback(result, before, after)
    return result


def check_readback(
    fixture: AccountFixture,
    before: dict[str, bytes],
    after: dict[str, bytes],
) -> None:
    """Check all supplied local-account records, preserving unselected originals.

    The canonical records must occur in the complete supplied originals. Other
    native accounts and groups have no count cap and must remain unchanged.
    Metadata, NSS/provider identity and authority remain separate native proofs.
    """
    _require(set(before) == set(after) == set(fixture.before), "incomplete account files")
    _require(
        all(isinstance(v, bytes) for v in [*before.values(), *after.values()]),
        "missing original account bytes",
    )
    for path in ("/etc/passwd", "/etc/shadow", "/etc/subuid", "/etc/subgid"):
        _require(before[path] == after[path], "unrequested identity or allocation change")
    users = _rows(before["/etc/passwd"], 7)
    expected_users = _rows(fixture.before["/etc/passwd"], 7)
    shadow = _rows(before["/etc/shadow"], 9)
    expected_shadow = _rows(fixture.before["/etc/shadow"], 9)
    uid_counts = Counter(_number(row[2]) for row in users.values())
    groups = _rows(before["/etc/group"], 4)
    proposed = _rows(after["/etc/group"], 4)
    protected = _rows(before["/etc/gshadow"], 4)
    proposed_protected = _rows(after["/etc/gshadow"], 4)
    expected_groups = _rows(fixture.before["/etc/group"], 4)
    expected_protected = _rows(fixture.before["/etc/gshadow"], 4)
    gid_counts = Counter(_number(row[2]) for row in groups.values())
    groups_by_gid = {_number(row[2]): name for name, row in groups.items()}
    _require(
        groups.keys() == proposed.keys() and protected.keys() == proposed_protected.keys(),
        "incomplete account namespace",
    )
    for user in fixture.users:
        _require(user in users and users[user] == expected_users[user], "account preimage differs")
        _require(
            user in shadow and shadow[user] == expected_shadow[user],
            "locked account preimage differs",
        )
        _require(
            _number(users[user][2]) > 0 and uid_counts[_number(users[user][2])] == 1,
            "aliased user identity",
        )
        gid = _number(users[user][3])
        primary = groups_by_gid.get(gid)
        _require(
            gid_counts[gid] == 1 and primary in expected_groups and primary not in fixture.managed,
            "aliased or managed primary group",
        )
    for name in expected_groups:
        _require(name in groups and groups[name] == expected_groups[name], "group preimage differs")
        _require(
            name in protected and protected[name] == expected_protected[name],
            "protected group preimage differs",
        )
        _require(gid_counts[_number(groups[name][2])] == 1, "aliased group identity")
    for path in ("/etc/subuid", "/etc/subgid"):
        expected_lines = [
            line
            for line in fixture.before[path].split(b"\n")
            if line.split(b":", 1)[0] in fixture.users
        ]
        selected_lines = [
            line for line in before[path].split(b"\n") if line.split(b":", 1)[0] in fixture.users
        ]
        _require(selected_lines == expected_lines, "allocation preimage differs")
    for original, changed in ((groups, proposed), (protected, proposed_protected)):
        for name, row in original.items():
            if name in fixture.managed:
                _require(changed[name][:3] == row[:3], "group identity or grant changed")
                _require(
                    _members(changed[name][3]) == fixture.managed[name],
                    "membership outcome differs",
                )
            else:
                _require(changed[name] == row, "unmanaged account record changed")
