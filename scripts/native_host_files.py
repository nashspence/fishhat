"""Canonical file material and inert readback checks for a native host fixture.

This module neither performs effects nor establishes native observation authority.
The enrolled runner must independently capture the complete selected namespace,
authenticate its observer, and join these checks to its actual operation evidence.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import json
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import Any

FIXTURE = Path(__file__).resolve().parents[1] / "tests/fixtures/native-host-files"


@dataclass(frozen=True)
class FileImage:
    original: bytes
    sha256: str
    mode: int


@dataclass(frozen=True)
class FileFixture:
    before: dict[str, FileImage]
    after: dict[str, FileImage]
    unmanaged: frozenset[str]


def _require(condition: bool, reason: str) -> None:
    if not condition:
        raise ValueError(reason)


def load_fixture(root: Path = FIXTURE) -> FileFixture:
    """Load the finite canonical point, not a product collection limit."""
    manifest = json.loads((root / "manifest.json").read_bytes())
    _require(manifest["format"] == "fishhat-native-file-fixture/v1", "fixture format")
    _require(len(manifest["managed"]) == 8, "canonical managed file extent")
    _require(len(manifest["unmanaged"]) == 2, "canonical unmanaged canaries")
    before: dict[str, FileImage] = {}
    after: dict[str, FileImage] = {}
    unmanaged: set[str] = set()

    def image(value: dict[str, Any]) -> FileImage:
        name = PurePosixPath(value["material"])
        _require(
            not name.is_absolute()
            and str(name) == value["material"]
            and all(part not in (".", "..") for part in name.parts),
            "noncanonical fixture material",
        )
        raw = (root / name).read_bytes()
        digest = hashlib.sha256(raw).hexdigest()
        _require(len(raw) == value["bytes"] and digest == value["sha256"], "fixture bytes")
        _require(type(value["mode"]) is int and 0 <= value["mode"] <= 0o777, "fixture mode")
        return FileImage(raw, digest, value["mode"])

    for managed, rows in ((True, manifest["managed"]), (False, manifest["unmanaged"])):
        for row in rows:
            path = PurePosixPath(row["destination"])
            _require(
                path.is_absolute()
                and str(path) == row["destination"]
                and ".." not in path.parts
                and str(path) not in before,
                "noncanonical or duplicate fixture destination",
            )
            previous = image(row["before"])
            desired = image(row["after"]) if managed else previous
            if managed:
                _require(
                    len(previous.original) == len(desired.original) == 8192,
                    "canonical file byte extent",
                )
                _require(previous.original != desired.original, "canonical target must change")
            else:
                unmanaged.add(str(path))
            before[str(path)] = previous
            after[str(path)] = desired
    return FileFixture(before, after, frozenset(unmanaged))


def check_readback(
    fixture: FileFixture,
    before: dict[str, dict[str, Any]],
    after: dict[str, dict[str, Any]],
) -> None:
    """Check exact original bytes/metadata and unchanged unmanaged witnesses.

    Invented records can exercise this checker but cannot qualify a native effect.
    There is no per-record timing allowance, paging exemption, or extent cap.
    """
    keys = {
        "kind",
        "mode",
        "uid",
        "gid",
        "device",
        "inode",
        "links",
        "bytes",
        "sha256",
        "original_base64",
        "mtime_ns",
        "ctime_ns",
        "file_capability",
    }
    for expected, observed in ((fixture.before, before), (fixture.after, after)):
        _require(set(observed) == set(expected), "incomplete or extra namespace")
        identities: set[tuple[int, int]] = set()
        for path, wanted in expected.items():
            row = observed[path]
            _require(set(row) == keys, "incomplete observation")
            for name in ("device", "inode", "mtime_ns", "ctime_ns"):
                _require(type(row[name]) is int and row[name] > 0, "invalid native identity")
            identity = (row["device"], row["inode"])
            _require(identity not in identities, "aliased fixture files")
            identities.add(identity)
            _require(
                row["kind"] == "regular" and row["file_capability"] is None,
                "foreign file kind or capability",
            )
            _require(
                all(type(row[name]) is int for name in ("mode", "uid", "gid", "links", "bytes"))
                and row["mode"] == wanted.mode
                and row["uid"] == row["gid"] == 0
                and row["links"] == 1
                and row["bytes"] == len(wanted.original)
                and row["sha256"] == wanted.sha256,
                "file metadata differs",
            )
            _require(
                isinstance(row["original_base64"], str)
                and len(row["original_base64"]) == 4 * ((len(wanted.original) + 2) // 3),
                "original byte extent differs",
            )
            try:
                original = base64.b64decode(row["original_base64"], validate=True)
            except (binascii.Error, TypeError, ValueError):
                raise ValueError("missing or invalid original bytes") from None
            _require(original == wanted.original, "original file bytes differ")
    for path in fixture.unmanaged:
        _require(before[path] == after[path], "unmanaged witness changed")
    for path in fixture.before:
        _require(before[path]["device"] == after[path]["device"], "native filesystem changed")
