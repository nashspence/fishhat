"""Thin shared-runner bindings for installed protected checkpoint publication.

The shared parent owns admission, timing and verdicts. Genesis is fixture setup;
every measured request publishes sixteen distinct new heads with recurring locks.
"""

from __future__ import annotations

import hashlib
import importlib
import json
import os
import shutil
import stat
import sys
from pathlib import Path
from typing import Any

OWNER = {
    "tool": "host-ops",
    "id": "73166c80-0fae-4ec1-9d7c-2cc7e4c43f5b",
    "epoch": "2f05d744-0b67-4fa6-bb36-1a556d64ae19",
}
JOURNAL = "861b4e8b-dd80-44c4-b270-624b7f9bd519"
HEADS = tuple(f"{index:064x}" for index in range(1, 17))
IMPLEMENTATION = "fishhat/owner-support/src/fishhat_owner/checkpoint_store.py"


def _require(value: bool, message: str) -> None:
    if not value:
        raise ValueError(message)


def _implementation(subject: str) -> Any:
    module = importlib.import_module("fishhat_owner.checkpoint_store")
    filename = module.__file__
    if not isinstance(filename, str):
        raise ValueError("installed checkpoint module has no source file")
    installed = Path(filename).resolve(strict=True)
    source = Path(subject).resolve(strict=True)
    _require(not installed.is_relative_to(source), "installed checkpoint implementation required")
    _require(
        hashlib.sha256(installed.read_bytes()).digest()
        == hashlib.sha256((source / IMPLEMENTATION).read_bytes()).digest(),
        "installed checkpoint bytes differ from candidate",
    )
    return module


def _roots(work: Path) -> dict[str, str]:
    shared = importlib.import_module("all_policy.performance.prepared_storage")
    observed = shared.inspect(work)
    _require(not observed["errors"], "prepared checkpoint storage unavailable")
    _require(observed["selected_role"] == "root_loop_a", "selected checkpoint mount changed")
    return dict(observed["resource_roots"])


def _fixture(module: Any, work: Path, roots: dict[str, str], repeat: int) -> dict[str, Any]:
    _require(type(repeat) is int and repeat in range(3), "invalid checkpoint repeat")
    authority = work / f"authority-{repeat}"
    journal = Path(roots["root_loop_b"]) / f"journal-{work.name}-{repeat}"
    authority.mkdir(mode=0o700)
    journal.mkdir(mode=0o700)
    initial = module.CheckpointStore.initialize(authority, journal, owner=OWNER, journal_id=JOURNAL)
    _require(
        initial["previous"] is None and initial["current"] is None, "fresh null fixture required"
    )
    return {"authority": str(authority), "journal": str(journal), "initial": initial}


def _open(module: Any, fixture: dict[str, Any], metrics: dict[str, int]) -> Any:
    return module.CheckpointStore.open(
        Path(fixture["authority"]),
        Path(fixture["journal"]),
        owner=OWNER,
        journal_id=JOURNAL,
        metrics=metrics,
    )


def _publish(store: Any, metrics: dict[str, int]) -> dict[str, Any]:
    before = metrics.get("successful_syncs", 0)
    previous = None
    records = []
    for current in HEADS:
        with store.locked():
            records.append(store.compare_and_swap(previous, current))
        previous = current
    return {"records": records, "publication_syncs": metrics.get("successful_syncs", 0) - before}


def _verify(fixture: dict[str, Any], result: dict[str, Any]) -> bool:
    initial = fixture["initial"]
    expected = []
    previous = None
    for current in HEADS:
        expected.append({**initial, "previous": previous, "current": current})
        previous = current
    _require(result == {"records": expected, "publication_syncs": 32}, "incomplete CAS results")
    authority = Path(fixture["authority"])
    _require(
        {p.name for p in authority.iterdir()} == {"anchor", "current"}, "foreign fixture state"
    )
    anchor = (authority / "anchor").stat(follow_symlinks=False)
    _require(
        initial["anchor"] == {"device": anchor.st_dev, "inode": anchor.st_ino},
        "checkpoint anchor changed",
    )
    current_path = authority / "current"
    current_metadata = current_path.stat(follow_symlinks=False)
    for row in (anchor, current_metadata):
        _require(
            stat.S_ISREG(row.st_mode)
            and stat.S_IMODE(row.st_mode) == 0o600
            and row.st_nlink == 1
            and row.st_uid == os.geteuid()
            and row.st_gid == os.getegid(),
            "completed checkpoint custody changed",
        )
    _require(anchor.st_size == 0, "checkpoint anchor contents changed")
    _require(not any(Path(fixture["journal"]).iterdir()), "journal fixture changed")
    raw = current_path.read_bytes()
    _require(json.loads(raw) == expected[-1], "completed checkpoint differs from result")
    _require(
        raw == (json.dumps(expected[-1], sort_keys=True, separators=(",", ":")) + "\n").encode(),
        "noncanonical completed checkpoint",
    )
    return True


def prepare(subject: str, work: str) -> dict[str, Any]:
    module, directory = _implementation(subject), Path(work)
    roots = _roots(directory)
    fixtures = [_fixture(module, directory, roots, repeat) for repeat in range(3)]
    stores = []
    try:
        for fixture in fixtures:
            metrics: dict[str, int] = {}
            stores.append((_open(module, fixture, metrics), metrics))
    except BaseException:
        for store, _ in stores:
            store.close()
        raise
    return {"fixtures": fixtures, "stores": stores}


def run(context: dict[str, Any], repeat: int) -> dict[str, Any]:
    store, metrics = context["stores"][repeat]
    return _publish(store, metrics)


def verify(context: dict[str, Any], result: dict[str, Any], repeat: int) -> bool:
    return _verify(context["fixtures"][repeat], result)


def close(context: dict[str, Any]) -> None:
    for store, _ in context["stores"]:
        store.close()
    for fixture in context["fixtures"]:
        shutil.rmtree(fixture["journal"])


def main(arguments: list[str] | None = None) -> None:
    mode, subject, work, selected = sys.argv[1:] if arguments is None else arguments
    repeat = int(selected)
    _require(repeat in range(3), "invalid checkpoint repeat")
    directory = Path(work)
    context = directory / f"fixture-{repeat}.json"
    output = directory / f"completed-{repeat}.json"
    if mode == "prepare":
        fixture = _fixture(_implementation(subject), directory, _roots(directory), repeat)
        with context.open("x") as stream:
            json.dump(fixture, stream, sort_keys=True)
    elif mode == "run":
        module = _implementation(subject)
        fixture = json.loads(context.read_bytes())
        metrics: dict[str, int] = {}
        with _open(module, fixture, metrics) as store:
            result = _publish(store, metrics)
        with output.open("x") as stream:
            json.dump(result, stream, sort_keys=True)
    elif mode == "verify":
        fixture = json.loads(context.read_bytes())
        _verify(fixture, json.loads(output.read_bytes()))
        shutil.rmtree(fixture["journal"])
    else:
        raise ValueError("unknown checkpoint binding command")


if __name__ == "__main__":
    main()
