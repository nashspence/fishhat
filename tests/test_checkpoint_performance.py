"""Ordinary-file binding/oracle controls; no prepared/native qualification."""

from __future__ import annotations

import copy
import importlib
import json
from pathlib import Path
from types import SimpleNamespace

import pytest
from fishhat_owner import checkpoint_store

from scripts import checkpoint_performance as binding
from tests.checkpoint_process_support import ordinary_enrollment
from tests.support import ROOT

CHECK_PURPOSE = {
    "purpose": "validation-tooling",
    "authority": [".all/performance/bindings.json", "scripts/checkpoint_performance.py"],
    "scope": "checkpoint binding boundaries and independent output-oracle rejection using ordinary files",
    "relationship": "no-product-claim",
    "reason": "Administrative enrollment and shared storage inspection are replaced. These controls cannot supply native admission, current approval, production timing or a candidate performance pass.",
    "claims": [],
}


@pytest.fixture
def fixture(tmp_path, monkeypatch):
    monkeypatch.setattr(binding, "_implementation", lambda subject: checkpoint_store)
    monkeypatch.setattr(binding, "_roots", lambda work: {"root_loop_b": str(tmp_path)})
    with ordinary_enrollment(tmp_path):
        yield tmp_path


def test_warm_binding_prepares_three_null_stores_then_publishes_every_head(fixture, monkeypatch):
    context = binding.prepare(str(ROOT), str(fixture))
    try:
        assert len(context["fixtures"]) == len(context["stores"]) == 3
        assert len({r["authority"] for r in context["fixtures"]}) == 3
        assert all(store.read()["current"] is None for store, _ in context["stores"])
        calls = []
        actual = checkpoint_store.CheckpointStore.locked

        def locked(store):
            calls.append(store)
            return actual(store)

        monkeypatch.setattr(checkpoint_store.CheckpointStore, "locked", locked)
        for repeat in range(3):
            result = binding.run(context, repeat)
            assert len(calls) == 16 * (repeat + 1)
            assert binding.verify(context, result, repeat) is True
            assert len(result["records"]) == 16
            assert result["records"][0]["previous"] is None
            assert result["records"][-1]["current"] == binding.HEADS[-1]
        with pytest.raises(Exception, match="checkpoint compare conflict"):
            binding.run(context, 0)
    finally:
        binding.close(context)
    assert all(store._closed for store, _ in context["stores"])
    assert all(not Path(row["journal"]).exists() for row in context["fixtures"])


@pytest.mark.parametrize("repeat", [0, 1, 2])
def test_process_binding_excludes_only_genesis_and_leaves_completed_closed_results(fixture, repeat):
    args = [str(ROOT), str(fixture), str(repeat)]
    binding.main(["prepare", *args])
    row = json.loads((fixture / f"fixture-{repeat}.json").read_bytes())
    assert json.loads((Path(row["authority"]) / "current").read_bytes())["current"] is None
    assert not (fixture / f"completed-{repeat}.json").exists()
    binding.main(["run", *args])
    assert (
        json.loads((fixture / f"completed-{repeat}.json").read_bytes())["publication_syncs"] == 32
    )
    with checkpoint_store.CheckpointStore.open(
        Path(row["authority"]),
        Path(row["journal"]),
        owner=binding.OWNER,
        journal_id=binding.JOURNAL,
    ) as store:
        assert store.read()["current"] == binding.HEADS[-1]
    binding.main(["verify", *args])
    assert not Path(row["journal"]).exists()
    with pytest.raises(FileExistsError):
        binding.main(["prepare", *args])


@pytest.mark.parametrize(
    "mutation",
    [
        "missing",
        "previous",
        "syncs",
        "final",
        "pending",
        "raw",
        "anchor",
        "mode",
        "link",
        "journal",
    ],
)
def test_output_oracle_refuses_incomplete_or_changed_work(fixture, mutation):
    context = binding.prepare(str(ROOT), str(fixture))
    try:
        result = copy.deepcopy(binding.run(context, 0))
        authority = Path(context["fixtures"][0]["authority"])
        if mutation == "missing":
            result["records"].pop()
        elif mutation == "previous":
            result["records"][8]["previous"] = None
        elif mutation == "syncs":
            result["publication_syncs"] -= 1
        elif mutation == "final":
            value = json.loads((authority / "current").read_bytes())
            value["current"] = binding.HEADS[-2]
            (authority / "current").write_text(json.dumps(value))
        elif mutation == "pending":
            (authority / ".pending").write_text("unfinished")
        elif mutation == "anchor":
            (authority / "anchor").rename(authority / "saved-anchor")
            (authority / "anchor").touch(mode=0o600)
            (authority / "saved-anchor").unlink()
        elif mutation == "mode":
            (authority / "current").chmod(0o644)
        elif mutation == "link":
            (authority / "current").rename(authority / "saved-current")
            (authority / "current").symlink_to("saved-current")
        elif mutation == "journal":
            (Path(context["fixtures"][0]["journal"]) / "unexpected").write_text("changed")
        else:
            (authority / "current").write_bytes((authority / "current").read_bytes() + b" ")
        with pytest.raises(ValueError):
            binding.verify(context, result, 0)
    finally:
        binding.close(context)


def test_installed_binding_refuses_editable_or_different_candidate(tmp_path, monkeypatch):
    module = SimpleNamespace(__file__=str(tmp_path / "installed.py"))
    Path(module.__file__).write_bytes(b"installed")
    monkeypatch.setattr(importlib, "import_module", lambda name: module)
    with pytest.raises(ValueError, match="installed checkpoint implementation required"):
        binding._implementation(str(tmp_path))
    source = tmp_path / "candidate"
    target = source / binding.IMPLEMENTATION
    target.parent.mkdir(parents=True)
    target.write_bytes(b"different")
    with pytest.raises(ValueError, match="differ from candidate"):
        binding._implementation(str(source))
    target.write_bytes(b"installed")
    assert binding._implementation(str(source)) is module


def test_binding_refuses_unqualified_or_wrong_prepared_resource(tmp_path, monkeypatch):
    shared = SimpleNamespace(inspect=lambda work: {"errors": ["unavailable"]})
    monkeypatch.setattr(importlib, "import_module", lambda name: shared)
    with pytest.raises(ValueError, match="prepared checkpoint storage unavailable"):
        binding._roots(tmp_path)
    shared.inspect = lambda work: {"errors": [], "selected_role": "root_loop_b"}
    with pytest.raises(ValueError, match="selected checkpoint mount changed"):
        binding._roots(tmp_path)
