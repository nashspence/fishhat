"""Inert trusted-dispatch/evidence controls; no native or performance admission."""

from __future__ import annotations

import copy
import hashlib
import io
import json
import stat
import zipfile
from types import SimpleNamespace

import pytest
import yaml
from all_policy.performance.contracts import load_authority

from scripts import performance_ci as ci
from scripts.validation_watchdogs import workflow_errors
from tests.support import ROOT

CHECK_PURPOSE = {
    "purpose": "validation-tooling",
    "authority": ["scripts/performance_ci.py", ".github/workflows/performance.yml"],
    "scope": "inert candidate/run/provenance rejection and lifecycle orchestration controls",
    "relationship": "no-product-claim",
    "reason": "Synthetic metadata and controlled shared lifecycle calls exercise the trusted wrapper. They supply no real custody, profile approval, native execution, measured duration or candidate acceptance.",
    "claims": [],
}

SHA = "a" * 40
SELECTION = {
    "repository": ci.REPOSITORY,
    "authority": SHA,
    "workflow": ci.WORKFLOW,
    "workflow_sha": SHA,
    "shared": ci.SHARED,
    "run_id": "123",
    "attempt": 1,
    "pull_request": 1,
    "candidate": "b" * 40,
    "check_id": 456,
    "external_id": "synthetic",
}


def pull():
    return {
        "number": 1,
        "state": "open",
        "draft": False,
        "base": {"ref": "main", "repo": {"full_name": ci.REPOSITORY}},
        "head": {"sha": SELECTION["candidate"], "repo": {"full_name": ci.REPOSITORY}},
    }


@pytest.mark.parametrize("mutation", ["head", "fork", "base", "draft", "closed", "short-sha"])
def test_candidate_selection_rejects_unreviewed_or_changed_inputs(mutation):
    value, sha = pull(), SELECTION["candidate"]
    if mutation == "head":
        value["head"]["sha"] = "c" * 40
    elif mutation == "fork":
        value["head"]["repo"]["full_name"] = "example/other"
    elif mutation == "base":
        value["base"]["ref"] = "other"
    elif mutation == "draft":
        value["draft"] = True
    elif mutation == "closed":
        value["state"] = "closed"
    else:
        sha = "short"
    with pytest.raises(ValueError):
        ci.candidate(value, 1, sha)


@pytest.mark.parametrize(
    "field,value",
    [
        ("GITHUB_REF", "refs/heads/candidate"),
        ("GITHUB_EVENT_NAME", "pull_request"),
        ("GITHUB_RUN_ATTEMPT", "2"),
        ("GITHUB_WORKFLOW_REF", "other"),
        ("TRUSTED_WORKFLOW_SHA", "c" * 40),
        ("GITHUB_REPOSITORY", "example/other"),
    ],
    ids=["candidate-ref", "untrusted-event", "retry", "workflow-ref", "workflow-sha", "repository"],
)
def test_real_entrypoint_refuses_other_authority_contexts(monkeypatch, field, value):
    env = {
        "GITHUB_ACTIONS": "true",
        "GITHUB_REPOSITORY": ci.REPOSITORY,
        "GITHUB_REF": "refs/heads/main",
        "GITHUB_EVENT_NAME": "workflow_dispatch",
        "GITHUB_RUN_ATTEMPT": "1",
        "GITHUB_RUN_ID": "123",
        "GITHUB_SHA": SHA,
        "TRUSTED_WORKFLOW_SHA": SHA,
        "GITHUB_WORKFLOW_REF": ci.REPOSITORY + "/" + ci.WORKFLOW + "@refs/heads/main",
    }
    for key, item in env.items():
        monkeypatch.setenv(key, item)
    monkeypatch.setattr(ci, "git", lambda *args: SHA)
    assert ci.context()["authority"] == SHA
    monkeypatch.setenv(field, value)
    with pytest.raises(ValueError):
        ci.context()


def test_a_prior_observation_cannot_be_retried_to_find_a_fast_pass(monkeypatch):
    calls = []
    monkeypatch.setattr(ci, "context", lambda: dict(SELECTION))

    def api(method, path, value=None):
        calls.append((method, path))
        return pull() if path.startswith("/pulls/") else {"total_count": 1}

    monkeypatch.setattr(ci, "api", api)
    with pytest.raises(ValueError, match="already has a performance observation"):
        ci.select(1, SELECTION["candidate"])
    assert all(method == "GET" for method, _ in calls)


def packet(root, *, authority_revision=SHA):
    authority = load_authority(ROOT, ci.git(ROOT, "rev-parse", "HEAD"), ci.REPOSITORY)
    selected = copy.deepcopy(SELECTION)
    selected["authority"] = authority_revision
    originals = {
        "performance.json": {
            "repository": ci.REPOSITORY,
            "candidate_revision": selected["candidate"],
            "authority_revision": selected["authority"],
            "limits_sha256": authority.limits_sha256,
            "bindings_sha256": authority.bindings_sha256,
            "verdict": "pass",
            "profile_approval": {ci.PROFILE: {"status": "active"}},
            "shared_source": {"files_sha256": {"runner.py": "synthetic"}, "python": "3.12.16"},
            "operations": {
                name: {
                    "admission": {"profile": limit.profile, "admitted": True},
                    "decision": {"verdict": "pass"},
                    "excluded_stages": {},
                    "observations": [
                        {"elapsed_ns": 1, "completed": True, "verified": True, "error": None}
                        for _ in range(3)
                    ],
                }
                for name, limit in authority.limits.items()
            },
        },
        "lifecycle.json": {
            "selection": selected,
            "gate_exit_status": 0,
            "postflight": "verified",
            "cleanup": "cleaned",
            "errors": [],
        },
    }
    root.joinpath("wheels").mkdir()
    wheel = root / "wheels" / "synthetic.whl"
    wheel.write_bytes(b"inert wheel identity control")
    installation = {
        "selection": selected,
        "python": "3.12.16",
        "shared_sources": {"performance/runner.py": "synthetic"},
        "wheels": {wheel.name: ci.digest(wheel)},
    }
    originals["installation-before.json"] = installation
    originals["installation-after.json"] = copy.deepcopy(installation)
    for name, status in [
        ("preparation", "prepared"),
        ("postflight", "verified"),
        ("cleanup", "cleaned"),
    ]:
        originals[name + ".json"] = {
            "status": status,
            "profile_id": ci.PROFILE,
            "expected_repository": ci.REPOSITORY,
            "allowed_refs": ["refs/heads/main"],
            "manifest_sha256": "d" * 64,
            "owned_resources_removed": name == "cleanup",
            "github": {
                "GITHUB_RUN_ID": selected["run_id"],
                "GITHUB_RUN_ATTEMPT": "1",
                "GITHUB_SHA": selected["authority"],
                "GITHUB_EVENT_NAME": "workflow_dispatch",
            },
        }
    return authority, selected, originals


def save(root, originals):
    for name, value in originals.items():
        (root / name).write_text(json.dumps(value))


@pytest.mark.parametrize(
    "mutation",
    [
        "missing",
        "candidate",
        "authority",
        "bindings",
        "partial",
        "incorrect",
        "unqualified",
        "over-budget",
        "gate-exit",
        "postflight",
        "cleanup",
        "resource-run",
        "resource-custody",
        "source",
        "clock",
        "runtime",
        "wheel",
        "duplicate-json",
        "nonfinite",
    ],
)
def test_original_evidence_rejects_false_passes(tmp_path, mutation):
    authority, selected, originals = packet(tmp_path)
    save(tmp_path, originals)
    ci.acceptance(tmp_path, selected, authority)
    result = originals["performance.json"]
    row = next(iter(result["operations"].values()))
    if mutation == "candidate":
        result["candidate_revision"] = "c" * 40
    elif mutation == "authority":
        result["authority_revision"] = "c" * 40
    elif mutation == "bindings":
        result["bindings_sha256"] = "different"
    elif mutation == "partial":
        row["observations"].pop()
    elif mutation == "incorrect":
        row["observations"][0]["verified"] = False
    elif mutation == "unqualified":
        row["admission"]["admitted"] = False
    elif mutation == "over-budget":
        row["observations"][0]["elapsed_ns"] = next(iter(authority.limits.values())).max_wall_ns + 1
    elif mutation == "gate-exit":
        originals["lifecycle.json"]["gate_exit_status"] = 1
    elif mutation == "postflight":
        originals["lifecycle.json"]["postflight"] = None
    elif mutation == "cleanup":
        originals["cleanup.json"]["owned_resources_removed"] = False
    elif mutation == "resource-run":
        originals["postflight.json"]["github"]["GITHUB_RUN_ID"] = "789"
    elif mutation == "resource-custody":
        originals["cleanup.json"]["manifest_sha256"] = "changed"
    elif mutation == "source":
        originals["installation-after.json"]["python"] = "changed"
    elif mutation == "clock":
        result["shared_source"]["files_sha256"] = {}
    elif mutation == "runtime":
        result["shared_source"]["python"] = "3.12.3"
    elif mutation == "wheel":
        (tmp_path / "wheels/synthetic.whl").write_bytes(b"changed")
    save(tmp_path, originals)
    if mutation == "missing":
        (tmp_path / "performance.json").unlink()
    elif mutation == "duplicate-json":
        path = tmp_path / "performance.json"
        path.write_text(
            path.read_text().replace(
                '"verdict": "pass"', '"verdict": "failed", "verdict": "pass"', 1
            )
        )
    elif mutation == "nonfinite":
        path = tmp_path / "performance.json"
        path.write_text(path.read_text().replace('"elapsed_ns": 1', '"elapsed_ns": NaN', 1))
    with pytest.raises((ValueError, KeyError, FileNotFoundError)):
        ci.acceptance(tmp_path, selected, authority)


@pytest.mark.parametrize(
    "fault", ["pass", "miss", "unqualified", "partial-setup", "timeout", "postflight", "cleanup"]
)
def test_owned_lifecycle_preserves_failure_and_uncertain_execution(tmp_path, monkeypatch, fault):
    calls = []

    class PreparationError(RuntimeError):
        def __init__(self):
            self.context = {"status": "setup_failed"}

    def setup(*args):
        calls.append("setup")
        if fault == "partial-setup":
            raise PreparationError()
        return {"status": "prepared", "root_loop_a": "unused-inert-root"}

    def phase(name, *args):
        calls.append(name)
        if fault == name:
            raise RuntimeError("controlled failure")

    shared = SimpleNamespace(
        setup=setup,
        PreparationError=PreparationError,
        verify=lambda *args: phase("postflight", *args),
        cleanup=lambda *args: phase("cleanup", *args),
    )
    monkeypatch.setattr(ci, "selection", lambda: SELECTION)
    monkeypatch.setattr(ci.os, "getresuid", lambda: (0, 0, 0))
    monkeypatch.setattr(ci.os, "getresgid", lambda: (0, 0, 0))
    monkeypatch.setenv("GITHUB_JOB", "inert-control")

    def run(*arguments):
        calls.append("cohort")
        if fault == "timeout":
            raise TimeoutError("controlled unconfirmed common runner completion")
        return {"verdict": {"miss": "miss", "unqualified": "unqualified"}.get(fault, "pass")}

    common = SimpleNamespace(load_authority=lambda *args: None, run_suite=run)
    monkeypatch.setattr(
        ci.importlib,
        "import_module",
        lambda name: shared if name.endswith("prepared_storage") else common,
    )
    code = ci.collect(tmp_path, tmp_path)
    lifecycle = json.loads((tmp_path / "lifecycle.json").read_bytes())
    if fault == "pass":
        assert code == 0 and calls == ["setup", "cohort", "postflight", "cleanup"]
    elif fault == "timeout":
        assert code == 3 and calls == ["setup", "cohort"]
        assert lifecycle["cleanup"] == "blocked-unconfirmed-candidate"
    elif fault == "partial-setup":
        assert code == 3 and calls == ["setup", "cleanup"]
    elif fault in {"miss", "unqualified"}:
        assert code == {"miss": 1, "unqualified": 2}[fault]
        assert lifecycle["gate_exit_status"] == code
        assert calls[-2:] == ["postflight", "cleanup"]
    else:
        assert code == 3 and calls[-1] == "cleanup"


@pytest.mark.parametrize("measurement", ["missing", "failure", "cancelled", "skipped", "pass"])
def test_publisher_requires_originals_and_a_successful_measurement_job(
    tmp_path, monkeypatch, measurement
):
    calls = []
    _, selected, originals = packet(tmp_path, authority_revision=ci.git(ROOT, "rev-parse", "HEAD"))
    if measurement != "missing":
        save(tmp_path, originals)
    monkeypatch.setenv(
        "PERFORMANCE_MEASUREMENT_RESULT",
        "success" if measurement in {"missing", "pass"} else measurement,
    )
    monkeypatch.setattr(ci, "selection", lambda: selected)
    monkeypatch.setattr(
        ci, "download", lambda *args: {"id": 789, "digest": "sha256:synthetic-control"}
    )

    def api(method, path, value=None):
        calls.append((method, path, value))
        if path.startswith("/pulls/"):
            return pull()
        if method == "GET":
            return {
                "name": ci.CHECK,
                "head_sha": selected["candidate"],
                "external_id": "synthetic",
                "app": {"id": 15368},
            }
        return {}

    monkeypatch.setattr(ci, "api", api)
    if measurement == "pass":
        ci.publish(tmp_path)
    else:
        with pytest.raises(ValueError, match="not accepted"):
            ci.publish(tmp_path)
    assert calls[-1][0:2] == ("PATCH", "/check-runs/456")
    assert calls[-1][2]["conclusion"] == ("success" if measurement == "pass" else "failure")


@pytest.mark.parametrize(
    "mutation",
    [
        "complete",
        "digest",
        "bytes",
        "run",
        "authority",
        "expired",
        "duplicate-artifact",
        "missing-artifact",
        "traversal",
        "absolute",
        "alias",
        "symlink",
        "duplicate-member",
        "download-failure",
    ],
)
def test_artifact_transport_requires_official_digest_exact_run_and_safe_members(
    tmp_path, monkeypatch, mutation
):
    stream = io.BytesIO()
    member = {"traversal": "../outside", "absolute": "/outside", "alias": "./lifecycle.json"}.get(
        mutation, "lifecycle.json"
    )
    with zipfile.ZipFile(stream, "w") as archive:
        archive.writestr(member, b'{"synthetic":true}')
        if mutation == "duplicate-member":
            with pytest.warns(UserWarning, match="Duplicate name"):
                archive.writestr(member, b"duplicate")
        if mutation == "symlink":
            info = zipfile.ZipInfo("link")
            info.external_attr = (stat.S_IFLNK | 0o777) << 16
            archive.writestr(info, b"outside")
    raw = stream.getvalue()
    artifact = {
        "id": 789,
        "name": "checkpoint-performance-123",
        "expired": False,
        "workflow_run": {"id": 123, "head_sha": SELECTION["authority"]},
        "size_in_bytes": len(raw),
        "digest": "sha256:" + hashlib.sha256(raw).hexdigest(),
    }
    metadata = {"total_count": 1, "artifacts": [artifact]}
    if mutation == "digest":
        artifact["digest"] = "sha256:" + "0" * 64
    elif mutation == "bytes":
        artifact["size_in_bytes"] += 1
    elif mutation == "run":
        artifact["workflow_run"]["id"] = 999
    elif mutation == "authority":
        artifact["workflow_run"]["head_sha"] = "c" * 40
    elif mutation == "expired":
        artifact["expired"] = True
    elif mutation == "duplicate-artifact":
        metadata = {"total_count": 2, "artifacts": [artifact, artifact]}
    elif mutation == "missing-artifact":
        metadata = {"total_count": 0, "artifacts": []}
    monkeypatch.setattr(ci, "api", lambda *args: metadata)

    def fetch(command, *, stdout, stderr, timeout, check):
        assert command == ["gh", "api", "repos/nashspence/fishhat/actions/artifacts/789/zip"]
        stdout.write(raw)
        return SimpleNamespace(returncode=1 if mutation == "download-failure" else 0)

    monkeypatch.setattr(ci.subprocess, "run", fetch)
    output = tmp_path / "originals"
    if mutation == "complete":
        assert ci.download(output, SELECTION) == artifact
        assert json.loads((output / "lifecycle.json").read_text()) == {"synthetic": True}
        assert json.loads((output / "download.json").read_text())["artifact"] == artifact
    else:
        with pytest.raises(ValueError):
            ci.download(output, SELECTION)
        assert not (output / "lifecycle.json").exists()
        assert not (tmp_path / "outside").exists()


def test_workflow_separates_publication_authority_and_preserves_real_profile_selection():
    path = ROOT / ci.WORKFLOW
    workflow = yaml.load(path.read_text(), Loader=yaml.BaseLoader)
    assert not workflow_errors(path.read_text(), ci.WORKFLOW)
    assert set(workflow["on"]) == {"workflow_dispatch"}
    assert workflow["permissions"] == {"contents": "read"}
    assert "permissions" not in workflow["jobs"]["measure"]
    assert {
        name
        for name, job in workflow["jobs"].items()
        if job.get("permissions", {}).get("checks") == "write"
    } == {"select", "publish"}
    for job in workflow["jobs"].values():
        for step in job["steps"]:
            if "uses" in step:
                assert len(step["uses"].split("@")[-1]) == 40
            if step.get("with", {}).get("repository") == "nashspence/all":
                assert step["with"]["ref"] == ci.SHARED
            if step.get("uses", "").startswith("actions/checkout@"):
                assert step["with"]["persist-credentials"] == "false"
    assert "3.12.16" in path.read_text()
    assert "--only-group performance-ci" in path.read_text()
    assert "--preserve-env" in path.read_text()
    assert "GIT_CONFIG_COUNT=2" in path.read_text()
    assert "safe.directory=*" not in path.read_text()
    assert "pull_request_target" not in path.read_text()


def test_installed_source_identity_refuses_changed_or_aliased_bytes(tmp_path, monkeypatch):
    expected = {"package/module.py": hashlib.sha256(b"expected").hexdigest()}
    path = tmp_path / "package/module.py"
    path.parent.mkdir()
    path.write_bytes(b"expected")
    monkeypatch.setattr(
        ci.importlib.metadata,
        "distribution",
        lambda name: SimpleNamespace(locate_file=lambda value: str(tmp_path)),
    )
    assert ci.installed_files(expected) == expected
    path.write_bytes(b"changed")
    with pytest.raises(ValueError):
        ci.installed_files(expected)
    path.unlink()
    path.symlink_to(tmp_path / "missing")
    with pytest.raises(ValueError):
        ci.installed_files(expected)
