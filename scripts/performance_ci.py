"""Trusted CI selection, installation evidence and shared performance lifecycle.

Only authentic reviewed main-ref dispatch may execute the enrolled disposable
resource path. The installed shared package owns its clock, admission and verdict.
Candidate execution and required-result publication run in separate token scopes.
"""

from __future__ import annotations

import argparse
import hashlib
import importlib
import importlib.metadata
import json
import os
import platform
import re
import stat
import subprocess
import sys
import tomllib
import urllib.error
import urllib.request
import zipfile
from pathlib import Path, PurePosixPath
from typing import Any

from scripts.validation_timeouts import watchdog

REPOSITORY = "nashspence/fishhat"
WORKFLOW = ".github/workflows/performance.yml"
CHECK = "Contractual checkpoint performance"
PROFILE = "public-linux-x64-4cpu-prepared-ext4-v2"
SHARED = "61cc3c0baa73395e650ce0cd71f50c3c2866b230"
ROOT = Path(__file__).resolve().parents[1]


def require(value: bool, message: str) -> None:
    if not value:
        raise ValueError(message)


def digest(path: Path) -> str:
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def write(path: Path, value: Any) -> None:
    with path.open("x") as stream:
        json.dump(value, stream, sort_keys=True)
        stream.write("\n")


def git(root: Path, *arguments: str) -> str:
    return subprocess.check_output(
        ["git", "-C", str(root), *arguments], text=True, timeout=watchdog(30)
    ).strip()


def context() -> dict[str, Any]:
    require(
        os.environ.get("GITHUB_ACTIONS") == "true"
        and os.environ.get("GITHUB_REPOSITORY") == REPOSITORY
        and os.environ.get("GITHUB_REF") == "refs/heads/main"
        and os.environ.get("GITHUB_EVENT_NAME") == "workflow_dispatch"
        and os.environ.get("GITHUB_RUN_ATTEMPT") == "1"
        and os.environ.get("GITHUB_WORKFLOW_REF")
        == REPOSITORY + "/" + WORKFLOW + "@refs/heads/main",
        "trusted main-ref first-attempt dispatch required",
    )
    revision = os.environ["GITHUB_SHA"]
    require(bool(re.fullmatch("[0-9a-f]{40}", revision)), "full authority revision required")
    require(git(ROOT, "rev-parse", "HEAD") == revision, "trusted workflow source changed")
    require(os.environ.get("TRUSTED_WORKFLOW_SHA") == revision, "workflow source changed")
    require(os.environ["GITHUB_RUN_ID"].isdigit(), "run identity required")
    return {
        "repository": REPOSITORY,
        "authority": revision,
        "workflow": WORKFLOW,
        "workflow_sha": revision,
        "shared": SHARED,
        "run_id": os.environ["GITHUB_RUN_ID"],
        "attempt": 1,
    }


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *unused: Any) -> None:
        return None


def api(method: str, path: str, value: Any = None) -> Any:
    require(path.startswith("/") and ".." not in path and "#" not in path, "invalid API path")
    request = urllib.request.Request(
        "https://api.github.com/repos/" + REPOSITORY + path,
        data=None if value is None else json.dumps(value).encode(),
        method=method,
        headers={
            "Authorization": "Bearer " + os.environ["GH_TOKEN"],
            "Accept": "application/vnd.github+json",
            "Content-Type": "application/json",
            "X-GitHub-Api-Version": "2022-11-28",
        },
    )
    try:
        with urllib.request.build_opener(NoRedirect()).open(
            request, timeout=watchdog(15)
        ) as response:
            return json.load(response)
    except urllib.error.HTTPError as error:
        raise RuntimeError(f"GitHub API request failed: HTTP {error.code}") from None


def candidate(pr: dict[str, Any], number: int, sha: str) -> None:
    require(type(number) is int and number > 0, "positive pull request required")
    require(bool(re.fullmatch("[0-9a-f]{40}", sha)), "full reviewed candidate SHA required")
    require(
        pr["number"] == number
        and pr["state"] == "open"
        and not pr["draft"]
        and pr["base"]["ref"] == "main"
        and pr["base"]["repo"]["full_name"] == REPOSITORY
        and pr["head"]["repo"]["full_name"] == REPOSITORY
        and pr["head"]["sha"] == sha,
        "reviewed candidate must be the exact current same-repository main PR head",
    )


def select(number: int, sha: str) -> None:
    selected = context()
    candidate(api("GET", f"/pulls/{number}"), number, sha)
    # Never rerun a failed numerical cohort until one happens to pass. A changed
    # implementation has a new candidate identity; incomplete runs stay visible.
    prior = api(
        "GET", f"/commits/{sha}/check-runs?check_name=Contractual%20checkpoint%20performance"
    )
    require(prior["total_count"] == 0, "candidate already has a performance observation or run")
    selected.update(pull_request=number, candidate=sha)
    selected["external_id"] = ":".join(
        str(selected[k]) for k in ("run_id", "attempt", "candidate", "authority", "shared")
    )
    check = api(
        "POST",
        "/check-runs",
        {
            "name": CHECK,
            "head_sha": sha,
            "status": "in_progress",
            "external_id": selected["external_id"],
            "details_url": f"https://github.com/{REPOSITORY}/actions/runs/{selected['run_id']}",
        },
    )
    selected["check_id"] = check["id"]
    with Path(os.environ["GITHUB_OUTPUT"]).open("a") as stream:
        stream.write("selection=" + json.dumps(selected, separators=(",", ":")) + "\n")


def selection() -> dict[str, Any]:
    value: dict[str, Any] = json.loads(os.environ["PERFORMANCE_SELECTION"])
    require(all(value.get(k) == v for k, v in context().items()), "selection source/run changed")
    require(bool(re.fullmatch("[0-9a-f]{40}", value["candidate"])), "invalid selected candidate")
    return value


def source_files(subject: Path) -> dict[str, str]:
    projects = [
        "fishhat/owner-support",
        "packages/fishhat-contracts",
        "packages/fishhat-adapter-protocol",
    ]
    files = {}
    for project in projects:
        prefix = project + "/src/"
        for name in git(subject, "ls-files", "--", prefix).splitlines():
            relative = name.removeprefix(prefix)
            require(relative not in files, "duplicate candidate package source")
            files[relative] = digest(subject / name)
    require(bool(files), "candidate package sources missing")
    return files


def installed_files(expected: dict[str, str]) -> dict[str, str]:
    roots = importlib.metadata.distribution("fishhat-owner-support").locate_file("")
    found = {}
    for name, expected_hash in expected.items():
        path = Path(str(roots)) / name
        require(path.is_file() and not path.is_symlink(), "installed source missing or aliased")
        found[name] = digest(path)
        require(found[name] == expected_hash, "installed source differs from candidate/wheel")
    return found


def installation(subject: Path, shared: Path, wheels: Path, output: Path) -> None:
    selected = selection()
    require(git(subject, "rev-parse", "HEAD") == selected["candidate"], "candidate changed")
    require(git(shared, "rev-parse", "HEAD") == SHARED, "shared source changed")
    require(platform.python_version() == "3.12.16", "selected Python 3.12.16 required")
    expected = source_files(subject)
    members = {}
    artifacts = {}
    for wheel in sorted(wheels.glob("*.whl")):
        artifacts[wheel.name] = digest(wheel)
        with zipfile.ZipFile(wheel) as archive:
            for name in archive.namelist():
                if name in expected:
                    require(name not in members, "duplicate candidate wheel member")
                    members[name] = hashlib.sha256(archive.read(name)).hexdigest()
    require(members == expected, "wheel bytes differ from complete candidate package sources")
    actual_shared = importlib.import_module("all_policy")
    shared_filename = actual_shared.__file__
    require(isinstance(shared_filename, str), "shared source file missing")
    shared_root = Path(str(shared_filename)).resolve().parent
    shared_files = {
        p.relative_to(shared / "all_policy").as_posix(): digest(p)
        for p in (shared / "all_policy").rglob("*.py")
    }
    require(
        shared_files
        == {p.relative_to(shared_root).as_posix(): digest(p) for p in shared_root.rglob("*.py")},
        "installed shared package changed",
    )
    write(
        output,
        {
            "selection": selected,
            "candidate_tree": git(subject, "rev-parse", "HEAD^{tree}"),
            "lock_sha256": digest(subject / "uv.lock"),
            "wheels": artifacts,
            "installed_sources": installed_files(expected),
            "shared_sources": shared_files,
            "python": platform.python_version(),
            "executable_sha256": digest(Path(sys.executable)),
        },
    )


def collect(subject: Path, output: Path) -> int:
    selected = selection()
    require(
        os.getresuid() == (0, 0, 0) and os.getresgid() == (0, 0, 0), "root fixture custody required"
    )
    shared = importlib.import_module("all_policy.performance.prepared_storage")
    resource = None
    candidate_settled = True
    lifecycle: dict[str, Any] = {
        "selection": selected,
        "gate_exit_status": None,
        "postflight": None,
        "cleanup": None,
        "errors": [],
    }
    try:
        resource = shared.setup(
            REPOSITORY, ["refs/heads/main"], os.environ["GITHUB_JOB"], output / "preparation.json"
        )
        common = importlib.import_module("all_policy.performance")
        authority = common.load_authority(ROOT, selected["authority"], REPOSITORY)
        candidate_settled = False
        result = common.run_suite(authority, subject, {PROFILE: resource["root_loop_a"]})
        # The public runner returns only after its owned descendant scope drains.
        # An exception cannot supply that positive completion observation.
        candidate_settled = True
        write(output / "performance.json", result)
        lifecycle["gate_exit_status"] = {
            "pass": 0,
            "miss": 1,
            "unqualified": 2,
            "failed": 3,
        }[result["verdict"]]
    except shared.PreparationError as error:
        resource = error.context
        lifecycle["errors"].append(type(error).__name__)
    except Exception as error:
        lifecycle["errors"].append(type(error).__name__)
    finally:
        if resource is not None and candidate_settled:
            if resource["status"] in {"prepared", "verified"}:
                try:
                    shared.verify(resource, output / "postflight.json")
                    lifecycle["postflight"] = "verified"
                except Exception as error:
                    lifecycle["errors"].append("postflight: " + type(error).__name__)
            try:
                shared.cleanup(resource, output / "cleanup.json")
                lifecycle["cleanup"] = "cleaned"
            except Exception as error:
                lifecycle["errors"].append("cleanup: " + type(error).__name__)
        if not candidate_settled:
            lifecycle["cleanup"] = "blocked-unconfirmed-candidate"
            lifecycle["errors"].append("candidate termination unconfirmed; resources retained")
        write(output / "lifecycle.json", lifecycle)
    code = lifecycle["gate_exit_status"]
    if code not in (None, 0):
        return int(code)
    return 0 if code == 0 and not lifecycle["errors"] and lifecycle["cleanup"] == "cleaned" else 3


def strict_json(raw: bytes) -> Any:
    def pairs(items: list[tuple[str, Any]]) -> dict[str, Any]:
        value: dict[str, Any] = {}
        for key, item in items:
            require(key not in value, "duplicate evidence key")
            value[key] = item
        return value

    def nonfinite(value: str) -> None:
        raise ValueError("nonfinite evidence number")

    return json.loads(raw, object_pairs_hook=pairs, parse_constant=nonfinite)


def acceptance(output: Path, selected: dict[str, Any], authority: Any) -> None:
    def read(name: str) -> Any:
        path = output / name
        require(path.is_file() and not path.is_symlink(), "required original evidence missing")
        return strict_json(path.read_bytes())

    result, lifecycle = read("performance.json"), read("lifecycle.json")
    before, after = read("installation-before.json"), read("installation-after.json")
    require(
        before == after and before["selection"] == selected,
        "installation/source provenance changed",
    )
    require(
        lifecycle["selection"] == selected
        and lifecycle["gate_exit_status"] == 0
        and lifecycle["postflight"] == "verified"
        and lifecycle["cleanup"] == "cleaned"
        and not lifecycle["errors"],
        "failed/incomplete gate or resource lifecycle",
    )
    require(
        read("preparation.json")["status"] == "prepared"
        and read("postflight.json")["status"] == "verified"
        and read("cleanup.json")["status"] == "cleaned",
        "resource originals incomplete",
    )
    require(
        result["repository"] == REPOSITORY
        and result["candidate_revision"] == selected["candidate"]
        and result["authority_revision"] == selected["authority"]
        and result["limits_sha256"] == authority.limits_sha256
        and result["bindings_sha256"] == authority.bindings_sha256
        and result["verdict"] == "pass"
        and not result.get("source_error"),
        "shared result does not bind passing exact candidate/authority",
    )
    require(set(result["operations"]) == set(authority.limits), "required operations missing")
    require(
        result["profile_approval"][PROFILE]["status"] == "active", "profile not currently admitted"
    )
    preparation = read("preparation.json")
    for phase in (preparation, read("postflight.json"), read("cleanup.json")):
        require(
            phase["profile_id"] == PROFILE
            and phase["expected_repository"] == REPOSITORY
            and phase["allowed_refs"] == ["refs/heads/main"]
            and phase["manifest_sha256"] == preparation["manifest_sha256"]
            and phase["github"]["GITHUB_RUN_ID"] == selected["run_id"]
            and phase["github"]["GITHUB_RUN_ATTEMPT"] == "1"
            and phase["github"]["GITHUB_SHA"] == selected["authority"]
            and phase["github"]["GITHUB_EVENT_NAME"] == "workflow_dispatch",
            "prepared-resource originals cross source/run/custody",
        )
    require(
        read("cleanup.json")["owned_resources_removed"] is True,
        "positive owned resource cleanup missing",
    )
    actual_wheels = {p.name: digest(p) for p in (output / "wheels").glob("*.whl")}
    require(
        bool(actual_wheels) and actual_wheels == before["wheels"],
        "original wheel artifacts changed",
    )
    performance_sources = {
        Path(name).name: value
        for name, value in before["shared_sources"].items()
        if name.startswith("performance/")
    }
    require(
        result["shared_source"]["files_sha256"] == performance_sources
        and result["shared_source"]["python"] == before["python"] == "3.12.16",
        "actual shared clock/runtime differs from pinned installation",
    )
    contracts = importlib.import_module("all_policy.performance.contracts")
    for name, limit in authority.limits.items():
        row = result["operations"][name]
        require(
            contracts.evaluate(limit, row["admission"], row["observations"])["verdict"] == "pass"
            and row["decision"]["verdict"] == "pass"
            and not row["excluded_stages"].get("error"),
            "required raw observation failed",
        )


def download(output: Path, selected: dict[str, Any]) -> dict[str, Any]:
    """Verify the official immutable ZIP before consuming any extracted original."""
    name = "checkpoint-performance-" + selected["run_id"]
    metadata = api("GET", f"/actions/runs/{selected['run_id']}/artifacts?name={name}&per_page=100")
    require(
        metadata["total_count"] == len(metadata["artifacts"]) == 1,
        "exactly one original current-run artifact required",
    )
    artifact: dict[str, Any] = metadata["artifacts"][0]
    require(
        artifact["name"] == name
        and artifact["expired"] is False
        and artifact["workflow_run"]["id"] == int(selected["run_id"])
        and artifact["workflow_run"]["head_sha"] == selected["authority"]
        and type(artifact["id"]) is int
        and artifact["id"] > 0
        and type(artifact["size_in_bytes"]) is int
        and artifact["size_in_bytes"] > 0
        and bool(re.fullmatch("sha256:[0-9a-f]{64}", artifact["digest"])),
        "artifact does not bind complete original authority/run/bytes",
    )
    original = output.with_suffix(".zip")
    with original.open("xb") as stream:
        result = subprocess.run(
            ["gh", "api", f"repos/{REPOSITORY}/actions/artifacts/{artifact['id']}/zip"],
            stdout=stream,
            stderr=subprocess.PIPE,
            timeout=watchdog(90),
            check=False,
        )
    require(result.returncode == 0, "original artifact download failed")
    require(
        original.stat().st_size == artifact["size_in_bytes"]
        and "sha256:" + digest(original) == artifact["digest"],
        "official artifact size/digest mismatch",
    )
    output.mkdir(mode=0o700)
    with zipfile.ZipFile(original) as archive:
        names = archive.namelist()
        require(len(names) == len(set(names)), "duplicate original artifact member")
        for member in archive.infolist():
            path = PurePosixPath(member.filename)
            require(
                not path.is_absolute()
                and ".." not in path.parts
                and "\\" not in member.filename
                and path.as_posix() == member.filename.rstrip("/")
                and stat.S_IFMT(member.external_attr >> 16) in {0, stat.S_IFREG, stat.S_IFDIR},
                "unsafe original artifact member",
            )
        archive.extractall(output)
    write(output / "download.json", {"selection": selected, "artifact": artifact})
    return artifact


def publish(output: Path) -> None:
    selected = selection()
    governance = tomllib.loads((ROOT / "release.toml").read_text())["governance"]
    check = api("GET", f"/check-runs/{selected['check_id']}")
    require(
        check["name"] == CHECK
        and check["head_sha"] == selected["candidate"]
        and check["external_id"] == selected["external_id"]
        and check["app"]["id"] == governance["workflow_integration_id"],
        "check authority changed",
    )
    conclusion, summary = (
        "failure",
        "Required admitted performance evidence is incomplete or invalid.",
    )
    try:
        require(
            os.environ.get("PERFORMANCE_MEASUREMENT_RESULT") == "success",
            "measurement job did not complete successfully",
        )
        candidate(
            api("GET", f"/pulls/{selected['pull_request']}"),
            selected["pull_request"],
            selected["candidate"],
        )
        original = download(output, selected)
        contracts = importlib.import_module("all_policy.performance.contracts")
        authority = contracts.load_authority(ROOT, selected["authority"], REPOSITORY)
        acceptance(output, selected, authority)
        conclusion, summary = (
            "success",
            "All six complete admitted observations passed their unchanged approved limits; "
            "provenance, postflight and owned cleanup verified. Original artifact "
            f"{original['id']} ({original['digest']}) verified against GitHub metadata.",
        )
    except Exception as error:
        summary += (
            " Failure class: " + type(error).__name__ + ". Originals retained in the trusted run."
        )
    api(
        "PATCH",
        f"/check-runs/{selected['check_id']}",
        {
            "status": "completed",
            "conclusion": conclusion,
            "output": {"title": CHECK, "summary": summary},
        },
    )
    require(conclusion == "success", "required production performance not accepted")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=["select", "installation", "collect", "publish"])
    parser.add_argument("--pull-request", type=int)
    parser.add_argument("--candidate")
    parser.add_argument("--subject", type=Path)
    parser.add_argument("--shared", type=Path)
    parser.add_argument("--wheels", type=Path)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    if args.command == "select":
        select(args.pull_request, args.candidate)
    elif args.command == "installation":
        installation(args.subject, args.shared, args.wheels, args.output)
    elif args.command == "collect":
        raise SystemExit(collect(args.subject, args.output))
    else:
        publish(args.output)


if __name__ == "__main__":
    main()
