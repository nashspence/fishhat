"""Prepare installed inspection and publication experiments in the admitted guest."""

from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import shutil
import stat
import tempfile
import uuid
import zipfile
from collections.abc import Callable
from contextlib import AbstractContextManager
from pathlib import Path, PurePosixPath
from typing import Any

from scripts import native_linux_owner_entrypoint as entrypoint
from scripts import native_linux_owner_wheels as wheels
from scripts import owner_launcher, scope_launcher
from scripts.native_checkpoint_inspection_programs import (
    CLIENT,
    initialization_program,
    publication_program,
    server_program,
)
from scripts.native_journal_writer_programs import (
    anchor_program as journal_anchor_program,
)
from scripts.native_journal_writer_programs import (
    batch_seed_program as journal_seed_program,
)
from scripts.native_journal_writer_programs import (
    peer_program as journal_peer_program,
)
from scripts.native_journal_writer_programs import (
    receiver_program as journal_receiver_program,
)
from scripts.native_journal_writer_remote import NAMES as JOURNAL_WRITER_CONTEXTS
from scripts.native_linux_guest import Guest, GuestBootError
from scripts.native_process_scope_programs import custodian_program, worker_program
from scripts.native_writer_fence_programs import program as writer_fence_program
from scripts.run_stats import RunStats, valid_stats
from scripts.validation_timeouts import watchdog

CLIENT_ID = r"""import hashlib,json,os,pathlib
assert os.geteuid()==0
with pathlib.Path("/usr/bin/python3").open("rb") as stream:
    checksum=hashlib.file_digest(stream,"sha256").hexdigest()
print(json.dumps({"uid":os.geteuid(),"pid":os.getpid(),"sha256":checksum},sort_keys=True))
"""

SCOPE = "disposable-guest-commissioned-checkpoint-inspection-only"
TRACE_FILTER = "trace=%file,%process,%creds,%network,close,close_range,read,write,writev,fsync,fdatasync,flock,fchmod,fcntl,dup,dup2,dup3,getdents64,flistxattr,fgetxattr"
# Required record, wire and observer-output bytes must remain complete; readers
# reject truncation. Unrelated interpreter-import payloads need no full display.
STRING_LIMIT = 4096
OBSERVATION_SECONDS = 1200
LAUNCHER_FILES = ("launch", "launch.c", "targets.h", "launcher.json")


def require(value: bool, reason: str) -> None:
    if not value:
        raise GuestBootError("owner-checkpoint-inspection-" + reason)


def fixture_context(guest: Guest) -> dict[str, Any]:
    require(guest.observed is not None, "guest-unverified")
    assert guest.observed is not None
    token = uuid.UUID(guest.enrollment)
    prefix = PurePosixPath("/var/lib/fhi-" + token.hex)
    peer = guest.observed["accounts"][guest.accounts[1]]
    journal = PurePosixPath("/run/fhs-" + token.hex) / "control" / ("inspection-" + token.hex)
    owner = {
        "tool": "host-ops",
        "id": str(uuid.uuid5(token, "checkpoint-inspection-owner")),
        "epoch": str(uuid.uuid5(token, "checkpoint-inspection-epoch")),
    }
    binding = {
        "endpoint": str(prefix / "contact/checkpoint.sock"),
        "authority": str(prefix / "authority"),
        "journal": str(journal),
        "tool": owner["tool"],
        "owner_id": owner["id"],
        "epoch": owner["epoch"],
        "journal_id": str(uuid.uuid5(token, "checkpoint-inspection-journal")),
        "uid": peer["uid"],
        "gid": peer["gid"],
        "contact_timeout_seconds": 5.0,
    }
    contexts = {
        "valid": binding,
        "missing": binding | {"authority": str(prefix / "missing")},
        "foreign": binding | {"owner_id": str(uuid.uuid5(token, "unselected-inspection-owner"))},
    }
    for depth in (1, 2, 4):
        contact = prefix / "depths"
        for _ in range(depth):
            contact /= "d"
        contexts["depth-" + str(depth)] = binding | {"endpoint": str(contact / "checkpoint.sock")}
    publication = {}
    for name, depth in (("valid", 0), ("depth-1", 1), ("depth-2", 2), ("depth-4", 4)):
        root = prefix / "publication" / name
        for _ in range(depth):
            root /= "d"
        publication[name] = binding | {
            "endpoint": str(root / "contact/checkpoint.sock"),
            "authority": str(root / "authority"),
            "journal": str(journal.with_name("publication-" + token.hex) / name),
            "journal_id": str(uuid.uuid5(token, "checkpoint-publication-journal-" + name)),
        }
    publication["foreign"] = publication["valid"] | {
        "owner_id": str(uuid.uuid5(token, "unselected-publication-owner"))
    }
    writer_fences = {}
    for name in ("valid", "fsync-1", "fsync-2", "reply-loss", "missing", "namespace"):
        root = prefix / "writer-fence" / name
        writer_fences[name] = binding | {
            "authority": str(root / "authority"),
            "journal": str(journal.with_name("publication-" + token.hex) / "writer-fence" / name),
            "journal_id": str(uuid.uuid5(token, "writer-fence-journal-" + name)),
            "fence": str(root / "fence"),
            "boot_id": guest.observed["boot_id"],
            "scope": "/sys/fs/cgroup/fh-scope-" + token.hex + "/writer",
        }
    writer_fences["foreign"] = writer_fences["valid"] | {
        "owner_id": str(uuid.uuid5(token, "unselected-writer-fence-owner")),
    }
    writer_root = "/sys/fs/cgroup/fh-journal-" + token.hex
    journal_writers = {}
    for name in JOURNAL_WRITER_CONTEXTS:
        count = (
            int(name.removeprefix("extent-"))
            if name.startswith("extent-")
            else (2 if name == "stale" else 1)
        )
        root = prefix / "journal-writer" / name
        journal_writers[name] = binding | {
            "authority": str(root / "authority"),
            "journal": str(journal.with_name("publication-" + token.hex) / "journal-writer" / name),
            "journal_id": str(uuid.uuid5(token, "journal-writer-journal-" + name)),
            "fence": str(root / "fence"),
            "boot_id": guest.observed["boot_id"],
            "scope": writer_root + "/" + name,
            "scope_launcher": str(prefix / "launches/journal-writer-peer-entry/launch"),
            "scope_launcher_sha256": "0" * 64,
            "schema": {
                "uri": "https://fishhat.invalid/contracts/workflow-journal.schema.json#/$defs/JournalRecord",
                "digest": "sha256:"
                + hashlib.sha256(
                    b'"independently-installed-synthetic-journal-profile"'
                ).hexdigest(),
            },
            "seed_count": count,
            "local_count": 1 if name == "stale" else count,
            "contact_timeout_seconds": 15.0,
        }
    return {
        "scope": SCOPE,
        "enrollment": guest.enrollment,
        "boot_id": guest.observed["boot_id"],
        "prefix": str(prefix),
        "library": str(prefix / "packages/lib"),
        "runtime": str(prefix / "runtime/python/bin/python3.12"),
        "owner": owner,
        "journal_id": binding["journal_id"],
        "peer_uid": peer["uid"],
        "peer_gid": peer["gid"],
        "contexts": contexts,
        "publication_contexts": publication,
        "writer_fence_contexts": writer_fences,
        "journal_writer_contexts": journal_writers,
        "journal_writer_scope_root": writer_root,
        "publication_journal": str(journal.with_name("publication-" + token.hex)),
        "process_scope_root": "/sys/fs/cgroup/fh-scope-" + token.hex,
    }


def _prepare_inputs(
    guest: Guest, temporary: Path, tools: dict[str, Any]
) -> tuple[Path, dict[str, Any]]:
    """Freeze same-run candidate bytes, literal contexts and fixed static targets."""
    context = fixture_context(guest)
    base = temporary / "wheel-inputs"
    base.mkdir(mode=0o700)
    original, prepared = wheels._prepare_inputs(guest, base)
    with zipfile.ZipFile(original) as source:
        require(set(source.namelist()) == {"runtime.tar.gz", "bundle.zip"}, "shared-inputs-changed")
        candidate = source.read("bundle.zip")
    members, expected_observer = entrypoint._observer_payloads(guest, temporary)
    library = Path(context["library"])
    programs = {
        "scope-entry": worker_program(Path(context["process_scope_root"])),
        "genesis": initialization_program(library, context["contexts"]["valid"]),
    }
    programs.update(
        {name: server_program(library, binding) for name, binding in context["contexts"].items()}
    )
    for name, binding in context["publication_contexts"].items():
        programs["publication-" + name] = publication_program(library, binding)
        if name != "foreign":
            programs["publication-inspection-" + name] = server_program(library, binding)
            programs["publication-genesis-" + name] = initialization_program(library, binding)
    for name, binding in context["writer_fence_contexts"].items():
        programs["writer-fence-" + name] = writer_fence_program(library, binding)
        if name != "foreign":
            checkpoint_binding = {key: binding[key] for key in context["contexts"]["valid"]}
            programs["writer-fence-genesis-" + name] = initialization_program(
                library, checkpoint_binding
            )
    programs["journal-writer-peer-entry"] = journal_peer_program(library)
    programs["journal-writer-fixture-seed"] = b""
    for name in context["journal_writer_contexts"]:
        programs["journal-writer-" + name] = b""
    programs["journal-writer-anchor-valid"] = b""
    builds: dict[str, Any] = {}
    bindings = {}
    program_originals = {}
    for name in (*programs, "scope-custodian"):
        if name == "scope-custodian":
            context["process_scope"] = {
                "root": context["process_scope_root"],
                "boot_id": context["boot_id"],
                "launcher": str(PurePosixPath(context["prefix"]) / "launches/scope-entry/launch"),
                "launcher_sha256": builds["scope-entry"]["manifest"]["files"]["launch"]["sha256"],
                "contact_seconds": 15.0,
                "uid": context["peer_uid"],
                "gid": context["peer_gid"],
            }
            programs[name] = custodian_program(library, context["process_scope"])
        if name == "journal-writer-fixture-seed":
            programs[name] = journal_seed_program(library, context["journal_writer_contexts"])
        elif name == "journal-writer-anchor-valid":
            programs[name] = journal_anchor_program(
                library, context["journal_writer_contexts"]["valid"]
            )
        elif name.startswith("journal-writer-") and name != "journal-writer-peer-entry":
            programs[name] = journal_receiver_program(
                library, context["journal_writer_contexts"][name.removeprefix("journal-writer-")]
            )
        raw = programs[name]
        program = {
            "path": str(PurePosixPath(context["prefix"]) / (name + ".py")),
            "sha256": hashlib.sha256(raw).hexdigest(),
        }
        interpreter = {
            "path": context["runtime"],
            "sha256": prepared["runtime_executable_sha256"],
        }
        directory = temporary / ("build-" + name)
        if name in ("scope-entry", "journal-writer-peer-entry"):
            built = scope_launcher.build(
                guest.command,
                directory,
                interpreter=interpreter,
                program=program,
                tools=tools,
                uid=context["peer_uid"],
                gid=context["peer_gid"],
            )
        else:
            built = owner_launcher.build(
                guest.command,
                directory,
                interpreter=interpreter,
                program=program,
                tools=tools,
            )
        originals = {}
        for role in LAUNCHER_FILES:
            payload = (directory / role).read_bytes()
            members["launchers/" + name + "/" + role] = payload
            originals[role] = {
                "bytes": len(payload),
                "sha256": hashlib.sha256(payload).hexdigest(),
                "base64": base64.b64encode(payload).decode(),
            }
        members["programs/" + name + ".py"] = raw
        program_originals[name] = {
            "path": program["path"],
            "bytes": len(raw),
            "sha256": program["sha256"],
            "base64": base64.b64encode(raw).decode(),
        }
        bindings[name] = {
            "interpreter": interpreter,
            "program": program,
            "manifest_sha256": built["manifest_sha256"],
        }
        builds[name] = built | {"files_original": originals}
        if name == "journal-writer-peer-entry":
            launcher_digest = built["manifest"]["files"]["launch"]["sha256"]
            for selected_writer in context["journal_writer_contexts"].values():
                selected_writer["scope_launcher_sha256"] = launcher_digest
            context["journal_writer_scope"] = {
                "root": context["journal_writer_scope_root"],
                "boot_id": context["boot_id"],
                "launcher": str(
                    PurePosixPath(context["prefix"]) / "launches/journal-writer-peer-entry/launch"
                ),
                "launcher_sha256": launcher_digest,
                "contact_seconds": 15.0,
                "uid": context["peer_uid"],
                "gid": context["peer_gid"],
            }
    bootstrap = Path(__file__).with_name("bundle_install.py").read_bytes()
    context_raw = (json.dumps(context, sort_keys=True, separators=(",", ":")) + "\n").encode()
    members.update(
        {
            "bundle.zip": candidate,
            "install.py": bootstrap,
            "context.json": context_raw,
            "client.py": CLIENT.encode(),
            "scripts/__init__.py": b"",
            "scripts/native_checkpoint_publication_remote.py": Path(__file__)
            .with_name("native_checkpoint_publication_remote.py")
            .read_bytes(),
            "scripts/native_writer_fence_remote.py": Path(__file__)
            .with_name("native_writer_fence_remote.py")
            .read_bytes(),
            "scripts/native_journal_writer_remote.py": Path(__file__)
            .with_name("native_journal_writer_remote.py")
            .read_bytes(),
            "scripts/native_process_scope_remote.py": Path(__file__)
            .with_name("native_process_scope_remote.py")
            .read_bytes(),
            "scripts/validation_timeouts.py": Path(__file__)
            .with_name("validation_timeouts.py")
            .read_bytes(),
        }
    )
    runtime = base / "runtime.tar.gz"
    output = temporary / "inputs.zip"
    descriptor = os.open(output, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(descriptor, "wb") as stream:
        with zipfile.ZipFile(stream, "w", compression=zipfile.ZIP_STORED) as archive:
            archive.write(runtime, "runtime.tar.gz")
            for name, raw in members.items():
                archive.writestr(name, raw)
        stream.flush()
        os.fsync(stream.fileno())
    with output.open("rb") as stream:
        checksum = hashlib.file_digest(stream, "sha256").hexdigest()
    return output, {
        "source": prepared["candidate_source"],
        "candidate_provenance": prepared["candidate_provenance"],
        "candidate_sha256": prepared["candidate_sha256"],
        "candidate_bytes": prepared["candidate_bytes"],
        "manifest_sha256": prepared["manifest_sha256"],
        "runtime_executable_sha256": prepared["runtime_executable_sha256"],
        "bootstrap_sha256": hashlib.sha256(bootstrap).hexdigest(),
        "input_sha256": checksum,
        "input_bytes": output.stat().st_size,
        "input_members": {"runtime.tar.gz": prepared["input_members"]["runtime.tar.gz"]}
        | {name: hashlib.sha256(raw).hexdigest() for name, raw in members.items()},
        "context": context,
        "bindings": bindings,
        "builds": builds,
        "programs": program_originals,
        "expected_runtime": {
            "." if name == "runtime" else name.removeprefix("runtime/"): row
            for name, row in entrypoint._runtime_payloads(runtime).items()
        },
        "expected_wheels": {
            name: row | {"mode": 0o555 if row["kind"] == "directory" else 0o444}
            for name, row in prepared["expected_payloads"].items()
        },
        "expected_observer": expected_observer,
    }


def _configuration_stream(configuration: dict[str, Any], archive: Path, target: Path) -> Path:
    """Keep complete control and archive bytes off the SSH command line."""
    try:
        descriptor = os.open(archive, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(descriptor, "rb") as source:
            metadata = os.fstat(source.fileno())
            require(
                stat.S_ISREG(metadata.st_mode)
                and metadata.st_uid == os.geteuid()
                and stat.S_IMODE(metadata.st_mode) == 0o600
                and metadata.st_nlink == 1,
                "unprotected-command-input",
            )
            output = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
            with os.fdopen(output, "wb") as stream:
                stream.write((json.dumps(configuration, sort_keys=True) + "\n").encode())
                shutil.copyfileobj(source, stream, length=1024 * 1024)
        return target
    except OSError:
        raise GuestBootError("owner-checkpoint-inspection-command-input-unavailable") from None


def qualify_inspection(
    guest: Guest,
    temporary: Path,
    progress: Callable[[str], AbstractContextManager[None]],
    report: dict[str, Any],
    storage: dict[str, Any],
    checkpoint: dict[str, Any],
    *,
    observation_sink: dict[str, Any],
    root_command: Callable[[list[str], str, float], None],
) -> None:
    """Observe separate installed actions; confer no admission or journal writer authority."""
    from scripts.native_checkpoint_inspection_observation import verify_observation
    from scripts.native_linux_owner_checkpoint import CLEANUP

    require(guest.observed is not None, "guest-unverified")
    assert guest.observed is not None
    require(
        storage.get("status") == "passed"
        and storage.get("permissions_verified") is True
        and set(storage.get("filesystems", {})) == {"root", "control", "data"},
        "storage-not-qualified",
    )
    require(checkpoint.get("status") == "passed", "checkpoint-not-qualified")
    metrics = RunStats()
    report.update(
        scope=SCOPE,
        status="failed",
        native_product_qualified=False,
        writer_authority_qualified=False,
        resources_destroyed_with_guest=False,
    )
    try:
        tools = owner_launcher.provision_tools(guest.command, root_command, progress)
        report["build_tools"] = tools
        with tempfile.TemporaryDirectory(prefix="fh-inspection-", dir=temporary) as directory:
            with progress("guest-owner-inspection-inputs"):
                path, inputs = _prepare_inputs(guest, Path(directory), tools)
            report["inputs"] = inputs
            program = (
                Path(__file__).with_name("native_checkpoint_inspection_remote.py").read_bytes()
            )
            report["observer_program_original"] = {
                "base64": base64.b64encode(program).decode(),
                "bytes": len(program),
                "sha256": hashlib.sha256(program).hexdigest(),
            }
            identity_raw = guest.guarded(
                ["/usr/bin/python3", "-I", "-S", "-B", "-c", CLIENT_ID],
                guest.enrollment,
                guest.observed["boot_id"],
                nominal=30,
            )
            report["client_runtime_original_reply"] = identity_raw
            identity = json.loads(identity_raw)
            require(
                set(identity) == {"uid", "pid", "sha256"}
                and identity["uid"] == 0
                and type(identity["pid"]) is int
                and identity["pid"] > 1
                and isinstance(identity["sha256"], str)
                and re.fullmatch("[0-9a-f]{64}", identity["sha256"]) is not None,
                "client-runtime-unobserved",
            )
            c = {
                "scope": SCOPE,
                "enrollment": guest.enrollment,
                "boot_id": guest.observed["boot_id"],
                "peer_uid": inputs["context"]["peer_uid"],
                "peer_gid": inputs["context"]["peer_gid"],
                "fixture_client_executable_sha256": identity["sha256"],
                "observation_sink": observation_sink,
                "observer_pins": entrypoint.OBSERVER_PINS,
                "trace_filter": TRACE_FILTER,
                "string_limit": STRING_LIMIT,
                "child_timeout": watchdog(180),
                "observation_timeout": watchdog(OBSERVATION_SECONDS),
                **{
                    key: inputs[key]
                    for key in (
                        "input_sha256",
                        "input_bytes",
                        "bootstrap_sha256",
                        "manifest_sha256",
                    )
                },
                "inputs": {
                    key: inputs[key]
                    for key in ("context", "input_members", "runtime_executable_sha256", "bindings")
                }
                | {
                    "programs": {
                        name: {key: row[key] for key in ("path", "sha256")}
                        for name, row in inputs["programs"].items()
                    }
                },
            }
            report["configuration"] = c
            request = _configuration_stream(c, path, Path(directory) / "inspection-request")
            with progress("guest-commissioned-checkpoint-inspection"):
                raw = guest.guarded(
                    [
                        "/usr/bin/python3",
                        "-I",
                        "-S",
                        "-B",
                        "-c",
                        program.decode(),
                    ],
                    guest.enrollment,
                    c["boot_id"],
                    nominal=OBSERVATION_SECONDS,
                    input_path=request,
                )
            report["original_reply_sha256"] = hashlib.sha256(raw.encode()).hexdigest()
            try:
                value = json.loads(raw)
            except (ValueError, RecursionError):
                report["unparsed_original_reply"] = raw
                raise GuestBootError("owner-checkpoint-inspection-invalid-original-reply") from None
            report["original_observation"] = value
            all_actors = (
                value["actors"]
                + value["process_scope"]["actors"]
                + value["writer_fence"]["actors"]
                + value["journal_writer"]["actors"]
            )
            pids = {actor["tracer_or_process_pid"] for actor in all_actors}
            pids.update(row["pid"] for actor in all_actors for row in actor["trace_originals"])
            pids.update(
                row["pid"] for actor in all_actors for row in actor.get("live_processes", [])
            )
            roots = [
                inputs["context"]["prefix"],
                inputs["context"]["contexts"]["valid"]["journal"],
                inputs["context"]["publication_journal"],
                observation_sink["configuration"]["mount"] + "/inspection",
                inputs["context"]["process_scope_root"],
                inputs["context"]["journal_writer_scope_root"],
            ]
            cleanup = guest.guarded(
                [
                    "/usr/bin/python3",
                    "-I",
                    "-S",
                    "-B",
                    "-c",
                    CLEANUP,
                    json.dumps({"paths": roots, "pids": sorted(pids)}, sort_keys=True),
                ],
                guest.enrollment,
                c["boot_id"],
                nominal=30,
            )
            report["cleanup_observer_original_reply"] = cleanup
            checked = json.loads(cleanup)
            require(
                type(checked["pid"]) is int
                and checked["pid"] > 1
                and checked["pid"] != value["observer_pid"]
                and checked["pid"] not in pids,
                "cleanup-observer-not-distinct",
            )
            require(
                checked["uid"] == 0
                and checked["enrollment"] == guest.enrollment
                and checked["boot_id"] == c["boot_id"],
                "cleanup-observer-context",
            )
            require(
                checked["paths"] == [{"path": name, "absent": True} for name in roots]
                and checked["processes"] == [{"pid": pid, "absent": True} for pid in sorted(pids)],
                "cleanup-unconfirmed",
            )
            try:
                verify_observation(value, c | {"inputs": inputs})
            except (KeyError, TypeError, ValueError, AttributeError, IndexError):
                raise GuestBootError(
                    "owner-checkpoint-inspection-invalid-observation-shape"
                ) from None
        report["status"] = "passed"
    finally:
        report["qualification_statistics"] = metrics.finish()
        if not valid_stats(report["qualification_statistics"]):
            raise GuestBootError("owner-checkpoint-inspection-invalid-statistics")
