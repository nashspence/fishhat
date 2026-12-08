"""Check original installed inspection observations without executing their payloads."""

from __future__ import annotations

import base64
import hashlib
import json
import math
import os
import re
import socket
import stat
import struct
from collections.abc import Callable
from pathlib import Path, PurePosixPath
from typing import Any

from scripts import native_checkpoint_observation as checkpoint
from scripts import native_linux_owner_entrypoint as entrypoint
from scripts import owner_launcher, scope_launcher
from scripts.native_checkpoint_inspection_programs import (
    CLIENT,
    initialization_program,
    publication_program,
    server_program,
)
from scripts.native_journal_writer_programs import anchor_program as journal_anchor_program
from scripts.native_journal_writer_programs import batch_seed_program as journal_seed_program
from scripts.native_journal_writer_programs import peer_program as journal_peer_program
from scripts.native_journal_writer_programs import receiver_program as journal_receiver_program
from scripts.native_linux_guest import GuestBootError
from scripts.native_process_scope_programs import custodian_program, worker_program
from scripts.native_writer_fence_programs import program as writer_fence_program

SCOPE = "disposable-guest-commissioned-checkpoint-inspection-only"
ACCEPTED = {
    "authenticated",
    "fragmented",
    "exact-replay",
    "replay-after-loss",
    "readonly-restart",
    "depth-1",
    "depth-2",
    "depth-4",
}
REFUSED = {
    "caller-json",
    "changed-token",
    "partial-close",
    "extra-byte",
    "credential-spoof",
    "malformed-credential",
    "truncated-rights",
    "inherited",
    "inherited-after-prefix",
    "transferred",
    "transferred-after-prefix",
    "endpoint-substitution",
    "unsafe-parent",
}
CASES = (
    ACCEPTED
    | REFUSED
    | {
        "lost-reply",
        "wrong-principal",
        "abstract-address",
        "missing-context",
        "foreign-context",
        "interrupted-contact",
    }
)


def require(value: bool, reason: str) -> None:
    if not value:
        raise GuestBootError("owner-checkpoint-inspection-" + reason)


def original(value: dict[str, Any]) -> bytes:
    raw = base64.b64decode(value["base64"], validate=True)
    require(
        len(raw) == value["bytes"] and hashlib.sha256(raw).hexdigest() == value["sha256"],
        "original-changed",
    )
    return raw


def snapshot(value: dict[str, Any]) -> None:
    require(set(value) == {"directory", "entries", "originals"}, "snapshot-shape")
    entrypoint._file_metadata(value["directory"], {"kind": "directory", "mode": 0o700})
    require(set(value["entries"]) == set(value["originals"]), "snapshot-extent")
    identities = set()
    for name, row in value["entries"].items():
        require(PurePosixPath(name).name == name and name not in (".", ".."), "snapshot-path")
        identity = entrypoint._file_metadata(row, {"kind": "regular", "mode": 0o600})
        require(identity not in identities, "snapshot-alias")
        identities.add(identity)
        raw = base64.b64decode(value["originals"][name], validate=True)
        require(
            len(raw) == row["bytes"] and hashlib.sha256(raw).hexdigest() == row["sha256"],
            "snapshot-bytes",
        )


def installed_program(
    name: str, row: dict[str, Any], context: dict[str, Any], value: dict[str, Any]
) -> None:
    renderer: Callable[[Path, dict[str, Any]], bytes]
    if name == "scope-entry":
        raw = original(row)
        require(
            raw == worker_program(Path(context["process_scope_root"])),
            "literal-scope-worker-changed",
        )
    elif name == "scope-custodian":
        raw = original(row)
        require(
            raw == custodian_program(Path(context["library"]), context["process_scope"]),
            "literal-scope-custodian-changed",
        )
    elif name == "journal-writer-peer-entry":
        require(
            original(row) == journal_peer_program(Path(context["library"])),
            "literal-journal-peer-changed",
        )
    elif name == "journal-writer-fixture-seed":
        require(
            original(row)
            == journal_seed_program(Path(context["library"]), context["journal_writer_contexts"]),
            "literal-journal-fixture-changed",
        )
    elif name == "journal-writer-anchor-valid":
        binding = context["journal_writer_contexts"]["valid"]
        renderer = journal_anchor_program
    elif name.startswith("journal-writer-"):
        binding = context["journal_writer_contexts"][name.removeprefix("journal-writer-")]
        renderer = journal_receiver_program
    elif name.startswith("writer-fence-genesis-"):
        installed_fence = context["writer_fence_contexts"][
            name.removeprefix("writer-fence-genesis-")
        ]
        binding = {key: installed_fence[key] for key in context["contexts"]["valid"]}
        renderer = initialization_program
    elif name.startswith("writer-fence-"):
        binding = context["writer_fence_contexts"][name.removeprefix("writer-fence-")]
        renderer = writer_fence_program
    elif name.startswith("publication-genesis-"):
        binding = context["publication_contexts"][name.removeprefix("publication-genesis-")]
        renderer = initialization_program
    elif name.startswith("publication-inspection-"):
        binding = context["publication_contexts"][name.removeprefix("publication-inspection-")]
        renderer = server_program
    elif name.startswith("publication-"):
        binding = context["publication_contexts"][name.removeprefix("publication-")]
        renderer = publication_program
    else:
        binding = context["contexts"]["valid" if name == "genesis" else name]
        renderer = initialization_program if name == "genesis" else server_program
    raw = original(row)
    if name not in {
        "scope-entry",
        "scope-custodian",
        "journal-writer-peer-entry",
        "journal-writer-fixture-seed",
    }:
        require(raw == renderer(Path(context["library"]), binding), "literal-program-changed")
    entrypoint._file_metadata(
        value["programs_before"][name + ".py"],
        {
            "kind": "regular",
            "mode": 0o444,
            "bytes": len(raw),
            "sha256": hashlib.sha256(raw).hexdigest(),
        },
    )


def installed(value: dict[str, Any], inputs: dict[str, Any]) -> None:
    require(value["installed_before"] == value["installed_after"], "installation-changed")
    require(value["programs_before"] == value["programs_after"], "program-custody-changed")
    require(
        set(value["installed_before"]) == {"runtime", "packages", "observer", "launches"},
        "installation-extent",
    )
    for role in ("runtime", "wheels", "observer"):
        name = "packages" if role == "wheels" else role
        checkpoint._inventory(value["installed_before"][name], inputs["expected_" + role])
    launches = {".": {"kind": "directory", "mode": 0o555}}
    for name, binding in inputs["bindings"].items():
        built = inputs["builds"][name]
        files = built["files_original"]
        require(
            set(files) == {"launch", "launch.c", "targets.h", "launcher.json"}, "launcher-extent"
        )
        payloads = {role: original(row) for role, row in files.items()}
        manifest = json.loads(payloads["launcher.json"])
        require(manifest == built["manifest"], "launcher-manifest")
        require(
            hashlib.sha256(payloads["launcher.json"]).hexdigest()
            == binding["manifest_sha256"]
            == built["manifest_sha256"],
            "launcher-manifest-digest",
        )
        require(
            manifest["interpreter"] == binding["interpreter"]
            and manifest["program"] == binding["program"],
            "launcher-selection",
        )
        source = (
            scope_launcher.SOURCE
            if name in {"scope-entry", "journal-writer-peer-entry"}
            else owner_launcher.SOURCE
        )
        require(payloads["launch.c"] == source.read_bytes(), "launcher-source")
        if name in {"scope-entry", "journal-writer-peer-entry"}:
            expected_flags = [
                *owner_launcher.FLAGS,
                f"-DSCOPE_UID={inputs['context']['peer_uid']}U",
                f"-DSCOPE_GID={inputs['context']['peer_gid']}U",
            ]
            argv = manifest["build"]["argv"]
            require(
                argv[1:-3] == expected_flags and argv[0] == str(owner_launcher.TOOLS["driver"]),
                "scope-principal-build",
            )
        require(
            payloads["targets.h"]
            == owner_launcher.target_header(
                binding["interpreter"]["path"], binding["program"]["path"]
            ),
            "launcher-targets",
        )
        require(
            set(manifest["files"]) == {"launch", "launch.c", "targets.h"},
            "launcher-manifest-extent",
        )
        for role, row in manifest["files"].items():
            require(
                row == {key: files[role][key] for key in ("bytes", "sha256")}, "launcher-member"
            )
        launches[name] = {"kind": "directory", "mode": 0o555}
        for role, row in files.items():
            launches[name + "/" + role] = {
                "kind": "regular",
                "mode": 0o555 if role == "launch" else 0o444,
                "bytes": row["bytes"],
                "sha256": row["sha256"],
            }
    checkpoint._inventory(value["installed_before"]["launches"], launches)
    context = inputs["context"]
    expected_programs = set(context["contexts"]) | {"genesis", "scope-entry", "scope-custodian"}
    for name in context["publication_contexts"]:
        expected_programs.add("publication-" + name)
        if name != "foreign":
            expected_programs.update(
                ("publication-genesis-" + name, "publication-inspection-" + name)
            )
    for name in context["writer_fence_contexts"]:
        expected_programs.add("writer-fence-" + name)
        if name != "foreign":
            expected_programs.add("writer-fence-genesis-" + name)
    expected_programs.update(
        {"journal-writer-peer-entry", "journal-writer-fixture-seed", "journal-writer-anchor-valid"}
    )
    expected_programs.update(
        "journal-writer-" + name for name in context["journal_writer_contexts"]
    )
    require(set(inputs["programs"]) == expected_programs, "program-extent")
    require(
        set(value["programs_before"])
        == {name + ".py" for name in inputs["programs"]} | {"client.py"},
        "installed-program-extent",
    )
    for name, row in inputs["programs"].items():
        installed_program(name, row, context, value)
    raw = CLIENT.encode()
    require(
        inputs["input_members"]["client.py"] == hashlib.sha256(raw).hexdigest(), "client-source"
    )
    entrypoint._file_metadata(
        value["programs_before"]["client.py"],
        {
            "kind": "regular",
            "mode": 0o444,
            "bytes": len(raw),
            "sha256": hashlib.sha256(raw).hexdigest(),
        },
    )


def process_origin(facts: dict[str, Any], row: dict[str, Any], c: dict[str, Any]) -> None:
    require(
        type(facts["pid"]) is int and facts["pid"] > 1 and int(facts["start_ticks"]) > 0,
        "live-process-identity",
    )
    for field, identity in (("Uid", row["uid"]), ("Gid", row["gid"])):
        require(
            [int(n) for n in facts["status"][field].split()] == [identity] * 4, "live-principal"
        )
    require(facts["status"]["Groups"] == "", "unexpected-supplementary-groups")
    require(
        facts["process_group"] == facts["session"] == row["tracer_or_process_pid"],
        "live-process-scope",
    )
    if row["traced"]:
        name = PurePosixPath(row["argv"][0]).parent.name
        binding = c["inputs"]["bindings"][name]
        argv = [binding["interpreter"]["path"], "-I", "-S", "-B", binding["program"]["path"]]
        require(
            facts["executable"] == argv[0]
            and facts["executable_sha256"] == binding["interpreter"]["sha256"],
            "live-runtime",
        )
        require(facts["parent_pid"] == row["tracer_or_process_pid"], "live-tracer-parent")
        environment = b"LANG=C.UTF-8\0LC_ALL=C.UTF-8\0"
    else:
        argv = row["argv"]
        require(
            facts["pid"] == row["tracer_or_process_pid"]
            or facts["parent_pid"] == row["tracer_or_process_pid"],
            "live-client-parent",
        )
        require(
            all(
                int(facts["status"][field], 16) == 0
                for field in ("CapInh", "CapPrm", "CapEff", "CapAmb")
            ),
            "client-capabilities",
        )
        require(
            facts["executable_sha256"] == c["fixture_client_executable_sha256"], "client-runtime"
        )
        environment = b"PATH=/usr/bin:/bin\0LANG=C.UTF-8\0LC_ALL=C.UTF-8\0"
    require(
        bytes.fromhex(facts["cmdline_hex"])
        == b"\0".join(os.fsencode(item) for item in argv) + b"\0",
        "live-command",
    )
    require(
        facts["environment_sha256"] == hashlib.sha256(environment).hexdigest(), "live-environment"
    )


def frames(raw: str, events: list[dict[str, Any]]) -> list[tuple[dict[str, Any], int, int]]:
    output = bytearray()
    rows = []
    begin = 0
    for event in events:
        if event["kind"] != "reply":
            continue
        output.extend(event["data"])
        while b"\n" in output:
            line, _, tail = output.partition(b"\n")
            output = bytearray(tail)
            decoded = json.loads(line)
            require(isinstance(decoded, dict), "trace-frame-shape")
            rows.append((decoded, begin, event["index"]))
            begin = event["index"] if tail else event["index"] + 1
    require(
        not output
        and raw.encode() == b"".join(event["data"] for event in events if event["kind"] == "reply"),
        "trace-reply-extent",
    )
    return rows


def traced_actor(
    row: dict[str, Any],
    c: dict[str, Any],
    authority: str,
    *,
    injection: str | None = None,
    root_pid: int | None = None,
    trace_directory: str = "traces",
) -> dict[str, Any]:
    originals = row["trace_originals"]
    require(trace_directory in {"traces", "journal-writer-traces"}, "trace-directory")
    if root_pid is None:
        require(len(originals) == 1, "trace-descendant-extent")
    else:
        require(
            trace_directory == "journal-writer-traces" and type(root_pid) is int and root_pid > 1,
            "selected-root-trace",
        )
        originals = [item for item in originals if item["pid"] == root_pid]
        require(len(originals) == 1, "root-trace-extent")
    trace = originals[0]
    require(
        trace["absent"] is True and type(trace["pid"]) is int and trace["pid"] > 1,
        "trace-process-absence",
    )
    raw = trace["original"]
    entrypoint._file_metadata(
        trace["metadata"],
        {
            "kind": "regular",
            "mode": 0o600,
            "bytes": len(raw.encode()),
            "sha256": hashlib.sha256(raw.encode()).hexdigest(),
        },
    )
    if root_pid is not None:
        from scripts.native_process_scope_observation import lines

        raw = "\n".join(lines(raw))
    starts = [line for line in raw.splitlines() if line.startswith("execve(")]
    require(len(starts) == 2, "fixed-launch-execution-extent")
    path, argv, env = entrypoint._execution(starts[0])
    require(path == os.fsencode(row["argv"][0]) and argv == [path], "launch-command")
    require(
        env
        == {
            b"PATH": b"/usr/bin:/bin",
            b"LANG": b"C.UTF-8",
            b"LC_ALL": b"C.UTF-8",
            b"LD_LIBRARY_PATH": os.fsencode(
                c["inputs"]["context"]["prefix"] + "/observer/usr/lib/x86_64-linux-gnu"
            ),
        },
        "observer-launch-environment",
    )
    name = PurePosixPath(row["argv"][0]).parent.name
    prefix = c["inputs"]["context"]["prefix"]
    require(row["argv"] == [prefix + "/launches/" + name + "/launch"], "foreign-launch-path")
    require(
        row["observer_argv"]
        == [
            prefix + "/observer/usr/bin/strace",
            "-ff",
            "--kill-on-exit",
            "-s",
            str(c["string_limit"]),
            "-xx",
            "-v",
            "-q",
            "-e",
            c["trace_filter"],
            "-o",
            c["observation_sink"]["configuration"]["mount"]
            + "/inspection/"
            + trace_directory
            + "/"
            + row["label"],
            *(
                [injection]
                if injection is not None
                else ["--inject=fsync:error=EIO:when=" + row["label"].rsplit("-", 1)[1]]
                if row["label"] in {"publication-server-fsync-1", "publication-server-fsync-2"}
                else []
            ),
            *row["argv"],
        ],
        "observer-command-changed",
    )
    binding = c["inputs"]["bindings"][name]
    path, argv, env = entrypoint._execution(starts[1])
    expected = [binding["interpreter"]["path"], "-I", "-S", "-B", binding["program"]["path"]]
    require(
        path == os.fsencode(expected[0]) and argv == [os.fsencode(item) for item in expected],
        "fixed-program-execution",
    )
    require(env == {b"LANG": b"C.UTF-8", b"LC_ALL": b"C.UTF-8"}, "ambient-runtime-environment")
    decoded = checkpoint.trace_events(raw.splitlines(), authority)
    require(
        c["inputs"]["context"]["library"] + "/fishhat_owner/checkpoint_inspection.py"
        in decoded["opened"],
        "inspection-not-imported",
    )
    require(
        c["inputs"]["context"]["library"] + "/fishhat_owner/checkpoint_store.py"
        in decoded["opened"],
        "backend-not-imported",
    )
    if name in {
        "publication-valid",
        "publication-foreign",
        "publication-depth-1",
        "publication-depth-2",
        "publication-depth-4",
    }:
        require(
            c["inputs"]["context"]["library"] + "/fishhat_owner/checkpoint_publication.py"
            in decoded["opened"],
            "publication-not-imported",
        )
    observed = frames(row["stdout"], decoded["events"])
    require([value for value, _, _ in observed] == row["messages"], "stdout-messages-unbound")
    require(all(value["pid"] == trace["pid"] for value, _, _ in observed), "reply-process-unbound")
    return {
        "raw": raw,
        "events": decoded["events"],
        "opened_rows": decoded["opened_rows"],
        "frames": observed,
    }


def actors(value: dict[str, Any], c: dict[str, Any]) -> tuple[dict[str, Any], dict[str, Any]]:
    rows = {row["label"]: row for row in value["actors"]}
    require(len(rows) == len(value["actors"]), "actor-labels-reused")
    decoded = {}
    authority = c["inputs"]["context"]["contexts"]["valid"]["authority"]
    identities = set()
    for label, row in rows.items():
        require(row["joined"] is row["processes_absent"] is True, "actor-cleanup")
        require(
            type(row["tracer_or_process_pid"]) is int and row["tracer_or_process_pid"] > 1,
            "actor-pid",
        )
        require(row["stderr"] == "", "actor-stderr")
        require(
            [json.loads(line) for line in row["stdout"].splitlines()] == row["messages"],
            "actor-output-extent",
        )
        require(
            row.get("live_processes") or row["messages"][0]["stage"] == "failed",
            "live-process-missing",
        )
        for facts in row.get("live_processes", []):
            identity = facts["pid"], facts["start_ticks"]
            require(identity not in identities, "live-process-reused")
            identities.add(identity)
            process_origin(facts, row, c)
        if row["traced"]:
            require(row["uid"] == row["gid"] == 0, "custodian-principal")
            name = PurePosixPath(row["argv"][0]).parent.name
            if name.startswith("publication-"):
                selected = (
                    name.removeprefix("publication-")
                    .removeprefix("genesis-")
                    .removeprefix("inspection-")
                )
                selected_authority = c["inputs"]["context"]["publication_contexts"][selected][
                    "authority"
                ]
            else:
                selected_authority = authority
            decoded[label] = traced_actor(row, c, selected_authority)
            may_publish = name.startswith("publication-genesis-") or name in {
                "publication-valid",
                "publication-depth-1",
                "publication-depth-2",
                "publication-depth-4",
            }
            if label != "genesis" and not may_publish:
                require(
                    not any(
                        event["kind"] in {"write", "linkat", "renameat", "unlink"}
                        for event in decoded[label]["events"]
                    ),
                    "inspection-modified-authority",
                )
        else:
            require(row["returncode"] == 0 and row["trace_originals"] == [], "client-completion")
    return rows, decoded


def request_messages(
    lines: list[str], complete: str, peer: tuple[int, int, int], *, expected: bytes = b"inspect\n"
) -> None:
    """Require complete input, EOF and kernel credentials before a record read."""
    received = []
    eof = False
    for line in lines:
        if not line.startswith("recvmsg("):
            continue
        count = re.search(r"\)\s+=\s+([0-9]+)$", line)
        require(count is not None, "receive-result-unavailable")
        assert count is not None
        amount = int(count[1])
        require(
            not eof and "MSG_CTRUNC" not in line and "MSG_TRUNC" not in line,
            "receive-extent-truncated",
        )
        credentials = re.findall(r"pid=([0-9]+), uid=([0-9]+), gid=([0-9]+)", line)
        if amount:
            data = re.search(r'iov_base=("(?:\\x[0-9a-f]{2})*")', line)
            require(data is not None and len(credentials) == 1, "message-provenance-missing")
            assert data is not None
            payload = checkpoint._bytes(data[1])
            require(
                len(payload) == amount and tuple(map(int, credentials[0])) == peer,
                "message-sender-or-extent",
            )
            received.append(payload)
        else:
            eof = True
    require(eof and b"".join(received) == expected, "incomplete-or-foreign-request")
    peers = [line for line in lines if line.startswith("getsockopt(") and "SO_PEERCRED" in line]
    require(len(peers) == 1, "connection-peer-unavailable")
    actual = re.findall(r"pid=([0-9]+), uid=([0-9]+), gid=([0-9]+)", peers[0])
    require(len(actual) == 1 and tuple(map(int, actual[0])) == peer, "connection-peer-changed")
    require(
        "SO_PASSCRED, [1], 4)" in complete and "MSG_CMSG_CLOEXEC" in complete,
        "credential-receive-policy",
    )


def exchange(
    row: dict[str, Any],
    actors_by_name: dict[str, Any],
    traces: dict[str, Any],
    c: dict[str, Any],
    record: bytes,
) -> None:
    name = row["name"]
    client = actors_by_name[row["client_actor"]]
    require(row["terminal"] in client["messages"], "client-terminal-unbound")
    if name in {"wrong-principal", "abstract-address"}:
        require(
            row["outcome"] == "kernel-refusal"
            and row["terminal"]["stage"] == "connect-rejected"
            and row["server"] is None,
            "kernel-refusal",
        )
        return
    status = row["server"]
    candidates = [
        (label, frame)
        for label, trace in traces.items()
        for frame in trace["frames"]
        if frame[0] == status
    ]
    require(len(candidates) == 1, "server-frame-unbound")
    label, (_, begin, end) = candidates[0]
    trace = traces[label]
    events = [event for event in trace["events"] if begin <= event["index"] <= end]
    authority = c["inputs"]["context"]["contexts"]["valid"]["authority"]
    reads = checkpoint._current_reads(events, authority)
    lines = trace["raw"].splitlines()[begin : end + 1]
    receives = [line for line in lines if line.startswith("recvmsg(")]
    if name in ACCEPTED:
        require(
            row["outcome"] == "accepted" and status["stage"] == "inspected", "accepted-exchange"
        )
        require(
            bytes.fromhex(row["terminal"]["reply_hex"]) == record and reads == [record],
            "complete-readonly-reply",
        )
        selected = (client["tracer_or_process_pid"], c["peer_uid"], c["peer_gid"])
        request_messages(lines, trace["raw"], selected)
        first_read = min(
            event["index"]
            for event in events
            if event["kind"] == "read" and event["path"] == authority + "/current"
        )
        require(
            all(
                begin + index < first_read
                for index, line in enumerate(lines)
                if line.startswith("recvmsg(")
            ),
            "read-before-complete-request",
        )
    elif name == "lost-reply":
        require(
            row["outcome"] == "discarded"
            and row["terminal"]["stage"] == "discarded"
            and reads in ([], [record]),
            "lost-reply-state",
        )
    else:
        require(
            name in REFUSED and row["outcome"] == "refused" and status["stage"] == "refused",
            "refused-exchange",
        )
        require(
            reads == [] and row["terminal"].get("reply_hex", "") == "",
            "unauthorized-record-disclosure",
        )
    require(row["descriptor_before"] == row["descriptor_after"], "connection-descriptor-leak")
    adversarial_sender(row, client, actors_by_name, receives, c)


def adversarial_sender(
    row: dict[str, Any],
    client: dict[str, Any],
    actors_by_name: dict[str, Any],
    receives: list[str],
    c: dict[str, Any],
) -> None:
    name = row["name"]
    if name in {"inherited", "inherited-after-prefix"}:
        child = next(
            facts["pid"]
            for facts in client["live_processes"]
            if facts["pid"] != client["tracer_or_process_pid"]
        )
        require(
            any(
                f"pid={child}, uid={client['uid']}, gid={client['gid']}" in line
                for line in receives
            ),
            "inherited-fragment-origin",
        )
        require(
            len(client["live_processes"]) == 2
            and any(
                item["stage"] == "joined" and item["wait_status"] == 0
                for item in client["messages"]
            ),
            "inherited-process-proof",
        )
    if name == "truncated-rights":
        require(
            any("MSG_CTRUNC" in line and "SCM_RIGHTS" in line for line in receives),
            "descriptor-truncation-not-observed",
        )
    if name.startswith("transferred"):
        source = actors_by_name[row["source_actor"]]
        transfer_original(row, source, c)
        require(
            row["transfer_credentials"]
            == [[source["tracer_or_process_pid"], c["peer_uid"], c["peer_gid"]]],
            "descriptor-transfer-origin",
        )
        require(
            (client["uid"], client["gid"]) != (c["peer_uid"], c["peer_gid"]),
            "descriptor-transfer-principal",
        )
        require(
            row["transferred_socket"]["close_on_exec"] is True
            and any(
                "SCM_CREDENTIALS" in line and f"uid={client['uid']}" in line for line in receives
            ),
            "transferred-fragment-origin",
        )


def transfer_original(row: dict[str, Any], source: dict[str, Any], c: dict[str, Any]) -> None:
    control = row["transfer_original"]
    require(
        control["payload_hex"] == b"F".hex() and control["flags"] & ~socket.MSG_CMSG_CLOEXEC == 0,
        "descriptor-transfer-extent",
    )
    credential_records = []
    rights = []
    for level, kind, encoded in control["ancillary"]:
        raw = base64.b64decode(encoded, validate=True)
        require(level == socket.SOL_SOCKET, "descriptor-transfer-control-level")
        if kind == socket.SCM_CREDENTIALS:
            require(len(raw) == struct.calcsize("=iII"), "descriptor-transfer-credential-length")
            credential_records.append(list(struct.unpack("=iII", raw)))
        else:
            require(
                kind == socket.SCM_RIGHTS and len(raw) == struct.calcsize("=i"),
                "descriptor-transfer-rights-extent",
            )
            rights.append(struct.unpack("=i", raw)[0])
    require(
        credential_records
        == row["transfer_credentials"]
        == [[source["tracer_or_process_pid"], c["peer_uid"], c["peer_gid"]]],
        "descriptor-transfer-credentials",
    )
    require(
        len(rights) == 1 and rights[0] > 2 and stat.S_ISSOCK(row["transferred_socket"]["mode"]),
        "transferred-object",
    )


def partial_request(raw: str, peer: tuple[int, int, int]) -> None:
    lines = raw.splitlines()
    require(bool(lines), "partial-contact-empty")
    line = lines[-1]
    require(
        line.startswith("recvmsg(") and line.rstrip().endswith("= 4"),
        "partial-contact-not-completed-receive",
    )
    data = re.search(r'iov_base=("(?:\\x[0-9a-f]{2})*")', line)
    credentials = re.findall(r"pid=([0-9]+), uid=([0-9]+), gid=([0-9]+)", line)
    require(data is not None and len(credentials) == 1, "partial-contact-provenance")
    assert data is not None
    require(
        checkpoint._bytes(data[1]) == b"insp" and tuple(map(int, credentials[0])) == peer,
        "partial-contact-bytes-or-sender",
    )


def custody_cases(
    rows: dict[str, Any], actors_by_name: dict[str, Any], traces: dict[str, Any], c: dict[str, Any]
) -> None:
    for name in ("missing-context", "foreign-context"):
        row = rows[name]
        actor = actors_by_name[row["server_actor"]]
        require(
            row["before"] == row["after"] and row["endpoint_absent"] is True,
            "uncommissioned-context-modified",
        )
        require(
            actor["returncode"] == 2 and actor["messages"][0]["stage"] == "failed",
            "uncommissioned-context-accepted",
        )
    row = rows["endpoint-substitution"]
    require(row["replacement_before"] == row["replacement_after"], "foreign-socket-removed")
    require(
        (row["original"]["device"], row["original"]["inode"])
        == (row["displaced_after"]["device"], row["displaced_after"]["inode"]),
        "displaced-socket-identity",
    )
    require(
        row["original"]["inode"] != row["replacement_before"]["inode"], "socket-not-substituted"
    )
    row = rows["unsafe-parent"]
    require(
        row["parent_before"] == row["parent_after"] and row["parent_before"]["mode"] == 0o777,
        "unsafe-parent-not-observed",
    )
    require(row["endpoint_before"] == row["endpoint_after"], "unsafe-endpoint-adopted")
    for name in ("endpoint-substitution", "unsafe-parent"):
        row = rows[name]
        actor = actors_by_name[row["server_actor"]]
        require(
            actor["returncode"] == 2
            and row["server"] in actor["messages"]
            and row["server"]["stage"] == "refused",
            "changed-contact-accepted",
        )
        require(
            len(
                checkpoint._current_reads(
                    traces[row["server_actor"]]["events"],
                    c["inputs"]["context"]["contexts"]["valid"]["authority"],
                )
            )
            == 1,
            "changed-contact-read-again",
        )
    row = rows["interrupted-contact"]
    actor = actors_by_name[row["server_actor"]]
    partial_client = actors_by_name[row["client_actor"]]
    partial_request(
        row["partial_trace"],
        (partial_client["tracer_or_process_pid"], partial_client["uid"], partial_client["gid"]),
    )
    require(
        actor["returncode"] == -9 and row["stale_before"] == row["stale_after"],
        "interruption-not-observed",
    )
    require(
        traces[row["server_actor"]]["raw"].startswith(row["partial_trace"])
        and "recvmsg(" in row["partial_trace"],
        "partial-contact-not-observed",
    )
    require(
        actors_by_name[row["restart_actor"]]["returncode"] == 2
        and row["terminal"].get("reply_hex", "") == "",
        "stale-endpoint-adopted",
    )


def verify_observation(value: dict[str, Any], c: dict[str, Any]) -> None:
    require(
        value["scope"] == c["scope"] == SCOPE and value["status"] == "observed", "scope-or-status"
    )
    require(value["primary_error"] is None and value["cleanup_errors"] == [], "observer-errors")
    require(
        value["native_product_qualified"] is value["writer_authority_qualified"] is False,
        "unsupported-authority-claim",
    )
    require(
        value["enrollment"] == c["enrollment"]
        and value["boot_id"] == c["boot_id"]
        and value["observer_uid"] == 0
        and type(value["observer_pid"]) is int
        and value["observer_pid"] > 1,
        "observer-context",
    )
    for key in ("input_sha256", "bootstrap_sha256"):
        require(value[key] == c[key] == c["inputs"][key], "input-identity")
    installed(value, c["inputs"])
    from scripts.native_checkpoint_publication_observation import verify_publication

    helper = Path(__file__).with_name("validation_timeouts.py").read_bytes()
    helper_digest = hashlib.sha256(helper).hexdigest()
    require(
        c["inputs"]["input_members"]["scripts/validation_timeouts.py"] == helper_digest,
        "watchdog-helper-source",
    )
    require(
        value["watchdog_helper_before"] == value["watchdog_helper_after"], "watchdog-helper-custody"
    )
    entrypoint._file_metadata(
        value["watchdog_helper_before"],
        {
            "kind": "regular",
            "mode": 0o600,
            "bytes": len(helper),
            "sha256": helper_digest,
        },
    )
    for role in ("authority", "journal"):
        snapshot(value[role + "_before"])
        require(value[role + "_before"] == value[role + "_after"], "authoritative-state-changed")
    context = c["inputs"]["context"]
    authority = value["authority_before"]
    record = checkpoint._record(
        {
            "directory": authority["directory"],
            "entries": authority["entries"],
            "original_files_base64": authority["originals"],
        },
        context,
    )
    require(record["current"] is record["previous"] is None, "non-genesis-record")
    raw = base64.b64decode(value["current_original_base64"], validate=True)
    require(raw == checkpoint._canonical(record), "record-original")
    domains = value["capture_domains"]
    require(
        domains["authority"]["device"] != domains["journal"]["device"]
        and domains["observation"]["device"]
        not in (domains["authority"]["device"], domains["journal"]["device"]),
        "capture-domains-overlap",
    )
    endpoint = value["endpoint_before"]
    require(
        endpoint["kind"] == "socket"
        and endpoint["uid"] == 0
        and endpoint["gid"] == c["peer_gid"]
        and endpoint["mode"] == 0o660
        and endpoint["links"] == 1,
        "endpoint-policy",
    )
    rows, traces = actors(value, c)
    cases = {row["name"]: row for row in value["cases"]}
    require(len(cases) == len(value["cases"]) and set(cases) == CASES, "case-extent")
    for name, row in cases.items():
        if name not in {
            "missing-context",
            "foreign-context",
            "endpoint-substitution",
            "unsafe-parent",
            "interrupted-contact",
        }:
            exchange(row, rows, traces, c, raw)
    custody_cases(cases, rows, traces, c)
    verify_publication(value, c, rows, traces)
    from scripts.native_process_scope_observation import verify_process_scope

    verify_process_scope(value["process_scope"], c)
    from scripts.native_writer_fence_observation import verify_writer_fence

    verify_writer_fence(value["writer_fence"], c)
    from scripts.native_journal_writer_observation import verify_journal_writer

    verify_journal_writer(value["journal_writer"], c)
    expected_roots = {
        context["prefix"],
        context["contexts"]["valid"]["journal"],
        context["publication_journal"],
        c["observation_sink"]["configuration"]["mount"] + "/inspection",
    }
    require(
        {row["path"] for row in value["cleanup"]} == expected_roots
        and len(value["cleanup"]) == 4
        and all(row["absent"] is True and len(row["identity"]) == 2 for row in value["cleanup"]),
        "owned-namespace-cleanup",
    )
    stats = value["statistics"]
    require(
        stats["non_contractual"] is True and stats["scope"] == "guest-observer-and-waited-children",
        "statistics-scope",
    )
    for key in (
        "elapsed_seconds",
        "observer_cpu_seconds",
        "children_cpu_seconds",
        "children_maxrss_bytes",
        "trace_bytes",
    ):
        require(
            type(stats[key]) in (int, float) and math.isfinite(stats[key]) and stats[key] >= 0,
            "statistics-missing",
        )
    require(
        stats["trace_bytes"]
        == sum(
            original["metadata"]["bytes"]
            for actor in rows.values()
            for original in actor["trace_originals"]
        ),
        "trace-extent-statistics",
    )
