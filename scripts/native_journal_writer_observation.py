"""Read complete installed journal lifetime originals; never execute native payloads."""

from __future__ import annotations

import base64
import hashlib
import json
import math
import os
import re
import struct
import uuid
from bisect import bisect_left, bisect_right
from pathlib import Path
from typing import Any, cast

from scripts import native_checkpoint_inspection_observation as inspection
from scripts import native_checkpoint_observation as checkpoint
from scripts import native_linux_owner_entrypoint as entrypoint
from scripts import native_process_scope_observation as process
from scripts import native_writer_fence_observation as fence
from scripts.native_journal_writer_remote import NAMES, SCOPE, TRACE_FILTER
from scripts.native_process_scope_remote import CANARY

MAGIC = b"fishhat.workflow-journal-store/v1\n"
HEAD = b"fishhat.workflow-journal-head/v1\n"
CASES = (
    {
        "valid-open",
        "held-anchor-contender",
        "held-guard",
        "valid-append",
        "exact-replay",
        "changed-replay",
        "stale-predecessor",
        "inherited-refusal",
        "parent-remains-current",
        "clean-close-retains-active",
        "clean-close-regrant-refused",
        "stale-open-refused",
        "missing-open-refused",
    }
    | {
        f"extent-{n}-{action}"
        for n in (1, 2, 4)
        for action in (
            "open",
            "current",
            *(f"{kind}-{i}" for i in range(n) for kind in ("append", "replay")),
        )
    }
    | {
        name + suffix
        for name in ("journal-change", "authority-change", "fence-change", "scope-change")
        for suffix in ("-open", "-refused", "-poisoned")
    }
    | {
        f"fsync-{n}" + suffix
        for n in (5, 6, 7, 8, 9)
        for suffix in ("-open", "-append-refused", "-poisoned", "-regrant-refused")
    }
    | {
        name + suffix
        for name in ("death", "reply-loss")
        for suffix in ("-open", "-retained-active", "-regrant-refused")
    }
)


def require(value: bool, reason: str) -> None:
    inspection.require(value, "journal-writer-" + reason)


def canonical(value: dict[str, Any]) -> bytes:
    return (
        json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False) + "\n"
    ).encode()


def journal(raw: bytes, head: bytes, installed: dict[str, Any]) -> dict[str, Any]:
    """Reconstruct framing and every event independently of the candidate reader."""
    require(raw.startswith(MAGIC), "journal-format")
    previous, offset = bytes(32), len(MAGIC)
    records: list[dict[str, Any]] = []
    commitments: dict[int, tuple[int, bytes]] = {}
    ids: set[str] = set()
    owner = {"tool": installed["tool"], "id": installed["owner_id"], "epoch": installed["epoch"]}
    while offset < len(raw):
        require(offset + 8 <= len(raw), "frame-length")
        length = struct.unpack(">Q", raw[offset : offset + 8])[0]
        end = offset + 8 + length
        require(length > 0 and end + 32 <= len(raw), "frame-complete")
        payload = raw[offset + 8 : end]
        value = json.loads(payload)
        require(isinstance(value, dict) and canonical(value)[:-1] == payload, "frame-canonical")
        digest = hashlib.sha256(
            b"fishhat.workflow-journal-frame/v1\0" + previous + raw[offset : offset + 8] + payload
        ).digest()
        require(raw[end : end + 32] == digest, "frame-digest")
        if not records:
            require(
                value
                == {
                    "format": "fishhat.workflow-journal-store/v1",
                    "kind": "genesis",
                    "journal_id": installed["journal_id"],
                    "owner": owner,
                    "schema": installed["schema"],
                },
                "genesis-binding",
            )
        else:
            require(
                set(value) == {"kind", "sequence", "previous", "event_id", "request", "outcome"}
                and value["kind"] == "event"
                and type(value["sequence"]) is int
                and value["sequence"] == len(records)
                and value["previous"] == "sha256:" + previous.hex(),
                "event-sequence",
            )
            require(
                type(value["event_id"]) is str and value["event_id"] not in ids, "event-identity"
            )
            ids.add(value["event_id"])
        records.append(value)
        offset, previous = end + 32, digest
        commitments[len(records) - 1] = offset, digest
    body = head[:-32]
    require(len(head) == len(HEAD) + 16 + 16 + 32 + 32 and body.startswith(HEAD), "head-format")
    require(
        hashlib.sha256(b"fishhat.workflow-journal-head-checksum/v1\0" + body).digest()
        == head[-32:],
        "head-checksum",
    )
    start = len(HEAD)
    require(
        str(uuid.UUID(bytes=body[start : start + 16])) == installed["journal_id"], "head-journal"
    )
    sequence, size = struct.unpack(">QQ", body[start + 16 : start + 32])
    require(
        sequence in commitments and commitments[sequence] == (size, body[-32:]), "head-commitment"
    )
    return {
        "records": records,
        "head": "sha256:" + body[-32:].hex(),
        "sequence": sequence,
        "size": size,
        "last": "sha256:" + previous.hex(),
        "complete": size == len(raw),
    }


def bytes_at(value: dict[str, Any], name: str) -> bytes:
    return base64.b64decode(value["originals"][name], validate=True)


def selected_checkpoint(
    value: dict[str, Any],
    installed: dict[str, Any],
    *,
    pending: bool = False,
    missing: bool = False,
) -> dict[str, Any] | None:
    inspection.snapshot(value)
    expected = (
        {"anchor"}
        | (set() if missing else {"current"})
        | ({".pending"} if ".pending" in value["entries"] else set())
    )
    require(
        set(value["entries"]) == expected and bytes_at(value, "anchor") == b"", "checkpoint-extent"
    )
    if missing:
        return None
    selected = ".pending" if pending else "current"
    reduced = {
        "directory": value["directory"],
        "entries": {"anchor": value["entries"]["anchor"], "current": value["entries"][selected]},
        "original_files_base64": {
            "anchor": value["originals"]["anchor"],
            "current": value["originals"][selected],
        },
    }
    return checkpoint._record(
        reduced,
        {
            "owner": {
                "tool": installed["tool"],
                "id": installed["owner_id"],
                "epoch": installed["epoch"],
            },
            "journal_id": installed["journal_id"],
        },
    )


def custody(value: dict[str, Any], installed: dict[str, Any]) -> dict[str, Any]:
    require(set(value) == {"authority", "journal", "fence"}, "custody-extent")
    for snapshot in value.values():
        inspection.snapshot(snapshot)
    authority = value["authority"]
    pending = ".pending" in authority["entries"]
    current = selected_checkpoint(
        authority, installed, missing="current" not in authority["entries"]
    )
    proposed = selected_checkpoint(authority, installed, pending=True) if pending else None
    record, _ = fence.record(value["fence"], installed, authority["entries"]["anchor"])
    decoded = journal(
        bytes_at(value["journal"], "owner.journal"),
        bytes_at(value["journal"], "owner.journal.head"),
        installed,
    )
    extra = set(value["journal"]["entries"]) - {"owner.journal", "owner.journal.head"}
    if installed["local_count"] != installed["seed_count"]:
        require(
            extra == {"retained-full.journal", "retained-full.journal.head"},
            "stale-original-extent",
        )
        retained = journal(
            bytes_at(value["journal"], "retained-full.journal"),
            bytes_at(value["journal"], "retained-full.journal.head"),
            installed,
        )
        require(
            retained["complete"] and retained["sequence"] == installed["seed_count"],
            "retained-full-history",
        )
    else:
        require(
            all(name.startswith("owner.journal.head.pending-") for name in extra),
            "unexpected-journal-path",
        )
        for name in extra:
            journal(
                bytes_at(value["journal"], "owner.journal"),
                bytes_at(value["journal"], name),
                installed,
            )
    require(
        authority["directory"]["device"]
        == value["fence"]["directory"]["device"]
        != value["journal"]["directory"]["device"],
        "independent-capture-domains",
    )
    return {"checkpoint": current, "pending": proposed, "fence": record, "journal": decoded}


def events(raw: str, directory: str) -> list[dict[str, Any]]:
    rows = raw.splitlines()
    result = checkpoint.trace_events(rows, directory)["events"]
    for index, line in enumerate(rows):
        match = re.fullmatch(
            r'rename\(("(?:\\x[0-9a-f]{2})*"), ("(?:\\x[0-9a-f]{2})*")\)\s+=\s+0', line
        )
        if match:
            source, target = (os.fsdecode(checkpoint._bytes(part)) for part in match.groups())
            if source.startswith(directory + "/") or target.startswith(directory + "/"):
                result.append(
                    {"kind": "rename", "source": source, "target": target, "index": index}
                )
    return sorted(result, key=lambda row: row["index"])


def scope_removal(raw: str, path: str, killed: int, group: list[dict[str, Any]]) -> int:
    """Prove empty-state observation before the exact successful scope removal."""
    empty = [
        row["index"]
        for row in group
        if row["kind"] == "read"
        and row["path"] == path + "/cgroup.events"
        and row["data"] == b"populated 0\nfrozen 0\n"
        and row["index"] > killed
    ]
    removed: list[int] = [
        row["index"] for row in group if row["kind"] == "remove-directory" and row["path"] == path
    ]
    removed.extend(
        i
        for i, line in enumerate(raw.splitlines())
        if re.fullmatch(r"rmdir\(" + re.escape(process.quote(path.encode())) + r"\)\s+=\s+0", line)
    )
    require(
        bool(empty) and len(removed) == 1 and empty[-1] < removed[0],
        "empty-before-scope-removal",
    )
    return removed[0]


def authority_release(
    events: list[dict[str, Any]], *, killed: int, removed: int, opened: bool, writable: bool
) -> None:
    """Keep read-only refusal distinct from a retained exclusive writer lifetime."""
    locks = [row for row in events if row["kind"] == "lock"]
    flags = [row["flags"] for row in locks]
    read_cycle = ["LOCK_SH|LOCK_NB", "LOCK_UN"]
    require(
        flags in (read_cycle, [*read_cycle, "LOCK_EX|LOCK_NB", "LOCK_UN"])
        and all(row["success"] is True for row in locks)
        and (locks[1]["index"] < killed < removed),
        "authority-lock-lifetime",
    )
    if flags == read_cycle:
        require(not opened and (not writable), "unclaimed-read-only-refusal")
    else:
        require(
            (not opened or writable)
            and locks[2]["index"] < killed
            and (removed < locks[3]["index"]),
            "scope-before-authority-release",
        )


def canary_origin(actor: dict[str, Any], value: dict[str, Any], c: dict[str, Any]) -> None:
    """Bind the observer's unrelated root canary without treating it as a client."""
    require(len(actor["live_processes"]) == 1, "canary-process-extent")
    facts = actor["live_processes"][0]
    pid = actor["tracer_or_process_pid"]
    require(
        type(pid) is int
        and pid > 1
        and facts == value["canary_before"] == value["canary_after"]
        and actor["uid"] == actor["gid"] == 0
        and facts["pid"] == facts["process_group"] == facts["session"] == pid
        and facts["parent_pid"] == value["observer_pid"]
        and int(facts["start_ticks"]) > 0
        and actor["messages"] == [{"stage": "ready", "pid": pid}],
        "canary-live-origin",
    )
    require(
        all([int(n) for n in facts["status"][field].split()] == [0] * 4 for field in ("Uid", "Gid"))
        and facts["status"]["Groups"] == "",
        "canary-principal",
    )
    require(
        facts["executable_sha256"] == c["fixture_client_executable_sha256"]
        and bytes.fromhex(facts["cmdline_hex"])
        == b"\0".join(os.fsencode(item) for item in actor["argv"]) + b"\0"
        and facts["environment_sha256"]
        == hashlib.sha256(b"PATH=/usr/bin:/bin\0LANG=C.UTF-8\0LC_ALL=C.UTF-8\0").hexdigest(),
        "canary-runtime",
    )


def held_anchor_refusal(events: list[dict[str, Any]], authority: str) -> bool:
    """The installed contender first attempts the store opener's shared read lock."""
    locks = [row for row in events if row["kind"] == "lock"]
    return (
        len(locks) == 1
        and locks[0]["path"] == authority + "/anchor"
        and locks[0]["flags"] == "LOCK_SH|LOCK_NB"
        and locks[0]["success"] is False
    )


def span(trace: dict[str, Any], role: str, begin: int, end: int) -> list[dict[str, Any]]:
    rows, indices = trace["domains"][role]
    return cast(
        list[dict[str, Any]], rows[bisect_left(indices, begin) : bisect_right(indices, end)]
    )


def mutations(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return [
        row
        for row in rows
        if row["kind"] in {"write", "rename", "renameat", "linkat", "unlink"}
        or (row["kind"] == "open" and any(flag in row["flags"] for flag in ("O_CREAT", "O_TRUNC")))
    ]


def publication(
    rows: list[dict[str, Any]],
    raw: bytes,
    directory: str,
    *,
    target: str = "current",
    pending: str = ".pending",
    fault: int = 0,
) -> int:
    """Check actual complete bytes, both syncs and atomic replacement in one operation."""
    writes = [row for row in rows if row["kind"] == "write"]
    require(
        bool(writes)
        and all(row["path"] == directory + "/" + pending for row in writes)
        and b"".join(row["data"] for row in writes) == raw,
        "publication-complete-bytes",
    )
    syncs = [row for row in rows if row["kind"] == "sync"]
    changes = [row for row in rows if row["kind"] in {"rename", "renameat", "linkat", "unlink"}]
    require(
        len(syncs) == (1 if fault == 1 else 2)
        and syncs[0]["path"] == directory + "/" + pending
        and syncs[0]["success"] is (fault != 1)
        and writes[-1]["index"] < syncs[0]["index"],
        "publication-file-sync",
    )
    if fault == 1:
        require(not changes, "failed-file-sync-replacement")
    else:
        require(
            len(changes) == 1
            and changes[0]["kind"] in {"rename", "renameat"}
            and changes[0]["source"] == directory + "/" + pending
            and changes[0]["target"] == directory + "/" + target
            and syncs[0]["index"] < changes[0]["index"] < syncs[1]["index"]
            and syncs[1]["path"] == directory
            and syncs[1]["success"] is (fault != 2),
            "publication-replacement-directory-sync",
        )
    for row in mutations(rows):
        require(
            row in writes
            or row in changes
            or (
                row["kind"] == "open"
                and row["path"] == directory + "/" + pending
                and "O_CREAT" in row["flags"]
                and "O_EXCL" in row["flags"]
            ),
            "publication-foreign-mutation",
        )
    return int(syncs[-1]["index"])


def peer(facts: dict[str, Any], c: dict[str, Any], path: str) -> None:
    binding = c["inputs"]["context"]["journal_writer_scope"]
    installed = c["inputs"]["bindings"]["journal-writer-peer-entry"]
    require(
        type(facts["pid"]) is int and facts["pid"] > 1 and int(facts["start_ticks"]) > 0,
        "peer-process-identity",
    )
    require(
        all(
            [int(item) for item in facts["status"][key].split()] == [binding[name]] * 4
            for key, name in (("Uid", "uid"), ("Gid", "gid"))
        ),
        "peer-principal",
    )
    require(
        facts["status"]["Groups"] == ""
        and facts["no_new_privs"] == "1"
        and all(
            int(facts["status"][key], 16) == 0 for key in ("CapInh", "CapPrm", "CapEff", "CapAmb")
        ),
        "peer-authority",
    )
    expected = [installed["interpreter"]["path"], "-I", "-S", "-B", installed["program"]["path"]]
    require(
        facts["executable"] == expected[0]
        and facts["executable_sha256"] == installed["interpreter"]["sha256"]
        and bytes.fromhex(facts["cmdline_hex"])
        == b"\0".join(os.fsencode(item) for item in expected) + b"\0",
        "peer-installed-runtime",
    )
    require(
        facts["environment_sha256"] == hashlib.sha256(b"LANG=C.UTF-8\0LC_ALL=C.UTF-8\0").hexdigest()
        and facts["cgroup_original"]
        == "0::/" + str(Path(path).relative_to("/sys/fs/cgroup")) + "\n",
        "peer-current-binding",
    )
    require(
        set(facts["descriptors"]) == {"0", "1", "2"}
        and all(value.startswith("pipe:[") for value in facts["descriptors"].values()),
        "peer-authority-descriptor",
    )


def actors(value: dict[str, Any], c: dict[str, Any]) -> tuple[dict[str, Any], dict[str, Any]]:
    rows: dict[str, Any] = {}
    traces: dict[str, Any] = {}
    context = c["inputs"]["context"]
    for actor in value["actors"]:
        label = actor["label"]
        require(label not in rows, "actor-reused")
        rows[label] = actor
        require(
            actor["joined"] is actor["processes_absent"] is True
            and actor["stderr"] == ""
            and [json.loads(line) for line in actor["stdout"].splitlines()] == actor["messages"],
            "actor-completion",
        )
        if not actor["traced"]:
            require(
                label == "journal-writer-unrelated-canary"
                and actor["argv"]
                == [
                    "/usr/bin/python3",
                    "-I",
                    "-S",
                    "-B",
                    "-c",
                    CANARY,
                    str(round(c["observation_timeout"])),
                ]
                and actor["returncode"] == 0
                and actor["trace_originals"] == [],
                "unrelated-canary",
            )
            canary_origin(actor, value, c)
            continue
        root = actor["messages"][0]["pid"]
        originals: dict[int, str] = {}
        for row in actor["trace_originals"]:
            raw = row["original"]
            require(row["pid"] not in originals and row["absent"] is True, "trace-process-extent")
            entrypoint._file_metadata(
                row["metadata"],
                {
                    "kind": "regular",
                    "mode": 0o600,
                    "bytes": len(raw.encode()),
                    "sha256": hashlib.sha256(raw.encode()).hexdigest(),
                },
            )
            require(
                raw.rstrip().endswith(
                    ("+++ exited with 0 +++", "+++ exited with 2 +++", "+++ killed by SIGKILL +++")
                ),
                "trace-terminal",
            )
            originals[row["pid"]] = raw
        require(root in originals and actor["uid"] == actor["gid"] == 0, "protected-root")
        require(
            set(originals)
            == {root} | set().union(*(process.created(raw) for raw in originals.values())),
            "complete-process-tree",
        )
        for facts in actor.get("live_processes", []):
            inspection.process_origin(facts, actor, c)
            require(facts["pid"] == root, "root-live-identity")
        require(
            len(actor.get("live_processes", []))
            == (0 if actor["messages"][0]["stage"] == "failed" else 1),
            "root-live-extent",
        )
        name = actor.get("journal_context", "valid")
        require(name in NAMES, "actor-context")
        injection = (
            "--inject=fsync:error=EIO:when=" + name.removeprefix("fsync-")
            if name.startswith("fsync-") and not label.endswith("-successor")
            else None
        )
        trace = inspection.traced_actor(
            actor,
            c | {"trace_filter": TRACE_FILTER},
            context["journal_writer_contexts"][name]["authority"],
            injection=injection,
            root_pid=root,
            trace_directory="journal-writer-traces",
        )
        trace["originals"] = originals
        trace["root"] = root
        selected = context["journal_writer_contexts"][name]
        trace["domains"] = {}
        for role in ("authority", "journal", "fence"):
            domain = events(trace["raw"], selected[role])
            trace["domains"][role] = (domain, [event["index"] for event in domain])
        traces[label] = trace
        program = Path(actor["argv"][0]).parent.name
        expected = (
            "journal-writer-fixture-seed"
            if label == "journal-writer-fixture-seed"
            else "journal-writer-anchor-valid"
            if label == "journal-writer-anchor-contender"
            else "journal-writer-" + name
        )
        require(program == expected, "fixed-program-context")
        require(
            actor["returncode"]
            in (
                (-9, 137)
                if name == "death" and label == "journal-writer-death"
                else (2,)
                if actor["messages"][0]["stage"] == "failed"
                else (0,)
            ),
            "root-terminal-status",
        )
        if (
            program in {"journal-writer-fixture-seed", "journal-writer-anchor-valid"}
            or actor["messages"][0]["stage"] == "failed"
        ):
            require(set(originals) == {root}, "administrative-descendants")
            continue
        installed = context["journal_writer_contexts"][name]
        opened_paths = checkpoint.trace_events(trace["raw"].splitlines(), installed["authority"])[
            "opened"
        ]
        require(
            all(
                context["library"] + "/fishhat_owner/" + module + ".py" in opened_paths
                for module in (
                    "journal_writer",
                    "workflow_journal",
                    "checkpoint_store",
                    "writer_fence",
                    "process_scope",
                )
            ),
            "installed-owner-imports",
        )
        journal_reads = [
            event
            for event in trace["domains"]["journal"][0]
            if event["kind"] == "read" and event["path"] == installed["journal"] + "/owner.journal"
        ]
        expected_history = (
            bytes_at(value["contexts"][name]["before"]["journal"], "owner.journal")
            if any(message["stage"] == "opened" for message in actor["messages"])
            else b""
        )
        require(
            b"".join(event["data"] for event in journal_reads) == expected_history,
            "complete-lifetime-one-cold-history",
        )
        workloads = actor["messages"][0]["workloads"]
        facts = actor["worker_facts"]
        require(
            len(workloads) == len(facts) == 2
            and {row["role"] for row in workloads} == {"leader", "descendant"}
            and {row["pid"] for row in workloads} == {row["pid"] for row in facts},
            "complete-workload",
        )
        path = installed["scope"]
        process.state(actor["initial_scope"], path, populated=1)
        require(
            set(actor["initial_scope"]["members"]) == {row["pid"] for row in facts},
            "complete-scope-members",
        )
        for item in facts:
            peer(item, c, path)
        leader = next(row for row in workloads if row["role"] == "leader")
        descendant = next(row for row in workloads if row["role"] == "descendant")
        require(
            leader["parent_pid"] == root
            and descendant["parent_pid"] == leader["pid"]
            and all(
                row["receiver_refused"] is True and set(row["descriptors"]) == {"0", "1", "2"}
                for row in workloads
            ),
            "unprivileged-receiver-refusal",
        )
        process.controlled_entry(
            originals[leader["pid"]],
            c,
            None,
            binding_name="journal-writer-peer-entry",
            context_name="journal_writer_scope",
        )
        require(
            process.executions(originals[descendant["pid"]]) == []
            and process.output(originals[leader["pid"]])
            == (json.dumps(leader, sort_keys=True) + "\n").encode()
            and process.output(originals[descendant["pid"]])
            == (json.dumps(descendant, sort_keys=True) + "\n").encode(),
            "peer-output-originals",
        )
        forks = [row["child_pid"] for row in actor["messages"] if row["stage"] == "fork-refused"]
        require(
            set(originals) == {root, leader["pid"], descendant["pid"], *forks}
            and all(
                process.executions(originals[pid]) == [] and process.output(originals[pid]) == b""
                for pid in forks
            ),
            "inherited-child-extent",
        )
        require(
            all(
                originals[item["pid"]].rstrip().endswith("+++ killed by SIGKILL +++")
                for item in workloads
            ),
            "workload-positive-death",
        )
        if label not in {"journal-writer-death", "journal-writer-reply-loss"}:
            terminal = actor["messages"][-1]
            require(
                terminal["stage"] == "closed"
                and terminal["cleanup_error"]
                == (
                    "ContractError"
                    if any(row.get("poisoned") is True for row in actor["messages"])
                    else None
                )
                and terminal["child_terminals"]
                == [
                    {
                        "pid": leader["pid"],
                        "returncode": -9,
                        "stdout_tail_hex": "",
                        "stderr_hex": "",
                    }
                ],
                "scope-owned-terminal",
            )
            group = events(trace["raw"], path)
            kills = [
                row
                for row in group
                if row["kind"] == "write" and row["path"] == path + "/cgroup.kill"
            ]
            require(len(kills) == 1 and kills[0]["data"] == b"1\n", "positive-subtree-exclusion")
            process.child_retirement(trace["raw"].splitlines(), [leader["pid"]], kills[0]["index"])
            removed = scope_removal(trace["raw"], path, kills[0]["index"], group)
            writable = [
                row
                for row in events(trace["raw"], installed["journal"])
                if row["kind"] == "open"
                and row["path"] == installed["journal"] + "/owner.journal"
                and "O_RDWR" in row["flags"]
            ]
            authority_release(
                trace["events"],
                killed=kills[0]["index"],
                removed=removed,
                opened=any(row["stage"] == "opened" for row in actor["messages"]),
                writable=bool(writable),
            )
            require(len(writable) <= 1, "writable-descriptor-extent")
            if writable:
                opened = writable[0]
                closes = [
                    i
                    for i, line in enumerate(trace["raw"].splitlines())
                    if i > opened["index"]
                    and re.fullmatch(rf"close\({opened['fd']}\)\s+=\s+0", line)
                ]
                require(
                    bool(closes) and closes[0] < kills[0]["index"], "journal-close-before-exclusion"
                )
    return rows, traces


def interval(row: dict[str, Any], actor: dict[str, Any], trace: dict[str, Any]) -> tuple[int, int]:
    index = row["message_index"]
    require(type(index) is int and 0 <= index < len(trace["frames"]), "response-ordinal")
    response, begin, end = trace["frames"][index]
    require(response == row["response"] == actor["messages"][index], "response-original")
    fence.command_input("\n".join(trace["raw"].splitlines()[begin : end + 1]), row["action"])
    return begin, end


def append_order(
    row: dict[str, Any],
    trace: dict[str, Any],
    installed: dict[str, Any],
    before: dict[str, Any],
    after: dict[str, Any],
    begin: int,
    end: int,
    *,
    fault: int = 0,
    lost: bool = False,
) -> None:
    selected = {role: span(trace, role, begin, end) for role in ("journal", "authority", "fence")}
    require(not mutations(selected["fence"]), "append-fence-mutated")
    original = bytes_at(row["before"]["journal"], "owner.journal")
    following = bytes_at(row["after"]["journal"], "owner.journal")
    require(
        following.startswith(original) and len(following) > len(original), "append-prefix-preserved"
    )
    old, new = before["journal"], after["journal"]
    require(new["records"][:-1] == old["records"], "append-complete-extent")
    ordinal = len(old["records"]) - 1 - installed["local_count"]
    expected = {
        "kind": "event",
        "sequence": len(old["records"]),
        "previous": old["last"],
        "event_id": "new-" + str(ordinal),
        "request": {"payload": "x" * 256, "ordinal": ordinal},
        "outcome": {"effect": "unknown", "hold": "retained", "ordinal": ordinal},
    }
    require(new["records"][-1] == expected, "append-selected-data")
    path = installed["journal"] + "/owner.journal"
    writes = [
        event for event in selected["journal"] if event["kind"] == "write" and event["path"] == path
    ]
    require(
        bool(writes)
        and all(0 < len(event["data"]) <= 65536 for event in writes)
        and b"".join(event["data"] for event in writes) == following[len(original) :],
        "append-original-write-extent",
    )
    syncs = [
        event for event in selected["journal"] if event["kind"] == "sync" and event["path"] == path
    ]
    require(
        len(syncs) == 1
        and writes[-1]["index"] < syncs[0]["index"]
        and syncs[0]["success"] is (fault != 5),
        "journal-sync-order",
    )
    local = [event for event in selected["journal"] if event not in writes and event not in syncs]
    local_changes = mutations(local)
    cp_changes = mutations(selected["authority"])
    if fault == 5:
        require(
            not local_changes
            and not cp_changes
            and row["after"]["journal"]["originals"]["owner.journal.head"]
            == row["before"]["journal"]["originals"]["owner.journal.head"],
            "uncertain-journal-not-published",
        )
    else:
        pending = [
            event["path"]
            for event in local
            if event["kind"] == "open" and "O_CREAT" in event["flags"]
        ]
        require(len(pending) == 1, "local-head-pending-extent")
        raw = b"".join(event["data"] for event in local if event["kind"] == "write")
        journal(following, raw, installed)
        local_end = publication(
            local,
            raw,
            installed["journal"],
            target="owner.journal.head",
            pending=Path(pending[0]).name,
            fault=1 if fault == 6 else 2 if fault == 7 else 0,
        )
        require(
            syncs[0]["index"] < min(event["index"] for event in local_changes),
            "journal-before-local-head",
        )
        if fault in (6, 7):
            require(
                not cp_changes and after["checkpoint"] == before["checkpoint"],
                "uncertain-head-not-authoritative",
            )
        else:
            proposed = after["pending"] if fault == 8 else after["checkpoint"]
            require(
                proposed is not None
                and proposed["previous"] == before["checkpoint"]["current"]
                and proposed["current"] == new["last"].removeprefix("sha256:"),
                "independent-checkpoint-transition",
            )
            cp_end = publication(
                selected["authority"],
                canonical(proposed),
                installed["authority"],
                fault=1 if fault == 8 else 2 if fault == 9 else 0,
            )
            require(
                local_end < min(event["index"] for event in cp_changes) and cp_end < end,
                "local-before-independent-before-response",
            )
            require(new["complete"] and new["head"] == new["last"], "published-head-complete")
    if fault:
        require(
            row["response"]["stage"] == "refused" and row["response"]["poisoned"] is (fault >= 8),
            "uncertainty-unacknowledged",
        )
        require(
            after["checkpoint"] == before["checkpoint"]
            if fault != 9
            else after["checkpoint"]["current"] == new["last"].removeprefix("sha256:"),
            "uncertain-checkpoint-custody",
        )
    else:
        require(
            after["pending"] is None
            and after["checkpoint"]["current"] == new["last"].removeprefix("sha256:"),
            "acknowledged-current-custody",
        )
        if not lost:
            require(
                row["response"]["stage"] == "appended"
                and row["response"]["head"] == new["last"]
                and row["response"]["result"]
                == {
                    **expected,
                    "receipt": {
                        "journal_id": installed["journal_id"],
                        "event_id": expected["event_id"],
                        "sequence": expected["sequence"],
                        "digest": new["last"],
                    },
                },
                "acknowledged-exact-result",
            )
    locks = [
        event
        for event in trace["events"]
        if event["kind"] == "lock" and event["index"] <= writes[0]["index"]
    ]
    require(
        bool(locks)
        and locks[-1]["flags"] == "LOCK_EX|LOCK_NB"
        and locks[-1]["success"] is True
        and not any(
            event["kind"] == "lock"
            and event["flags"] == "LOCK_UN"
            and writes[0]["index"] < event["index"] <= end
            for event in trace["events"]
        ),
        "append-held-independent-anchor",
    )


def verify_cases(
    cases: dict[str, Any],
    rows: dict[str, Any],
    traces: dict[str, Any],
    installed: dict[str, Any],
    c: dict[str, Any],
) -> set[str]:
    used: set[str] = set()
    last_appends: dict[str, Any] = {}
    for name, row in cases.items():
        selected = installed[row["context"]]
        actor, trace = rows[row["actor"]], traces[row["actor"]]
        used.add(row["actor"])
        for side in ("before", "after"):
            for snapshot in row[side].values():
                inspection.snapshot(snapshot)
        if name.endswith(("-refused", "-poisoned")) and row["context"] in {
            "journal-change",
            "authority-change",
            "fence-change",
            "scope-change",
        }:
            interval(row, actor, trace)
            require(
                row["before"] == row["after"]
                and row["response"]["stage"] == "refused"
                and row["response"]["poisoned"] is True,
                "temporal-refusal",
            )
            continue
        before, after = custody(row["before"], selected), custody(row["after"], selected)
        if name == "held-guard":
            index = row["message_index"]
            require(
                trace["frames"][index - 1][0] == row["guarded"]
                and trace["frames"][index][0] == row["response"]
                and row["response"]["stage"] == "guard-complete",
                "held-guard-original",
            )
            fence.command_input(
                "\n".join(
                    trace["raw"].splitlines()[
                        trace["frames"][index - 1][1] : trace["frames"][index][2] + 1
                    ]
                ),
                "guard\nrelease",
            )
            require(row["before"] == row["after"], "guard-mutated")
            continue
        if name == "clean-close-retains-active":
            require(
                row["response"] == actor["messages"][-1]
                and row["before"] == row["after"]
                and after["fence"]["phase"] == "active",
                "clean-close-active",
            )
            continue
        if name.endswith("-retained-active"):
            used.add(row["premature_actor"])
            premature = rows[row["premature_actor"]]
            require(
                premature["messages"][0]["stage"] == "failed" and premature["returncode"] == 2,
                "live-scope-reuse-refused",
            )
            require(
                all(
                    item["pid"] in {fact["pid"] for fact in actor["worker_facts"]}
                    for item in row["still_live"]
                )
                and len(row["still_live"]) == 2,
                "work-survives-root-death",
            )
            for fact in row["still_live"]:
                peer(fact, c, selected["scope"])
                initial = next(item for item in actor["worker_facts"] if item["pid"] == fact["pid"])
                require(fact["start_ticks"] == initial["start_ticks"], "surviving-process-identity")
            retirement = row["external_retirement"]
            process.state(retirement["before"], selected["scope"], populated=1)
            process.state(retirement["after"], selected["scope"], populated=0)
            require(
                retirement["removed_by"] == "independent-observer"
                and retirement["absent"] is True
                and retirement["before"]["metadata"]["inode"]
                == retirement["after"]["metadata"]["inode"],
                "external-positive-retirement",
            )
            require(
                after["fence"] == before["fence"] and after["fence"]["phase"] == "active",
                "death-fence-retained",
            )
            if row["context"] == "death":
                require(
                    row["before"] == row["after"]
                    and trace["originals"][trace["root"]]
                    .rstrip()
                    .endswith("+++ killed by SIGKILL +++"),
                    "death-without-write",
                )
            else:
                begin = trace["frames"][-1][2] + 1
                end = len(trace["raw"].splitlines()) - 1
                fence.command_input(
                    "\n".join(trace["raw"].splitlines()[begin:]), "append-without-reply"
                )
                require(actor["messages"][-1]["stage"] == "opened", "lost-reply-no-acknowledgment")
                append_order(row, trace, selected, before, after, begin, end, lost=True)
            continue
        begin, end = interval(row, actor, trace)
        scoped = {role: span(trace, role, begin, end) for role in ("authority", "journal", "fence")}
        if row["action"] == "open" and row["response"]["stage"] == "opened":
            require(
                before["checkpoint"] == after["checkpoint"]
                and row["before"]["journal"] == row["after"]["journal"]
                and before["fence"]["phase"] == "ready"
                and after["fence"]["phase"] == "active"
                and after["fence"]["holder"]
                == {
                    "pid": trace["root"],
                    "start_ticks": int(actor["live_processes"][0]["start_ticks"]),
                },
                "open-current-binding",
            )
            fence_end = publication(
                scoped["fence"], bytes_at(row["after"]["fence"], "current"), selected["fence"]
            )
            writable = [
                event
                for event in scoped["journal"]
                if event["kind"] == "open"
                and event["path"] == selected["journal"] + "/owner.journal"
                and "O_RDWR" in event["flags"]
            ]
            require(
                len(writable) == 1 and fence_end < writable[0]["index"],
                "active-before-writable-descriptor",
            )
            reads = [
                event
                for event in scoped["journal"]
                if event["kind"] == "read"
                and event["path"] == selected["journal"] + "/owner.journal"
            ]
            require(
                b"".join(event["data"] for event in reads)
                == bytes_at(row["before"]["journal"], "owner.journal"),
                "one-complete-cold-history",
            )
            require(not mutations(scoped["authority"]), "open-checkpoint-advanced")
            require(row["response"]["head"] == before["journal"]["head"], "open-head-result")
        elif row["action"] == "append":
            fault = (
                int(row["context"].removeprefix("fsync-"))
                if row["context"].startswith("fsync-")
                else 0
            )
            append_order(row, trace, selected, before, after, begin, end, fault=fault)
            last_appends[row["actor"]] = row
        else:
            require(
                row["before"] == row["after"]
                and all(not mutations(items) for items in scoped.values()),
                "readonly-or-refused-mutated",
            )
            if row["action"] == "open":
                require(
                    row["response"]["stage"] == "refused"
                    and not any(
                        event["kind"] == "open" and "O_RDWR" in event["flags"]
                        for event in scoped["journal"]
                    ),
                    "refusal-before-writable-descriptor",
                )
            elif row["action"] == "probe":
                require(
                    name == "held-anchor-contender"
                    and row["holder_actor"] == cases["held-guard"]["actor"]
                    and row["response"]["stage"] == "refused"
                    and row["response"]["errno"] in (11, 35)
                    and held_anchor_refusal(scoped["authority"], selected["authority"]),
                    "actual-held-anchor-refusal",
                )
            elif row["action"] == "replay":
                prior = last_appends[row["actor"]]
                require(
                    row["response"]["stage"] == "replayed"
                    and row["response"]["result"] == prior["response"]["result"]
                    and row["response"]["head"] == prior["response"]["head"],
                    "exact-replay-result",
                )
            elif row["action"] == "fork":
                require(
                    row["response"]["stage"] == "fork-refused"
                    and row["response"]["child_pid"] in trace["originals"],
                    "inherited-writer-refused",
                )
                child = trace["originals"][row["response"]["child_pid"]]
                require(
                    not any(
                        mutations(events(child, selected[role]))
                        for role in ("authority", "journal", "fence")
                    ),
                    "inherited-writer-mutated",
                )
            elif row["action"] == "current":
                require(row["response"]["stage"] in {"current", "refused"}, "current-result")
            else:
                require(
                    row["action"] in {"changed-replay", "stale-predecessor"}
                    and row["response"]["stage"] == "refused",
                    "changed-request-refusal",
                )
        if row["action"] != "open":
            require(
                not any(
                    event["kind"] == "read"
                    and event["path"] == selected["journal"] + "/owner.journal"
                    for event in scoped["journal"]
                ),
                "warm-history-rescan",
            )
    return used


def verify_journal_writer(value: dict[str, Any], c: dict[str, Any]) -> None:
    require(
        value["scope"] == SCOPE
        and value["status"] == "observed"
        and value["primary_error"] is None
        and value["cleanup_errors"] == [],
        "scope-status",
    )
    require(
        all(
            value[key] is False
            for key in (
                "native_product_qualified",
                "writer_authority_qualified",
                "transport_qualified",
                "writer_admission_qualified",
                "retirement_qualified",
            )
        ),
        "unsupported-qualification",
    )
    require(
        value["enrollment"] == c["enrollment"]
        and value["boot_id"] == c["boot_id"]
        and value["observer_uid"] == 0
        and type(value["observer_pid"]) is int
        and value["observer_pid"] > 1,
        "observer-origin",
    )
    for key in ("input_sha256", "bootstrap_sha256"):
        require(value[key] == c[key] == c["inputs"][key], "input-origin")
    for stem, module in (
        ("helper", "native_process_scope_remote.py"),
        ("writer_helper", "native_journal_writer_remote.py"),
    ):
        require(value[stem + "_before"] == value[stem + "_after"], "helper-custody")
        raw = Path(__file__).with_name(module).read_bytes()
        digest = hashlib.sha256(raw).hexdigest()
        require(c["inputs"]["input_members"]["scripts/" + module] == digest, "helper-source")
        entrypoint._file_metadata(
            value[stem + "_before"],
            {"kind": "regular", "mode": 0o600, "bytes": len(raw), "sha256": digest},
        )
    installed = c["inputs"]["context"]["journal_writer_contexts"]
    require(set(installed) == set(value["contexts"]) == set(NAMES), "context-extent")
    rows, traces = actors(value, c)
    cases = {row["name"]: row for row in value["cases"]}
    require(len(cases) == len(value["cases"]) and set(cases) == CASES, "case-extent")
    used = {"journal-writer-fixture-seed", "journal-writer-unrelated-canary"}
    seed_trace = traces["journal-writer-fixture-seed"]
    for index, name in enumerate(NAMES):
        context = value["contexts"][name]
        selected = installed[name]
        require(
            selected["boot_id"] == c["boot_id"]
            and selected["scope"]
            == c["inputs"]["context"]["journal_writer_scope_root"] + "/" + name,
            "installed-binding",
        )
        require(
            context["seed_actor"] == "journal-writer-fixture-seed"
            and context["seed_message_index"] == index
            and context["seed"]
            == seed_trace["frames"][index][0]
            == rows["journal-writer-fixture-seed"]["messages"][index],
            "seed-original",
        )
        before = custody(context["before"], selected)
        after = custody(context["after"], selected)
        require(
            before["fence"]["phase"] == "ready"
            and before["checkpoint"]["previous"] is None
            and before["checkpoint"]["current"] == context["seed"]["current"]
            and context["seed"]["fixture_only"] is True,
            "explicit-starting-custody",
        )
        require(
            before["journal"]["complete"]
            and before["journal"]["sequence"] == selected["local_count"]
            and before["journal"]["head"].removeprefix("sha256:") == context["seed"]["local"],
            "complete-starting-history",
        )
        require(
            before["journal"]["records"][1:]
            == [
                {
                    "kind": "event",
                    "sequence": i,
                    "previous": before["journal"]["records"][i]["previous"],
                    "event_id": "seed-" + str(i - 1),
                    "request": {"fixture": i - 1},
                    "outcome": {"effect": "unknown", "hold": "retained"},
                }
                for i in range(1, selected["local_count"] + 1)
            ],
            "starting-data-extent",
        )
        require(
            before["checkpoint"]["current"] == before["journal"]["head"].removeprefix("sha256:")
            if name != "stale"
            else before["checkpoint"]["current"]
            != before["journal"]["head"].removeprefix("sha256:"),
            "starting-head-binding",
        )
        require(
            before["checkpoint"]["anchor"]
            == (after["checkpoint"] or before["checkpoint"])["anchor"]
            and context["before"]["authority"]["entries"]["anchor"]
            == context["after"]["authority"]["entries"]["anchor"],
            "stable-anchor",
        )
        begin, end = seed_trace["frames"][index][1:]
        seed_events = [
            event
            for event in events(seed_trace["raw"], selected["journal"])
            if begin <= event["index"] <= end
        ]
        for path in ("owner.journal", "owner.journal.head"):
            writes = [
                event
                for event in seed_events
                if event["kind"] == "write" and event["path"] == selected["journal"] + "/" + path
            ]
            require(
                b"".join(event["data"] for event in writes)
                == bytes_at(context["before"]["journal"], path),
                "seed-original-bytes",
            )
        require(
            after["fence"]["phase"] == ("ready" if name in {"stale", "missing"} else "active"),
            "durable-fence-retained",
        )
    missing = value["missing_checkpoint"]
    original = value["contexts"]["missing"]["before"]["authority"]
    raw_missing = bytes.fromhex(missing["retained_original"])
    require(
        missing["selected"] == installed["missing"]["authority"] + "/current"
        and missing["retained"]
        == str(Path(installed["missing"]["authority"]).parent / "retained-current")
        and raw_missing == bytes_at(original, "current"),
        "missing-checkpoint-original-retained",
    )
    entrypoint._file_metadata(
        missing["retained_metadata"],
        {
            "kind": "regular",
            "mode": 0o600,
            "bytes": len(raw_missing),
            "sha256": hashlib.sha256(raw_missing).hexdigest(),
        },
    )
    require(
        all(
            missing["retained_metadata"][key] == original["entries"]["current"][key]
            for key in ("device", "inode")
        ),
        "missing-checkpoint-retained-identity",
    )
    used.update(verify_cases(cases, rows, traces, installed, c))
    require(set(rows) == used, "unused-actor")
    for change in value["namespace_changes"]:
        require(
            change["name"] in {"journal-change", "authority-change", "fence-change"}
            and change["replacement_before"] == change["replacement_after"],
            "replacement-unmodified",
        )
        fence.preserved_authority(change["original"], change["retained_after"], renamed=True)
        fence.preserved_authority(change["original"], change["restored"], renamed=True)
        require(
            change["original"]["originals"] == change["replacement_before"]["originals"]
            and change["original"]["directory"]["inode"]
            != change["replacement_before"]["directory"]["inode"],
            "distinct-byte-identical-copy",
        )
    require(len(value["namespace_changes"]) == 3, "namespace-case-extent")
    substitution = value["scope_substitution"]
    adapted = {
        "substitution": substitution["substitution"],
        "restoration": substitution["restoration"],
        "retained": substitution["substitution"]["retained"],
        "replacement": substitution["substitution"]["replacement"],
    }
    # The qualified reader expects its own fixed case name; preserve the actual
    # mount originals and select this fixture's path explicitly below instead.
    bound, restored = adapted["substitution"], adapted["restoration"]
    path, backing = (
        installed["scope-change"]["scope"],
        str(Path(installed["scope-change"]["scope"]).with_name("replacement-scope-change")),
    )
    require(
        bound["backing"] == backing
        and bound["descriptor_target"] == path
        and restored["descriptor_closed"] is True,
        "scope-substitution-origin",
    )
    mounted = bound["mountinfo_substituted"].splitlines()
    selected_mount = [line for line in mounted if line.split()[4] == path]
    require(len(selected_mount) == 1, "scope-substitution-mount")
    fields = selected_mount[0].split()
    require(
        fields[3] == "/" + str(Path(backing).relative_to("/sys/fs/cgroup"))
        and fields[fields.index("-") + 1] == "cgroup2"
        and [line for line in mounted if line != selected_mount[0]]
        == bound["mountinfo_before"].splitlines()
        == restored["mountinfo_restored"].splitlines(),
        "scope-substitution-restoration",
    )
    process.state(bound["retained"], path, populated=1)
    process.state(bound["replacement"], path, populated=0)
    process.state(restored["state"], path, populated=1)
    require(
        bound["retained"]["metadata"]["inode"]
        == restored["state"]["metadata"]["inode"]
        != bound["replacement"]["metadata"]["inode"],
        "scope-substitution-identity",
    )
    require(value["canary_before"] == value["canary_after"], "unrelated-process-changed")
    root = c["inputs"]["context"]["journal_writer_scope_root"]
    entrypoint._file_metadata(value["root_before"], {"kind": "directory", "mode": 0o700})
    require(
        value["root_after"]
        == {
            "path": root,
            "identity": [value["root_before"][key] for key in ("device", "inode")],
            "absent": True,
        },
        "owned-scope-parent-cleanup",
    )
    groups: set[str] = set()
    owners: set[str] = set()
    for row in value["groups"]:
        state = row["before"]
        require(row["absent"] is True, "group-cleanup-extent")
        groups.add(state["path"])
        actor_label = row.get("actor")
        if actor_label is not None:
            require(actor_label in rows and actor_label not in owners, "group-lifetime-extent")
            owners.add(actor_label)
            original = rows[actor_label]["initial_scope"]
            require(
                state["path"] == original["path"]
                and all(
                    state["metadata"][key] == original["metadata"][key]
                    for key in ("device", "inode")
                ),
                "group-lifetime-identity",
            )
        else:
            require(state["path"] == backing, "unowned-group-cleanup")
        if row["removed_by"] == "independent-observer":
            process.state(row["after"], state["path"], populated=0)
            require(
                all(
                    state["metadata"][key] == row["after"]["metadata"][key]
                    for key in ("device", "inode")
                ),
                "external-cleanup-identity",
            )
        else:
            require(row["removed_by"] == "custodian", "group-cleanup-owner")
    require(
        groups == {root + "/" + name for name in NAMES} | {backing}
        and owners == {label for label, actor in rows.items() if "initial_scope" in actor}
        and len(value["groups"]) == len(owners) + 1,
        "complete-group-cleanup",
    )
    stats = value["statistics"]
    require(
        stats["non_contractual"] is True
        and stats["scope"]
        == "journal-writer-observer-extension-and-waited-children; parent guest scope also includes this work"
        and stats["memory_scope"]
        == "maximum waited child peak since guest observer start; not aggregate or extension-only"
        and stats["io_scope"]
        == "Linux rusage block-I/O deltas for observer extension and waited children; excludes cached I/O",
        "statistics-scope",
    )
    for key in (
        "elapsed_seconds",
        "observer_cpu_seconds",
        "waited_children_cpu_seconds",
        "children_maxrss_bytes",
        "io_read_bytes",
        "io_write_bytes",
        "trace_bytes",
    ):
        require(
            type(stats[key]) in (int, float) and math.isfinite(stats[key]) and stats[key] >= 0,
            "statistics-value",
        )
    require(
        stats["trace_bytes"]
        == sum(
            trace["metadata"]["bytes"]
            for actor in value["actors"]
            for trace in actor["trace_originals"]
        ),
        "statistics-original-extent",
    )
