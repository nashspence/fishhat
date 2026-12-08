"""Read complete installed fence originals without executing their payloads."""

from __future__ import annotations

import base64
import hashlib
import json
import math
import re
from pathlib import Path
from typing import Any

from scripts import native_checkpoint_inspection_observation as inspection
from scripts import native_checkpoint_observation as checkpoint
from scripts import native_linux_owner_entrypoint as entrypoint
from scripts.native_checkpoint_publication_observation import mutations
from scripts.native_writer_fence_remote import PEER, SCOPE

CONTEXTS = {"valid", "fsync-1", "fsync-2", "reply-loss", "missing", "namespace"}
CASES = (
    {"initialize-" + name for name in CONTEXTS - {"missing"}}
    | {
        "valid-open",
        "valid-read",
        "competing-anchor",
        "valid-begin",
        "creator-death",
        "active-inspection",
        "active-refusal",
        "active-retry",
        "foreign-binding",
        "unprivileged-custody",
        "reply-loss-open",
        "reply-loss",
        "reply-loss-inspection",
        "reply-loss-refusal",
        "missing-open",
        "malformed-open",
        "namespace-open",
        "namespace-refusal",
        "authority-namespace-open",
        "authority-namespace-refusal",
    }
    | {
        name + suffix
        for name in ("fsync-1", "fsync-2")
        for suffix in ("-open", "", "-retry", "-reopen")
    }
    | {"fsync-2-active-refusal"}
)


def require(value: bool, reason: str) -> None:
    inspection.require(value, "writer-fence-" + reason)


def preserved_authority(
    before: dict[str, Any], after: dict[str, Any], *, renamed: bool = False
) -> None:
    inspection.snapshot(before)
    inspection.snapshot(after)
    if not renamed:
        require(before == after, "unrelated-custody")
        return
    require(
        before["entries"] == after["entries"] and before["originals"] == after["originals"],
        "renamed-authority-content",
    )
    require(
        {key: item for key, item in before["directory"].items() if key != "ctime_ns"}
        == {key: item for key, item in after["directory"].items() if key != "ctime_ns"},
        "renamed-authority-identity",
    )


def record(
    value: dict[str, Any],
    installed: dict[str, Any],
    anchor: dict[str, Any],
    *,
    pending: bool = False,
) -> tuple[dict[str, Any], bytes]:
    inspection.snapshot(value)
    require(
        set(value["entries"]) == ({"current", ".pending"} if pending else {"current"}),
        "record-extent",
    )
    raw = base64.b64decode(value["originals"][".pending" if pending else "current"], validate=True)
    decoded = json.loads(raw)
    require(isinstance(decoded, dict) and raw == checkpoint._canonical(decoded), "record-canonical")
    require(
        set(decoded) == {"format", "owner", "journal_id", "anchor", "context", "phase", "holder"},
        "record-format",
    )
    require(
        decoded["format"] == "fishhat.writer-lifetime-fence/v1"
        and decoded["owner"]
        == {"tool": installed["tool"], "id": installed["owner_id"], "epoch": installed["epoch"]}
        and decoded["journal_id"] == installed["journal_id"]
        and decoded["anchor"] == {key: anchor[key] for key in ("device", "inode")}
        and all(type(item) is int for item in decoded["anchor"].values())
        and decoded["context"] == {"boot_id": installed["boot_id"], "scope": installed["scope"]},
        "record-binding",
    )
    holder = decoded["holder"]
    require(
        (decoded["phase"] == "ready" and holder is None)
        or (
            decoded["phase"] == "active"
            and isinstance(holder, dict)
            and set(holder) == {"pid", "start_ticks"}
            and type(holder["pid"]) is int
            and holder["pid"] > 1
            and type(holder["start_ticks"]) is int
            and holder["start_ticks"] > 0
        ),
        "record-phase",
    )
    require(value["directory"]["device"] == anchor["device"], "authority-filesystem")
    return decoded, raw


def publication(
    events: list[dict[str, Any]],
    anchor_events: list[dict[str, Any]],
    directory: str,
    raw: bytes,
    *,
    fault: int = 0,
    unacknowledged: bool = False,
) -> None:
    """Require actual complete writes and held anchor through the selected sync outcome."""
    pending = directory + "/.pending"
    writes = [row for row in events if row["kind"] == "write"]
    require(
        bool(writes)
        and all(row["path"] == pending for row in writes)
        and b"".join(row["data"] for row in writes) == raw,
        "complete-write",
    )
    file_syncs = [row for row in events if row["kind"] == "sync" and row["path"] == pending]
    require(
        len(file_syncs) == 1
        and file_syncs[0]["success"] is (fault != 1)
        and writes[-1]["index"] < file_syncs[0]["index"],
        "file-sync",
    )
    locks = [
        row for row in anchor_events if row["kind"] == "lock" and row["index"] < writes[0]["index"]
    ]
    require(
        bool(locks) and locks[-1]["flags"] == "LOCK_EX|LOCK_NB" and locks[-1]["success"] is True,
        "held-anchor",
    )
    changes = [row for row in events if row["kind"] in ("renameat", "linkat", "unlink")]
    syncs = [row for row in events if row["kind"] == "sync" and row["path"] == directory]
    if fault == 1:
        require(not changes and not syncs, "failed-file-sync-replaced")
        end = file_syncs[0]["index"]
    else:
        require(
            len(changes) == 1
            and changes[0]["kind"] == "renameat"
            and changes[0]["source"] == pending
            and changes[0]["target"] == directory + "/current"
            and file_syncs[0]["index"] < changes[0]["index"],
            "replacement-order",
        )
        require(
            len(syncs) == 1
            and syncs[0]["success"] is (fault != 2)
            and changes[0]["index"] < syncs[0]["index"],
            "directory-sync",
        )
        end = syncs[0]["index"]
        if not fault:
            reads = [
                row
                for row in events
                if row["kind"] == "read"
                and row["path"] == directory + "/current"
                and row["index"] > end
            ]
            require(
                b"".join(row["data"] for row in reads) == raw
                and bool(reads)
                and reads[-1]["data"] == b"",
                "publication-readback",
            )
    require(
        not any(
            row["kind"] == "lock"
            and row["flags"] == "LOCK_UN"
            and writes[0]["index"] < row["index"] < end
            for row in anchor_events
        ),
        "premature-unlock",
    )
    replies = [row for row in events if row["kind"] == "reply"]
    require(
        not replies
        if unacknowledged
        else bool(replies) and all(row["index"] > end for row in replies),
        "premature-response",
    )
    for row in mutations(events):
        require(
            (row["kind"] == "write" and row["path"] == pending)
            or (
                row["kind"] == "open"
                and row["path"] == pending
                and "O_EXCL" in row["flags"]
                and "O_CREAT" in row["flags"]
            )
            or (
                row["kind"] == "renameat"
                and row["source"] == pending
                and row["target"] == directory + "/current"
            ),
            "foreign-mutation",
        )


def command_input(raw: str, action: str) -> None:
    expected = (action + "\n").encode()
    values = []
    for line in raw.splitlines():
        if not line.startswith("read(0,"):
            continue
        match = re.fullmatch(r'read\(0, ("(?:\\x[0-9a-f]{2})*"), ([0-9]+)\)\s+=\s+([0-9]+)', line)
        require(match is not None, "control-original")
        assert match is not None
        value = checkpoint._bytes(match[1])
        require(len(value) == int(match[3]) <= int(match[2]), "control-extent")
        values.append(value)
    require(b"".join(values) == expected, "control-action")


def frame(
    row: dict[str, Any], actor: dict[str, Any], trace: dict[str, Any]
) -> list[dict[str, Any]]:
    index = row["message_index"]
    require(type(index) is int and 0 <= index < len(trace["frames"]), "message-ordinal")
    response, begin, end = trace["frames"][index]
    require(response == row["response"] == actor["messages"][index], "message-original")
    command_input("\n".join(trace["raw"].splitlines()[begin : end + 1]), row["action"])
    return [event for event in trace["fence_events"] if begin <= event["index"] <= end]


def actors(value: dict[str, Any], c: dict[str, Any]) -> tuple[dict[str, Any], dict[str, Any]]:
    rows = {row["label"]: row for row in value["actors"]}
    require(len(rows) == len(value["actors"]), "actor-extent")
    traces = {}
    context = c["inputs"]["context"]
    for label, row in rows.items():
        require(
            row["joined"] is row["processes_absent"] is True and row["stderr"] == "",
            "actor-cleanup",
        )
        require(
            [json.loads(line) for line in row["stdout"].splitlines()] == row["messages"],
            "output-extent",
        )
        require(
            bool(row.get("live_processes")) or row["messages"][0]["stage"] == "failed",
            "live-origin",
        )
        for facts in row.get("live_processes", []):
            inspection.process_origin(facts, row, c)
        if not row["traced"]:
            require(
                label == "writer-fence-unprivileged-peer"
                and row["returncode"] == 0
                and row["trace_originals"] == [],
                "peer-completion",
            )
            paths = [
                context["writer_fence_contexts"]["valid"]["fence"] + "/current",
                context["writer_fence_contexts"]["valid"]["authority"] + "/anchor",
            ]
            require(
                row["argv"]
                == [
                    "/usr/bin/python3",
                    "-I",
                    "-S",
                    "-B",
                    "-c",
                    PEER,
                    json.dumps(paths, sort_keys=True),
                ]
                and row["uid"] == c["peer_uid"]
                and row["gid"] == c["peer_gid"],
                "peer-material",
            )
            continue
        require(row["uid"] == row["gid"] == 0, "custodian-principal")
        program = Path(row["argv"][0]).parent.name
        require(program.startswith("writer-fence-"), "program-owner")
        name = program.removeprefix("writer-fence-").removeprefix("genesis-")
        binding = context["writer_fence_contexts"][name]
        injection = (
            "--inject=fsync:error=EIO:when=" + label[-1]
            if label in ("writer-fence-fsync-1", "writer-fence-fsync-2")
            else None
        )
        trace = inspection.traced_actor(row, c, binding["authority"], injection=injection)
        fence_trace = checkpoint.trace_events(trace["raw"].splitlines(), binding["fence"])
        if not program.startswith("writer-fence-genesis-"):
            require(
                context["library"] + "/fishhat_owner/writer_fence.py" in fence_trace["opened"],
                "fence-import",
            )
            require(not mutations(trace["events"]), "checkpoint-mutated")
        trace["fence_events"] = fence_trace["events"]
        traces[label] = trace
        if label == "writer-fence-valid-holder":
            require(
                trace["raw"].rstrip().endswith("+++ killed by SIGKILL +++")
                and row["returncode"] in (-9, 137),
                "creator-not-dead",
            )
        else:
            require(
                row["returncode"] == (2 if row["messages"][0]["stage"] == "failed" else 0),
                "actor-terminal",
            )
    return rows, traces


def verify_writer_fence(value: dict[str, Any], c: dict[str, Any]) -> None:
    require(
        value["scope"] == SCOPE
        and value["status"] == "observed"
        and value["primary_error"] is None
        and value["cleanup_errors"] == [],
        "scope-status",
    )
    require(
        value["native_product_qualified"] is value["writer_authority_qualified"] is False,
        "unsupported-authority",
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
        require(value[key] == c[key] == c["inputs"][key], "input-origin")
    require(value["helper_before"] == value["helper_after"], "helper-custody")
    raw_helper = Path(__file__).with_name("native_writer_fence_remote.py").read_bytes()
    digest = hashlib.sha256(raw_helper).hexdigest()
    require(
        c["inputs"]["input_members"]["scripts/native_writer_fence_remote.py"] == digest,
        "helper-source",
    )
    entrypoint._file_metadata(
        value["helper_before"],
        {"kind": "regular", "mode": 0o600, "bytes": len(raw_helper), "sha256": digest},
    )
    require(set(value["contexts"]) == CONTEXTS, "context-extent")
    installed = c["inputs"]["context"]["writer_fence_contexts"]
    require(set(installed) == CONTEXTS | {"foreign"}, "installed-extent")
    rows, traces = actors(value, c)
    anchors = {}
    for name, context in value["contexts"].items():
        for role in ("authority", "journal"):
            preserved_authority(
                context[role + "_before"],
                context[role + "_after"],
                renamed=name == "namespace" and role == "authority",
            )
        require(
            context["fence_empty"]["entries"] == context["fence_empty"]["originals"] == {},
            "explicit-fresh-custody",
        )
        inspection.snapshot(context["fence_empty"])
        require(installed[name]["boot_id"] == c["boot_id"], "installed-boot")
        authority = context["authority_before"]
        anchors[name] = authority["entries"]["anchor"]
        require(
            context["fence_empty"]["directory"]["device"]
            == authority["directory"]["device"]
            != context["journal_before"]["directory"]["device"],
            "capture-domains",
        )
        require(
            context["fence_empty"]["directory"]["inode"] != authority["directory"]["inode"],
            "distinct-directory",
        )
        selected = {
            "owner": {
                "tool": installed[name]["tool"],
                "id": installed[name]["owner_id"],
                "epoch": installed[name]["epoch"],
            },
            "journal_id": installed[name]["journal_id"],
        }
        original_checkpoint = checkpoint._record(
            {
                "directory": authority["directory"],
                "entries": authority["entries"],
                "original_files_base64": authority["originals"],
            },
            selected,
        )
        require(
            original_checkpoint["current"] is original_checkpoint["previous"] is None,
            "accepted-checkpoint-changed",
        )
        genesis = context["genesis_actor"]
        require(
            Path(rows[genesis]["argv"][0]).parent.name == "writer-fence-genesis-" + name,
            "checkpoint-genesis-context",
        )
        checkpoint._publication(
            traces[genesis]["events"],
            installed[name]["authority"],
            original_checkpoint,
            initialize=True,
        )
    cases = {row["name"]: row for row in value["cases"]}
    require(len(cases) == len(value["cases"]) and set(cases) == CASES, "case-extent")
    used = {context["genesis_actor"] for context in value["contexts"].values()}
    for name, row in cases.items():
        context = row["context"]
        require(context in CONTEXTS and row["actor"] in rows, "case-context")
        actor = rows[row["actor"]]
        used.add(row["actor"])
        for side in ("before", "after"):
            inspection.snapshot(row[side])
        if name == "unprivileged-custody":
            require(
                row["response"] == actor["messages"][1]
                and row["response"]["stage"] == "denied"
                and row["before"] == row["after"],
                "peer-refusal",
            )
            require(
                row["response"]["results"]
                == [{"path": path, "errno": 13} for path in json.loads(actor["argv"][-1])],
                "kernel-refusal",
            )
            continue
        trace = traces[row["actor"]]
        expected_program = "writer-fence-" + ("foreign" if name == "foreign-binding" else context)
        require(Path(actor["argv"][0]).parent.name == expected_program, "case-program")
        if name in ("competing-anchor", "foreign-binding"):
            require(
                actor["messages"][0]["stage"] == "failed"
                and actor["returncode"] == 2
                and row["before"] == row["after"]
                and not mutations(trace["fence_events"]),
                "startup-refusal",
            )
            if name == "competing-anchor":
                require(
                    any(
                        event["kind"] == "lock" and event["success"] is False
                        for event in trace["events"]
                    ),
                    "competing-anchor-not-blocked",
                )
                require(row["holder_actor"] == cases["valid-begin"]["actor"], "competing-holder")
            continue
        if name == "creator-death":
            require(
                row["actor"] == cases["valid-begin"]["actor"]
                and row["before"] == row["after"] == cases["valid-begin"]["after"],
                "death-reset-custody",
            )
            continue
        if name == "reply-loss":
            index = trace["frames"][-1][2] + 1
            events = [event for event in trace["fence_events"] if event["index"] >= index]
            command_input("\n".join(trace["raw"].splitlines()[index:]), "begin-without-reply")
            require(
                [item["stage"] for item in actor["messages"]] == ["ready", "open"],
                "unexpected-acknowledgment",
            )
        else:
            events = frame(row, actor, trace)
        publishing = name.startswith("initialize-") or name in (
            "valid-begin",
            "fsync-1",
            "fsync-2",
            "reply-loss",
        )
        if publishing:
            fault = int(name[-1]) if name in ("fsync-1", "fsync-2") else 0
            after, raw = record(
                row["after"], installed[context], anchors[context], pending=fault == 1
            )
            require(
                after["phase"] == ("ready" if name.startswith("initialize-") else "active"),
                "publication-phase",
            )
            if after["phase"] == "active":
                facts = actor["live_processes"][0]
                require(
                    after["holder"]
                    == {"pid": facts["pid"], "start_ticks": int(facts["start_ticks"])},
                    "holder-origin",
                )
                before, _ = record(row["before"], installed[context], anchors[context])
                require(before["phase"] == "ready", "active-not-reset")
            else:
                require(row["before"]["entries"] == {}, "implicit-initialization")
            publication(
                events,
                trace["events"],
                installed[context]["fence"],
                raw,
                fault=fault,
                unacknowledged=name == "reply-loss",
            )
            if name != "reply-loss":
                require(
                    row["response"]["stage"] == ("refused" if fault else row["action"]),
                    "publication-response",
                )
                require(
                    row["response"]["fenced"] is True
                    if fault
                    else row["response"]["record"] == after,
                    "publication-result",
                )
        else:
            require(
                row["before"] == row["after"] and not mutations(events), "refusal-or-read-mutated"
            )
            if "response" in row:
                response = row["response"]
                if "record" in response:
                    expected, _ = record(row["after"], installed[context], anchors[context])
                    require(
                        response["stage"] == row["action"] and response["record"] == expected,
                        "inspection-record",
                    )
                else:
                    require(response["stage"] == "refused", "uncertain-admission")
                    if row["action"] == "begin":
                        require(response["fenced"] is True, "claimant-not-poisoned")
    for predecessor, successor in (
        ("creator-death", "active-inspection"),
        ("active-inspection", "active-refusal"),
        ("active-refusal", "active-retry"),
        ("reply-loss", "reply-loss-inspection"),
        ("reply-loss-inspection", "reply-loss-refusal"),
        ("fsync-1", "fsync-1-retry"),
        ("fsync-1-retry", "fsync-1-reopen"),
        ("fsync-2", "fsync-2-retry"),
        ("fsync-2-retry", "fsync-2-reopen"),
        ("fsync-2-reopen", "fsync-2-active-refusal"),
    ):
        require(
            cases[predecessor]["after"] == cases[successor]["before"], "retained-lifetime-chain"
        )
    require(cases["missing-open"]["before"]["entries"] == {}, "missing-not-missing")
    malformed = cases["malformed-open"]["before"]
    require(
        set(malformed["originals"]) == {"current"}
        and base64.b64decode(malformed["originals"]["current"], validate=True)
        == b"unrecognized retained writer custody\n",
        "malformed-not-malformed",
    )
    for name in ("active-inspection", "reply-loss-inspection", "fsync-2-reopen"):
        require(cases[name]["response"]["record"]["phase"] == "active", "active-retired")
    require(used == set(rows), "unreviewed-actor")
    namespace = cases["namespace-refusal"]
    require(namespace["retained_before"] == namespace["retained_after"], "old-namespace-mutated")
    inspection.snapshot(namespace["retained_before"])
    require(
        namespace["original_before"]["originals"]
        == namespace["retained_before"]["originals"]
        == namespace["before"]["originals"]
        == namespace["after"]["originals"],
        "namespace-copy-not-identical",
    )
    require(
        namespace["retained_path"]
        == str(Path(installed["namespace"]["fence"]).with_name("retained-fence"))
        and namespace["original_before"]["directory"]["inode"]
        == namespace["retained_before"]["directory"]["inode"]
        != namespace["after"]["directory"]["inode"],
        "namespace-identity",
    )
    moved = value["authority_namespace"]
    require(
        moved["original_before"] == value["contexts"]["namespace"]["authority_before"],
        "authority-namespace-origin",
    )
    require(
        moved["retained_before"]
        == moved["retained_after"]
        == value["contexts"]["namespace"]["authority_after"],
        "authority-namespace-preservation",
    )
    require(
        moved["retained_path"]
        == str(Path(installed["namespace"]["authority"]).with_name("retained-authority")),
        "authority-namespace-path",
    )
    preserved_authority(moved["original_before"], moved["retained_before"], renamed=True)
    inspection.snapshot(moved["selected_before"])
    require(moved["selected_before"] == moved["selected_after"], "authority-replacement-mutated")
    require(
        moved["original_before"]["originals"] == moved["selected_before"]["originals"]
        and moved["original_before"]["directory"]["inode"]
        != moved["selected_before"]["directory"]["inode"],
        "authority-copy-not-identical",
    )
    stats = value["statistics"]
    require(
        stats["non_contractual"] is True
        and stats["scope"]
        == "writer-fence-observer-extension-and-waited-children; parent guest scope also includes this work",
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
            item["metadata"]["bytes"]
            for actor in rows.values()
            for item in actor["trace_originals"]
        ),
        "trace-accounting",
    )
    require(
        stats["io_scope"]
        == "Linux rusage block-I/O deltas for observer extension and waited children; excludes cached I/O"
        and stats["memory_scope"]
        == "maximum waited child peak since guest observer start; not aggregate or extension-only",
        "resource-scope",
    )
