"""Data-only verification of original installed publication observations."""

from __future__ import annotations

import base64
import hashlib
import json
import re
from bisect import bisect_left, bisect_right
from pathlib import Path
from typing import Any

from scripts import native_checkpoint_inspection_observation as inspection
from scripts import native_checkpoint_observation as checkpoint
from scripts import native_linux_owner_entrypoint as entrypoint

MALFORMED = {
    "caller-json",
    "wrong-action",
    "partial-close",
    "extra-byte",
    "mixed-head",
    "credential-spoof",
    "malformed-credential",
    "truncated-rights",
    "inherited",
    "inherited-after-prefix",
}
CASES = {
    "publication-" + name
    for name in MALFORMED
    | {
        "authenticated",
        "fragmented",
        "noop",
        "wrong-principal",
        "transferred",
        "transferred-after-prefix",
        "conflict",
        "conflict-fenced",
        "lost-reply",
        "inspect-after-loss",
        "readonly-action",
        "foreign-context",
        "endpoint-substitution",
        "fsync-1",
        "fsync-1-fenced",
        "fsync-2",
        "fsync-2-fenced",
        "pending-refuses-open",
        "inspect-after-uncertainty",
    }
} | {
    f"publication-depth-{depth}-count-{count}-item-{index}"
    for depth in (1, 2, 4)
    for count in (1, 2, 4)
    for index in range(count)
}


def require(value: bool, reason: str) -> None:
    inspection.require(value, "publication-" + reason)


def wire(expected: str | None, current: str) -> bytes:
    return (
        b"publish "
        + (b"-" * 64 if expected is None else expected.encode())
        + b" "
        + current.encode()
        + b"\n"
    )


def record(value: dict[str, Any], binding: dict[str, Any]) -> tuple[dict[str, Any], bytes]:
    inspection.snapshot(value)
    require(
        set(value["entries"]) in ({"anchor", "current"}, {"anchor", "current", ".pending"}),
        "snapshot-extent",
    )
    context = {
        "owner": {"tool": binding["tool"], "id": binding["owner_id"], "epoch": binding["epoch"]},
        "journal_id": binding["journal_id"],
    }
    selected = {
        "directory": value["directory"],
        "entries": {name: value["entries"][name] for name in ("anchor", "current")},
        "original_files_base64": {name: value["originals"][name] for name in ("anchor", "current")},
    }
    current = checkpoint._record(selected, context)
    return current, base64.b64decode(value["originals"]["current"], validate=True)


def network_replies(lines: list[str], offset: int = 0) -> list[dict[str, Any]]:
    result = []
    for index, line in enumerate(lines, offset):
        if not line.startswith("sendto("):
            continue
        match = re.fullmatch(
            r'sendto\(([0-9]+), ("(?:\\x[0-9a-f]{2})*"), ([0-9]+), 0, NULL, 0\)\s+=\s+([0-9]+|-1 EPIPE \(Broken pipe\))',
            line,
        )
        require(match is not None, "socket-reply-unavailable")
        assert match is not None
        payload = checkpoint._bytes(match[2])
        require(len(payload) == int(match[3]), "socket-reply-truncated")
        if match[4].isdigit():
            count = int(match[4])
            require(0 <= count <= len(payload), "socket-reply-extent")
            result.append(
                {"kind": "reply", "index": index, "data": payload[:count], "path": "<connection>"}
            )
    return result


def frame(
    row: dict[str, Any], rows: dict[str, Any], traces: dict[str, Any]
) -> tuple[dict[str, Any], list[dict[str, Any]], list[str], int]:
    actor = rows[row["server_actor"]]
    trace = traces[row["server_actor"]]
    # Equal refusals can retain identical metrics. Bind the actual stdout
    # ordinal, and index original ranges without rescanning the whole trace.
    index = row["server_message_index"]
    require(
        type(index) is int
        and 0 <= index < len(trace["frames"])
        and len(trace["frames"]) == len(actor["messages"]),
        "server-frame-unbound",
    )
    value, begin, end = trace["frames"][index]
    require(value == row["server"] == actor["messages"][index], "server-frame-unbound")
    if "line_rows" not in trace:
        trace["line_rows"] = trace["raw"].splitlines()
        trace["event_indices"] = [event["index"] for event in trace["events"]]
    indices = trace["event_indices"]
    selected = trace["events"][bisect_left(indices, begin) : bisect_right(indices, end)]
    events = [event for event in selected if event["kind"] != "reply"]
    lines = trace["line_rows"][begin : end + 1]
    return trace, events, lines, begin


def credentials(
    row: dict[str, Any],
    client: dict[str, Any],
    trace: dict[str, Any],
    lines: list[str],
    c: dict[str, Any],
    expected: bytes,
) -> None:
    peer = (client["tracer_or_process_pid"], c["peer_uid"], c["peer_gid"])
    inspection.request_messages(lines, trace["raw"], peer, expected=expected)
    receives = [index for index, line in enumerate(lines) if line.startswith("recvmsg(")]
    require(bool(receives), "request-unobserved")


def mutations(events: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return [
        event
        for event in events
        if event["kind"] in {"write", "renameat", "linkat", "unlink"}
        or (
            event["kind"] == "open"
            and any(
                flag in event["flags"]
                for flag in ("O_CREAT", "O_TRUNC", "O_WRONLY", "O_RDWR", "O_APPEND")
            )
        )
    ]


def verify_exchange(
    row: dict[str, Any], c: dict[str, Any], rows: dict[str, Any], traces: dict[str, Any]
) -> None:
    name = row["name"]
    binding = c["inputs"]["context"]["publication_contexts"][row["context"]]
    authority = binding["authority"]
    program = Path(rows[row["server_actor"]]["argv"][0]).parent.name
    if name == "publication-foreign-context":
        expected_program = "publication-foreign"
    elif name == "publication-pending-refuses-open" or row.get("command") == "inspect":
        expected_program = "publication-inspection-" + row["context"]
    else:
        expected_program = "publication-" + row["context"]
    require(program == expected_program, "installed-action-context")
    before, before_raw = record(row["before"], binding)
    after, after_raw = record(row["after"], binding)
    require(
        row["before"]["entries"]["anchor"] == row["after"]["entries"]["anchor"],
        "stable-anchor-changed",
    )
    if row["outcome"] == "startup-refused":
        actor = rows[row["server_actor"]]
        require(
            actor["messages"][0]["stage"] == "failed"
            and actor["returncode"] == 2
            and row["before"] == row["after"],
            "startup-refusal",
        )
        require(
            not mutations(traces[row["server_actor"]]["events"]),
            "startup-modified-state",
        )
        return
    if row["outcome"] == "kernel-refusal":
        client = rows[row["client_actor"]]
        require(row["terminal"] in client["messages"], "client-terminal-unbound")
        require(
            name == "publication-wrong-principal"
            and row["terminal"]["stage"] == "connect-rejected"
            and row["server"] is None
            and row["before"] == row["after"],
            "kernel-refusal",
        )
        return
    trace, events, lines, offset = frame(row, rows, traces)
    if row["outcome"] == "fenced":
        require(
            row["server"]["stage"] == "refused"
            and row["server"]["fenced"] is True
            and row["before"] == row["after"],
            "instance-fence",
        )
        require(
            not events
            and not any(
                line.startswith(("accept4(", "accept(", "recvmsg(", "sendto(")) for line in lines
            ),
            "fenced-work",
        )
        return
    if row["outcome"] == "endpoint-refused":
        require(
            row["server"]["stage"] == "refused" and row["before"] == row["after"],
            "endpoint-refusal",
        )
        original = row["original"]
        replacement = row["replacement_before"]
        require(
            (original["device"], original["inode"])
            != (replacement["device"], replacement["inode"]),
            "endpoint-not-replaced",
        )
        require(
            replacement == row["replacement_after"]
            and all(
                original[key] == row["displaced_after"][key]
                for key in ("device", "inode", "uid", "gid", "mode", "kind", "links")
            ),
            "replacement-custody",
        )
        require(
            not events
            and not any(
                line.startswith(("accept4(", "accept(", "recvmsg(", "sendto(")) for line in lines
            ),
            "endpoint-refusal-work",
        )
        require(rows[row["server_actor"]]["returncode"] == 2, "replacement-close")
        return
    client = rows[row["client_actor"]]
    require(row["terminal"] in client["messages"], "client-terminal-unbound")
    require(row["descriptor_before"] == row["descriptor_after"], "descriptor-leak")
    writes = mutations(events)
    reads = checkpoint._current_reads(events, authority)
    replies = network_replies(lines, offset)
    command = row["command"]
    if name in {"publication-inspect-after-loss", "publication-inspect-after-uncertainty"}:
        require(
            command == "inspect"
            and row["outcome"] == "accepted"
            and row["server"]["stage"] == "inspected",
            "inspection-result",
        )
        credentials(row, client, trace, lines, c, b"inspect\n")
        require(
            not writes and row["before"] == row["after"] and reads == [before_raw],
            "inspection-readonly",
        )
        expected_reply = before_raw
    elif name in {
        "publication-authenticated",
        "publication-fragmented",
        "publication-noop",
        "publication-lost-reply",
        "publication-fsync-1",
        "publication-fsync-2",
        "publication-conflict",
    } or name.startswith("publication-depth-"):
        require(command == "publish", "selected-action")
        options = json.loads(client["argv"][-1])
        payload = bytes.fromhex(options.get("prefix", "")) + b"".join(
            bytes.fromhex(part) for part in options["parts"]
        )
        require(
            len(payload) == 138 and payload.startswith(b"publish ") and payload[-1:] == b"\n",
            "publication-frame",
        )
        expected = None if payload[8:72] == b"-" * 64 else payload[8:72].decode()
        # The literal prefix is eight bytes; derive both heads from the actual
        # complete transmitted frame rather than actor-reported outcome fields.
        current = payload[73:137].decode()
        require(payload == wire(expected, current), "closed-heads")
        credentials(row, client, trace, lines, c, payload)
        require(reads == [before_raw], "cas-complete-read")
        first = min(
            event["index"]
            for event in events
            if event["kind"] == "read" and event["path"] == authority + "/current"
        )
        require(
            all(
                offset + index < first
                for index, line in enumerate(lines)
                if line.startswith("recvmsg(")
            ),
            "state-before-complete-request",
        )
        locks = [
            event
            for event in events
            if event["kind"] == "lock" and event["flags"] == "LOCK_EX|LOCK_NB" and event["success"]
        ]
        unlocks = [
            event for event in events if event["kind"] == "lock" and event["flags"] == "LOCK_UN"
        ]
        last_read = max(
            event["index"]
            for event in events
            if event["kind"] == "read" and event["path"] == authority + "/current"
        )
        require(
            len(locks) == len(unlocks) == 1
            and locks[0]["index"] < first <= last_read < unlocks[0]["index"],
            "cas-read-serialization",
        )
        if name == "publication-conflict":
            require(
                expected != before["current"]
                and row["before"] == row["after"]
                and not writes
                and not replies
                and row["server"]["stage"] == "refused"
                and row["server"]["fenced"] is True,
                "cas-conflict",
            )
            return
        require(expected == before["current"], "cas-expected-head")
        proposed = before | {"previous": expected, "current": current}
        if name == "publication-fsync-1":
            require(
                row["server"]["stage"] == "refused"
                and row["server"]["fenced"] is True
                and not replies
                and after == before,
                "pending-sync-failure",
            )
            pending = base64.b64decode(row["after"]["originals"][".pending"], validate=True)
            require(pending == checkpoint._canonical(proposed), "pending-uncertainty-extent")
            written = [event for event in events if event["kind"] == "write"]
            synced = [event for event in events if event["kind"] == "sync"]
            require(
                b"".join(event["data"] for event in written) == pending
                and len(synced) == 1
                and synced[0]["success"] is False
                and synced[0]["path"] == authority + "/.pending"
                and written[-1]["index"] < synced[0]["index"],
                "pending-fsync-original",
            )
            require(
                not any(event["kind"] in {"renameat", "linkat", "unlink"} for event in events),
                "replacement-after-failed-sync",
            )
            require(synced[0]["index"] < unlocks[0]["index"], "lock-before-failed-sync")
            return
        if name == "publication-noop":
            require(current == expected and after == before and not writes, "noop-state")
        else:
            require(
                after == proposed and set(row["after"]["entries"]) == {"anchor", "current"},
                "publication-result",
            )
            uncertain = name == "publication-fsync-2"
            checkpoint._publication(
                events + replies,
                authority,
                proposed,
                uncertain=uncertain,
                unacknowledged=uncertain or not replies,
            )
            if uncertain:
                require(
                    row["server"]["stage"] == "refused"
                    and row["server"]["fenced"] is True
                    and not replies,
                    "directory-uncertainty",
                )
                return
        expected_reply = after_raw
        if name == "publication-lost-reply":
            require(
                row["terminal"]["stage"] == "discarded" and row["outcome"] == "discarded",
                "reply-discard",
            )
            sent = b"".join(reply["data"] for reply in replies)
            if row["server"]["stage"] == "published":
                require(
                    sent == after_raw and row["server"]["fenced"] is False,
                    "lost-reply-complete-send",
                )
            else:
                require(
                    row["server"]["stage"] == "refused"
                    and row["server"]["fenced"] is True
                    and after_raw.startswith(sent),
                    "lost-reply-observed-send",
                )
            return
        require(
            row["server"]["stage"] == "published" and row["server"]["fenced"] is False,
            "publication-acknowledgement",
        )
    else:
        require(
            row["outcome"] == "refused"
            and row["server"]["stage"] == "refused"
            and row["before"] == row["after"]
            and not writes
            and not replies
            and not reads,
            "unauthorized-state-access",
        )
        receives = [line for line in lines if line.startswith("recvmsg(")]
        if name in {"publication-transferred", "publication-transferred-after-prefix"}:
            source = rows[row["source_actor"]]
            inspection.transfer_original(row, source, c)
        stripped = row | {"name": name.removeprefix("publication-")}
        inspection.adversarial_sender(stripped, client, rows, receives, c)
        return
    require(
        row["outcome"] == "accepted"
        and row["terminal"]["stage"] == "reply"
        and bytes.fromhex(row["terminal"]["reply_hex"]) == expected_reply
        and b"".join(reply["data"] for reply in replies) == expected_reply,
        "complete-socket-reply",
    )


def extent_work(
    cases: dict[str, Any], c: dict[str, Any], rows: dict[str, Any], traces: dict[str, Any]
) -> None:
    """Check complete byte work and actual path traversals across both dimensions."""
    for depth in (1, 2, 4):
        binding = c["inputs"]["context"]["publication_contexts"]["depth-" + str(depth)]
        parent = Path(binding["endpoint"]).parent
        ancestors = {str(path) for path in (parent, *parent.parents) if str(path) != "/"}
        path_bytes = sum(len(Path(path).name.encode()) for path in ancestors)
        serial = 0
        for count in (1, 2, 4):
            for index in range(count):
                row = cases[f"publication-depth-{depth}-count-{count}-item-{index}"]
                trace, events, lines, offset = frame(row, rows, traces)
                stop = offset + len(lines)
                opens = [
                    entry["path"]
                    for entry in trace["opened_rows"]
                    if offset <= entry["index"] < stop and entry["path"] in ancestors
                ]
                require(
                    len(opens) == 3 * len(ancestors)
                    and all(opens.count(path) == 3 for path in ancestors),
                    "linear-path-traversal",
                )
                serial += 1
                metrics = row["server"]["metrics"]
                require(
                    metrics["endpoint_path_bytes"] == (2 + 3 * serial) * path_bytes
                    and metrics["endpoint_path_components"] == (2 + 3 * serial) * len(ancestors),
                    "measured-path-work",
                )
                _, before_raw = record(row["before"], binding)
                _, after_raw = record(row["after"], binding)
                require(
                    checkpoint._current_reads(events, binding["authority"]) == [before_raw],
                    "linear-current-read",
                )
                require(
                    b"".join(event["data"] for event in events if event["kind"] == "write")
                    == after_raw,
                    "linear-record-write",
                )
                require(
                    b"".join(reply["data"] for reply in network_replies(lines, offset))
                    == after_raw,
                    "linear-complete-reply",
                )
                require(metrics["request_bytes"] == serial * 138, "linear-request-work")


def verify_publication(
    value: dict[str, Any], c: dict[str, Any], rows: dict[str, Any], traces: dict[str, Any]
) -> None:
    observed = value["publication"]
    require(
        observed["scope"] == "disposable-guest-commissioned-checkpoint-publication-only"
        and observed["status"] == "observed",
        "scope",
    )
    require(
        observed["native_product_qualified"] is observed["writer_authority_qualified"] is False,
        "unsupported-authority",
    )
    helper = Path(__file__).with_name("native_checkpoint_publication_remote.py").read_bytes()
    digest = hashlib.sha256(helper).hexdigest()
    require(
        c["inputs"]["input_members"]["scripts/native_checkpoint_publication_remote.py"] == digest,
        "helper-source",
    )
    require(
        value["publication_helper_before"] == value["publication_helper_after"], "helper-custody"
    )
    entrypoint._file_metadata(
        value["publication_helper_before"],
        {"kind": "regular", "mode": 0o600, "bytes": len(helper), "sha256": digest},
    )
    endpoint = observed["endpoint_before"]
    require(
        endpoint["kind"] == "socket"
        and endpoint["uid"] == 0
        and endpoint["gid"] == c["peer_gid"]
        and endpoint["mode"] == 0o660
        and endpoint["links"] == 1,
        "endpoint-policy",
    )
    contexts = c["inputs"]["context"]["publication_contexts"]
    require(
        set(observed["contexts"])
        == set(contexts) - {"foreign"}
        == {"valid", "depth-1", "depth-2", "depth-4"},
        "context-extent",
    )
    for name, actual in observed["contexts"].items():
        before, _ = record(actual["authority_before"], contexts[name])
        record(actual["authority_after"], contexts[name])
        require(before["current"] is before["previous"] is None, "explicit-genesis")
        inspection.snapshot(actual["journal_before"])
        require(actual["journal_before"] == actual["journal_after"], "journal-modified")
        domains = actual["capture_domains"]
        require(
            domains["authority"] == actual["authority_before"]["directory"]
            and domains["journal"] == actual["journal_before"]["directory"]
            and domains["observation"] == value["capture_domains"]["observation"],
            "capture-domain-custody",
        )
        require(
            domains["authority"]["device"] != domains["journal"]["device"]
            and domains["observation"]["device"]
            not in {domains["authority"]["device"], domains["journal"]["device"]},
            "capture-domains",
        )
        genesis = rows[actual["genesis_actor"]]
        require(
            genesis["messages"][0]["record"] == before and genesis["returncode"] == 0,
            "genesis-record",
        )
        checkpoint._publication(
            traces[actual["genesis_actor"]]["events"],
            contexts[name]["authority"],
            before,
            initialize=True,
        )
    cases = {row["name"]: row for row in observed["cases"]}
    require(set(cases) == CASES and len(cases) == len(observed["cases"]) == 50, "case-extent")
    latest = {name: actual["authority_before"] for name, actual in observed["contexts"].items()}
    for row in observed["cases"]:
        require(row["before"] == latest[row["context"]], "unobserved-state-transition")
        verify_exchange(row, c, rows, traces)
        latest[row["context"]] = row["after"]
    require(
        all(
            latest[name] == actual["authority_after"]
            for name, actual in observed["contexts"].items()
        ),
        "final-state-unbound",
    )
    extent_work(cases, c, rows, traces)
