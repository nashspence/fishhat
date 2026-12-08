"""Invented original-evidence controls; no native fixture programs execute."""

import ast
import base64
import copy
import json
from pathlib import Path

import pytest

from scripts import native_checkpoint_inspection_observation as inspection
from scripts import native_checkpoint_observation as checkpoint
from scripts import native_checkpoint_publication_observation as reader
from scripts.native_checkpoint_inspection_programs import publication_program
from scripts.native_linux_guest import GuestBootError
from tests.test_native_checkpoint_inspection_observation import credential_trace, guest
from tests.test_native_owner_checkpoint import canonical, metadata, quoted

CHECK_PURPOSE = {
    "purpose": "validation-tooling",
    "authority": [
        "scripts/native_checkpoint_publication_observation.py",
        "scripts/native_checkpoint_publication_remote.py",
        "scripts/native_checkpoint_inspection_programs.py",
    ],
    "scope": "invented complete canonical records, request credentials, socket replies, original stdout ordinals and file/syscall order; parsed inert fixed-program material",
    "relationship": "no-product-claim",
    "reason": "Offline data readers and source parsing protect observation integrity only. No native process, socket, privilege change, filesystem authority or guest program executes.",
    "claims": [],
}


def packet():
    from scripts.native_linux_owner_checkpoint_inspection import fixture_context

    binding = fixture_context(guest())["publication_contexts"]["valid"]
    authority = binding["authority"]
    before = {
        "format": "fishhat.checkpoint-store/v1",
        "owner": {"tool": binding["tool"], "id": binding["owner_id"], "epoch": binding["epoch"]},
        "journal_id": binding["journal_id"],
        "anchor": {"device": 10, "inode": 20},
        "previous": None,
        "current": None,
    }
    after = before | {"current": "a" * 64}

    def snapshot(value, inode):
        raw = canonical(value)
        return {
            "directory": metadata(kind="directory", mode=0o700, inode=19),
            "entries": {"anchor": metadata(b""), "current": metadata(raw, inode=inode)},
            "originals": {"anchor": "", "current": base64.b64encode(raw).decode()},
        }

    status = {"stage": "published", "pid": 99, "fenced": False}
    terminal = {"stage": "reply", "pid": 123, "reply_hex": canonical(after).hex()}
    payload = reader.wire(None, "a" * 64)
    lines = credential_trace(payload)
    lines += [
        f"openat(AT_FDCWD, {quoted(authority)}, O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC) = 4",
        f"openat(4, {quoted('anchor')}, O_RDONLY|O_NOFOLLOW|O_CLOEXEC) = 5",
        "flock(5, LOCK_EX|LOCK_NB) = 0",
        f"openat(4, {quoted('current')}, O_RDONLY|O_NOFOLLOW|O_CLOEXEC) = 6",
        f"read(6, {quoted(canonical(before))}, 4096) = {len(canonical(before))}",
        'read(6, "", 4096) = 0',
        "close(6) = 0",
        f"openat(4, {quoted('.pending')}, O_WRONLY|O_CREAT|O_EXCL|O_NOFOLLOW|O_CLOEXEC, 0600) = 6",
        f"write(6, {quoted(canonical(after))}, {len(canonical(after))}) = {len(canonical(after))}",
        "fsync(6) = 0",
        "close(6) = 0",
        f"renameat(4, {quoted('.pending')}, 4, {quoted('current')}) = 0",
        "fsync(4) = 0",
        "flock(5, LOCK_UN) = 0",
        f"sendto(8, {quoted(canonical(after))}, {len(canonical(after))}, 0, NULL, 0) = {len(canonical(after))}",
        f"write(1, {quoted(canonical(status))}, {len(canonical(status))}) = {len(canonical(status))}",
    ]
    row = {
        "name": "publication-authenticated",
        "context": "valid",
        "outcome": "accepted",
        "command": "publish",
        "before": snapshot(before, 21),
        "after": snapshot(after, 22),
        "descriptor_before": {"5": "anchor"},
        "descriptor_after": {"5": "anchor"},
        "server_actor": "server",
        "server_message_index": 0,
        "client_actor": "client",
        "server": status,
        "terminal": terminal,
    }
    rows = {
        "server": {"messages": [status], "argv": ["/inert/launches/publication-valid/launch"]},
        "client": {
            "messages": [terminal],
            "tracer_or_process_pid": 123,
            "argv": ["inert-client", json.dumps({"parts": [payload.hex()]})],
        },
    }
    c = {
        "peer_uid": 45001,
        "peer_gid": 45001,
        "inputs": {"context": {"publication_contexts": {"valid": binding}}},
    }
    return row, rows, c, lines, authority


def trace(lines, authority, status):
    raw = "\n".join(lines)
    events = checkpoint.trace_events(raw.splitlines(), authority)["events"]
    return {
        "server": {
            "raw": raw + "\nsetsockopt(5, SOL_SOCKET, SO_PASSCRED, [1], 4) = 0",
            "events": events,
            "frames": [(status, 0, len(lines) - 1)],
        }
    }


@pytest.mark.parametrize(
    "change",
    [
        "none",
        "peer",
        "fragment",
        "no-eof",
        "anchor",
        "reply",
        "record",
        "missing-write",
        "file-sync",
        "directory-sync",
        "early-reply",
        "early-unlock",
        "early-read",
        "frame",
        "socket-extent",
    ],
)
def test_reader_binds_complete_authenticated_cas_and_durable_socket_reply(change):
    row, rows, c, lines, authority = packet()
    if change == "peer":
        lines[0] = lines[0].replace("pid=123", "pid=124")
    elif change == "fragment":
        lines[1] = lines[1].replace("uid=45001", "uid=45002")
    elif change == "no-eof":
        lines.pop(2)
    elif change == "anchor":
        row["after"]["entries"]["anchor"]["inode"] += 1
    elif change == "reply":
        row["terminal"]["reply_hex"] = canonical({"incomplete": True}).hex()
    elif change == "record":
        row["after"]["originals"]["current"] = base64.b64encode(b"{}").decode()
    elif change == "missing-write":
        lines = [line for line in lines if not line.startswith("write(6,")]
    elif change == "file-sync":
        lines.remove("fsync(6) = 0")
    elif change == "directory-sync":
        lines.remove("fsync(4) = 0")
    elif change == "early-reply":
        selected = next(line for line in lines if line.startswith("sendto("))
        lines.remove(selected)
        lines.insert(lines.index("fsync(4) = 0"), selected)
    elif change == "early-unlock":
        lines.remove("flock(5, LOCK_UN) = 0")
        lines.insert(lines.index("fsync(4) = 0"), "flock(5, LOCK_UN) = 0")
    elif change == "early-read":
        prefix = lines[:3]
        lines = lines[3:9] + prefix + lines[9:]
    elif change == "frame":
        rows["client"]["argv"][-1] = json.dumps({"parts": [reader.wire(None, "b" * 64).hex()]})
    elif change == "socket-extent":
        lines = [
            line.replace(", 0, NULL, 0)", '...", 0, NULL, 0)')
            if line.startswith("sendto(")
            else line
            for line in lines
        ]
    traces = trace(lines, authority, row["server"])
    if change == "none":
        reader.verify_exchange(row, c, rows, traces)
    else:
        with pytest.raises(GuestBootError):
            reader.verify_exchange(row, c, rows, traces)


@pytest.mark.parametrize("change", ["none", "additional-receive", "state", "not-fenced"])
def test_fenced_instance_refuses_without_accepting_or_modifying_state(change):
    row, rows, c, _, authority = packet()
    row.update(
        name="publication-conflict-fenced", outcome="fenced", after=copy.deepcopy(row["before"])
    )
    row["server"] = {"stage": "refused", "pid": 99, "fenced": True}
    rows["server"]["messages"] = [row["server"]]
    lines = []
    if change == "additional-receive":
        lines = credential_trace()
    elif change == "state":
        row["after"]["entries"]["anchor"]["mtime_ns"] += 1
    elif change == "not-fenced":
        row["server"]["fenced"] = False
    lines.append(
        f"write(1, {quoted(canonical(row['server']))}, {len(canonical(row['server']))}) = {len(canonical(row['server']))}"
    )
    traces = trace(lines, authority, row["server"])
    if change == "none":
        reader.verify_exchange(row, c, rows, traces)
    else:
        with pytest.raises(GuestBootError):
            reader.verify_exchange(row, c, rows, traces)


def test_publication_material_uses_fixed_installed_context_and_separate_private_actions():
    from scripts.native_linux_owner_checkpoint_inspection import fixture_context

    context = fixture_context(guest())
    binding = context["publication_contexts"]["valid"]
    raw = publication_program(Path(context["library"]), binding)
    tree = ast.parse(raw)
    assert "_PublicationCustodian" in raw.decode() and "json.loads" not in raw.decode()
    assert "publish_once" in raw.decode() and "inspect_once" in raw.decode()
    assert (
        ast.literal_eval(
            next(
                node
                for node in ast.walk(tree)
                if isinstance(node, ast.Call)
                and isinstance(node.func, ast.Name)
                and node.func.id == "Path"
            ).args[0]
        )
        == binding["endpoint"]
    )
    extension = ast.parse(Path("scripts/native_checkpoint_publication_remote.py").read_bytes())
    assert all(
        isinstance(node, (ast.Expr, ast.Import, ast.ImportFrom, ast.ClassDef, ast.FunctionDef))
        for node in extension.body
    )
    assert len(reader.CASES) == 50
    assert len(inspection.CASES) == 27


@pytest.mark.parametrize(
    "scenario", ["file-fsync", "directory-fsync", "lost-before-send", "lost-after-send"]
)
@pytest.mark.parametrize("change", ["none", "not-fenced", "wrong-record", "acknowledged"])
def test_uncertainty_keeps_complete_state_and_actual_failed_or_lost_reply(scenario, change):
    row, rows, c, lines, authority = packet()
    row["outcome"] = "discarded" if scenario.startswith("lost-") else "refused"
    row["server"].update(
        stage="published" if scenario == "lost-after-send" else "refused",
        fenced=scenario != "lost-after-send",
    )
    row["terminal"].update(
        stage="discarded" if scenario.startswith("lost-") else "reply", reply_hex=""
    )
    if scenario == "file-fsync":
        row["name"] = "publication-fsync-1"
        pending = copy.deepcopy(row["after"])
        row["after"] = copy.deepcopy(row["before"])
        row["after"]["entries"][".pending"] = pending["entries"]["current"]
        row["after"]["originals"][".pending"] = pending["originals"]["current"]
        lines = [
            line
            for line in lines
            if not line.startswith(("renameat(", "sendto(")) and line != "fsync(4) = 0"
        ]
        lines = [
            line.replace("fsync(6) = 0", "fsync(6) = -1 EIO (Input/output error) (INJECTED)")
            for line in lines
        ]
    elif scenario == "directory-fsync":
        row["name"] = "publication-fsync-2"
        lines = [
            line.replace("fsync(4) = 0", "fsync(4) = -1 EIO (Input/output error) (INJECTED)")
            for line in lines
            if not line.startswith("sendto(")
        ]
    else:
        row["name"] = "publication-lost-reply"
        if scenario == "lost-before-send":
            lines = [line for line in lines if not line.startswith("sendto(")]
    if change == "not-fenced":
        row["server"]["fenced"] = not row["server"]["fenced"]
    elif change == "wrong-record":
        row["after"]["originals"]["current"] = base64.b64encode(b"{}").decode()
    elif change == "acknowledged":
        if scenario.startswith("lost-"):
            row["terminal"]["stage"] = "reply"
        else:
            lines.insert(-1, f"sendto(8, {quoted(b'false reply')}, 11, 0, NULL, 0) = 11")
    lines[-1] = (
        f"write(1, {quoted(canonical(row['server']))}, {len(canonical(row['server']))}) = {len(canonical(row['server']))}"
    )
    traces = trace(lines, authority, row["server"])
    if change == "none":
        reader.verify_exchange(row, c, rows, traces)
    else:
        with pytest.raises(GuestBootError):
            reader.verify_exchange(row, c, rows, traces)


@pytest.mark.parametrize(
    "index, accepted",
    [(0, True), (1, False), (2, False), (False, False)],
    ids=["first-original", "second-original", "absent", "boolean"],
)
def test_identical_refusals_bind_the_original_stdout_ordinal(index, accepted):
    row, rows, c, _, authority = packet()
    row.update(
        name="publication-conflict-fenced",
        outcome="fenced",
        after=copy.deepcopy(row["before"]),
        server_message_index=index,
    )
    status = {"stage": "refused", "pid": 99, "fenced": True}
    row["server"] = status
    rows["server"]["messages"] = [dict(status), dict(status)]
    raw = canonical(status)
    first = f"write(1, {quoted(raw)}, {len(raw)}) = {len(raw)}"
    # Identical status bytes follow a different actual receive window. Only
    # the first window can demonstrate refusal without another request.
    lines = [first, *credential_trace(), first]
    traces = trace(lines, authority, status)
    traces["server"]["frames"] = [(dict(status), 0, 0), (dict(status), 1, len(lines) - 1)]
    if accepted:
        reader.verify_exchange(row, c, rows, traces)
    else:
        with pytest.raises(GuestBootError):
            reader.verify_exchange(row, c, rows, traces)
