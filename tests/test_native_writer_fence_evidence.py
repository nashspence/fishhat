"""Inert fence material and corruption controls; no native payload executes."""

import ast
import base64
import copy
import json
from pathlib import Path

import pytest

from scripts import native_writer_fence_observation as reader
from scripts import native_writer_fence_programs as material
from scripts.native_linux_guest import GuestBootError
from tests.test_native_checkpoint_inspection_material import binding
from tests.test_native_owner_checkpoint import metadata, quoted

CHECK_PURPOSE = {
    "purpose": "validation-tooling",
    "authority": [
        "scripts/native_writer_fence_programs.py",
        "scripts/native_writer_fence_remote.py",
        "scripts/native_writer_fence_observation.py",
    ],
    "scope": "fixed literal fixture bindings and invented original bytes/syscall sequences, with corruption controls for complete records, current binding, held anchor, publication order and control/response attribution",
    "relationship": "no-product-claim",
    "reason": "AST inspection and offline readers use inert invented observations; they establish no native permissions, exclusion, writer admission, durable recovery or performance.",
    "claims": [],
}


def selected():
    return binding() | {
        "fence": "/opt/fixture/fence",
        "boot_id": "63bac379-8ac9-4589-96fd-7b89f0d78d90",
        "scope": "/sys/fs/cgroup/fixture-writer",
    }


def test_fixture_material_keeps_exact_literals_without_executing_them():
    installed = selected()
    installed["scope"] += "'; raise RuntimeError('unselected'); #\n"
    raw = material.program(Path("/opt/fixture/lib"), installed)
    tree = ast.parse(raw)
    values = [
        node.value
        for node in tree.body
        if isinstance(node, ast.Assign)
        and any(
            isinstance(target, ast.Name) and target.id == "installed" for target in node.targets
        )
    ]
    assert len(values) == 1 and ast.literal_eval(values[0]) == installed
    assert not any(
        isinstance(node, ast.Call)
        and isinstance(node.func, ast.Name)
        and node.func.id == "RuntimeError"
        for node in ast.walk(tree)
    )
    calls = {
        node.func.attr
        for node in ast.walk(tree)
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
    }
    assert "initialize" in calls and "begin" in calls
    assert not {"reset", "retire", "compare_and_swap", "spawn"} & calls
    assert raw.isascii()


@pytest.mark.parametrize(
    "change", ["extra", "missing", "relative", "parent", "nul", "boot", "library"]
)
def test_fixture_material_refuses_unselected_or_unsafe_context(change):
    installed = selected()
    library = Path("/opt/fixture/lib")
    if change == "extra":
        installed["caller_pid"] = 123
    elif change == "missing":
        installed.pop("fence")
    elif change == "relative":
        installed["fence"] = "relative"
    elif change == "parent":
        installed["scope"] = "/sys/fs/cgroup/../foreign"
    elif change == "nul":
        installed["fence"] += "\0foreign"
    elif change == "boot":
        installed["boot_id"] = "unselected"
    else:
        library = Path("relative")
    with pytest.raises(ValueError):
        material.program(library, installed)


def record_fixture():
    installed = selected()
    value = {
        "format": "fishhat.writer-lifetime-fence/v1",
        "owner": {
            "tool": installed["tool"],
            "id": installed["owner_id"],
            "epoch": installed["epoch"],
        },
        "journal_id": installed["journal_id"],
        "anchor": {"device": 1, "inode": 2},
        "context": {"boot_id": installed["boot_id"], "scope": installed["scope"]},
        "phase": "ready",
        "holder": None,
    }
    raw = json.dumps(value, sort_keys=True, separators=(",", ":")).encode() + b"\n"
    return installed, value, raw


def snapshot(raw):
    return {
        "directory": {**metadata(kind="directory", mode=0o700, inode=4), "device": 1},
        "entries": {"current": {**metadata(raw, inode=5), "device": 1}},
        "originals": {"current": base64.b64encode(raw).decode()},
    }


@pytest.mark.parametrize(
    "change",
    [
        "none",
        "owner",
        "epoch",
        "journal",
        "anchor",
        "anchor-type",
        "boot",
        "scope",
        "phase",
        "holder",
        "extra",
        "duplicate",
        "tail",
        "mode",
        "capability",
        "alias",
        "original",
        "filesystem",
    ],
)
def test_record_reader_requires_complete_original_custody_and_exact_context(change):
    installed, value, raw = record_fixture()
    if change in ("owner", "epoch"):
        value["owner"]["id" if change == "owner" else "epoch"] = "foreign"
    elif change == "journal":
        value["journal_id"] = "foreign"
    elif change in ("anchor", "anchor-type"):
        value["anchor"]["inode"] = 3 if change == "anchor" else "2"
    elif change in ("boot", "scope"):
        value["context"]["boot_id" if change == "boot" else "scope"] = "foreign"
    elif change == "phase":
        value["phase"] = "retired"
    elif change == "holder":
        value.update(phase="active", holder={"pid": True, "start_ticks": 2})
    elif change == "extra":
        value["permission"] = True
    raw = json.dumps(value, sort_keys=True, separators=(",", ":")).encode() + b"\n"
    if change == "duplicate":
        raw = b'{"phase":"ready",' + raw[1:]
    elif change == "tail":
        raw += b"retained tail"
    observed = snapshot(raw)
    if change == "mode":
        observed["entries"]["current"]["mode"] = 0o644
    elif change == "capability":
        observed["entries"]["current"]["file_capability"] = "0102"
    elif change == "alias":
        observed["entries"]["alias"] = copy.deepcopy(observed["entries"]["current"])
        observed["originals"]["alias"] = observed["originals"]["current"]
    elif change == "original":
        observed["originals"]["current"] = base64.b64encode(b"unobserved").decode()
    elif change == "filesystem":
        observed["directory"]["device"] = 9
    if change == "none":
        assert reader.record(observed, installed, {"device": 1, "inode": 2}) == (value, raw)
    else:
        with pytest.raises((GuestBootError, ValueError)):
            reader.record(observed, installed, {"device": 1, "inode": 2})


def publication_fixture(fault=0, unacknowledged=False):
    path = "/opt/fixture/fence"
    raw = b'{"complete":"active"}\n'
    events = [
        {
            "kind": "open",
            "path": path + "/.pending",
            "flags": "O_WRONLY|O_CREAT|O_EXCL|O_NOFOLLOW|O_CLOEXEC",
            "index": 1,
        },
        {"kind": "write", "path": path + "/.pending", "data": raw[:5], "index": 2},
        {"kind": "write", "path": path + "/.pending", "data": raw[5:], "index": 3},
        {"kind": "sync", "path": path + "/.pending", "success": fault != 1, "index": 4},
    ]
    if fault != 1:
        events.extend(
            [
                {
                    "kind": "renameat",
                    "source": path + "/.pending",
                    "target": path + "/current",
                    "index": 5,
                },
                {"kind": "sync", "path": path, "success": fault != 2, "index": 6},
            ]
        )
        if not fault:
            events.extend(
                [
                    {"kind": "read", "path": path + "/current", "data": raw, "index": 7},
                    {"kind": "read", "path": path + "/current", "data": b"", "index": 8},
                ]
            )
    if not unacknowledged:
        events.append({"kind": "reply", "path": "<stdout>", "data": b"response\n", "index": 9})
    anchor = [{"kind": "lock", "flags": "LOCK_EX|LOCK_NB", "success": True, "index": 0}]
    return path, raw, events, anchor


@pytest.mark.parametrize("fault,unacknowledged", [(0, False), (1, False), (2, False), (0, True)])
def test_publication_reader_preserves_success_fault_and_lost_acknowledgment_distinctions(
    fault, unacknowledged
):
    path, raw, events, anchor = publication_fixture(fault, unacknowledged)
    reader.publication(events, anchor, path, raw, fault=fault, unacknowledged=unacknowledged)


@pytest.mark.parametrize(
    "change",
    [
        "write",
        "file-sync",
        "file-error",
        "rename",
        "directory-sync",
        "directory-error",
        "readback",
        "read-eof",
        "reply",
        "lock",
        "unlock",
        "foreign-write",
        "unobserved-write",
    ],
)
def test_publication_reader_rejects_missing_or_reordered_native_obligations(change):
    path, raw, events, anchor = publication_fixture()
    if change == "write":
        events[1]["data"] = b"omitted"
    elif change == "file-sync":
        events = [event for event in events if event["index"] != 4]
    elif change == "file-error":
        events[3]["success"] = False
    elif change == "rename":
        events[4]["index"] = 3
    elif change == "directory-sync":
        events = [event for event in events if event["index"] != 6]
    elif change == "directory-error":
        events[5]["success"] = False
    elif change == "readback":
        events[6]["data"] = b"unverified"
    elif change == "read-eof":
        events = [event for event in events if event["index"] != 8]
    elif change == "reply":
        events[-1]["index"] = 5
    elif change == "lock":
        anchor.clear()
    elif change == "unlock":
        anchor.append({"kind": "lock", "flags": "LOCK_UN", "success": True, "index": 5})
    elif change == "foreign-write":
        events[1]["path"] = path + "/current"
    else:
        events.append({"kind": "unlink", "path": path + "/retained", "index": 10})
    with pytest.raises(GuestBootError):
        reader.publication(events, anchor, path, raw)


@pytest.mark.parametrize("change", ["none", "action", "count", "duplicate", "omitted"])
def test_control_action_is_bound_to_complete_stdin_originals(change):
    raw = b"begin\n"
    line = f"read(0, {quoted(raw)}, 8192) = {len(raw)}"
    if change == "action":
        line = f"read(0, {quoted(b'close' + bytes([10]))}, 8192) = 6"
    elif change == "count":
        line = line.replace("= 6", "= 5")
    elif change == "duplicate":
        line += "\n" + line
    elif change == "omitted":
        line = ""
    if change == "none":
        reader.command_input(line, "begin")
    else:
        with pytest.raises(GuestBootError):
            reader.command_input(line, "begin")


def test_identical_refusals_keep_distinct_control_and_response_ordinals():
    response = {"stage": "refused", "pid": 123, "fenced": True}
    raw = [
        f"read(0, {quoted(b'begin' + bytes([10]))}, 8192) = 6",
        "write response",
        f"read(0, {quoted(b'open' + bytes([10]))}, 8192) = 5",
        "write response",
    ]
    actor = {"messages": [response, response]}
    trace = {
        "raw": "\n".join(raw),
        "frames": [(response, 0, 1), (response, 2, 3)],
        "fence_events": [],
    }
    row = {"message_index": 0, "response": response, "action": "begin"}
    assert reader.frame(row, actor, trace) == []
    with pytest.raises(GuestBootError, match="control-action"):
        reader.frame(row | {"message_index": 1}, actor, trace)


@pytest.mark.parametrize("change", ["none", "ctime", "inode", "mode", "entry", "bytes"])
def test_explicit_observer_rename_preserves_original_authority_except_its_directory_ctime(change):
    _, _, raw = record_fixture()
    before = snapshot(raw)
    after = copy.deepcopy(before)
    if change in ("ctime", "inode", "mode"):
        field = {"ctime": "ctime_ns", "inode": "inode", "mode": "mode"}[change]
        after["directory"][field] += 1
    elif change == "entry":
        after["entries"]["current"]["inode"] += 1
    elif change == "bytes":
        after = snapshot(raw + b"unaccepted")
    if change in ("none", "ctime"):
        reader.preserved_authority(before, after, renamed=True)
        if change == "ctime":
            with pytest.raises(GuestBootError):
                reader.preserved_authority(before, after)
    else:
        with pytest.raises(GuestBootError):
            reader.preserved_authority(before, after, renamed=True)
