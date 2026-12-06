"""Inert material and invented-original reader controls; no native payload execution."""

import ast
import base64
import hashlib
import json
import struct
from contextlib import closing
from pathlib import Path

import pytest
from fishhat_owner.workflow_journal import WorkflowJournal

from scripts import native_journal_writer_observation as reader
from scripts import native_journal_writer_programs as material
from scripts.native_journal_writer_remote import NAMES
from scripts.native_linux_guest import GuestBootError
from tests.test_native_checkpoint_inspection_material import binding
from tests.test_native_owner_checkpoint import quoted

CHECK_PURPOSE = {
    "purpose": "validation-tooling",
    "authority": [
        "scripts/native_journal_writer_programs.py",
        "scripts/native_journal_writer_remote.py",
        "scripts/native_journal_writer_observation.py",
        "scripts/native_checkpoint_inspection_observation.py",
        "scripts/native_process_scope_observation.py",
    ],
    "scope": "inert installed programs and independently decoded invented binary records and syscall events, including complete extent, corruption, ordering and interrupted-publication controls",
    "relationship": "no-product-claim",
    "reason": "Payloads are parsed or compiled only. Ordinary files and invented originals do not establish native custody, exclusion, admission, retirement, recovery or performance.",
    "claims": [],
}


def selected(count=1, *, local=None):
    return binding() | {
        "fence": "/opt/fixture/fence",
        "boot_id": "63bac379-8ac9-4589-96fd-7b89f0d78d90",
        "scope": "/sys/fs/cgroup/fixture-writer",
        "scope_launcher": "/opt/fixture/peer/launch",
        "scope_launcher_sha256": "a" * 64,
        "schema": {
            "uri": "https://fishhat.invalid/contracts/synthetic",
            "digest": "sha256:" + "b" * 64,
        },
        "seed_count": count,
        "local_count": count if local is None else local,
    }


def decoded(installed):
    value = material.fixture(installed)
    return value, base64.b64decode(value["journal_base64"]), base64.b64decode(value["head_base64"])


def test_all_fixed_programs_compile_without_executing_native_payloads():
    library = Path("/opt/fixture/lib")
    installed = selected()
    installed["scope"] += "'; raise RuntimeError('unselected'); #\n"
    sources = [
        material.seed_program(library, installed),
        material.receiver_program(library, installed),
        material.anchor_program(library, installed),
        material.peer_program(library),
        material.batch_seed_program(library, {name: selected() for name in NAMES}),
    ]
    for raw in sources:
        tree = ast.parse(raw)
        compile(tree, "<inert-native-material>", "exec")
        assert raw.isascii()
        assert not any(
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Name)
            and node.func.id == "RuntimeError"
            for node in ast.walk(tree)
        )
    receiver = ast.parse(sources[1])
    calls = {
        node.func.attr
        for node in ast.walk(receiver)
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
    }
    assert "open" in calls and "append" in calls
    assert not {"initialize", "reset", "retire", "compare_and_swap"} & calls
    assignments = [
        ast.literal_eval(node.value)
        for node in receiver.body
        if isinstance(node, ast.Assign)
        and any(
            isinstance(target, ast.Name) and target.id == "installed" for target in node.targets
        )
    ]
    assert assignments == [installed]
    assert len(NAMES) == 17 and len(set(NAMES)) == len(NAMES) and len(reader.CASES) == 71


@pytest.mark.parametrize(
    "change",
    [
        "extra",
        "missing",
        "path",
        "parent",
        "nul",
        "boot",
        "hash",
        "count",
        "local",
        "schema",
        "library",
    ],
)
def test_material_refuses_unselected_installation_inputs(change):
    installed = selected()
    library = Path("/opt/fixture/lib")
    if change == "extra":
        installed["caller_pid"] = 123
    elif change == "missing":
        installed.pop("scope")
    elif change == "path":
        installed["scope"] = "relative"
    elif change == "parent":
        installed["fence"] = "/opt/../foreign"
    elif change == "nul":
        installed["scope_launcher"] += "\0foreign"
    elif change == "boot":
        installed["boot_id"] = "foreign"
    elif change == "hash":
        installed["scope_launcher_sha256"] = "G" * 64
    elif change == "count":
        installed["seed_count"] = True
    elif change == "local":
        installed["local_count"] = 2
    elif change == "schema":
        installed["schema"] = {"foreign": True}
    else:
        library = Path("relative")
    with pytest.raises(ValueError):
        material.receiver_program(library, installed)


@pytest.mark.parametrize("count", [1, 4, 16, 64])
def test_complete_fixture_history_is_readable_by_both_independent_and_reference_readers(
    tmp_path, count
):
    installed = selected(count)
    value, raw, head = decoded(installed)
    observed = reader.journal(raw, head, installed)
    assert (
        observed["sequence"] == count
        and observed["complete"]
        and observed["last"] == "sha256:" + value["current"]
    )
    assert [row["event_id"] for row in observed["records"][1:]] == [
        "seed-" + str(i) for i in range(count)
    ]
    path = tmp_path / "owner.journal"
    path.write_bytes(raw)
    path.with_name(path.name + ".head").write_bytes(head)
    owner = {"tool": installed["tool"], "id": installed["owner_id"], "epoch": installed["epoch"]}
    with closing(
        WorkflowJournal.open(
            path,
            expected_owner=owner,
            expected_schema=installed["schema"],
            verified_prefix_head=observed["head"],
        )
    ) as reference:
        assert (
            reference.head == observed["head"] and reference.journal_id == installed["journal_id"]
        )
        assert [
            {k: v for k, v in row.items() if k != "receipt"}
            for row in reference.iter_events(read_authorized=True)
        ] == observed["records"][1:]


@pytest.mark.parametrize(
    "change",
    [
        "magic",
        "length",
        "truncated",
        "digest",
        "head",
        "head-journal",
        "head-position",
        "owner",
        "schema",
    ],
)
def test_binary_reader_refuses_changed_complete_records_or_bindings(change):
    installed = selected(4)
    _, raw, head = decoded(installed)
    if change == "magic":
        raw = b"foreign" + raw
    elif change == "length":
        raw = raw[: len(reader.MAGIC)] + struct.pack(">Q", 2**63) + raw[len(reader.MAGIC) + 8 :]
    elif change == "truncated":
        raw = raw[:-1]
    elif change == "digest":
        raw = raw[:-1] + bytes([raw[-1] ^ 1])
    elif change == "head":
        head = head[:-1] + bytes([head[-1] ^ 1])
    elif change in {"head-journal", "head-position"}:
        body = bytearray(head[:-32])
        body[len(reader.HEAD) + (0 if change == "head-journal" else 16)] ^= 1
        head = (
            bytes(body)
            + hashlib.sha256(b"fishhat.workflow-journal-head-checksum/v1\0" + body).digest()
        )
    elif change == "owner":
        installed["owner_id"] = "00000000-0000-4000-8000-000000000000"
    else:
        installed["schema"] = installed["schema"] | {"digest": "sha256:" + "c" * 64}
    with pytest.raises(GuestBootError):
        reader.journal(raw, head, installed)


def publication_rows(*, fault=0):
    directory = "/fixture/authority"
    raw = b'{"fixture":"complete"}\n'
    rows = [
        {
            "kind": "open",
            "path": directory + "/.pending",
            "flags": "O_WRONLY|O_CREAT|O_EXCL|O_NOFOLLOW|O_CLOEXEC",
            "index": 10,
        },
        {"kind": "write", "path": directory + "/.pending", "data": raw[:8], "index": 11},
        {"kind": "write", "path": directory + "/.pending", "data": raw[8:], "index": 12},
        {"kind": "sync", "path": directory + "/.pending", "success": fault != 1, "index": 13},
    ]
    if fault != 1:
        rows += [
            {
                "kind": "renameat",
                "source": directory + "/.pending",
                "target": directory + "/current",
                "index": 14,
            },
            {"kind": "sync", "path": directory, "success": fault != 2, "index": 15},
        ]
    return rows, raw, directory


@pytest.mark.parametrize("fault", [0, 1, 2])
def test_publication_reader_distinguishes_each_required_sync_outcome(fault):
    rows, raw, directory = publication_rows(fault=fault)
    assert reader.publication(rows, raw, directory, fault=fault) == (13 if fault == 1 else 15)


@pytest.mark.parametrize(
    "change",
    [
        "bytes",
        "write-order",
        "file-sync",
        "early-rename",
        "foreign-target",
        "directory-sync",
        "early-directory-sync",
        "foreign-write",
        "unsafe-create",
    ],
)
def test_publication_reader_refuses_missing_or_reordered_obligations(change):
    rows, raw, directory = publication_rows()
    if change == "bytes":
        rows[2]["data"] = b"different"
    elif change == "write-order":
        rows[2]["index"] = 16
    elif change == "file-sync":
        rows[3]["success"] = False
    elif change == "early-rename":
        rows[4]["index"] = 12
    elif change == "foreign-target":
        rows[4]["target"] = "/foreign/current"
    elif change == "directory-sync":
        rows[5]["success"] = False
    elif change == "early-directory-sync":
        rows[5]["index"] = 13
    elif change == "foreign-write":
        rows.append({"kind": "write", "path": "/foreign/.pending", "data": b"x", "index": 16})
    else:
        rows[0]["flags"] = "O_WRONLY|O_CREAT"
    with pytest.raises(GuestBootError):
        reader.publication(rows, raw, directory)


def test_plain_rename_and_original_event_indices_are_retained():
    output = quoted(b"{}\n")
    raw = "\n".join(
        [
            f"rename({quoted(b'/fixture/journal/owner.journal.head.pending-fixed')}, {quoted(b'/fixture/journal/owner.journal.head')}) = 0",
            f"write(1, {output}, 3) = 3",
        ]
    )
    observed = reader.events(raw, "/fixture/journal")
    assert observed == [
        {
            "kind": "rename",
            "source": "/fixture/journal/owner.journal.head.pending-fixed",
            "target": "/fixture/journal/owner.journal.head",
            "index": 0,
        },
        {"kind": "reply", "path": "<stdout>", "data": b"{}\n", "index": 1},
    ]
    trace = {"domains": {"journal": (observed, [row["index"] for row in observed])}}
    assert reader.span(trace, "journal", 1, 1) == observed[1:]
    assert reader.span(trace, "journal", 3, 4) == []


def test_stale_local_copy_retains_the_distinct_complete_authoritative_history():
    installed = selected(4, local=1)
    full, raw, head = decoded(installed)
    local = material.fixture(installed, local=True)
    prefix = reader.journal(
        base64.b64decode(local["journal_base64"]), base64.b64decode(local["head_base64"]), installed
    )
    complete = reader.journal(raw, head, installed)
    assert prefix["records"] == complete["records"][:2]
    assert prefix["head"] != complete["head"] == "sha256:" + full["current"]


def append_fixture(fault=0):
    installed = selected()
    seed, raw, head = decoded(installed)
    event = {
        "kind": "event",
        "sequence": 2,
        "previous": "sha256:" + seed["current"],
        "event_id": "new-0",
        "request": {"payload": "x" * 256, "ordinal": 0},
        "outcome": {"effect": "unknown", "hold": "retained", "ordinal": 0},
    }
    payload = json.dumps(event, sort_keys=True, separators=(",", ":")).encode()
    length = struct.pack(">Q", len(payload))
    digest = hashlib.sha256(
        b"fishhat.workflow-journal-frame/v1\0" + bytes.fromhex(seed["current"]) + length + payload
    ).digest()
    frame = length + payload + digest
    following = raw + frame
    body = head[: len(reader.HEAD) + 16] + struct.pack(">QQ", 2, len(following)) + digest
    new_head = body + hashlib.sha256(b"fishhat.workflow-journal-head-checksum/v1\0" + body).digest()
    checkpoint = {
        "format": "fishhat.checkpoint-store/v1",
        "owner": {
            "tool": installed["tool"],
            "id": installed["owner_id"],
            "epoch": installed["epoch"],
        },
        "journal_id": installed["journal_id"],
        "anchor": {"device": 10, "inode": 20},
        "previous": None,
        "current": seed["current"],
    }
    proposed = checkpoint | {"previous": seed["current"], "current": digest.hex()}
    before = {"journal": reader.journal(raw, head, installed), "checkpoint": checkpoint}
    after = {
        "journal": reader.journal(following, head if fault in (5, 6) else new_head, installed),
        "checkpoint": proposed if fault in (0, 9) else checkpoint,
        "pending": proposed if fault == 8 else None,
    }

    def encoded(value):
        return base64.b64encode(value).decode()

    row = {
        "before": {
            "journal": {
                "originals": {"owner.journal": encoded(raw), "owner.journal.head": encoded(head)}
            }
        },
        "after": {
            "journal": {
                "originals": {
                    "owner.journal": encoded(following),
                    "owner.journal.head": encoded(head if fault in (5, 6) else new_head),
                }
            }
        },
        "response": {
            "stage": "refused" if fault else "appended",
            "poisoned": fault >= 8,
            "head": "sha256:" + digest.hex(),
            "result": event
            | {
                "receipt": {
                    "journal_id": installed["journal_id"],
                    "event_id": event["event_id"],
                    "sequence": 2,
                    "digest": "sha256:" + digest.hex(),
                }
            },
        },
    }
    journal_path = installed["journal"] + "/owner.journal"
    journal_events = [
        {"kind": "write", "path": journal_path, "data": frame, "index": 10},
        {"kind": "sync", "path": journal_path, "success": fault != 5, "index": 11},
    ]
    if fault != 5:
        journal_events += [
            {
                "kind": "open",
                "path": journal_path + ".head.pending-fixed",
                "flags": "O_WRONLY|O_CREAT|O_EXCL|O_NOFOLLOW|O_CLOEXEC",
                "index": 12,
            },
            {
                "kind": "write",
                "path": journal_path + ".head.pending-fixed",
                "data": new_head,
                "index": 13,
            },
            {
                "kind": "sync",
                "path": journal_path + ".head.pending-fixed",
                "success": fault != 6,
                "index": 14,
            },
        ]
        if fault != 6:
            journal_events += [
                {
                    "kind": "rename",
                    "source": journal_path + ".head.pending-fixed",
                    "target": journal_path + ".head",
                    "index": 15,
                },
                {"kind": "sync", "path": installed["journal"], "success": fault != 7, "index": 16},
            ]
    authoritative = []
    if fault not in (5, 6, 7):
        authoritative = [
            {
                "kind": "open",
                "path": installed["authority"] + "/.pending",
                "flags": "O_WRONLY|O_CREAT|O_EXCL|O_NOFOLLOW|O_CLOEXEC",
                "index": 17,
            },
            {
                "kind": "write",
                "path": installed["authority"] + "/.pending",
                "data": reader.canonical(proposed),
                "index": 18,
            },
            {
                "kind": "sync",
                "path": installed["authority"] + "/.pending",
                "success": fault != 8,
                "index": 19,
            },
        ]
        if fault != 8:
            authoritative += [
                {
                    "kind": "renameat",
                    "source": installed["authority"] + "/.pending",
                    "target": installed["authority"] + "/current",
                    "index": 20,
                },
                {
                    "kind": "sync",
                    "path": installed["authority"],
                    "success": fault != 9,
                    "index": 21,
                },
            ]
    trace = {
        "events": [{"kind": "lock", "flags": "LOCK_EX|LOCK_NB", "success": True, "index": 1}],
        "domains": {
            role: (values, [item["index"] for item in values])
            for role, values in (
                ("journal", journal_events),
                ("authority", authoritative),
                ("fence", []),
            )
        },
    }
    return row, trace, installed, before, after


@pytest.mark.parametrize("fault", [0, 5, 6, 7, 8, 9])
def test_joint_reader_requires_complete_order_and_retains_each_uncertain_window(fault):
    row, trace, installed, before, after = append_fixture(fault)
    reader.append_order(row, trace, installed, before, after, 0, 22, fault=fault)


@pytest.mark.parametrize(
    "change",
    [
        "receipt",
        "early-independent",
        "early-response",
        "anchor",
        "journal-sync",
        "history-prefix",
        "wrong-ordinal",
        "checkpoint-current",
        "partial-head",
        "foreign-write",
    ],
)
def test_joint_reader_refuses_corrupted_bytes_authority_and_acknowledgment(change):
    row, trace, installed, before, after = append_fixture()
    end = 22
    if change == "receipt":
        row["response"]["result"]["receipt"]["sequence"] = 3
    elif change == "early-independent":
        trace["domains"]["authority"][0][0]["index"] = 13
        trace["domains"]["authority"][1][0] = 13
    elif change == "early-response":
        end = 20
    elif change == "anchor":
        trace["events"][0]["success"] = False
    elif change == "journal-sync":
        trace["domains"]["journal"][0][1]["success"] = False
    elif change == "history-prefix":
        row["after"]["journal"]["originals"]["owner.journal"] = base64.b64encode(
            b"foreign"
        ).decode()
    elif change == "wrong-ordinal":
        after["journal"]["records"][-1]["outcome"]["ordinal"] = 1
    elif change == "checkpoint-current":
        after["checkpoint"]["current"] = "0" * 64
    elif change == "partial-head":
        trace["domains"]["journal"][0][3]["data"] = trace["domains"]["journal"][0][3]["data"][:-1]
    else:
        trace["domains"]["journal"][0].append(
            {
                "kind": "write",
                "path": installed["journal"] + "/foreign",
                "data": b"unselected",
                "index": 22,
            }
        )
        trace["domains"]["journal"][1].append(22)
    with pytest.raises(GuestBootError):
        reader.append_order(row, trace, installed, before, after, 0, end)
