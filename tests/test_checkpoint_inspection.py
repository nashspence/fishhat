"""Closed request controls; native credentials and administrative custody are replaced."""

import array
import copy
import os
import socket
import threading
from contextlib import ExitStack
from dataclasses import replace
from pathlib import Path

import pytest
from fishhat_contracts import ContractError
from fishhat_contracts.validation import canonical
from fishhat_owner import checkpoint_inspection as inspection

CHECK_PURPOSE = {
    "purpose": "implementation",
    "authority": [
        "fishhat/owner-support/src/fishhat_owner/checkpoint_inspection.py",
        "packages/fishhat-contracts/src/fishhat_contracts/contracts/workflow-journal.schema.json#/$defs/ProtocolRules",
    ],
    "scope": "closed inspection parsing, fragment provenance refusal, descriptor disposal and nonmutating response ordering with native credentials and protected custody replaced",
    "relationship": "candidate",
    "reason": "Connections and credential records are controlled objects; ordinary temporary directory traversal and disposable descriptors exercise complete work and cleanup only. These controls neither launch a socket server nor qualify native access or writer authority.",
    "claims": [],
}

PEER = (123, 45001, 45001)
BINDING = inspection._InstalledBinding(
    endpoint=Path("/var/lib/inspection-fixture/contact/checkpoint.sock"),
    authority=Path("/var/lib/inspection-fixture/authority"),
    journal=Path("/var/lib/inspection-journal"),
    tool="host-ops",
    owner_id="73166c80-0fae-4ec1-9d7c-2cc7e4c43f5b",
    epoch="2f05d744-0b67-4fa6-bb36-1a556d64ae19",
    journal_id="861b4e8b-dd80-44c4-b270-624b7f9bd519",
    uid=PEER[1],
    gid=PEER[2],
    contact_timeout_seconds=5.0,
)


def credentials(peer=PEER):
    return [(socket.SOL_SOCKET, socket.SCM_CREDENTIALS, inspection._CREDENTIAL.pack(*peer))]


class Connection:
    family = socket.AF_UNIX
    type = socket.SOCK_STREAM

    def __init__(self, fragments=(), peer=PEER, passcred=1):
        self.fragments = iter(fragments)
        self.peer = peer
        self.passcred = passcred
        self.receives = 0
        self.sent = []
        self.closed = False
        self.timeout = None

    def getsockopt(self, level, option, size=None):
        assert level == socket.SOL_SOCKET
        if option == socket.SO_PASSCRED:
            assert size is None
            return self.passcred
        assert option == socket.SO_PEERCRED and size == inspection._CREDENTIAL.size
        return inspection._CREDENTIAL.pack(*self.peer)

    def recvmsg(self, size, control, flags):
        assert control >= socket.CMSG_SPACE(inspection._CREDENTIAL.size)
        assert flags == socket.MSG_CMSG_CLOEXEC
        self.receives += 1
        value = next(self.fragments, (b"", [], 0, None))
        assert len(value[0]) <= size
        return value

    def settimeout(self, value):
        self.timeout = value

    def sendall(self, value):
        self.sent.append(value)

    def __enter__(self):
        return self

    def __exit__(self, *args):
        self.closed = True


def fragment(raw, peer=PEER, flags=0):
    return raw, credentials(peer), flags, None


@pytest.mark.parametrize("sizes", [(8,), (4, 4), (1,) * 8])
def test_complete_closed_request_checks_every_fragment(sizes):
    pieces, offset = [], 0
    for size in sizes:
        pieces.append(fragment(inspection._REQUEST[offset : offset + size]))
        offset += size
    connection = Connection(pieces)
    metrics = {}
    inspection._request(connection, BINDING, metrics)
    assert connection.receives == len(sizes) + 1
    assert metrics == {
        "request_receives": len(sizes) + 1,
        "request_bytes": 8,
        "ancillary_bytes": inspection._CREDENTIAL.size * len(sizes),
    }
    assert connection.sent == []


@pytest.mark.parametrize("position", range(8))
@pytest.mark.parametrize("failure", ["missing", "foreign-uid", "foreign-gid", "different-process"])
def test_transfer_or_missing_fragment_provenance_never_authorizes(position, failure):
    data = inspection._REQUEST
    pieces = [fragment(data[:position])] if position else []
    peers = {
        "foreign-uid": (PEER[0], PEER[1] + 1, PEER[2]),
        "foreign-gid": (PEER[0], PEER[1], PEER[2] + 1),
        "different-process": (PEER[0] + 1, PEER[1], PEER[2]),
    }
    bad = [] if failure == "missing" else credentials(peers[failure])
    pieces.append((data[position : position + 1], bad, 0, None))
    connection = Connection(pieces)
    with pytest.raises(ContractError, match="sender"):
        inspection._request(connection, BINDING, {})
    assert connection.sent == []
    assert connection.receives == (2 if position else 1)


@pytest.mark.parametrize("peer", [(0, *PEER[1:]), (123, 45002, 45001), (123, 45001, 45002)])
def test_connection_peer_is_checked_before_consuming_input(peer):
    connection = Connection([fragment(inspection._REQUEST)], peer=peer)
    with pytest.raises(ContractError, match="principal"):
        inspection._request(connection, BINDING, {})
    assert connection.receives == 0 and connection.sent == []


def test_missing_kernel_message_support_is_refused_before_input():
    connection = Connection([fragment(inspection._REQUEST)], passcred=0)
    with pytest.raises(ContractError, match="credential-bearing"):
        inspection._request(connection, BINDING, {})
    assert connection.receives == 0 and connection.sent == []


@pytest.mark.parametrize(
    "data",
    [b"", b"inspect", b"inspectX", b"inspect\nX", b'{"uid":0}'],
    ids=["empty", "unterminated", "changed-token", "extra-byte", "caller-json"],
)
def test_incomplete_extra_or_caller_selected_request_is_rejected(data):
    connection = Connection([fragment(data)] if data else [])
    with pytest.raises(ContractError):
        inspection._request(connection, BINDING, {})
    assert connection.sent == []


@pytest.mark.parametrize("flags", [socket.MSG_CTRUNC, socket.MSG_TRUNC, socket.MSG_OOB])
def test_truncation_and_foreign_message_flags_are_rejected(flags):
    connection = Connection([fragment(inspection._REQUEST, flags=flags)])
    with pytest.raises(ContractError, match="truncated"):
        inspection._request(connection, BINDING, {})
    assert connection.sent == []


@pytest.mark.parametrize(
    "mode", ["rights-first", "rights-last", "bad-length", "duplicate-credential", "truncated"]
)
def test_received_descriptors_close_even_when_other_ancillary_evidence_is_invalid(mode):
    read, write = os.pipe()
    try:
        # Ownership of this duplicate passes to the controlled receiver. The
        # original pipe remains ours, so reused descriptor numbers are not retried.
        delivered = os.dup(read)
        rights = (socket.SOL_SOCKET, socket.SCM_RIGHTS, array.array("i", [delivered]).tobytes())
        ancillary = [rights, *credentials()] if mode == "rights-first" else [*credentials(), rights]
        if mode == "bad-length":
            ancillary.append((socket.SOL_SOCKET, socket.SCM_CREDENTIALS, b"x"))
        elif mode == "duplicate-credential":
            ancillary += credentials()
        connection = Connection(
            [
                (
                    inspection._REQUEST,
                    ancillary,
                    socket.MSG_CTRUNC if mode == "truncated" else 0,
                    None,
                )
            ]
        )
        with pytest.raises(ContractError, match="ancillary"):
            inspection._request(connection, BINDING, {})
        with pytest.raises(OSError):
            os.fstat(delivered)
        assert os.fstat(read) and connection.sent == []
    finally:
        os.close(read)
        os.close(write)


class Listener:
    def __init__(self, connection):
        self.connection = connection

    def accept(self):
        return self.connection, None


class Store:
    def __init__(self):
        self.record = {"format": "controlled-current-record", "current": "1" * 64}
        self.reads = 0

    def read(self):
        self.reads += 1
        return copy.deepcopy(self.record)


def controlled_custodian(monkeypatch, connection):
    custodian = object.__new__(inspection._InspectionCustodian)
    custodian._binding = BINDING
    custodian._closed = False
    custodian._pid = os.getpid()
    custodian._mutex = threading.Lock()
    monkeypatch.setattr(inspection, "_administrative", lambda: None)
    custodian._metrics = {}
    custodian._listener = Listener(connection)
    custodian._store = Store()
    monkeypatch.setattr(custodian, "_current_endpoint", lambda: None)
    return custodian


def test_only_authenticated_complete_request_reads_and_returns_whole_record(monkeypatch):
    connection = Connection([fragment(inspection._REQUEST)])
    custodian = controlled_custodian(monkeypatch, connection)
    before = copy.deepcopy(custodian._store.record)
    custodian.inspect_once()
    assert custodian._store.reads == 1
    assert custodian._store.record == before
    assert connection.sent == [canonical(before) + b"\n"]
    assert connection.closed and connection.timeout == BINDING.contact_timeout_seconds


def test_unauthorized_request_cannot_reach_checkpoint_or_response(monkeypatch):
    connection = Connection([fragment(inspection._REQUEST, (PEER[0] + 1, *PEER[1:]))])
    custodian = controlled_custodian(monkeypatch, connection)
    with pytest.raises(ContractError, match="sender"):
        custodian.inspect_once()
    assert custodian._store.reads == 0 and connection.sent == [] and connection.closed


@pytest.mark.parametrize("changed_at", [2, 3])
def test_endpoint_change_cannot_disclose_a_record(monkeypatch, changed_at):
    connection = Connection([fragment(inspection._REQUEST)])
    custodian = controlled_custodian(monkeypatch, connection)
    calls = 0

    def current():
        nonlocal calls
        calls += 1
        if calls == changed_at:
            raise ContractError("checkpoint endpoint changed")

    monkeypatch.setattr(custodian, "_current_endpoint", current)
    with pytest.raises(ContractError, match="endpoint changed"):
        custodian.inspect_once()
    assert custodian._store.reads == changed_at - 2
    assert connection.sent == [] and connection.closed


def test_changed_socket_is_retained_while_owned_handles_close(monkeypatch):
    custodian = object.__new__(inspection._InspectionCustodian)
    custodian._closed = False
    custodian._pid = os.getpid()
    custodian._mutex = threading.Lock()
    custodian._socket_identity = (1, 2, 3)
    custodian._stack = ExitStack()
    closed = []
    custodian._stack.callback(closed.append, "owned")

    def current():
        raise ContractError("checkpoint endpoint changed")

    monkeypatch.setattr(custodian, "_current_endpoint", current)
    monkeypatch.setattr(
        inspection.os, "unlink", lambda *args, **kwargs: pytest.fail("foreign unlink")
    )
    with pytest.raises(ContractError, match="endpoint changed"):
        custodian.close()
    assert closed == ["owned"] and custodian._closed
    custodian.close()
    assert closed == ["owned"]


def test_complete_endpoint_path_work_is_linear_and_descriptor_is_owned(tmp_path, monkeypatch):
    monkeypatch.setattr(inspection, "_directory_metadata", lambda descriptor: None)
    observed = []
    for depth in (4, 16, 64):
        parent = tmp_path / ("a" * depth)
        for _ in range(depth):
            parent /= "part"
        parent.mkdir(parents=True)
        metrics = {}
        descriptor = inspection._parent(parent / "checkpoint.sock", metrics)
        try:
            assert (os.fstat(descriptor).st_dev, os.fstat(descriptor).st_ino) == (
                parent.stat().st_dev,
                parent.stat().st_ino,
            )
            expected = parent.parts[1:]
            assert metrics == {
                "endpoint_path_components": len(expected),
                "endpoint_path_bytes": sum(len(os.fsencode(part)) for part in expected),
            }
            observed.append((depth, metrics["endpoint_path_bytes"]))
        finally:
            os.close(descriptor)
    assert observed[2][1] - observed[1][1] == 4 * (observed[1][1] - observed[0][1])


def test_active_request_keeps_handles_owned_until_it_returns(monkeypatch):
    connection = Connection([fragment(inspection._REQUEST)])
    custodian = controlled_custodian(monkeypatch, connection)
    custodian._stack = ExitStack()
    closed = []
    custodian._stack.callback(closed.append, "owned")
    assert custodian._mutex.acquire(blocking=False)
    try:
        with pytest.raises(ContractError, match="already in use"):
            custodian.close()
        with pytest.raises(ContractError, match="already in use"):
            custodian.inspect_once()
        assert not custodian._closed and closed == [] and connection.receives == 0
    finally:
        custodian._mutex.release()
    custodian.inspect_once()
    assert connection.closed and custodian._store.reads == 1


def test_inherited_handle_never_accepts_a_request_or_releases_parent_custody(monkeypatch):
    connection = Connection([fragment(inspection._REQUEST)])
    custodian = controlled_custodian(monkeypatch, connection)
    custodian._pid = os.getpid() + 1
    with pytest.raises(ContractError, match="unavailable"):
        custodian.inspect_once()
    with pytest.raises(ContractError, match="inherited"):
        custodian.close()
    assert connection.receives == custodian._store.reads == 0
    assert not custodian._closed


@pytest.mark.parametrize(
    "field,value",
    [
        ("uid", 0),
        ("uid", True),
        ("uid", 2**32),
        ("gid", 0),
        ("gid", -1),
        ("contact_timeout_seconds", 0),
        ("contact_timeout_seconds", True),
        ("contact_timeout_seconds", float("inf")),
        ("contact_timeout_seconds", float("nan")),
    ],
    ids=[
        "root-role",
        "boolean-uid",
        "uid-abi",
        "root-group",
        "negative-gid",
        "zero-timeout",
        "boolean-timeout",
        "infinite-timeout",
        "nan-timeout",
    ],
)
def test_invalid_installed_contact_policy_cannot_open_storage(monkeypatch, field, value):
    monkeypatch.setattr(inspection, "_administrative", lambda: None)
    monkeypatch.setattr(
        inspection.CheckpointStore, "open", lambda *args, **kwargs: pytest.fail("storage open")
    )
    with pytest.raises(ContractError, match="contact policy"):
        inspection._InspectionCustodian(replace(BINDING, **{field: value}))


def test_missing_commissioned_checkpoint_is_never_initialized_or_bound(monkeypatch):
    monkeypatch.setattr(inspection, "_administrative", lambda: None)
    calls = []

    def missing(authority, journal, **kwargs):
        calls.append((authority, journal, kwargs))
        raise FileNotFoundError("missing existing checkpoint")

    monkeypatch.setattr(inspection.CheckpointStore, "open", missing)
    monkeypatch.setattr(
        inspection.CheckpointStore,
        "initialize",
        lambda *args, **kwargs: pytest.fail("initialization"),
    )
    monkeypatch.setattr(
        inspection, "_parent", lambda *args, **kwargs: pytest.fail("socket binding")
    )
    with pytest.raises(FileNotFoundError, match="missing existing"):
        inspection._InspectionCustodian(BINDING)
    assert len(calls) == 1
    assert calls[0][:2] == (BINDING.authority, BINDING.journal)
    assert calls[0][2]["owner"] == BINDING.owner()
    assert calls[0][2]["journal_id"] == BINDING.journal_id


def test_unavailable_checkpoint_or_lost_reply_preserves_state_and_closes_connection(monkeypatch):
    for stage in ("read", "reply"):
        connection = Connection([fragment(inspection._REQUEST)])
        custodian = controlled_custodian(monkeypatch, connection)
        before = copy.deepcopy(custodian._store.record)

        def unavailable(*args):
            raise OSError("controlled unavailable contact")

        if stage == "read":
            monkeypatch.setattr(custodian._store, "read", unavailable)
        else:
            monkeypatch.setattr(connection, "sendall", unavailable)
        with pytest.raises(OSError, match="unavailable"):
            custodian.inspect_once()
        assert custodian._store.record == before
        assert connection.closed and connection.sent == []
        assert not custodian._mutex.locked()
