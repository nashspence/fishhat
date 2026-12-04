"""Closed request controls; native credentials and administrative custody are replaced."""

import array
import copy
import json
import os
import socket
import stat
import threading
from contextlib import ExitStack
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace

import pytest
from fishhat_contracts import ContractError
from fishhat_contracts.validation import canonical
from fishhat_owner import checkpoint_inspection as inspection

from tests.checkpoint_process_support import ordinary_enrollment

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


@pytest.fixture
def ordinary_custodian(monkeypatch):
    real_os = inspection.os
    local_os = SimpleNamespace(**{name: getattr(real_os, name) for name in dir(real_os)})
    virtual = {}
    listeners = []
    original_stat = real_os.stat

    def metadata(path, *args, **kwargs):
        row = original_stat(path, *args, **kwargs)
        if str(path) != "checkpoint.sock" or "dir_fd" not in kwargs:
            return row
        return SimpleNamespace(
            st_dev=row.st_dev,
            st_ino=row.st_ino,
            st_ctime_ns=row.st_ctime_ns,
            st_nlink=row.st_nlink,
            st_uid=0,
            st_gid=virtual.get("gid", 0),
            st_mode=stat.S_IFSOCK | stat.S_IMODE(row.st_mode),
        )

    def chown(path, uid, gid, *, dir_fd, follow_symlinks):
        assert path == "checkpoint.sock" and uid == 0 and not follow_symlinks
        assert real_os.fstat(dir_fd)
        virtual["gid"] = gid

    class LocalListener:
        def __init__(self, family, kind):
            assert family == socket.AF_UNIX and kind == socket.SOCK_STREAM
            self.closed = False
            self.connections = []
            self.enabled = False
            listeners.append(self)

        def setsockopt(self, level, option, value):
            assert (level, option, value) == (socket.SOL_SOCKET, socket.SO_PASSCRED, 1)
            self.enabled = True

        def bind(self, path):
            assert self.enabled
            with Path(path).open("xb") as stream:
                stream.write(b"ordinary endpoint metadata stand-in")

        def settimeout(self, value):
            assert value == BINDING.contact_timeout_seconds

        def listen(self):
            assert virtual["gid"] == BINDING.gid

        def accept(self):
            connection = Connection([fragment(inspection._REQUEST)])
            self.connections.append(connection)
            return connection, None

        def __enter__(self):
            return self

        def __exit__(self, *args):
            self.closed = True

    local_socket = SimpleNamespace(**{name: getattr(socket, name) for name in dir(socket)})
    local_socket.socket = LocalListener
    local_os.stat = metadata
    local_os.chown = chown
    monkeypatch.setattr(inspection, "os", local_os)
    monkeypatch.setattr(inspection, "socket", local_socket)
    monkeypatch.setattr(inspection, "_administrative", lambda: None)
    monkeypatch.setattr(inspection, "_directory_metadata", lambda descriptor: None)
    return listeners


def ordinary_binding(root, depth):
    authority, journal = root / "authority", root / "journal"
    authority.mkdir(mode=0o700)
    journal.mkdir(mode=0o700)
    contact = root / ("a" * depth)
    for _ in range(depth):
        contact /= "part"
    contact.mkdir(parents=True)
    return replace(
        BINDING, endpoint=contact / "checkpoint.sock", authority=authority, journal=journal
    )


def authority_bytes(path):
    return {
        child.name: (child.stat().st_ino, child.stat().st_mtime_ns, child.read_bytes())
        for child in path.iterdir()
    }


def test_complete_custodian_exchanges_preserve_record_and_linear_work(tmp_path, ordinary_custodian):
    observed = {}
    for index, (depth, requests) in enumerate(((4, 1), (4, 8), (4, 64), (16, 1), (64, 1))):
        root = tmp_path / f"case-{index:04d}"
        root.mkdir()
        binding = ordinary_binding(root, depth)
        metrics = {}
        with ordinary_enrollment(root):
            inspection.CheckpointStore.initialize(
                binding.authority,
                binding.journal,
                owner=binding.owner(),
                journal_id=binding.journal_id,
            )
            before = authority_bytes(binding.authority)
            raw = (binding.authority / "current").read_bytes()
            with inspection._InspectionCustodian(binding, metrics) as custodian:
                assert not custodian._closed
                for _ in range(requests):
                    custodian.inspect_once()
                assert authority_bytes(binding.authority) == before
            assert authority_bytes(binding.authority) == before
        listener = ordinary_custodian[-1]
        assert listener.closed and not binding.endpoint.exists()
        assert len(listener.connections) == requests
        assert all(
            connection.closed and connection.sent == [raw] for connection in listener.connections
        )
        path_extent = sum(len(os.fsencode(part)) for part in binding.endpoint.parent.parts[1:])
        assert metrics["endpoint_path_bytes"] == (3 * requests + 3) * path_extent
        assert metrics["endpoint_path_components"] == (3 * requests + 3) * len(
            binding.endpoint.parent.parts[1:]
        )
        assert metrics["record_bytes_read"] == (requests + 1) * len(raw)
        assert metrics["response_bytes"] == requests * len(raw)
        assert metrics["request_bytes"] == requests * len(inspection._REQUEST)
        assert metrics["request_receives"] == 2 * requests
        observed[depth, requests] = metrics
    for field in ("record_bytes_read", "response_bytes", "request_bytes", "endpoint_path_bytes"):
        assert observed[4, 64][field] - observed[4, 8][field] == 8 * (
            observed[4, 8][field] - observed[4, 1][field]
        )
    assert observed[64, 1]["endpoint_path_bytes"] - observed[16, 1]["endpoint_path_bytes"] == 4 * (
        observed[16, 1]["endpoint_path_bytes"] - observed[4, 1]["endpoint_path_bytes"]
    )


@pytest.mark.parametrize("phase", ["open", "inspect"])
def test_complete_checkpoint_refusal_bytes_are_retained(tmp_path, ordinary_custodian, phase):
    measured = []
    for size in (4096, 16384, 65536):
        root = tmp_path / str(size)
        root.mkdir()
        binding = ordinary_binding(root, 1)
        with ordinary_enrollment(root):
            inspection.CheckpointStore.initialize(
                binding.authority,
                binding.journal,
                owner=binding.owner(),
                journal_id=binding.journal_id,
            )
            path = binding.authority / "current"
            value = json.loads(path.read_bytes())
            value["unaccepted"] = "x" * size
            raw = canonical(value) + b"\n"
            metrics = {}
            if phase == "open":
                path.write_bytes(raw)
                with pytest.raises(ContractError):
                    inspection._InspectionCustodian(binding, metrics)
                assert metrics["record_bytes_read"] == len(raw)
                assert not binding.endpoint.exists()
            else:
                with inspection._InspectionCustodian(binding, metrics) as custodian:
                    baseline = metrics["record_bytes_read"]
                    path.write_bytes(raw)
                    with pytest.raises(ContractError):
                        custodian.inspect_once()
                    assert metrics["record_bytes_read"] - baseline == len(raw)
                    assert ordinary_custodian[-1].connections[-1].sent == []
                    assert ordinary_custodian[-1].connections[-1].closed
            assert path.read_bytes() == raw
            measured.append(len(raw))
    assert measured[2] - measured[1] == 4 * (measured[1] - measured[0])


CHECK_OVERRIDES = {
    name: {
        **CHECK_PURPOSE,
        "authority": [
            "fishhat/owner-support/src/fishhat_owner/checkpoint_inspection.py#_InspectionCustodian."
            + {"open": "__init__", "inspect": "inspect_once", "close": "close"}[operation]
            for operation in operations
        ],
        "relationship": "scoped-witness",
        "claims": [
            "engineering:owner.checkpoint-inspection." + operation for operation in operations
        ],
    }
    for name, operations in {
        "test_complete_custodian_exchanges_preserve_record_and_linear_work": (
            "open",
            "inspect",
            "close",
        ),
        "test_complete_checkpoint_refusal_bytes_are_retained": ("open", "inspect"),
    }.items()
}


@pytest.mark.parametrize("stage", ["chown", "chmod", "listen"])
def test_constructor_failure_removes_only_its_new_endpoint_and_closes_handles(
    tmp_path, ordinary_custodian, monkeypatch, stage
):
    binding = ordinary_binding(tmp_path, 1)
    with ordinary_enrollment(tmp_path):
        inspection.CheckpointStore.initialize(
            binding.authority,
            binding.journal,
            owner=binding.owner(),
            journal_id=binding.journal_id,
        )
        before = authority_bytes(binding.authority)

        def fail(*args, **kwargs):
            raise OSError("controlled endpoint policy failure")

        if stage == "listen":
            original = inspection.socket.socket

            def listener(*args):
                value = original(*args)
                value.listen = fail
                return value

            monkeypatch.setattr(inspection.socket, "socket", listener)
        else:
            monkeypatch.setattr(inspection.os, stage, fail)
        with pytest.raises(OSError, match="endpoint policy failure"):
            inspection._InspectionCustodian(binding)
        assert not binding.endpoint.exists()
        assert ordinary_custodian[-1].closed
        assert authority_bytes(binding.authority) == before


@pytest.mark.parametrize(
    "eof", [None, PEER, (0, 0, 0)], ids=["absent", "peer", "kernel-end-marker"]
)
@pytest.mark.parametrize("complete", [False, True], ids=["incomplete", "complete"])
def test_stream_end_marker_cannot_replace_authenticated_request_bytes(eof, complete):
    raw = inspection._REQUEST if complete else b"insp"
    ending = (b"", [] if eof is None else credentials(eof), 0, None)
    connection = Connection([fragment(raw), ending])
    if complete:
        inspection._request(connection, BINDING, {})
    else:
        with pytest.raises(ContractError, match="incomplete"):
            inspection._request(connection, BINDING, {})
    assert connection.sent == []


def test_zero_kernel_end_marker_does_not_authenticate_nonempty_payload():
    connection = Connection([fragment(inspection._REQUEST, peer=(0, 0, 0))])
    with pytest.raises(ContractError, match="sender"):
        inspection._request(connection, BINDING, {})
    assert connection.sent == []
