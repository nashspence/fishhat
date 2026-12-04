"""Controlled publication ordering; no native credentials or writer qualification."""

import copy
import json
import os
from contextlib import contextmanager

import pytest
from fishhat_contracts import ContractError
from fishhat_contracts.validation import canonical
from fishhat_owner import checkpoint_publication as publication
from fishhat_owner.checkpoint_store import CheckpointStore

from tests.checkpoint_process_support import ordinary_enrollment
from tests.test_checkpoint_inspection import (
    BINDING,
    PEER,
    Connection,
    Listener,
    controlled_custodian,
    fragment,
    ordinary_binding,
)
from tests.test_checkpoint_inspection import ordinary_custodian as ordinary_custodian

CHECK_PURPOSE = {
    "purpose": "implementation",
    "authority": [
        "fishhat/owner-support/src/fishhat_owner/checkpoint_publication.py",
        "packages/fishhat-contracts/src/fishhat_contracts/contracts/workflow-journal.schema.json#/$defs/ProtocolRules",
    ],
    "scope": "closed CAS operand parsing, per-fragment provenance refusal, durable callback/reply ordering and uncertain publication fencing with native custody replaced",
    "relationship": "candidate",
    "reason": "Controlled connections and storage callbacks exercise the internal state machine only; native installation, durable syscall order, continuity and writer/executor exclusion need separate original witnesses.",
    "claims": [],
}


def frame(expected, current):
    return (
        b"publish "
        + (b"-" * 64 if expected is None else expected.encode())
        + b" "
        + current.encode()
        + b"\n"
    )


class Store:
    def __init__(self):
        self.record = {"current": None, "previous": None}
        self.held = False
        self.publications = []
        self.fail = False

    @contextmanager
    def locked(self):
        assert not self.held
        self.held = True
        try:
            yield self
        finally:
            self.held = False

    def compare_and_swap(self, expected, current):
        assert self.held
        if self.fail:
            raise OSError("uncertain publication")
        if self.record["current"] != expected:
            raise ContractError("checkpoint compare conflict")
        self.record = {"previous": expected, "current": current}
        self.publications.append((expected, current))
        return copy.deepcopy(self.record)

    def read(self):
        return copy.deepcopy(self.record)


def custodian(monkeypatch, connection):
    original = controlled_custodian(monkeypatch, connection)
    instance = object.__new__(publication._PublicationCustodian)
    instance.__dict__.update(original.__dict__)
    # Bind this controlled instance rather than the original object's method.
    monkeypatch.setattr(instance, "_current_endpoint", lambda: None)
    instance._publication_fenced = False
    instance._store = Store()
    return instance


@pytest.mark.parametrize("sizes", [(138,), (8, 64, 1, 64, 1), (1,) * 138])
def test_complete_publication_authenticates_each_fragment(sizes):
    raw = frame(None, "1" * 64)
    offset, pieces = 0, []
    for size in sizes:
        pieces.append(fragment(raw[offset : offset + size]))
        offset += size
    connection = Connection(pieces)
    metrics = {}
    assert publication._request(connection, BINDING, metrics) == (None, "1" * 64)
    assert metrics["request_bytes"] == 138 and metrics["request_receives"] == len(sizes) + 1
    assert connection.sent == []


@pytest.mark.parametrize("position", [0, 7, 8, 71, 72, 73, 136, 137])
def test_foreign_fragment_never_reaches_storage(monkeypatch, position):
    raw = frame(None, "1" * 64)
    pieces = [fragment(raw[:position])] if position else []
    pieces.append(fragment(raw[position : position + 1], (PEER[0] + 1, *PEER[1:])))
    connection = Connection(pieces)
    instance = custodian(monkeypatch, connection)
    with pytest.raises(ContractError, match="sender"):
        instance.publish_once()
    assert instance._store.publications == [] and not instance._publication_fenced
    assert connection.closed and connection.sent == []


@pytest.mark.parametrize(
    "raw",
    [
        b"inspect\n",
        b'{"uid":0}',
        b"",
        frame(None, "1" * 64)[:-1],
        frame(None, "1" * 64) + b"x",
        frame(None, "1" * 64).replace(b"-", b"1", 1),
        frame(None, "A" * 64),
    ],
    ids=[
        "inspection-only",
        "caller-json",
        "empty",
        "incomplete",
        "extra-byte",
        "mixed-null-head",
        "uppercase-head",
    ],
)
def test_malformed_or_unsupported_actions_do_not_publish(monkeypatch, raw):
    connection = Connection([fragment(raw)] if raw else [])
    instance = custodian(monkeypatch, connection)
    with pytest.raises(ContractError):
        instance.publish_once()
    assert (
        instance._store.publications == []
        and connection.sent == []
        and not instance._publication_fenced
    )


def test_result_follows_complete_held_publication(monkeypatch):
    connection = Connection([fragment(frame(None, "1" * 64))])
    instance = custodian(monkeypatch, connection)

    def send(raw):
        assert instance._store.publications == [(None, "1" * 64)] and not instance._store.held
        assert raw == canonical(instance._store.record) + b"\n"
        connection.sent.append(raw)

    monkeypatch.setattr(connection, "sendall", send)
    instance.publish_once()
    assert connection.closed and len(connection.sent) == 1 and not instance._publication_fenced


@pytest.mark.parametrize("failure", ["storage", "lost-reply", "conflict"])
def test_failed_publication_never_grants_a_later_write(monkeypatch, failure):
    connection = Connection(
        [fragment(frame("0" * 64 if failure == "conflict" else None, "1" * 64))]
    )
    instance = custodian(monkeypatch, connection)
    if failure == "storage":
        instance._store.fail = True
    if failure == "lost-reply":

        def lose(raw):
            raise BrokenPipeError("reply lost")

        monkeypatch.setattr(connection, "sendall", lose)
    before = copy.deepcopy(instance._store.record)
    with pytest.raises((OSError, ContractError)):
        instance.publish_once()
    assert instance._publication_fenced and connection.closed and connection.sent == []
    observed = instance._store.read()
    assert observed == (
        {"previous": None, "current": "1" * 64} if failure == "lost-reply" else before
    )
    with pytest.raises(ContractError, match="fenced"):
        instance.publish_once()
    assert instance._store.read() == observed


def test_complete_serial_publications_have_linear_work(monkeypatch):
    observations = []
    for count in (1, 2, 4):
        connection = Connection()
        instance = custodian(monkeypatch, connection)
        previous = None
        expected_responses = 0
        for index in range(count):
            current = f"{index + 1:064x}"
            connection = Connection([fragment(frame(previous, current))])
            instance._listener = Listener(connection)
            instance.publish_once()
            raw = canonical(instance._store.record) + b"\n"
            assert connection.sent == [raw] and connection.closed
            expected_responses += len(raw)
            previous = current
        assert len(instance._store.publications) == count
        assert instance._metrics["request_bytes"] == 138 * count
        assert instance._metrics["request_receives"] == 2 * count
        assert instance._metrics["response_bytes"] == expected_responses
        observations.append(instance._metrics["request_bytes"])
    assert observations == [138, 276, 552]


def test_fence_is_rechecked_after_serialization(monkeypatch):
    connection = Connection([fragment(frame(None, "1" * 64))])
    instance = custodian(monkeypatch, connection)
    released = []

    class Mutex:
        def acquire(self, blocking):
            assert blocking is False
            instance._publication_fenced = True
            return True

        def release(self):
            released.append(True)

    instance._mutex = Mutex()
    with pytest.raises(ContractError, match="fenced"):
        instance.publish_once()
    assert instance._store.publications == [] and connection.sent == [] and released == [True]


def test_complete_publications_have_linear_path_and_record_work(
    tmp_path, ordinary_custodian, monkeypatch
):
    observed = {}
    for depth, count in ((4, 4), (4, 16), (4, 64), (16, 4), (64, 4)):
        root = tmp_path / f"case-{depth:04d}-{count:04d}"
        root.mkdir()
        binding = ordinary_binding(root, depth)
        metrics = {}
        with ordinary_enrollment(root):
            CheckpointStore.initialize(
                binding.authority,
                binding.journal,
                owner=binding.owner(),
                journal_id=binding.journal_id,
            )
            expected_reads = len((binding.authority / "current").read_bytes())
            expected_responses = 0
            with publication._PublicationCustodian(binding, metrics) as instance:
                listener = ordinary_custodian[-1]
                previous = None
                for index in range(count):
                    current = f"{index + 1:064x}"
                    connection = Connection([fragment(frame(previous, current))])
                    monkeypatch.setattr(
                        listener, "accept", lambda connection=connection: (connection, None)
                    )
                    expected_reads += len((binding.authority / "current").read_bytes())
                    instance.publish_once()
                    result = (binding.authority / "current").read_bytes()
                    assert connection.sent == [result] and connection.closed
                    assert (
                        json.loads(result)["current"] == current
                        and json.loads(result)["previous"] == previous
                    )
                    expected_responses += len(result)
                    previous = current
            assert not binding.endpoint.exists() and listener.closed
            assert metrics["record_bytes_read"] == expected_reads
            assert metrics["response_bytes"] == expected_responses
            assert (
                metrics["request_bytes"] == 138 * count and metrics["request_receives"] == 2 * count
            )
        extent = sum(len(os.fsencode(p)) for p in binding.endpoint.parent.parts[1:])
        assert metrics["endpoint_path_bytes"] == (3 * count + 3) * extent
        assert metrics["endpoint_path_components"] == (3 * count + 3) * len(
            binding.endpoint.parent.parts[1:]
        )
        observed[depth, count] = metrics
    # Actual anchor inode widths can differ across independent fixtures. The
    # complete read/reply sums above measure each original record once per
    # required visit rather than treating unequal record extents as identical.
    assert observed[4, 64]["request_bytes"] - observed[4, 16]["request_bytes"] == 4 * (
        observed[4, 16]["request_bytes"] - observed[4, 4]["request_bytes"]
    )
    assert observed[64, 4]["endpoint_path_bytes"] - observed[16, 4]["endpoint_path_bytes"] == 4 * (
        observed[16, 4]["endpoint_path_bytes"] - observed[4, 4]["endpoint_path_bytes"]
    )


def test_publication_retains_complete_refused_record_bytes(
    tmp_path, ordinary_custodian, monkeypatch
):

    lengths = []
    for size in (4096, 16384, 65536):
        root = tmp_path / str(size)
        root.mkdir()
        binding = ordinary_binding(root, 1)
        metrics = {}
        with ordinary_enrollment(root):
            CheckpointStore.initialize(
                binding.authority,
                binding.journal,
                owner=binding.owner(),
                journal_id=binding.journal_id,
            )
            with publication._PublicationCustodian(binding, metrics) as instance:
                listener = ordinary_custodian[-1]
                connection = Connection([fragment(frame(None, "1" * 64))])
                monkeypatch.setattr(
                    listener, "accept", lambda connection=connection: (connection, None)
                )
                path = binding.authority / "current"
                value = json.loads(path.read_bytes())
                value["unaccepted"] = "x" * size
                raw = canonical(value) + b"\n"
                path.write_bytes(raw)
                baseline = metrics["record_bytes_read"]
                with pytest.raises(ContractError):
                    instance.publish_once()
                assert (
                    metrics["record_bytes_read"] - baseline == len(raw)
                    and instance._publication_fenced
                )
                assert connection.sent == [] and connection.closed and path.read_bytes() == raw
            assert path.read_bytes() == raw and not binding.endpoint.exists() and listener.closed
            lengths.append(len(raw))
    assert lengths[2] - lengths[1] == 4 * (lengths[1] - lengths[0])


CHECK_OVERRIDES = {
    name: {
        **CHECK_PURPOSE,
        "authority": [
            "fishhat/owner-support/src/fishhat_owner/checkpoint_publication.py#_PublicationCustodian.publish_once"
        ],
        "scope": "Complete actual internal publication method over ordinary files, with native credentials/administrative custody/endpoint metadata replaced; linear complete path/record/request/reply work and refusal-byte retention only",
        "relationship": "scoped-witness",
        "claims": ["engineering:owner.checkpoint-publication.publish"],
    }
    for name in (
        "test_complete_publications_have_linear_path_and_record_work",
        "test_publication_retains_complete_refused_record_bytes",
    )
}
