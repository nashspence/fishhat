"""Current reference authority at journal mutations; no installed native claim."""

import errno
import os
import signal
import stat
import time
from contextlib import contextmanager

import pytest
from fishhat_contracts.validation import ContractError
from fishhat_owner import workflow_journal as storage
from fishhat_owner.workflow_journal import WorkflowJournal, WriterAuthority

from scripts.validation_timeouts import Deadline
from tests.test_workflow_journal import store_identity
from tests.workflow_journal_support import LogicalWorkload, WorkMeter

CHECK_PURPOSE = {
    "purpose": "implementation",
    "authority": [
        "fishhat/owner-support/src/fishhat_owner/workflow_journal.py",
        "packages/fishhat-contracts/src/fishhat_contracts/contracts/workflow-journal.schema.json#/$defs/ProtocolRules",
    ],
    "scope": "reference lease-before-write ordering, current authority loss, preserved uncertainty and owned cleanup",
    "relationship": "candidate",
    "reason": "Ordinary files and explicitly revocable in-memory authority witness current-use ordering and failure preservation. They do not prove installed permissions, native writer exclusion, effects, recovery commissioning or production budgets.",
    "claims": [],
}


CHECK_OVERRIDES = {
    "test_current_checks_and_complete_history_remain_linear": {
        **CHECK_PURPOSE,
        "authority": [
            "fishhat/owner-support/src/fishhat_owner/workflow_journal.py#WorkflowJournal.create",
            "fishhat/owner-support/src/fishhat_owner/workflow_journal.py#WorkflowJournal.open",
            "fishhat/owner-support/src/fishhat_owner/workflow_journal.py#WorkflowJournal.guard",
            "fishhat/owner-support/src/fishhat_owner/workflow_journal.py#WorkflowJournal.append",
            "fishhat/owner-support/src/fishhat_owner/workflow_journal.py#WorkflowJournal.close",
        ],
        "scope": "reference current authority checks and complete journal work at 1/4/16/64 retained event extents",
        "relationship": "scoped-witness",
        "reason": "Complete fresh create, held guards and appends, close, and cold restoration count every current-use callback and retained frame. Checks remain linear without rereading prior history on append. No native authority or production performance is established.",
        "claims": [
            "engineering:workflow.journal-store.create",
            "engineering:workflow.journal-store.open",
            "engineering:workflow.journal-store.guard",
            "engineering:workflow.journal-store.append",
            "engineering:workflow.journal-store.close",
        ],
    }
}


class Authority:
    def __init__(self):
        self.meter = WorkMeter()
        self.revoked = False
        self.active = False
        self.checks = 0
        self.exits = 0
        self.revoke_after_checkpoint = False
        self.cleanup_error = False

    @contextmanager
    def lease(self, path):
        with self.meter.writer_lease(path) as authority:
            self.active = True

            def current():
                self.checks += 1
                authority.current()
                if self.revoked:
                    raise ContractError("current authority revoked")

            def checkpoint(previous, current):
                authority.checkpoint(previous, current)
                if previous != current and self.revoke_after_checkpoint:
                    self.revoked = True

            try:
                yield WriterAuthority(current=current, checkpoint=checkpoint)
            finally:
                self.active = False
                self.exits += 1
                if self.cleanup_error:
                    raise RuntimeError("authority cleanup failure")


def identity():
    return LogicalWorkload().owner(0), store_identity()


def custody(path):
    return {p.name: p.read_bytes() for p in path.parent.iterdir() if p.is_file()}


@pytest.fixture
def live(tmp_path):
    authority = Authority()
    owner, schema = identity()
    path = tmp_path / "journal"
    journal = WorkflowJournal.create(
        path, owner=owner, schema=schema, writer_lease=authority.lease(path)
    )
    try:
        yield authority, journal, path, owner, schema
    finally:
        authority.revoked = authority.cleanup_error = False
        if not journal._closed:
            journal.close()
        assert not authority.active and not authority.meter.writers


@pytest.mark.parametrize("action", ["create", "open"])
def test_current_authority_is_held_before_writable_descriptor(tmp_path, monkeypatch, action):
    owner, schema = identity()
    path, authority = tmp_path / "journal", Authority()
    if action == "open":
        authority.meter.store(path, owner, schema).close()
    original = WorkflowJournal._descriptor
    observed = []

    def descriptor(*args, **kwargs):
        assert authority.active and authority.checks > 0
        observed.append(True)
        return original(*args, **kwargs)

    monkeypatch.setattr(WorkflowJournal, "_descriptor", staticmethod(descriptor))
    arguments = (
        {"owner": owner, "schema": schema}
        if action == "create"
        else {"expected_owner": owner, "expected_schema": schema}
    )
    journal = getattr(WorkflowJournal, action)(
        path, **arguments, writer_lease=authority.lease(path)
    )
    journal.close()
    assert observed == [True] and authority.exits == 1 and not authority.active


@pytest.mark.parametrize("action", ["create", "open"])
def test_revoked_authority_never_obtains_writable_descriptor(tmp_path, monkeypatch, action):
    owner, schema = identity()
    path, authority = tmp_path / "journal", Authority()
    if action == "open":
        authority.meter.store(path, owner, schema).close()
    before = custody(path)
    authority.revoked = True

    def forbidden(*args, **kwargs):
        pytest.fail("revoked authority reached descriptor acquisition")

    monkeypatch.setattr(WorkflowJournal, "_descriptor", staticmethod(forbidden))
    arguments = (
        {"owner": owner, "schema": schema}
        if action == "create"
        else {"expected_owner": owner, "expected_schema": schema}
    )
    with pytest.raises(ContractError, match="current authority revoked"):
        getattr(WorkflowJournal, action)(path, **arguments, writer_lease=authority.lease(path))
    assert custody(path) == before and authority.exits == 1
    assert not authority.active and not authority.meter.writers


@pytest.mark.parametrize("result", [None, object(), WriterAuthority(None, None)])
def test_invalid_lease_result_retains_files_and_releases_entered_context(tmp_path, result):
    owner, schema = identity()
    path, exited = tmp_path / "journal", []

    @contextmanager
    def lease():
        try:
            yield result
        finally:
            exited.append(True)

    with pytest.raises(ContractError, match="lacks current authority"):
        WorkflowJournal.create(path, owner=owner, schema=schema, writer_lease=lease())
    assert custody(path) == {} and exited == [True]


@pytest.mark.parametrize("boundary", ["guard-entry", "guard-return", "append", "replay", "close"])
def test_temporal_authority_loss_refuses_admission_and_preserves_custody(live, boundary):
    authority, journal, path, _, _ = live
    accepted = journal.append(
        "accepted", {"request": 1}, {"hold": "retained"}, expected_head=journal.head
    )
    before, fd = custody(path), journal._fd
    authority.revoked = boundary != "guard-return"
    with pytest.raises(ContractError, match="current authority revoked"):
        if boundary in {"guard-entry", "guard-return"}:
            with journal.guard(journal.head):
                assert boundary == "guard-return"
                authority.revoked = True
        elif boundary == "close":
            journal.close()
        else:
            journal.append(
                "accepted" if boundary == "replay" else "unaccepted",
                {"request": 1},
                {"hold": "retained"},
                expected_head=journal.head,
            )
    assert custody(path) == before
    if boundary != "close":
        # Failed write authority is not a substitute for current read permission.
        assert journal.lookup("accepted", read_authorized=True) == accepted
        with pytest.raises(ContractError, match="current authority revoked"):
            journal.close()
    assert journal._closed and authority.exits == 1 and not authority.active
    with pytest.raises(OSError) as error:
        os.fstat(fd)
    assert error.value.errno == errno.EBADF


@pytest.mark.parametrize(
    "boundary",
    [
        "frame-write",
        "journal-fsync",
        "head-write",
        "head-fsync",
        "head-replace",
        "directory-fsync",
        "checkpoint-return",
    ],
)
def test_loss_between_durable_steps_retains_exact_uncertainty(live, monkeypatch, boundary):
    authority, journal, path, owner, schema = live
    old_head, before = journal.head, custody(path)
    write, fsync, replace = storage.os.write, storage.os.fsync, storage.os.replace
    later_mutations = []

    def wrote(fd, data):
        if authority.revoked:
            later_mutations.append("write")
        result = write(fd, data)
        if (boundary == "frame-write" and fd == journal._fd) or (
            boundary == "head-write" and fd != journal._fd
        ):
            authority.revoked = True
        return result

    def synced(fd):
        if authority.revoked:
            later_mutations.append("fsync")
        result = fsync(fd)
        directory = stat.S_ISDIR(os.fstat(fd).st_mode)
        if (
            (boundary == "journal-fsync" and fd == journal._fd)
            or (boundary == "head-fsync" and fd != journal._fd and not directory)
            or (boundary == "directory-fsync" and directory)
        ):
            authority.revoked = True
        return result

    def replaced(*args, **kwargs):
        if authority.revoked:
            later_mutations.append("replace")
        result = replace(*args, **kwargs)
        if boundary == "head-replace":
            authority.revoked = True
        return result

    authority.revoke_after_checkpoint = boundary == "checkpoint-return"
    with monkeypatch.context() as fault:
        fault.setattr(storage.os, "write", wrote)
        fault.setattr(storage.os, "fsync", synced)
        fault.setattr(storage.os, "replace", replaced)
        with pytest.raises(ContractError, match="current authority revoked"):
            journal.append(
                "uncertain", {"request": "exact"}, {"hold": "retained"}, expected_head=old_head
            )
    assert authority.revoked and not later_mutations
    after = custody(path)
    assert after[path.name].startswith(before[path.name])
    assert len(after[path.name]) > len(before[path.name])
    if boundary not in {"head-replace", "directory-fsync", "checkpoint-return"}:
        assert after[path.name + ".head"] == before[path.name + ".head"]
    with pytest.raises(ContractError, match="writer unavailable"), journal.guard(old_head):
        pytest.fail("failed append restored admission")
    with pytest.raises(ContractError, match="current authority revoked"):
        journal.close()
    assert not authority.active and not authority.meter.writers
    if boundary == "checkpoint-return":
        assert authority.meter.checkpoints[path] != old_head
        restored = authority.meter.store(path, owner, schema, restore=True)
        try:
            result = restored.lookup("uncertain", read_authorized=True)
            assert result["request"] == {"request": "exact"}
            assert result["outcome"] == {"hold": "retained"}
        finally:
            restored.close()
    else:
        assert authority.meter.checkpoints[path] == old_head
        prefix = WorkflowJournal.open(
            path, expected_owner=owner, expected_schema=schema, verified_prefix_head=old_head
        )
        try:
            assert prefix.head == old_head and list(prefix.iter_events(read_authorized=True)) == []
        finally:
            prefix.close()
    assert custody(path) == after


@pytest.mark.parametrize("action", ["create", "open"])
def test_open_preserves_primary_failure_and_attempts_owned_cleanup(tmp_path, monkeypatch, action):
    path, owner, schema, meter = tmp_path / "journal", *identity(), WorkMeter()
    if action == "open":
        meter.store(path, owner, schema).close()
    before = custody(path)
    descriptor = WorkflowJournal._descriptor
    opened = []

    def tracked(*args, **kwargs):
        fd = descriptor(*args, **kwargs)
        opened.append(fd)
        return fd

    @contextmanager
    def lease():
        with meter.writer_lease(path) as authority:

            def fail(previous, current):
                raise OSError("primary checkpoint failure")

            try:
                yield WriterAuthority(authority.current, fail)
            finally:
                raise RuntimeError("secondary lease cleanup failure")

    monkeypatch.setattr(WorkflowJournal, "_descriptor", staticmethod(tracked))
    with pytest.raises(OSError, match="primary checkpoint failure") as error:
        arguments = (
            {"owner": owner, "schema": schema}
            if action == "create"
            else {"expected_owner": owner, "expected_schema": schema}
        )
        getattr(WorkflowJournal, action)(path, **arguments, writer_lease=lease())
    assert any("RuntimeError" in note for note in error.value.__notes__)
    assert path.read_bytes() and path.with_name(path.name + ".head").read_bytes()
    assert not meter.writers
    if action == "open":
        assert custody(path) == before and path in meter.checkpoints
    else:
        assert path not in meter.checkpoints
    assert len(opened) == 1
    with pytest.raises(OSError) as closed:
        os.fstat(opened[0])
    assert closed.value.errno == errno.EBADF


@pytest.mark.parametrize("action", ["guard", "append", "close"])
def test_inherited_writer_cannot_act_or_release_parent_custody(live, action):
    authority, journal, path, _, _ = live
    before, descriptor = custody(path), journal._fd
    reader, writer = os.pipe()
    pid = os.fork()
    if pid == 0:
        os.close(reader)
        passed = False
        try:
            try:
                if action == "guard":
                    with journal.guard(journal.head):
                        raise AssertionError("inherited guard admitted")
                elif action == "append":
                    journal.append("foreign", {}, {}, expected_head=journal.head)
                else:
                    journal.close()
            except ContractError:
                assert not journal._closed and authority.active
                os.fstat(descriptor)
                assert custody(path) == before
                passed = True
        finally:
            os.write(writer, b"1" if passed else b"0")
            os._exit(0 if passed else 1)
    os.close(writer)
    pending = pid
    try:
        deadline = Deadline.after(10)
        while True:
            observed, status = os.waitpid(pid, os.WNOHANG)
            if observed:
                pending = None
                break
            if deadline.remaining() <= 0:
                pytest.fail("inherited writer did not settle before the watchdog")
            time.sleep(0.01)
        assert os.waitstatus_to_exitcode(status) == 0 and os.read(reader, 1) == b"1"
    finally:
        if pending is not None:
            os.kill(pending, signal.SIGKILL)
            os.waitpid(pending, 0)
        os.close(reader)
    assert custody(path) == before and authority.active
    accepted = journal.append("parent", {}, {}, expected_head=journal.head)
    assert journal.lookup("parent", read_authorized=True) == accepted


@pytest.mark.parametrize("revoked", [False, True])
def test_close_retains_first_failure_and_attempts_all_cleanup(live, monkeypatch, revoked):
    authority, journal, path, _, _ = live
    before, fd, close = custody(path), journal._fd, storage.os.close
    authority.cleanup_error = True
    authority.revoked = revoked

    def closed(descriptor):
        close(descriptor)
        if descriptor == fd:
            raise OSError("descriptor close reported failure")

    with monkeypatch.context() as fault:
        fault.setattr(storage.os, "close", closed)
        with pytest.raises(ContractError if revoked else OSError) as error:
            journal.close()
    assert "RuntimeError" in " ".join(error.value.__notes__)
    assert journal._closed and not authority.active and not authority.meter.writers
    assert custody(path) == before
    with pytest.raises(OSError) as closed_fd:
        os.fstat(fd)
    assert closed_fd.value.errno == errno.EBADF


@pytest.mark.parametrize("boundary", ["entry", "reconcile-return"])
def test_repair_requires_current_authority_without_losing_prefix_or_suffix(tmp_path, boundary):
    path, owner, schema, authority = tmp_path / "journal", *identity(), Authority()
    journal = authority.meter.store(path, owner, schema)
    head = journal.head
    journal.close()
    with path.open("ab") as out:
        out.write(b"complete uncertain suffix stays retained")
    prefix = WorkflowJournal.open(
        path, expected_owner=owner, expected_schema=schema, verified_prefix_head=head
    )
    before = custody(path)
    authority.revoked = boundary == "entry"

    def reconciled(evidence, archive):
        assert boundary == "reconcile-return"
        assert archive.read_bytes() == b"complete uncertain suffix stays retained"
        authority.revoked = True
        return True

    try:
        with pytest.raises(ContractError, match="current authority revoked"):
            prefix.repair_tail(writer_lease=authority.lease(path), reconcile=reconciled)
        after = custody(path)
        assert all(after[name] == raw for name, raw in before.items())
        archives = [name for name in after if ".quarantine-" in name]
        assert len(archives) == (boundary == "reconcile-return")
        with prefix.read_guard(head):
            assert list(prefix.iter_events(read_authorized=True)) == []
        assert not authority.active and not authority.meter.writers
    finally:
        prefix.close()


@pytest.mark.parametrize("count", [1, 4, 16, 64])
def test_current_checks_and_complete_history_remain_linear(tmp_path, count):
    path, owner, schema, authority = tmp_path / "journal", *identity(), Authority()
    journal = WorkflowJournal.create(
        path, owner=owner, schema=schema, writer_lease=authority.lease(path)
    )
    reads = journal.metrics.get("bytes_read", 0)
    try:
        for number in range(count):
            with journal.guard(journal.head):
                journal.append(
                    str(number), {"value": number}, {"retained": number}, expected_head=journal.head
                )
        assert journal.metrics.get("bytes_read", 0) == reads
        assert authority.checks <= 32 * (count + 1)
    finally:
        journal.close()
    restored = authority.meter.store(path, owner, schema, restore=True)
    try:
        assert len(list(restored.iter_events(read_authorized=True))) == count
        assert restored.metrics["frames_read"] == count + 1
        assert restored.metrics["bytes_read"] <= path.stat().st_size + 1024
    finally:
        restored.close()
    assert authority.meter.values["current_authority_checks"] <= 32 * (count + 1)


@pytest.mark.parametrize("pages", [1, 4, 16, 64])
def test_current_checks_preserve_complete_record_extent(tmp_path, pages):
    path, owner, schema, authority = tmp_path / "journal", *identity(), Authority()
    payload = "x" * (65536 * pages + 1)
    journal = WorkflowJournal.create(
        path, owner=owner, schema=schema, writer_lease=authority.lease(path)
    )
    try:
        result = journal.append("complete", {"payload": payload}, {}, expected_head=journal.head)
        assert result["request"]["payload"] == payload
        assert authority.checks <= 2 * pages + 64
    finally:
        journal.close()
    restored = authority.meter.store(path, owner, schema, restore=True)
    try:
        assert restored.lookup("complete", read_authorized=True) == result
    finally:
        restored.close()


def test_close_revalidates_before_releasing_authority(live, monkeypatch):
    authority, journal, path, _, _ = live
    before, descriptor, original = custody(path), journal._fd, storage.os.close

    def closed(fd):
        original(fd)
        if fd == descriptor:
            authority.revoked = True

    with monkeypatch.context() as fault:
        fault.setattr(storage.os, "close", closed)
        with pytest.raises(ContractError, match="current authority revoked"):
            journal.close()
    assert journal._closed and not authority.active and authority.exits == 1
    assert not authority.meter.writers and custody(path) == before
    with pytest.raises(OSError) as error:
        os.fstat(descriptor)
    assert error.value.errno == errno.EBADF
