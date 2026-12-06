"""Ordinary-file joint writer mechanics with administrative/kernel custody replaced."""

import copy
import errno
import json
import os
import signal
import stat
import time
from contextlib import closing
from dataclasses import replace
from types import SimpleNamespace

import pytest
from fishhat_contracts import ContractError
from fishhat_contracts.validation import canonical
from fishhat_owner import checkpoint_store as storage
from fishhat_owner import journal_writer as writer
from fishhat_owner import process_scope as scopes
from fishhat_owner import workflow_journal as journal_store
from fishhat_owner import writer_fence as fences
from fishhat_owner.workflow_journal import WorkflowJournal

from scripts.validation_timeouts import Deadline
from tests.checkpoint_process_support import child_process, ordinary_enrollment, receive, send
from tests.test_process_scope import controlled as controlled
from tests.test_workflow_journal import store_identity
from tests.workflow_journal_support import WorkMeter

CHECK_PURPOSE = {
    "purpose": "implementation",
    "authority": [
        "fishhat/owner-support/src/fishhat_owner/journal_writer.py",
        "fishhat/owner-support/src/fishhat_owner/workflow_journal.py",
        "packages/fishhat-contracts/src/fishhat_contracts/contracts/workflow-journal.schema.json#/$defs/ProtocolRules",
    ],
    "scope": "ordinary-file joint journal/checkpoint/fence lifetime, temporal refusal, retained uncertain bytes, cleanup ordering and complete counted history/record/retry work",
    "relationship": "candidate",
    "reason": "Root enrollment, capture domains and cgroup actions are replaced. Actual journal/checkpoint/fence files and owned POSIX competitors exercise mechanics; installed administrative custody, native scope/exclusion, transport and writer admission require separate original evidence.",
    "claims": [],
}
CHECK_OVERRIDES = {
    "test_complete_history_appends_and_retries_have_linear_work": {
        **CHECK_PURPOSE,
        "relationship": "scoped-witness",
        "authority": [
            "fishhat/owner-support/src/fishhat_owner/journal_writer.py#_JournalWriter." + name
            for name in ("open", "current", "checkpoint", "close")
        ],
        "claims": [
            "engineering:owner.journal-writer." + name
            for name in ("open", "current", "checkpoint", "close")
        ],
    }
}
OWNER = {
    "tool": "host-ops",
    "id": "73166c80-0fae-4ec1-9d7c-2cc7e4c43f5b",
    "epoch": "2f05d744-0b67-4fa6-bb36-1a556d64ae19",
}


def custody(path):
    return (path.read_bytes(), path.with_name(path.name + ".head").read_bytes())


def record(path):
    return json.loads((path / storage.CURRENT).read_bytes())


@pytest.fixture
def prepared(controlled, monkeypatch):
    c = controlled
    root = c.root
    for name in ("authority", "journal", "fence"):
        (root / name).mkdir(mode=448)
    path = root / "journal" / "owner.journal"
    monkeypatch.setattr(writer, "_administrative", lambda: None)
    monkeypatch.setattr(fences, "_boot", lambda: c.binding.boot_id)
    state = SimpleNamespace(root=root, path=path, schema=store_identity(), controls=c)

    def seed(count=1, payload=1):
        meter = WorkMeter()
        state.meter = meter
        state.snapshots = []
        with closing(meter.store(path, OWNER, state.schema)) as journal:
            state.journal_id = journal.journal_id
            for index in range(count):
                journal.append(
                    "seed-" + str(index),
                    {"bytes": "x" * payload},
                    {"effect": "unknown", "hold": "retained"},
                    expected_head=journal.head,
                )
                state.snapshots.append(custody(path))
            state.head = journal.head
        selected = fences._InstalledFence(
            root / "fence",
            root / "authority",
            OWNER["tool"],
            OWNER["id"],
            OWNER["epoch"],
            state.journal_id,
            c.binding.boot_id,
            c.binding.directory,
        )
        storage.CheckpointStore.initialize(
            root / "authority", root / "journal", owner=OWNER, journal_id=state.journal_id
        )
        with (
            storage.CheckpointStore.open(
                root / "authority", root / "journal", owner=OWNER, journal_id=state.journal_id
            ) as checkpoint,
            checkpoint.locked(),
        ):
            fences._WriterFence.initialize(selected, checkpoint)
            checkpoint.compare_and_swap(None, state.head.removeprefix("sha256:"))
        state.binding = writer._InstalledWriter(selected, path, state.schema)
        state.scope = scopes._ProcessScope.commission(c.binding)
        return state

    state.seed = seed
    with ordinary_enrollment(root):
        yield state


def finish_failed(instance):
    with pytest.raises((ContractError, OSError)):
        instance.close()
    assert instance._journal._closed and instance._journal._fd == -1
    assert instance._checkpoint._closed and instance._scope._closed
    assert not instance._scope._mutex.locked()


def test_open_guard_append_replay_and_close_retain_one_independent_lifetime(prepared):
    p = prepared.seed()
    original = custody(p.path)
    authority = (p.root / "authority" / storage.CURRENT).read_bytes()
    metrics = {}
    with writer._JournalWriter.open(p.binding, p.scope, metrics) as instance:
        journal = instance.journal
        assert custody(p.path) == original
        assert (p.root / "authority" / storage.CURRENT).read_bytes() == authority
        assert journal.journal_id == p.journal_id and journal.head == p.head
        assert instance._checkpoint._exclusive and p.scope._mutex.locked()
        active = record(p.root / "fence")
        assert active["phase"] == "active" and active["holder"]["pid"] == os.getpid()
        assert not os.get_inheritable(journal._fd)
        with journal.guard(journal.head):
            result = journal.append(
                "new", {"request": "exact"}, {"hold": "retained"}, expected_head=journal.head
            )
        accepted = custody(p.path)
        assert record(p.root / "authority")["current"] == journal.head.removeprefix("sha256:")
        assert (
            journal.append("new", {"request": "exact"}, {"hold": "retained"}, expected_head=p.head)
            == result
        )
        assert custody(p.path) == accepted
    assert p.scope._closed and (not p.controls.binding.directory.exists())
    assert record(p.root / "fence") == active
    assert instance._checkpoint._closed and (not instance._checkpoint._exclusive)
    assert metrics["frames_read"] == 2 and metrics["frames_appended"] == 1
    assert metrics["preflight_head_comparisons"] == 1
    with pytest.raises(ContractError, match="unavailable"):
        instance.current()
    again = scopes._ProcessScope.commission(p.controls.binding)
    with pytest.raises(ContractError, match="active"):
        writer._JournalWriter.open(p.binding, again)
    assert again._closed and custody(p.path) == accepted and (record(p.root / "fence") == active)


def test_active_fence_and_continuity_precede_writable_descriptor_acquisition(prepared, monkeypatch):
    p = prepared.seed()
    original = WorkflowJournal._descriptor
    observations = []

    def checked(path, *, create, read_only=False):
        assert not create and (not read_only)
        assert record(p.root / "fence")["phase"] == "active"
        assert record(p.root / "authority")["current"] == p.head.removeprefix("sha256:")
        assert p.scope._mutex.locked()
        observations.append(path)
        return original(path, create=create, read_only=read_only)

    monkeypatch.setattr(WorkflowJournal, "_descriptor", staticmethod(checked))
    with writer._JournalWriter.open(p.binding, p.scope):
        pass
    assert observations == [p.path]


def test_stale_complete_head_refuses_before_mutable_open_and_keeps_ready_fence(
    prepared, monkeypatch
):
    p = prepared.seed(count=2)
    p.path.write_bytes(p.snapshots[0][0])
    p.path.with_name(p.path.name + ".head").write_bytes(p.snapshots[0][1])
    before = (custody(p.path), record(p.root / "authority"), record(p.root / "fence"))

    def forbidden(*args, **kwargs):
        pytest.fail("stale journal acquired a writable descriptor")

    monkeypatch.setattr(WorkflowJournal, "_descriptor", forbidden)
    with pytest.raises(ContractError, match="continuity"):
        writer._JournalWriter.open(p.binding, p.scope)
    assert (custody(p.path), record(p.root / "authority"), record(p.root / "fence")) == before
    assert p.scope._closed and before[2]["phase"] == "ready"


@pytest.mark.parametrize("kind", ["journal", "head", "checkpoint", "fence", "anchor"])
def test_missing_custody_is_never_initialized_or_adopted(prepared, kind):
    p = prepared.seed()
    targets = {
        "journal": p.path,
        "head": p.path.with_name(p.path.name + ".head"),
        "checkpoint": p.root / "authority" / storage.CURRENT,
        "fence": p.root / "fence" / storage.CURRENT,
        "anchor": p.root / "authority" / storage.ANCHOR,
    }
    targets[kind].unlink()
    retained = {q: q.read_bytes() for q in targets.values() if q.exists()}
    try:
        with pytest.raises((ContractError, OSError)):
            writer._JournalWriter.open(p.binding, p.scope)
        assert not targets[kind].exists()
        assert all((q.read_bytes() == raw for q, raw in retained.items()))
    finally:
        if not p.scope._closed:
            p.scope.close()


@pytest.mark.parametrize("copied", [False, True])
def test_competing_logical_anchor_cannot_consume_the_active_scope(prepared, copied):
    p = prepared.seed()
    selected = p.binding
    if copied:
        target = p.path.with_name("distinct-copy.journal")
        target.write_bytes(p.path.read_bytes())
        target.chmod(0o600)
        target.with_name(target.name + ".head").write_bytes(
            p.path.with_name(p.path.name + ".head").read_bytes()
        )
        target.with_name(target.name + ".head").chmod(0o600)
        assert target.stat().st_ino != p.path.stat().st_ino
        selected = replace(selected, journal=target)
    copy_before = custody(selected.journal)
    with writer._JournalWriter.open(p.binding, p.scope) as instance:
        before = (custody(p.path), record(p.root / "authority"), record(p.root / "fence"))
        with pytest.raises(BlockingIOError):
            writer._JournalWriter.open(selected, p.scope)
        assert custody(selected.journal) == copy_before
        assert not p.scope._closed and (not p.scope._fenced) and p.scope._mutex.locked()
        assert (custody(p.path), record(p.root / "authority"), record(p.root / "fence")) == before
        instance.current()


def test_real_competing_process_is_blocked_by_the_independent_anchor(prepared):
    p = prepared.seed()
    with child_process(
        (p.root / "authority", p.root / "journal"), OWNER, p.journal_id, "storage"
    ) as (process, connection):
        assert receive(connection)["current"] == p.head.removeprefix("sha256:")
        with writer._JournalWriter.open(p.binding, p.scope) as instance:
            with instance.journal.guard(instance.journal.head):
                send(
                    connection,
                    {
                        "operation": "publish",
                        "expected": p.head.removeprefix("sha256:"),
                        "current": "f" * 64,
                    },
                )
                assert receive(connection) == {"status": "blocked"}
            instance.current()
        send(connection, {"operation": "close"})
        assert receive(connection) == {"status": "closed"}
    assert process.returncode == 0


@pytest.mark.parametrize(
    "loss", ["scope-fenced", "scope-boot", "schema", "checkpoint", "fence", "journal"]
)
def test_temporal_loss_poisoning_cannot_be_reversed_by_restoring_bytes(prepared, loss):
    p = prepared.seed()
    instance = writer._JournalWriter.open(p.binding, p.scope)
    before = custody(p.path)

    def restore():
        return None

    if loss == "scope-fenced":
        p.scope._fenced = True

        def restore():
            return setattr(p.scope, "_fenced", False)
    elif loss == "scope-boot":
        original = p.scope._binding
        p.scope._binding = replace(original, boot_id="00000000-0000-4000-8000-000000000001")

        def restore():
            return setattr(p.scope, "_binding", original)
    elif loss == "schema":
        original = copy.deepcopy(p.binding.schema)
        p.binding.schema["id"] = "changed"

        def restore():
            return (p.binding.schema.clear(), p.binding.schema.update(original))
    else:
        path = (
            p.path
            if loss == "journal"
            else p.root / ("authority" if loss == "checkpoint" else "fence") / storage.CURRENT
        )
        original = path.read_bytes()
        if loss == "journal":
            moved = path.with_name("preserved-original")
            path.rename(moved)
            path.write_bytes(original)
            path.chmod(384)

            def restore():
                path.unlink()
                moved.rename(path)
        else:
            value = json.loads(original)
            value["current" if loss == "checkpoint" else "phase"] = (
                "f" * 64 if loss == "checkpoint" else "ready"
            )
            if loss == "fence":
                value["holder"] = None
            path.write_bytes(canonical(value) + b"\n")

            def restore():
                return path.write_bytes(original)

    try:
        with pytest.raises((ContractError, OSError)):
            instance.journal.append("refused", {}, {}, expected_head=p.head)
    finally:
        restore()
    assert instance._poisoned
    with pytest.raises(ContractError, match="unavailable"):
        instance.current()
    finish_failed(instance)
    assert custody(p.path) == before and record(p.root / "fence")["phase"] == "active"


@pytest.mark.parametrize("after_commit", [False, True])
def test_ambiguous_publication_preserves_exact_bytes_and_never_acknowledges(
    prepared, monkeypatch, after_commit
):
    p = prepared.seed()
    instance = writer._JournalWriter.open(p.binding, p.scope)
    journal = instance.journal
    original_checkpoint = record(p.root / "authority")
    before = custody(p.path)
    if after_commit:
        original = storage.CheckpointStore.compare_and_swap

        def uncertain(self, previous, current):
            result = original(self, previous, current)
            if previous != current:
                raise OSError(errno.EIO, "reply lost after durable publication")
            return result

        monkeypatch.setattr(storage.CheckpointStore, "compare_and_swap", uncertain)
    else:
        original = storage._write_pending

        def uncertain(directory, value, metrics):
            original(directory, value, metrics)
            raise OSError(errno.EIO, "publication completion uncertain")

        monkeypatch.setattr(storage, "_write_pending", uncertain)
    with pytest.raises(OSError):
        journal.append(
            "uncertain",
            {"request": "retained"},
            {"effect": "unknown", "hold": "retained"},
            expected_head=journal.head,
        )
    retained = custody(p.path)
    assert retained != before and len(retained[0]) > len(before[0])
    assert b'"effect":"unknown"' in retained[0] and b'"event_id":"uncertain"' in retained[0]
    assert journal._failed and instance._poisoned
    if after_commit:
        assert record(p.root / "authority")["current"] != original_checkpoint["current"]
    else:
        assert record(p.root / "authority") == original_checkpoint
        assert (p.root / "authority" / storage.PENDING).exists()
    with pytest.raises(ContractError):
        journal.append(
            "uncertain",
            {"request": "retained"},
            {"effect": "unknown", "hold": "retained"},
            expected_head=journal.head,
        )
    finish_failed(instance)
    assert custody(p.path) == retained and record(p.root / "fence")["phase"] == "active"


@pytest.mark.parametrize("count", [1, 4, 16, 64])
@pytest.mark.parametrize("payload", [1, 65536])
def test_complete_history_appends_and_retries_have_linear_work(prepared, count, payload):
    p = prepared.seed(count=count, payload=payload)
    for _ in range(count):
        p.scope.launch()
    metrics = {}
    with writer._JournalWriter.open(p.binding, p.scope, metrics) as instance:
        journal = instance.journal
        assert metrics["frames_read"] == count + 1
        history_reads = metrics["bytes_read"]
        checks = metrics["writer_current_checks"]
        for index in range(count):
            request = {"bytes": "y" * payload}
            result = journal.append(
                "new-" + str(index), request, {"known": index}, expected_head=journal.head
            )
            assert (
                journal.append("new-" + str(index), request, {"known": index}, expected_head=p.head)
                == result
            )
        assert metrics["frames_read"] == count + 1
        assert metrics["bytes_read"] == history_reads
        assert metrics["frames_appended"] == metrics["replay_hits"] == count
        assert metrics["preflight_head_comparisons"] == 1
        assert metrics["writer_current_checks"] - checks <= count * (
            30 + 2 * ((payload + 65535) // 65536)
        )
        assert len(list(journal.iter_events(read_authorized=True))) == 2 * count
        assert sum(len(item[1]) for item in journal._index.values()) <= 2 * count * (payload + 1024)
    assert record(p.root / "fence")["phase"] == "active" and p.scope._closed
    scope_work = p.scope._metrics
    assert scope_work["launches"] == scope_work["child_handle_visits"] == count
    assert scope_work["group_kill_requests"] == 1
    assert len(p.controls.children) == count and all(child.joined for child in p.controls.children)
    assert scope_work["path_bytes"] <= (metrics["writer_current_checks"] + 4 * count + 20) * len(
        os.fsencode(p.controls.root)
    )


def test_unprivileged_context_cannot_construct_a_receiver(tmp_path, monkeypatch):
    fake = SimpleNamespace(
        **{
            **vars(os),
            "getresuid": lambda: (1000, 1000, 1000),
            "getresgid": lambda: (1000, 1000, 1000),
        }
    )
    monkeypatch.setattr(scopes, "os", fake)
    with pytest.raises(ContractError, match="custody required"):
        writer._JournalWriter.open(None, None)
    assert list(tmp_path.iterdir()) == []


def test_inherited_writer_refuses_before_unlocking_or_closing_parent_custody(prepared):
    p = prepared.seed()
    with writer._JournalWriter.open(p.binding, p.scope) as instance:
        journal = instance.journal
        before = (custody(p.path), record(p.root / "authority"), record(p.root / "fence"))
        reader, output = os.pipe()
        pid = os.fork()
        if pid == 0:
            os.close(reader)
            passed = True
            try:
                for action in (
                    instance.current,
                    instance.close,
                    lambda: journal.append("child", {}, {}, expected_head=journal.head),
                ):
                    try:
                        action()
                    except ContractError:
                        pass
                    else:
                        passed = False
                os.write(output, b"1" if passed else b"0")
            finally:
                os._exit(0 if passed else 1)
        os.close(output)
        pending = pid
        try:
            deadline = Deadline.after(10)
            while True:
                observed, status = os.waitpid(pid, os.WNOHANG)
                if observed:
                    pending = None
                    break
                if deadline.remaining() <= 0:
                    pytest.fail("inherited native writer did not settle before watchdog")
                time.sleep(0.01)
            assert os.waitstatus_to_exitcode(status) == 0 and os.read(reader, 1) == b"1"
        finally:
            if pending is not None:
                os.kill(pending, signal.SIGKILL)
                os.waitpid(pending, 0)
            os.close(reader)
        assert (custody(p.path), record(p.root / "authority"), record(p.root / "fence")) == before
        os.fstat(journal._fd)
        instance.current()
        journal.append("parent", {}, {"known": True}, expected_head=journal.head)


def test_scope_cleanup_failure_preserves_primary_and_still_closes_authority(prepared, monkeypatch):
    p = prepared.seed()
    instance = writer._JournalWriter.open(p.binding, p.scope)
    descriptor = instance.journal._fd
    before = (custody(p.path), record(p.root / "fence"))
    instance._poisoned = True
    original = scopes._ProcessScope.close
    with monkeypatch.context() as fault:

        def fail(scope):
            raise OSError(errno.EIO, "owned scope settlement uncertain")

        fault.setattr(scopes._ProcessScope, "close", fail)
        with pytest.raises(ContractError) as error:
            instance.close()
    assert "OSError" in " ".join(error.value.__notes__)
    assert instance._checkpoint._closed and instance._journal._closed
    with pytest.raises(OSError) as closed:
        os.fstat(descriptor)
    assert closed.value.errno == errno.EBADF
    assert (custody(p.path), record(p.root / "fence")) == before
    assert not p.scope._closed and (not p.scope._mutex.locked()) and p.scope._fenced
    original(p.scope)
    assert p.scope._closed


def test_directory_sync_rejects_a_replaced_parent_before_synchronization(prepared, monkeypatch):
    p = prepared.seed()
    before = custody(p.path)
    real_open, real_sync = os.open, os.fsync
    retained = p.path.parent.with_name("retained-journal")
    changed = False
    synchronized = []

    def opened(path, flags, mode=0o777, *, dir_fd=None):
        nonlocal changed
        descriptor = real_open(path, flags, mode, dir_fd=dir_fd)
        if path == p.path.parent and flags & os.O_DIRECTORY and not changed:
            changed = True
            p.path.parent.rename(retained)
            p.path.parent.mkdir(mode=0o700)
        return descriptor

    def synchronized_descriptor(descriptor):
        synchronized.append(os.fstat(descriptor).st_mode)
        return real_sync(descriptor)

    proxy = SimpleNamespace(**{**vars(os), "open": opened, "fsync": synchronized_descriptor})
    try:
        monkeypatch.setattr(journal_store, "os", proxy)
        with pytest.raises(ContractError, match="sync directory changed"):
            p.meter.store(p.path, OWNER, p.schema, restore=True)
        assert changed and synchronized and all(stat.S_ISREG(mode) for mode in synchronized)
        assert list(p.path.parent.iterdir()) == []
        assert (retained / p.path.name).read_bytes() == before[0]
        assert (retained / (p.path.name + ".head")).read_bytes() == before[1]
        assert not p.meter.writers
    finally:
        if changed:
            p.path.parent.rmdir()
            retained.rename(p.path.parent)
        p.scope.close()
    assert custody(p.path) == before


@pytest.mark.parametrize("failed_sync", [1, 2, 3])
def test_uncertain_journal_or_local_head_refuses_later_current_authority(
    prepared, monkeypatch, failed_sync
):
    p = prepared.seed()
    instance = writer._JournalWriter.open(p.binding, p.scope)
    journal = instance.journal
    before = custody(p.path)
    checkpoint = record(p.root / "authority")
    original = os.fsync
    calls = 0

    def synchronized(descriptor):
        nonlocal calls
        calls += 1
        if calls == failed_sync:
            raise OSError(errno.EIO, "journal persistence uncertain")
        return original(descriptor)

    monkeypatch.setattr(journal_store, "os", SimpleNamespace(**{**vars(os), "fsync": synchronized}))
    with pytest.raises(OSError):
        journal.append(
            "uncertain-local",
            {"request": "exact"},
            {"effect": "unknown", "hold": "retained"},
            expected_head=journal.head,
        )
    assert calls == failed_sync and journal._failed
    retained = custody(p.path)
    assert len(retained[0]) > len(before[0]) and retained[0].startswith(before[0])
    assert record(p.root / "authority") == checkpoint
    with pytest.raises(ContractError):
        instance.current()
    assert instance._poisoned
    with pytest.raises(ContractError):
        _ = instance.journal
    finish_failed(instance)
    assert custody(p.path) == retained and record(p.root / "fence")["phase"] == "active"
