"""Ordinary-file fence mechanics; administrative enrollment is replaced."""

import copy
import errno
import json
import multiprocessing
import os
import signal
import stat
import threading
from contextlib import contextmanager
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import pytest
from fishhat_contracts import ContractError
from fishhat_contracts.validation import canonical
from fishhat_owner import checkpoint_store as storage
from fishhat_owner import writer_fence as fence

from scripts.validation_timeouts import watchdog
from tests.checkpoint_process_support import ordinary_enrollment
from tests.support import ROOT

CHECK_PURPOSE = {
    "purpose": "implementation",
    "authority": [
        "fishhat/owner-support/src/fishhat_owner/writer_fence.py",
        "packages/fishhat-contracts/src/fishhat_contracts/contracts/workflow-journal.schema.json#/$defs/ProtocolRules",
    ],
    "scope": "ordinary-file current fence, serialized claims, retained failed publication and complete counted path/record/retry work",
    "relationship": "candidate",
    "reason": "Administrative directory and capture-domain enrollment and current boot are replaced. Actual ordinary files and owned child processes exercise mechanics, not native protection, writer admission, executor exclusion or retirement.",
    "claims": [],
}

CHECK_OVERRIDES = {
    test: {
        **CHECK_PURPOSE,
        "relationship": "scoped-witness",
        "authority": [
            "fishhat/owner-support/src/fishhat_owner/writer_fence.py#_WriterFence." + name
            for name in ("initialize", "open", "read", "begin", "close")
        ],
        "claims": [
            "engineering:owner.writer-fence." + name
            for name in ("initialize", "open", "read", "begin", "close")
        ],
    }
    for test in (
        "test_complete_fence_work_and_rejected_retries_are_linear",
        "test_complete_protected_path_work_is_linear",
    )
}

OWNER = {
    "tool": "host-ops",
    "id": "73166c80-0fae-4ec1-9d7c-2cc7e4c43f5b",
    "epoch": "2f05d744-0b67-4fa6-bb36-1a556d64ae19",
}
JOURNAL = "861b4e8b-dd80-44c4-b270-624b7f9bd519"
BOOT = "63bac379-8ac9-4589-96fd-7b89f0d78d90"
SCOPE = Path("/sys/fs/cgroup/fixture-writer")


def binding(root):
    return fence._InstalledFence(
        root / "fence",
        **{
            "authority": root / "authority",
            "tool": OWNER["tool"],
            "owner_id": OWNER["id"],
            "epoch": OWNER["epoch"],
            "journal_id": JOURNAL,
            "boot_id": BOOT,
            "scope": SCOPE,
        },
    )


def snapshot(path):
    return {
        entry.name: (
            entry.lstat().st_ino,
            entry.lstat().st_mode,
            entry.lstat().st_mtime_ns,
            entry.lstat().st_nlink,
            entry.read_bytes() if entry.is_file() and not entry.is_symlink() else None,
        )
        for entry in path.iterdir()
    }


@pytest.fixture
def enrolled(tmp_path, monkeypatch):
    for name in ("authority", "journal", "fence"):
        (tmp_path / name).mkdir(mode=0o700)
    (tmp_path / "journal" / "HEAD").write_bytes(b"unrelated journal custody\n")
    (tmp_path / "canary").write_bytes(b"unrelated unchanged\n")
    monkeypatch.setattr(fence, "_boot", lambda: BOOT)
    with ordinary_enrollment(tmp_path):
        storage.CheckpointStore.initialize(
            tmp_path / "authority", tmp_path / "journal", owner=OWNER, journal_id=JOURNAL
        )
        yield tmp_path


@contextmanager
def custody(root):
    with (
        storage.CheckpointStore.open(
            root / "authority", root / "journal", owner=OWNER, journal_id=JOURNAL
        ) as checkpoint,
        checkpoint.locked(),
    ):
        yield checkpoint


def unchanged(root):
    return snapshot(root / "authority"), snapshot(root / "journal"), (root / "canary").read_bytes()


def test_active_custody_survives_close_and_never_confers_writer_authority(enrolled):
    selected = binding(enrolled)
    before = unchanged(enrolled)
    with custody(enrolled) as checkpoint:
        ready = fence._WriterFence.initialize(selected, checkpoint)
        assert ready["phase"] == "ready" and ready["holder"] is None
        with fence._WriterFence.open(selected, checkpoint) as current:
            original = snapshot(selected.directory)
            assert current.read() == ready
            assert snapshot(selected.directory) == original
            active = current.begin()
            assert active["phase"] == "active"
            assert active["holder"] == {"pid": os.getpid(), "start_ticks": fence._start_ticks()}
            assert not callable(current)
            assert not {"reset", "retire", "repair", "adopt"} & set(dir(current))
        retained = snapshot(selected.directory)
        with fence._WriterFence.open(selected, checkpoint) as next_handle:
            assert next_handle.read() == active
            with pytest.raises(ContractError, match="active"):
                next_handle.begin()
            with pytest.raises(ContractError, match="unavailable"):
                next_handle.read()
        assert snapshot(selected.directory) == retained
        assert checkpoint._exclusive and not checkpoint._closed
        assert checkpoint._read()["current"] is None
    assert unchanged(enrolled) == before
    assert (selected.directory / storage.CURRENT).read_bytes() == canonical(active) + b"\n"


def test_open_never_initializes_missing_fence(enrolled):
    with custody(enrolled) as checkpoint:
        with pytest.raises(FileNotFoundError):
            fence._WriterFence.open(binding(enrolled), checkpoint)
    assert snapshot(enrolled / "fence") == {}


@pytest.mark.parametrize("kind", ["file", "directory", "symlink", "hardlink", "pending"])
def test_initialization_preserves_existing_custody(enrolled, kind):
    selected = binding(enrolled)
    path = selected.directory / (storage.PENDING if kind == "pending" else "retained")
    if kind == "directory":
        path.mkdir()
    elif kind == "symlink":
        path.symlink_to(enrolled / "canary")
    elif kind == "hardlink":
        os.link(enrolled / "canary", path)
    else:
        path.write_bytes(b"retained custody")
    before = snapshot(selected.directory), unchanged(enrolled)
    with custody(enrolled) as checkpoint:
        with pytest.raises(ContractError, match="fresh"):
            fence._WriterFence.initialize(selected, checkpoint)
    assert (snapshot(selected.directory), unchanged(enrolled)) == before


def test_fresh_fence_cannot_be_commissioned_around_accepted_checkpoint(enrolled):
    with custody(enrolled) as checkpoint:
        checkpoint.compare_and_swap(None, "1" * 64)
        before = unchanged(enrolled)
        with pytest.raises(ContractError, match="fresh independent"):
            fence._WriterFence.initialize(binding(enrolled), checkpoint)
        assert unchanged(enrolled) == before
    assert snapshot(enrolled / "fence") == {}


@pytest.mark.parametrize(
    "kind",
    [
        "format",
        "owner",
        "epoch",
        "journal",
        "anchor",
        "anchor-type",
        "boot",
        "scope",
        "phase",
        "holder",
        "active-null",
        "pid",
        "start",
        "extra",
        "missing",
        "duplicate",
        "tail",
    ],
)
def test_foreign_or_malformed_record_is_retained(enrolled, kind):
    selected = binding(enrolled)
    with custody(enrolled) as checkpoint:
        value = fence._WriterFence.initialize(selected, checkpoint)
        if kind == "format":
            value["format"] += "/other"
        elif kind in ("owner", "epoch"):
            value["owner"]["id" if kind == "owner" else "epoch"] = JOURNAL
        elif kind == "journal":
            value["journal_id"] = OWNER["id"]
        elif kind == "anchor":
            value["anchor"]["inode"] += 1
        elif kind == "anchor-type":
            value["anchor"]["inode"] = str(value["anchor"]["inode"])
        elif kind in ("boot", "scope"):
            value["context"]["boot_id" if kind == "boot" else "scope"] = "/other"
        elif kind == "phase":
            value["phase"] = "retired"
        elif kind == "holder":
            value["holder"] = {"pid": 123, "start_ticks": 1}
        elif kind == "active-null":
            value["phase"] = "active"
        elif kind in ("pid", "start"):
            value.update(phase="active", holder={"pid": 123, "start_ticks": 1})
            value["holder"]["pid" if kind == "pid" else "start_ticks"] = True
        elif kind == "extra":
            value["extra"] = "unrecognized custody"
        elif kind == "missing":
            value.pop("holder")
        raw = canonical(value) + b"\n"
        if kind == "duplicate":
            raw = b'{"phase":"ready",' + raw[1:]
        elif kind == "tail":
            raw += b"unrecognized tail"
        (selected.directory / storage.CURRENT).write_bytes(raw)
        before = snapshot(selected.directory), unchanged(enrolled)
        with pytest.raises(ContractError):
            fence._WriterFence.open(selected, checkpoint)
        assert (snapshot(selected.directory), unchanged(enrolled)) == before


@pytest.mark.parametrize("kind", ["mode", "hardlink", "symlink", "directory", "pending"])
def test_foreign_record_metadata_and_pending_custody_refuse(enrolled, kind):
    selected = binding(enrolled)
    with custody(enrolled) as checkpoint:
        fence._WriterFence.initialize(selected, checkpoint)
        current = selected.directory / storage.CURRENT
        if kind == "mode":
            current.chmod(0o640)
        elif kind == "hardlink":
            os.link(current, selected.directory / "alias")
        elif kind == "symlink":
            current.unlink()
            current.symlink_to(enrolled / "canary")
        elif kind == "directory":
            current.unlink()
            current.mkdir()
        else:
            (selected.directory / storage.PENDING).write_bytes(b"uncertain publication")
        before = snapshot(selected.directory), unchanged(enrolled)
        with pytest.raises((ContractError, OSError)):
            fence._WriterFence.open(selected, checkpoint)
        assert (snapshot(selected.directory), unchanged(enrolled)) == before


@pytest.mark.parametrize(
    "kind",
    ["anchor", "namespace", "authority-namespace", "boot", "released", "thread", "pid", "closed"],
)
def test_changed_current_custody_refuses_before_writing(enrolled, monkeypatch, kind):
    selected = binding(enrolled)
    with custody(enrolled) as checkpoint:
        fence._WriterFence.initialize(selected, checkpoint)
        current = fence._WriterFence.open(selected, checkpoint)
        try:
            if kind == "anchor":
                path = enrolled / "authority" / "replacement"
                path.touch(mode=0o600)
                path.replace(enrolled / "authority" / storage.ANCHOR)
            elif kind == "namespace":
                selected.directory.rename(enrolled / "retained")
                selected.directory.mkdir(mode=0o700)
                path = selected.directory / storage.CURRENT
                path.write_bytes((enrolled / "retained" / storage.CURRENT).read_bytes())
                path.chmod(0o600)
            elif kind == "authority-namespace":
                old = enrolled / "retained-authority"
                selected.authority.rename(old)
                selected.authority.mkdir(mode=0o700)
                for original in old.iterdir():
                    copied = selected.authority / original.name
                    copied.write_bytes(original.read_bytes())
                    copied.chmod(0o600)
            elif kind == "boot":
                monkeypatch.setattr(fence, "_boot", lambda: JOURNAL)
            elif kind == "released":
                monkeypatch.setattr(checkpoint, "_exclusive", False)
            elif kind == "pid":
                monkeypatch.setattr(current, "_pid", os.getpid() + 1)
            elif kind == "closed":
                current.close()
            before = snapshot(selected.directory), unchanged(enrolled)
            if kind == "thread":
                errors = []

                def foreign_thread():
                    try:
                        current.begin()
                    except ContractError as error:
                        errors.append(str(error))

                child = threading.Thread(target=foreign_thread)
                child.start()
                child.join(timeout=watchdog(15))
                assert not child.is_alive() and errors == [
                    "exclusive current checkpoint anchor required"
                ]
            else:
                with pytest.raises((ContractError, OSError)):
                    current.begin()
            assert (snapshot(selected.directory), unchanged(enrolled)) == before
        finally:
            if kind == "released":
                checkpoint._exclusive = True
            if kind == "pid":
                current._pid = os.getpid()
            current.close()


def test_publication_detects_replaced_predecessor_and_retains_pending(enrolled, monkeypatch):
    selected = binding(enrolled)
    with custody(enrolled) as checkpoint:
        fence._WriterFence.initialize(selected, checkpoint)
        before = unchanged(enrolled)
        with fence._WriterFence.open(selected, checkpoint) as current:
            write = storage._write_pending
            original = (selected.directory / storage.CURRENT).read_bytes()

            def replace_predecessor(directory, value, metrics):
                write(directory, value, metrics)
                alternate = selected.directory / "alternate"
                alternate.write_bytes(original)
                alternate.chmod(0o600)
                alternate.replace(selected.directory / storage.CURRENT)

            monkeypatch.setattr(storage, "_write_pending", replace_predecessor)
            with pytest.raises(ContractError, match="predecessor changed"):
                current.begin()
            with pytest.raises(ContractError, match="unavailable"):
                current.begin()
        assert (selected.directory / storage.CURRENT).read_bytes() == original
        assert json.loads((selected.directory / storage.PENDING).read_bytes())["phase"] == "active"
        assert unchanged(enrolled) == before
        with pytest.raises(ContractError, match="incomplete"):
            fence._WriterFence.open(selected, checkpoint)


@pytest.mark.parametrize(
    "boundary", ["write", "file-sync", "replace", "directory-sync", "after-sync"]
)
def test_failed_begin_preserves_custody_and_poisons_claimant(enrolled, monkeypatch, boundary):
    selected = binding(enrolled)
    with custody(enrolled) as checkpoint:
        fence._WriterFence.initialize(selected, checkpoint)
        before = unchanged(enrolled)
        with fence._WriterFence.open(selected, checkpoint) as current:
            write, sync = storage._write_pending, storage._sync
            regular = storage.CURRENT

            def fail_write(directory, value, metrics):
                path = selected.directory / storage.PENDING
                path.write_bytes(b'{"unconfirmed":')
                path.chmod(0o600)
                raise OSError(errno.EIO, "controlled partial write")

            def fail_sync(descriptor, metrics):
                is_directory = stat.S_ISDIR(os.fstat(descriptor).st_mode)
                if (boundary == "file-sync" and not is_directory) or (
                    boundary in ("directory-sync", "after-sync") and is_directory
                ):
                    if boundary == "after-sync":
                        sync(descriptor, metrics)
                    raise OSError(errno.EIO, "controlled synchronization ambiguity")
                sync(descriptor, metrics)

            def fail_replace(*args, **kwargs):
                raise OSError(errno.EIO, "controlled replacement failure")

            if boundary == "write":
                monkeypatch.setattr(storage, "_write_pending", fail_write)
            elif boundary == "replace":
                monkeypatch.setattr(
                    fence, "os", SimpleNamespace(**{**vars(os), "replace": fail_replace})
                )
            else:
                monkeypatch.setattr(storage, "_sync", fail_sync)
            with pytest.raises(OSError, match="controlled"):
                current.begin()
            retained = snapshot(selected.directory)
            with pytest.raises(ContractError, match="unavailable"):
                current.begin()
            assert snapshot(selected.directory) == retained
            assert unchanged(enrolled) == before
            assert not checkpoint._poisoned and checkpoint._exclusive
            monkeypatch.setattr(storage, "_write_pending", write)
            monkeypatch.setattr(storage, "_sync", sync)
            if boundary in ("directory-sync", "after-sync"):
                assert set(retained) == {regular}
                with fence._WriterFence.open(selected, checkpoint) as next_handle:
                    assert next_handle.read()["phase"] == "active"
                    with pytest.raises(ContractError, match="active"):
                        next_handle.begin()
            else:
                assert set(retained) == {regular, storage.PENDING}
                assert json.loads((selected.directory / regular).read_bytes())["phase"] == "ready"
                with pytest.raises(ContractError, match="incomplete"):
                    fence._WriterFence.open(selected, checkpoint)
            assert snapshot(selected.directory) == retained


def _ordinary_claim(root, connection, acknowledged):
    try:
        with ordinary_enrollment(root), patch.object(fence, "_boot", lambda: BOOT):
            with (
                custody(root) as checkpoint,
                fence._WriterFence.open(binding(root), checkpoint) as current,
            ):
                value = current.begin()
                if not acknowledged:
                    os._exit(0)
                connection.send({"status": "active", "holder": value["holder"]})
                connection.recv()
    finally:
        connection.close()


@pytest.mark.parametrize("acknowledged", [True, False], ids=["creator-death", "reply-loss"])
def test_dead_creator_and_free_lock_never_retire_active_custody(enrolled, acknowledged):
    with custody(enrolled) as checkpoint:
        fence._WriterFence.initialize(binding(enrolled), checkpoint)
    before = unchanged(enrolled)
    context = multiprocessing.get_context("spawn")
    parent, child = context.Pipe()
    process = context.Process(target=_ordinary_claim, args=(enrolled, child, acknowledged))
    try:
        process.start()
        child.close()
        assert parent.poll(watchdog(15))
        if acknowledged:
            observed = parent.recv()
            assert observed["status"] == "active" and observed["holder"]["pid"] == process.pid
            retained = snapshot(enrolled / "fence")
            with pytest.raises(BlockingIOError):
                with custody(enrolled):
                    pytest.fail("another process acquired the existing anchor")
            process.terminate()
        else:
            with pytest.raises(EOFError):
                parent.recv()
            retained = snapshot(enrolled / "fence")
        process.join(timeout=watchdog(15))
        assert not process.is_alive()
        assert process.exitcode == (-signal.SIGTERM if acknowledged else 0)
        with custody(enrolled) as checkpoint:
            with fence._WriterFence.open(binding(enrolled), checkpoint) as current:
                assert current.read()["holder"]["pid"] == process.pid
                with pytest.raises(ContractError, match="active"):
                    current.begin()
        assert snapshot(enrolled / "fence") == retained
        assert unchanged(enrolled) == before
    finally:
        parent.close()
        child.close()
        if process.pid is not None:
            if process.is_alive():
                process.terminate()
            process.join(timeout=watchdog(15))
            assert not process.is_alive()
            process.close()


def test_complete_fence_work_and_rejected_retries_are_linear(enrolled, monkeypatch):
    with monkeypatch.context() as patcher:
        selected = binding(enrolled)
        real_os = fence.os
        real_store_os = storage.os
        work = {"calls": 0, "bytes": 0}

        def charged(function, *, byte_result=False, byte_input=False):
            def call(*args, **kwargs):
                result = function(*args, **kwargs)
                work["calls"] += 1
                if byte_result:
                    work["bytes"] += len(result) if isinstance(result, bytes) else result
                if byte_input:
                    work["bytes"] += len(args[0])
                return result

            return call

        for module, original in ((fence, real_os), (storage, real_store_os)):
            values = dict(vars(original))
            for name in ("open", "close", "stat", "fstat", "scandir", "replace", "fsync"):
                values[name] = charged(getattr(original, name))
            values["read"] = charged(original.read, byte_result=True)
            values["write"] = charged(original.write, byte_result=True)
            patcher.setattr(module, "os", SimpleNamespace(**values))
            patcher.setattr(module, "canonical", charged(module.canonical, byte_result=True))
            patcher.setattr(module, "strict_json", charged(module.strict_json, byte_input=True))
        walk_directory = storage._directory

        @contextmanager
        def complete_path(path, metrics):
            work["calls"] += len(path.parts)
            work["bytes"] += len(os.fsencode(path))
            with walk_directory(path, metrics) as descriptor:
                yield descriptor

        patcher.setattr(storage, "_directory", complete_path)
        observed = []
        with custody(enrolled) as checkpoint:
            metrics = {}
            fence._WriterFence.initialize(selected, checkpoint, metrics)
            with fence._WriterFence.open(selected, checkpoint, metrics) as current:
                assert current.read()["phase"] == "ready"
                assert current.begin()["phase"] == "active"
            active = (selected.directory / storage.CURRENT).read_bytes()
            assert metrics["fence_bytes_read"] == metrics["fence_bytes_parsed"]
            for attempts in (1, 4, 16, 64):
                work.update(calls=0, bytes=0)
                for _ in range(attempts):
                    with fence._WriterFence.open(selected, checkpoint) as current:
                        assert current.read()["phase"] == "active"
                        with pytest.raises(ContractError, match="active"):
                            current.begin()
                assert work["bytes"] >= 3 * attempts * len(active)
                observed.append((attempts, sum(work.values())))
            first_extent, first_work = observed[0]
            assert all(cost * first_extent <= first_work * extent for extent, cost in observed)
            success = []
            for depth in (1, 4, 16, 64):
                directory = enrolled / ("fence-" + str(depth))
                directory.mkdir(mode=0o700)
                context = replace(
                    selected, directory=directory, scope=SCOPE.joinpath(*(["part"] * depth))
                )
                metrics = {}
                work.update(calls=0, bytes=0)
                ready = fence._WriterFence.initialize(context, checkpoint, metrics)
                with fence._WriterFence.open(context, checkpoint, metrics) as current:
                    assert current.read() == ready
                    active_value = current.begin()
                extent = len(os.fsencode(context.directory)) + len(canonical(active_value))
                success.append((extent, sum(work.values())))
                assert metrics["fence_bytes_read"] == metrics["fence_bytes_parsed"]
                assert (
                    metrics["record_bytes_written"]
                    == len(canonical(ready)) + len(canonical(active_value)) + 2
                )
                assert metrics["successful_syncs"] == 4
            initial_extent, initial_cost = success[0]
            assert all(
                cost * initial_extent <= 2 * initial_cost * extent for extent, cost in success
            )
            value = json.loads(active)
            for size in (1024, 65536, 262144, 1048576):
                raw = canonical(value | {"unknown": "x" * size}) + b"\n"
                (selected.directory / storage.CURRENT).write_bytes(raw)
                metrics = {}
                work.update(calls=0, bytes=0)
                with pytest.raises(ContractError, match="format"):
                    fence._WriterFence.open(selected, checkpoint, metrics)
                assert metrics["fence_bytes_read"] == metrics["fence_bytes_parsed"] == len(raw)
                assert len(raw) <= work["bytes"] <= 3 * len(raw) + 65536
                assert (selected.directory / storage.CURRENT).read_bytes() == raw
            checkpoint_path = enrolled / "authority" / storage.CURRENT
            original_checkpoint = checkpoint_path.read_bytes()
            try:
                for size in (1024, 65536, 262144, 1048576):
                    raw = (
                        canonical(json.loads(original_checkpoint) | {"unknown": "x" * size}) + b"\n"
                    )
                    checkpoint_path.write_bytes(raw)
                    directory = enrolled / ("fence-rejected-" + str(size))
                    directory.mkdir(mode=0o700)
                    work.update(calls=0, bytes=0)
                    with pytest.raises(ContractError, match="format"):
                        fence._WriterFence.initialize(
                            replace(selected, directory=directory), checkpoint
                        )
                    assert len(raw) <= work["bytes"] <= 3 * len(raw) + 65536
                    assert snapshot(directory) == {} and checkpoint_path.read_bytes() == raw
            finally:
                checkpoint_path.write_bytes(original_checkpoint)


def test_preserved_fixed_record_format_fixture():
    raw = (ROOT / "state/fixtures/v1/owner-writer-fence.json").read_bytes()
    value = json.loads(raw)
    current = fence._WriterFence()
    current._binding = {
        "owner": copy.deepcopy(OWNER),
        "journal_id": JOURNAL,
        "anchor": {"device": 1, "inode": 2},
        "context": {"boot_id": BOOT, "scope": str(SCOPE)},
    }
    assert current._decode(raw) == {
        "format": fence.FORMAT,
        **current._binding,
        "phase": "ready",
        "holder": None,
    }
    assert value["format"] == fence.FORMAT and raw == canonical(value) + b"\n"


def test_installed_context_and_existing_guard_cannot_be_selected_by_request(enrolled):
    selected = binding(enrolled)
    with storage.CheckpointStore.open(
        enrolled / "authority", enrolled / "journal", owner=OWNER, journal_id=JOURNAL
    ) as checkpoint:
        with pytest.raises(ContractError, match="exclusive"):
            fence._WriterFence.initialize(selected, checkpoint)
        with checkpoint.locked():
            for changed in (
                replace(selected, journal_id=OWNER["id"]),
                replace(selected, boot_id=JOURNAL),
                replace(selected, scope=Path("relative")),
                replace(selected, directory=enrolled / "authority"),
            ):
                with pytest.raises((ContractError, OSError)):
                    fence._WriterFence.initialize(changed, checkpoint)
            assert checkpoint._exclusive and not checkpoint._closed
    assert snapshot(selected.directory) == {}


def test_complete_protected_path_work_is_linear(tmp_path, monkeypatch):
    real_os = storage.os
    live, journal_fds = set(), set()
    work = {"calls": 0, "bytes": 0}

    def opened(path, flags, *args, **kwargs):
        descriptor = real_os.open(path, flags, *args, **kwargs)
        assert descriptor not in live
        live.add(descriptor)
        if path == "journal" and flags & real_os.O_DIRECTORY:
            journal_fds.add(descriptor)
        work["calls"] += 1
        work["bytes"] += len(real_os.fsencode(path))
        return descriptor

    def closed(descriptor):
        assert descriptor in live
        real_os.close(descriptor)
        live.remove(descriptor)
        journal_fds.discard(descriptor)
        work["calls"] += 1

    def fstat(descriptor):
        row = real_os.fstat(descriptor)
        work["calls"] += 1
        if descriptor in journal_fds:
            return SimpleNamespace(
                **{
                    **{name: getattr(row, name) for name in dir(row) if name.startswith("st_")},
                    "st_dev": row.st_dev + 1,
                }
            )
        return row

    def metadata(descriptor, *, private):
        assert descriptor in live and stat.S_ISDIR(real_os.fstat(descriptor).st_mode)
        work["calls"] += 1

    controlled = SimpleNamespace(
        **{
            **vars(real_os),
            "open": opened,
            "close": closed,
            "fstat": fstat,
            "getresuid": lambda: (0, 0, 0),
            "getresgid": lambda: (0, 0, 0),
        }
    )
    monkeypatch.setattr(storage, "os", controlled)
    monkeypatch.setattr(fence, "os", controlled)
    monkeypatch.setattr(storage, "_directory_metadata", metadata)
    monkeypatch.setattr(fence, "_boot", lambda: BOOT)
    observations = []
    for depth in (1, 4, 16, 64):
        root = tmp_path / str(depth)
        for _ in range(depth):
            root /= "part"
        root.mkdir(mode=0o700, parents=True)
        for name in ("authority", "journal", "fence"):
            (root / name).mkdir(mode=0o700)
        selected = binding(root)
        extent = len(os.fsencode(selected.directory))
        work.update(calls=0, bytes=0)
        storage.CheckpointStore.initialize(
            root / "authority", root / "journal", owner=OWNER, journal_id=JOURNAL
        )
        with custody(root) as checkpoint:
            fence._WriterFence.initialize(selected, checkpoint)
            with fence._WriterFence.open(selected, checkpoint) as current:
                assert current.read()["phase"] == "ready"
                assert current.begin()["phase"] == "active"
            before = set(live)
            refused = root / "refused"
            refused.symlink_to(root / "fence", target_is_directory=True)
            with pytest.raises(OSError):
                fence._WriterFence.open(replace(selected, directory=refused), checkpoint)
            assert live == before
        assert not live
        assert snapshot(root / "journal") == {}
        observations.append((extent, sum(work.values())))
    initial_extent, initial_cost = observations[0]
    assert all(cost * initial_extent <= 2 * initial_cost * extent for extent, cost in observations)
