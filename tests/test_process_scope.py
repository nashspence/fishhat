"""Controlled process-scope lifecycle; no administrative or cgroup action runs."""

import errno
import hashlib
import io
import os
import select
import signal
from itertools import pairwise
from types import SimpleNamespace

import pytest
from fishhat_contracts import ContractError
from fishhat_owner import process_scope as scope

CHECK_PURPOSE = {
    "purpose": "implementation",
    "authority": [
        "fishhat/owner-support/src/fishhat_owner/process_scope.py",
        "packages/fishhat-contracts/src/fishhat_contracts/contracts/workflow-journal.schema.json#/$defs/ProtocolRules",
    ],
    "scope": "controlled installed-scope lifecycle, direct-child-before-subtree ordering, permanent launch fencing, retained uncertainty and complete Python/ordinary-file work with credentials, kernel controls and process creation replaced",
    "relationship": "candidate",
    "reason": "Synthetic process handles and ordinary files exercise control flow; no native containment, exclusion, writer authority or kernel growth is qualified.",
    "claims": [],
}

BOOT = "63bac379-8ac9-4589-96fd-7b89f0d78d90"


def proxy(module, **changes):
    return SimpleNamespace(**{**vars(module), **changes})


class ControlledChild:
    def __init__(self, harness, argv, **kwargs):
        self.harness = harness
        self.pid = 10000 + len(harness.children)
        self.stdin, self.stdout, self.stderr = (io.BytesIO() for _ in range(3))
        self.joined = False
        self.pipe = None
        self.pipe_identity = None
        self.argv, self.options = argv, kwargs
        harness.children.append(self)
        (harness.binding.directory / "cgroup.events").write_bytes(b"populated 1\nfrozen 0\n")
        harness.events.append(("started", self.pid))

    def kill(self):
        self.harness.events.append(("direct-kill", self.pid))

    def wait(self, timeout):
        assert timeout > 0
        if not self.joined:
            self.joined = True
            if self.pipe is not None:
                os.write(self.pipe[1], b"x")
                os.close(self.pipe[1])
                self.pipe[1] = None
            self.harness.events.append(("joined", self.pid))
        return -signal.SIGKILL


class ControlledScope:
    def __init__(self, root):
        self.root = root
        self.events = []
        self.children = []
        self.binding = scope._InstalledScope(
            root / "scope",
            BOOT,
            root / "entry",
            hashlib.sha256(b"inert entry").hexdigest(),
            ("installation-selected-input",),
            1.0,
        )
        self.binding.launcher.write_bytes(b"inert entry")
        self.binding.launcher.chmod(0o555)
        self.canary = root / "unrelated"
        self.canary.write_bytes(b"unrelated unchanged\n")
        self.state = {"kill_completes": True, "pidfd_fails": False, "now": 0.0}

    def metadata(self, fd):
        row = os.fstat(fd)
        return SimpleNamespace(
            **{
                **{k: getattr(row, k) for k in dir(row) if k.startswith("st_")},
                "st_uid": 0,
                "st_gid": 0,
            }
        )

    def parent(self, path, metrics):
        assert path.parent == self.root
        metrics["path_components"] = metrics.get("path_components", 0) + len(path.parent.parts)
        metrics["path_bytes"] = metrics.get("path_bytes", 0) + len(os.fsencode(path.parent))
        return os.open(path.parent, scope._directory_flags())

    def create(self, name, mode, dir_fd):
        os.mkdir(name, mode=mode, dir_fd=dir_fd)
        for key, value in (
            ("cgroup.events", b"populated 0\nfrozen 0\n"),
            ("cgroup.kill", b""),
            ("cgroup.procs", b""),
        ):
            (self.binding.directory / key).write_bytes(value)
            (self.binding.directory / key).chmod(0o600)
        self.events.append("commission")

    def remove(self, name, dir_fd):
        assert name == "scope" and all(c.joined for c in self.children)
        assert (self.binding.directory / "cgroup.events").read_bytes().startswith(b"populated 0")
        for name in ("cgroup.events", "cgroup.kill", "cgroup.procs"):
            (self.binding.directory / name).unlink()
        os.rmdir("scope", dir_fd=dir_fd)
        self.events.append("retired")

    def spawn(self, argv, **kwargs):
        return ControlledChild(self, argv, **kwargs)

    def pidfd(self, pid, flags):
        assert flags == 0
        if self.state["pidfd_fails"]:
            raise OSError(errno.EMFILE, "controlled capacity refusal")
        child = next(c for c in self.children if c.pid == pid)
        child.pipe = list(os.pipe())
        row = os.fstat(child.pipe[0])
        child.pipe_identity = (row.st_dev, row.st_ino)
        return child.pipe[0]

    def send(self, fd, sig):
        assert sig == signal.SIGKILL
        child = next(c for c in self.children if c.pipe and c.pipe[0] == fd)
        if child.joined:
            raise ProcessLookupError(errno.ESRCH, "controlled exited child")
        self.events.append(("pidfd-kill", child.pid))

    def write(self, fd, raw):
        if os.readlink(f"/proc/self/fd/{fd}") == str(self.binding.directory / "cgroup.kill"):
            assert raw == b"1\n" and all(c.joined for c in self.children)
            self.events.append("group-kill")
            if self.state["kill_completes"]:
                (self.binding.directory / "cgroup.events").write_bytes(b"populated 0\nfrozen 0\n")
        return os.write(fd, raw)

    def sleep(self, seconds):
        self.state["now"] += seconds

    def close_pipes(self):
        for child in self.children:
            for fd in child.pipe or ():
                if fd is None:
                    continue
                try:
                    row = os.fstat(fd)
                except OSError:
                    continue
                if (row.st_dev, row.st_ino) == child.pipe_identity:
                    os.close(fd)


@pytest.fixture
def controlled(monkeypatch, tmp_path):
    harness = ControlledScope(tmp_path)
    monkeypatch.setattr(
        scope,
        "os",
        proxy(
            os,
            fstat=harness.metadata,
            mkdir=harness.create,
            rmdir=harness.remove,
            pidfd_open=harness.pidfd,
            write=harness.write,
        ),
    )
    monkeypatch.setattr(scope, "signal", proxy(signal, pidfd_send_signal=harness.send))
    monkeypatch.setattr(scope, "subprocess", proxy(scope.subprocess, Popen=harness.spawn))
    monkeypatch.setattr(
        scope, "time", SimpleNamespace(monotonic=lambda: harness.state["now"], sleep=harness.sleep)
    )
    monkeypatch.setattr(scope, "_administrative", lambda: None)
    monkeypatch.setattr(scope, "_boot", lambda: BOOT)
    monkeypatch.setattr(scope, "_cgroup", lambda fd: None)
    monkeypatch.setattr(scope, "_parent", harness.parent)
    yield harness
    # Only ordinary files and owned pipe identities exist in this fixture.
    harness.close_pipes()
    assert harness.canary.read_bytes() == b"unrelated unchanged\n"


def dispose(instance):
    for fd in (instance._fd, instance._parent_fd):
        os.close(fd)
    instance._closed = True


def test_direct_children_are_stopped_before_subtree_exclusion_and_scope_retirement(controlled):
    c = controlled
    instance = scope._ProcessScope.commission(c.binding)
    child = instance.launch()
    assert child.options == {
        "stdin": scope.subprocess.PIPE,
        "stdout": scope.subprocess.PIPE,
        "stderr": scope.subprocess.PIPE,
        "close_fds": True,
        "pass_fds": (int(child.argv[0].rsplit("/", 1)[1]), instance._fd),
        "cwd": "/",
        "env": {"LANG": "C.UTF-8", "LC_ALL": "C.UTF-8"},
        "start_new_session": True,
    }
    assert child.argv[1:] == [str(instance._fd), *c.binding.arguments]
    instance.exclude()
    assert c.events[-3:] == [("pidfd-kill", child.pid), ("joined", child.pid), "group-kill"]
    assert instance._excluded and instance._fenced
    with pytest.raises(ContractError, match="fenced"):
        instance.launch()
    instance.close()
    assert c.events.count("group-kill") == 1 and c.events[-1] == "retired"
    assert all(stream.closed for stream in (child.stdin, child.stdout, child.stderr))
    assert not c.binding.directory.exists()


def test_existing_scope_never_becomes_new_empty_authority(controlled):
    c = controlled
    first = scope._ProcessScope.commission(c.binding)
    before = {p.name: p.read_bytes() for p in c.binding.directory.iterdir()}
    with pytest.raises(FileExistsError):
        scope._ProcessScope.commission(c.binding)
    assert before == {p.name: p.read_bytes() for p in c.binding.directory.iterdir()}
    first.close()


def test_incomplete_subtree_cessation_fences_reuse_and_preserves_scope(controlled):
    c = controlled
    instance = scope._ProcessScope.commission(c.binding)
    child = instance.launch()
    c.state["kill_completes"] = False
    with pytest.raises(ContractError, match="uncertain"):
        instance.close()
    assert instance._fenced and not instance._excluded and child.joined
    assert c.binding.directory.exists() and "retired" not in c.events
    with pytest.raises(ContractError, match="fenced"):
        instance.launch()
    c.state["kill_completes"] = True
    instance.close()


def test_failed_pidfd_acquisition_retains_exact_direct_child_for_safe_retirement(controlled):
    c = controlled
    instance = scope._ProcessScope.commission(c.binding)
    c.state["pidfd_fails"] = True
    with pytest.raises(OSError) as error:
        instance.launch()
    assert error.value.errno == errno.EMFILE and instance._fenced
    child, handle = instance._children[0]
    assert handle is None and not child.joined
    instance.close()
    assert c.events.index(("direct-kill", child.pid)) < c.events.index("group-kill")
    assert child.joined and not c.binding.directory.exists()


@pytest.mark.parametrize("change", ["inode", "boot", "permissions", "inherited"])
def test_changed_custody_refuses_before_process_signaling_or_group_mutation(
    controlled, monkeypatch, change
):
    c = controlled
    instance = scope._ProcessScope.commission(c.binding)
    if change == "inode":
        monkeypatch.setattr(instance, "_scope_identity", (0, 0))
    elif change == "boot":
        monkeypatch.setattr(scope, "_boot", lambda: "b45139c8-3e4a-4d0c-98c2-cc5011a1c762")
    elif change == "permissions":
        c.binding.directory.chmod(0o777)
    else:
        instance._pid += 1
    before = list(c.events)
    with pytest.raises(ContractError):
        instance.exclude()
    assert c.events == before and not instance._excluded
    assert c.binding.directory.exists()
    dispose(instance)


@pytest.mark.parametrize(
    "raw",
    [
        b"",
        b"populated 0\n",
        b"populated 0\nfrozen 0\nfrozen 1\n",
        b"populated 0\nfrozen 2\n",
        b"populated 0\nfrozen 0\nextra 0\n",
    ],
    ids=["empty", "missing-frozen", "duplicate-key", "invalid-state", "unexpected-key"],
)
def test_missing_or_malformed_kernel_observation_cannot_establish_exclusion(controlled, raw):
    c = controlled
    instance = scope._ProcessScope.commission(c.binding)
    (c.binding.directory / "cgroup.events").write_bytes(raw)
    # Prevent the fixture's simulated kill from replacing the rejected record.
    c.state["kill_completes"] = False
    with pytest.raises(ContractError):
        instance.exclude()
    assert not instance._excluded and instance._fenced and c.binding.directory.exists()
    dispose(instance)


def test_bad_pidfd_poll_record_is_not_positive_cessation(controlled, monkeypatch):
    c = controlled
    instance = scope._ProcessScope.commission(c.binding)
    instance.launch()

    class Poll:
        def register(self, fd, flags):
            self.fd = fd

        def poll(self, timeout):
            return [(self.fd, select.POLLNVAL)]

    monkeypatch.setattr(scope, "select", proxy(select, poll=Poll))
    with pytest.raises(ContractError, match="cessation"):
        instance.exclude()
    assert "group-kill" not in c.events and instance._fenced and not instance._excluded
    dispose(instance)


def test_complete_scope_work_and_refused_retries_are_linear(controlled):
    c = controlled
    observations = []
    for extent in (1, 2, 4, 8):
        c.children.clear()
        metrics = {}
        instance = scope._ProcessScope.commission(c.binding, metrics)
        for _ in range(extent):
            instance.launch()
        instance.exclude()
        for _ in range(extent):
            with pytest.raises(ContractError, match="fenced"):
                instance.launch()
        instance.close()
        assert metrics["launches"] == metrics["child_handle_visits"] == extent
        assert metrics["launcher_bytes"] == extent * len(b"inert entry")
        assert metrics["argument_bytes"] == extent * len(os.fsencode(c.binding.arguments[0]))
        assert metrics["group_kill_requests"] == 1 and metrics["state_observations"] == 3
        observations.append((extent, metrics["path_components"], metrics["path_bytes"]))
    for previous, current in pairwise(observations):
        assert current[1] - previous[1] == (current[0] - previous[0]) * (
            observations[1][1] - observations[0][1]
        )
        assert current[2] - previous[2] == (current[0] - previous[0]) * (
            observations[1][2] - observations[0][2]
        )


CHECK_OVERRIDES = {
    "test_complete_scope_work_and_refused_retries_are_linear": {
        **CHECK_PURPOSE,
        "authority": [
            "fishhat/owner-support/src/fishhat_owner/process_scope.py#_ProcessScope." + name
            for name in ("commission", "launch", "exclude", "close")
        ],
        "relationship": "scoped-witness",
        "claims": [
            "engineering:owner.process-scope." + name
            for name in ("commission", "launch", "exclude", "close")
        ],
    }
}


def test_stream_close_failure_releases_remaining_owned_handles_without_regrant(controlled):
    class FailClose(io.BytesIO):
        def close(self):
            if not self.closed:
                super().close()
                raise OSError("controlled stream close failure")

    instance = scope._ProcessScope.commission(controlled.binding)
    child = instance.launch()
    child.stdin = FailClose()
    descriptors = [instance._fd, instance._parent_fd, instance._children[0][1]]
    pinned = {fd: (os.fstat(fd).st_dev, os.fstat(fd).st_ino) for fd in descriptors}
    try:
        with pytest.raises(OSError, match="stream close failure"):
            instance.close()
        assert instance._closed and instance._fenced and instance._excluded
        assert not controlled.binding.directory.exists()
        assert all(stream.closed for stream in (child.stdin, child.stdout, child.stderr))
        for fd in descriptors:
            with pytest.raises(OSError) as error:
                os.fstat(fd)
            assert error.value.errno == errno.EBADF
        with pytest.raises(ContractError, match="closed"):
            instance.launch()
    finally:
        for stream in (child.stdin, child.stdout, child.stderr):
            stream.close()
        for fd, identity in pinned.items():
            try:
                row = os.fstat(fd)
            except OSError:
                continue
            if (row.st_dev, row.st_ino) == identity:
                os.close(fd)
