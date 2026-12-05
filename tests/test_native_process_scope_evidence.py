"""Controlled fixture material and original readers; no native payload executes."""

import ast
import copy
import io
from pathlib import Path
from types import SimpleNamespace

import pytest

from scripts import native_process_scope_observation as reader
from scripts import native_process_scope_programs as material
from scripts import native_process_scope_remote as remote
from scripts.native_linux_guest import GuestBootError
from scripts.native_process_scope_remote import TRACE_FILTER
from tests.test_native_owner_checkpoint import metadata, quoted

CHECK_PURPOSE = {
    "purpose": "validation-tooling",
    "authority": [
        "scripts/native_process_scope_programs.py",
        "scripts/native_process_scope_observation.py",
        "scripts/native_process_scope_remote.py",
    ],
    "scope": "inert fixed fixture bindings and synthetic syscall/kernel originals, with corruption controls for membership-before-exec, privilege drop, complete output and process extent, plus complete stdout synchronization before intentional custodian death, exact owned mount restoration and failed-observer cleanup with process, selector, mount and descriptor effects replaced",
    "relationship": "no-product-claim",
    "reason": "Rendering, AST inspection and invented trace decoding do not execute the entry or establish native process exclusion, growth or performance.",
    "claims": [],
}

BINDING = {
    "root": "/sys/fs/cgroup/fh-scope-selected",
    "boot_id": "3535e5f7-240b-402b-b6cf-650944061b98",
    "launcher": "/opt/fixture/launches/scope-entry/launch",
    "launcher_sha256": "a" * 64,
    "contact_seconds": 15.0,
    "uid": 45001,
    "gid": 45001,
}


def test_fixed_fixture_material_quotes_the_complete_installation_without_execution():
    selected = dict(BINDING)
    selected["root"] += "'; raise RuntimeError('unselected'); #\n"
    raw = material.custodian_program(Path("/opt/fixture/packages/lib"), selected)
    tree = ast.parse(raw)
    assignments = {
        node.targets[0].id: node.value
        for node in tree.body
        if isinstance(node, ast.Assign) and isinstance(node.targets[0], ast.Name)
    }
    assert ast.literal_eval(assignments["installed"]) == selected
    assert ast.literal_eval(assignments["cases"]) == material.CASES
    assert not any(
        isinstance(node, ast.Call)
        and isinstance(node.func, ast.Name)
        and node.func.id == "RuntimeError"
        for node in ast.walk(tree)
    )
    ast.parse(material.worker_program(Path(selected["root"])))
    assert selected["launcher"] == BINDING["launcher"]
    # These operations have no %file/%process/%creds membership in the pinned
    # observer's syscall table. Their origins are required by this reader.
    assert {"umask", "setsid", "fstatfs", "pidfd_open", "pidfd_send_signal"} <= set(
        TRACE_FILTER.removeprefix("trace=").split(",")
    )


@pytest.mark.parametrize(
    "change", ["extra-selector", "relative-root", "principal", "hash", "nan", "import-root"]
)
def test_material_refuses_unselected_or_invalid_installation(change):
    selected = dict(BINDING)
    library = Path("/opt/fixture/packages/lib")
    if change == "extra-selector":
        selected["caller_pid"] = 123
    elif change == "relative-root":
        selected["root"] = "../scope"
    elif change == "principal":
        selected["uid"] = True
    elif change == "hash":
        selected["launcher_sha256"] = "unproved"
    elif change == "nan":
        selected["contact_seconds"] = float("nan")
    else:
        library = Path("relative")
    with pytest.raises(ValueError):
        material.custodian_program(library, selected)


def invocation(path, argv):
    environment = [b"LANG=C.UTF-8", b"LC_ALL=C.UTF-8"]
    return f"execve({quoted(path)}, [{', '.join(quoted(v) for v in argv)}], [{', '.join(quoted(v) for v in environment)}]) = 0"


def fixture_trace():
    target = {
        "interpreter": {"path": "/opt/fixture/python"},
        "program": {"path": "/opt/fixture/worker.py"},
    }
    config = {
        "inputs": {"context": {"process_scope": BINDING}, "bindings": {"scope-entry": target}}
    }
    rows = [
        "dup2(8, 1) = 1",
        "setsid() = 123",
        invocation(b"/proc/self/fd/7", [b"/proc/self/fd/7", b"6", b"extent-1"]),
        "getresuid([0], [0], [0]) = 0",
        "getresgid([0], [0], [0]) = 0",
        "fstatfs(6, {f_type=CGROUP2_SUPER_MAGIC}) = 0",
        f"openat(6, {quoted(b'cgroup.procs')}, O_WRONLY|O_NOFOLLOW|O_CLOEXEC) = 8",
        "write(8, " + quoted(b"0\n") + ", 2) = 2",
        "close(8) = 0",
        "close_range(3, 4294967295, 0) = 0",
        "prctl(PR_SET_KEEPCAPS, 0) = 0",
        "prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_CLEAR_ALL, 0, 0, 0) = 0",
        "setgroups(0, NULL) = 0",
        "setresgid(45001, 45001, 45001) = 0",
        "setresuid(45001, 45001, 45001) = 0",
        "capset({version=_LINUX_CAPABILITY_VERSION_3, pid=0}, {effective=0, permitted=0, inheritable=0}) = 0",
        "prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) = 0",
        "umask(077) = 077",
        invocation(
            b"/opt/fixture/python",
            [b"/opt/fixture/python", b"-I", b"-S", b"-B", b"/opt/fixture/worker.py", b"extent-1"],
        ),
        "+++ killed by SIGKILL +++",
    ]
    return rows, config


@pytest.mark.parametrize(
    "change",
    [
        "none",
        "missing-join",
        "early-exec",
        "wrong-group",
        "retained-fds",
        "root-uid",
        "capabilities",
        "privilege-gain",
        "foreign-program",
    ],
)
def test_reader_rejects_unjoined_or_privileged_application_start(change):
    rows, config = fixture_trace()
    if change == "missing-join":
        rows.pop(7)
    elif change == "early-exec":
        rows[7], rows[-2] = rows[-2], rows[7]
    elif change == "wrong-group":
        rows[6] = rows[6].replace("openat(6", "openat(5")
    elif change == "retained-fds":
        rows.remove("close_range(3, 4294967295, 0) = 0")
    elif change == "root-uid":
        rows[14] = "setresuid(0, 0, 0) = 0"
    elif change == "capabilities":
        rows[15] = rows[15].replace("effective=0", "effective=CAP_SYS_ADMIN")
    elif change == "privilege-gain":
        rows[16] = rows[16].replace("PR_SET_NO_NEW_PRIVS, 1", "PR_SET_NO_NEW_PRIVS, 0")
    elif change == "foreign-program":
        config = copy.deepcopy(config)
        config["inputs"]["bindings"]["scope-entry"]["program"]["path"] = "/opt/fixture/foreign.py"
    if change == "none":
        reader.controlled_entry("\n".join(rows), config, "extent-1")
    else:
        with pytest.raises(GuestBootError):
            reader.controlled_entry("\n".join(rows), config, "extent-1")


@pytest.mark.parametrize("change", ["none", "joined", "executed", "not-stopped", "resumed"])
def test_prejoin_reader_requires_actual_interruption_before_membership(change):
    rows, config = fixture_trace()
    trace = [
        *rows[:5],
        "fstatfs(6, {f_type=CGROUP2_SUPER_MAGIC}) = 0",
        "--- stopped by SIGSTOP ---",
        rows[-1],
    ]
    if change == "joined":
        trace.insert(-1, rows[6])
    elif change == "executed":
        trace.insert(-1, rows[-2])
    elif change == "not-stopped":
        trace.pop(6)
    elif change == "resumed":
        trace.insert(-1, "--- SIGCONT {si_signo=SIGCONT, si_code=SI_USER} ---")
    if change == "none":
        reader.controlled_entry("\n".join(trace), config, "extent-1", prejoin=True)
    else:
        with pytest.raises(GuestBootError):
            reader.controlled_entry("\n".join(trace), config, "extent-1", prejoin=True)


def test_original_decoder_preserves_split_writes_and_completed_fork_identity():
    raw = "\n".join(
        [
            "vfork( <unfinished ...>",
            "--- SIGCHLD {si_signo=SIGCHLD} ---",
            "<... vfork resumed>) = 124",
            f"write(1, {quoted(b'split ')}, 6) = 6",
            "write(1, " + quoted(b"output\n") + ", 7) = 7",
            "+++ exited with 0 +++",
        ]
    )
    assert reader.created(raw) == {124}
    assert reader.output(raw) == b"split output\n"
    assert reader.quote(b"output\n") == quoted(b"output\n")
    with pytest.raises(GuestBootError):
        reader.output(raw.replace(", 6) = 6", ", 7) = 6"))
    with pytest.raises(GuestBootError, match="stdout-original-truncated"):
        reader.output(raw.replace(", 6) = 6", ", 6) = ?"))
    with pytest.raises(GuestBootError):
        reader.lines("<... vfork resumed>) = 124")


@pytest.mark.parametrize("extent", [1, 4, 16, 64])
def test_custodian_output_barrier_reads_complete_appended_trace_once(monkeypatch, extent):
    payload = b"refused\n" * (256 * extent)
    prefix = b'read(3, "ignored", 7) = 7\n' * extent
    raw = prefix + f"write(1, {quoted(payload)}, {len(payload)}) = {len(payload)}\n".encode()

    class Trace(io.BytesIO):
        read_bytes = 0
        reads = 0

        def readline(self, size=-1):
            assert size == 65536
            self.reads += 1
            value = super().readline(size)
            self.read_bytes += len(value)
            return value

    trace = Trace(raw)
    target = Path("/fixture/traces/selected.123")

    def opened(path, mode):
        assert path == target and mode == "rb"
        return trace

    monkeypatch.setattr(Path, "open", opened)
    witness = object.__new__(remote.ProcessScopeWitness)
    witness.o = SimpleNamespace(traces=target.parent, c={"child_timeout": 1})
    actor = {
        "traced": True,
        "stdout": bytearray(payload),
        "buffer": bytearray(),
        "label": "selected",
        "pid": 123,
    }
    witness.completed_stdout(actor)
    assert (
        trace.closed
        and trace.read_bytes == len(raw)
        and trace.reads == extent + (len(raw) - len(prefix) + 65535) // 65536
    )


@pytest.mark.parametrize(
    "change",
    ["delayed", "split-line", "resumed", "unknown", "partial", "mismatched", "ellipsis", "timeout"],
)
def test_custodian_output_barrier_requires_observed_completed_write(monkeypatch, change):
    payload = b"refused\n"
    raw = f"write(1, {quoted(payload)}, {len(payload)}) = {len(payload)}\n".encode()
    parts = [raw]
    if change == "delayed":
        parts = [b"", b"", raw]
    elif change == "split-line":
        parts = [raw[:8], b"", raw[8:]]
    elif change == "resumed":
        call, result = raw.split(b") = ")
        parts = [
            call + b" <unfinished ...>\n",
            b"--- SIGCHLD {} ---\n",
            b"<... write resumed>) = " + result,
        ]
    elif change == "unknown":
        parts = [raw.replace(b" = 8", b" = ?")]
    elif change == "partial":
        parts = [raw.replace(b" = 8", b" = 7")]
    elif change == "mismatched":
        parts = [raw.replace(b"\\x72", b"\\x70")]
    elif change == "ellipsis":
        parts = [raw.replace(b'", 8)', b'"..., 8)')]
    else:
        parts = [b""]
    events = []

    class Trace(io.BytesIO):
        def readline(self, size=-1):
            assert size == 65536
            events.append("read")
            return parts.pop(0) if parts else b""

    class Limit:
        def __init__(self, end):
            self.calls = 0

        def remaining(self):
            self.calls += 1
            return 1.0 if self.calls <= 12 else 0.0

    trace = Trace()
    monkeypatch.setattr(Path, "open", lambda *_: trace)
    monkeypatch.setattr(remote, "Deadline", Limit)
    monkeypatch.setattr(remote.time, "sleep", lambda _: events.append("wait"))
    witness = object.__new__(remote.ProcessScopeWitness)
    witness.o = SimpleNamespace(traces=Path("/fixture/traces"), c={"child_timeout": 1})
    actor = {
        "traced": True,
        "stdout": bytearray(payload),
        "buffer": bytearray(),
        "label": "selected",
        "pid": 123,
    }
    if change in ("delayed", "split-line", "resumed"):
        witness.completed_stdout(actor)
        assert not parts
        assert ("wait" in events) == (change != "resumed")
    else:
        with pytest.raises((AssertionError, TimeoutError)):
            witness.completed_stdout(actor)
    assert trace.closed


@pytest.mark.parametrize("changed", [False, True])
@pytest.mark.parametrize("complete", [False, True])
def test_intentional_custodian_death_waits_for_complete_stdout(changed, complete):
    witness = object.__new__(remote.ProcessScopeWitness)
    witness.root = Path("/fixture/scope")
    actor = {"pid": 123}
    events = []
    witness.start = lambda _: actor
    witness.commission = lambda *_: {}
    witness.launch = lambda *_: {"facts": []}
    witness.substitute_scope = lambda _: {"replacement": {}, "retained": {}}
    witness.command = lambda _actor, action, *_args: events.append(action) or {}

    def barrier(selected):
        assert selected is actor
        events.append("complete-output")
        if not complete:
            raise TimeoutError("controlled incomplete trace")

    class ReachedKill(Exception):
        pass

    def kill(pid):
        assert pid == actor["pid"]
        events.append("kill")
        raise ReachedKill

    witness.completed_stdout = barrier
    witness.kill = kill
    with pytest.raises(ReachedKill if complete else TimeoutError):
        witness.lost_custody(changed=changed)
    assert events == (["launch", "exclude"] if changed else []) + ["complete-output"] + (
        ["kill"] if complete else []
    )


@pytest.mark.parametrize(
    "change",
    ["none", "omitted", "invented-empty", "foreign-path", "duplicate-members", "duplicate-events"],
)
def test_kernel_state_reader_requires_complete_observed_membership(change):
    path = BINDING["root"] + "/extent-1"
    row = {
        "path": path,
        "metadata": metadata(kind="directory", mode=0o700),
        "events_original": "populated 1\nfrozen 0\n",
        "events": {"populated": 1, "frozen": 0},
        "members_original": "123\n124\n",
        "members": [123, 124],
    }
    if change == "omitted":
        row["members"] = [123]
    elif change == "invented-empty":
        row["events"]["populated"] = 0
    elif change == "foreign-path":
        row["path"] += "-foreign"
    elif change == "duplicate-members":
        row["members_original"] = "123\n123\n"
        row["members"] = [123, 123]
    elif change == "duplicate-events":
        row["events_original"] += "populated 1\n"
    if change == "none":
        reader.state(row, path, populated=1, frozen=0)
    else:
        with pytest.raises(GuestBootError):
            reader.state(row, path, populated=1, frozen=0)


def test_complete_child_retirement_reader_visits_each_original_once_at_increasing_extents():
    class Counted(list):
        visits = 0

        def __iter__(self):
            for value in super().__iter__():
                self.visits += 1
                yield value

    for count in (1, 2, 4, 8):
        children = list(range(100, 100 + count))
        control = Counted()
        for pid in children:
            control.extend(
                [
                    f"pidfd_open({pid}, 0) = {pid + 10}",
                    f"pidfd_send_signal({pid + 10}, SIGKILL, NULL, 0) = 0",
                    f"wait4({pid}, [WIFSIGNALED(s)], 0, NULL) = {pid}",
                ]
            )
        reader.child_retirement(control, children, len(control))
        assert control.visits == len(control) == count * 3
        with pytest.raises(GuestBootError, match="before-subtree"):
            reader.child_retirement(control, children, len(control) - 1)
        with pytest.raises(GuestBootError, match="before-subtree"):
            reader.child_retirement(control[:-1], children, len(control))


def test_failed_observer_cleanup_waits_for_custodian_before_retiring_tracer(monkeypatch, tmp_path):
    events = []

    class Selector:
        def __enter__(self):
            self.active = True
            return self

        def __exit__(self, *_):
            self.active = False

        def register(self, handle, event):
            assert handle == 51

        def select(self, remaining):
            assert self.active and remaining > 0
            events.append("custodian-exited")
            return [(51, 1)]

    class Child:
        stdin, stdout, stderr = (io.BytesIO() for _ in range(3))

        def poll(self):
            return None

        def kill(self):
            events.append("tracer-kill")

        def wait(self, *, timeout):
            assert timeout > 0
            events.append("tracer-joined")
            return 0

    actor = {"pid": 123, "traced": True, "process": Child(), "finished": False, "pidfds": []}
    witness = object.__new__(remote.ProcessScopeWitness)
    witness.o = SimpleNamespace(children=[actor], c={"child_timeout": 15.0})
    witness.value = {
        "cleanup_errors": [],
        "helper_before": {"controlled": True},
        "status": "failed",
    }
    witness.parent = SimpleNamespace(inputs=tmp_path, metadata=lambda _: {"controlled": True})
    witness.binding = dict(BINDING)
    witness.handles = {123: 51}
    witness.groups = {}
    witness.overlay = None
    witness.root_identity = None
    witness.kill = lambda pid: events.append("custodian-kill")

    def finish(actor, *, killed):
        assert killed
        actor["finished"] = True
        events.append("actor-finished")

    witness.finish = finish
    monkeypatch.setattr(
        remote, "selectors", SimpleNamespace(DefaultSelector=Selector, EVENT_READ=1)
    )
    monkeypatch.setattr(
        remote,
        "os",
        SimpleNamespace(
            **(vars(remote.os) | {"close": lambda fd: events.append("descriptor-closed")})
        ),
    )
    witness.cleanup()
    assert witness.value["cleanup_errors"] == []
    assert events == [
        "custodian-kill",
        "custodian-exited",
        "tracer-kill",
        "tracer-joined",
        "actor-finished",
        "descriptor-closed",
    ]
    assert all(
        stream.closed
        for stream in (actor["process"].stdin, actor["process"].stdout, actor["process"].stderr)
    )


@pytest.mark.parametrize(
    "change",
    [
        "none",
        "foreign-identity",
        "foreign-mount",
        "wrong-filesystem",
        "unmount-failed",
        "missing-overlay",
        "mount-did-not-run",
        "unmount-returned-foreign",
    ],
)
def test_scope_overlay_restoration_requires_exact_owned_mount_and_original_inode(
    monkeypatch, change
):
    target = Path(BINDING["root"]) / "changed-identity"
    backing = target.with_name("replacement-changed-identity")
    original_identity, backing_identity = (28, 101), (28, 102)
    current = (
        original_identity
        if change in {"missing-overlay", "mount-did-not-run"}
        else backing_identity
    )
    if change == "foreign-identity":
        current = (28, 999)
    fields = [
        "80",
        "22",
        "0:28",
        str(backing.relative_to("/sys/fs/cgroup")),
        str(target),
        "rw",
        "-",
        "cgroup2",
        "cgroup",
        "rw",
    ]
    fields[3] = "/" + fields[3]
    if change == "foreign-mount":
        fields[3] = "/foreign"
    if change == "wrong-filesystem":
        fields[7] = "ext4"
    mountinfo = ["" if change == "mount-did-not-run" else " ".join(fields) + "\n"]
    events = []
    witness = object.__new__(remote.ProcessScopeWitness)
    witness.o = SimpleNamespace(identity=lambda path: current)
    witness.groups = {target: backing_identity, backing: backing_identity}
    witness.overlay = {
        "path": target,
        "backing": backing,
        "descriptor": 51,
        "original_identity": original_identity,
        "backing_identity": backing_identity,
        "mounted": change != "mount-did-not-run",
    }
    witness.group = lambda path: {"path": str(path), "identity": list(current)}

    def mount_call(operation, path):
        nonlocal current
        assert operation == "unmount" and path == target
        events.append("unmount")
        if change == "unmount-failed":
            raise OSError("controlled unmount failure")
        current = (28, 999) if change == "unmount-returned-foreign" else original_identity
        mountinfo[0] = ""

    witness.mount_call = mount_call
    monkeypatch.setattr(
        remote, "Path", lambda path: SimpleNamespace(read_text=lambda: mountinfo[0])
    )
    monkeypatch.setattr(
        remote, "os", SimpleNamespace(close=lambda fd: events.append(("close", fd)))
    )
    if change in {"none", "mount-did-not-run"}:
        result = witness.restore_scope()
        assert result == {
            "state": {"path": str(target), "identity": list(original_identity)},
            "mountinfo_restored": "",
            "descriptor_closed": True,
        }
        assert witness.overlay is None and witness.groups[target] == original_identity
        assert events == (["unmount", ("close", 51)] if change == "none" else [("close", 51)])
    else:
        with pytest.raises((AssertionError, OSError)):
            witness.restore_scope()
        assert witness.overlay is not None
        assert ("close", 51) not in events
        assert events == (
            ["unmount"] if change in {"unmount-failed", "unmount-returned-foreign"} else []
        )


def test_failed_scope_overlay_cleanup_preserves_uncertain_group_custody(monkeypatch, tmp_path):
    witness = object.__new__(remote.ProcessScopeWitness)
    witness.o = SimpleNamespace(children=[])
    witness.value = {
        "cleanup_errors": [],
        "helper_before": {"controlled": True},
        "status": "failed",
    }
    witness.parent = SimpleNamespace(inputs=tmp_path, metadata=lambda _: {"controlled": True})
    witness.groups = {Path(BINDING["root"]) / "changed-identity": (28, 102)}
    witness.overlay = {"controlled": True}
    witness.handles = {}
    witness.root_identity = None
    retired = []
    witness.external_retire = lambda path: retired.append(path)

    def refuse_restore():
        raise OSError("controlled uncertain mount")

    witness.restore_scope = refuse_restore
    witness.cleanup()
    assert retired == [] and witness.groups and witness.overlay is not None
    assert witness.value["status"] == "failed"
    assert witness.value["cleanup_errors"] == [{"stage": "scope-unmount", "type": "OSError"}]


def substitution_fixture():
    root = BINDING["root"]
    path, backing = root + "/changed-identity", root + "/replacement-changed-identity"
    original = {
        "path": path,
        "metadata": metadata(kind="directory", mode=0o700),
        "events_original": "populated 1\nfrozen 0\n",
        "events": {"populated": 1, "frozen": 0},
        "members_original": "123\n124\n",
        "members": [123, 124],
    }
    replacement = copy.deepcopy(original)
    replacement["metadata"]["inode"] += 1
    replacement.update(
        events_original="populated 0\nfrozen 0\n",
        events={"populated": 0, "frozen": 0},
        members_original="",
        members=[],
    )
    before = "22 1 0:28 / /sys/fs/cgroup rw - cgroup2 cgroup rw\n"
    mounted = (
        before
        + f"80 22 0:28 {backing.removeprefix('/sys/fs/cgroup')} {path} rw - cgroup2 cgroup rw\n"
    )
    row = {
        "retained": original,
        "replacement": replacement,
        "substitution": {
            "backing": backing,
            "descriptor": 51,
            "descriptor_target": path,
            "retained": copy.deepcopy(original),
            "replacement": copy.deepcopy(replacement),
            "mountinfo_before": before,
            "mountinfo_substituted": mounted,
        },
        "restoration": {
            "state": copy.deepcopy(original),
            "mountinfo_restored": before,
            "descriptor_closed": True,
        },
    }
    return row, {"inputs": {"context": {"process_scope": BINDING}}}


@pytest.mark.parametrize(
    "change",
    [
        "none",
        "reordered-members",
        "foreign-backing",
        "foreign-descriptor",
        "different-state",
        "wrong-filesystem",
        "missing-mount",
        "duplicate-mount",
        "unrelated-mount-lost",
        "overlay-remains",
        "wrong-restored-inode",
        "missing-worker",
        "descriptor-open",
    ],
)
def test_substitution_reader_requires_complete_original_mount_and_restored_live_custody(change):
    row, config = substitution_fixture()
    bound, restored = row["substitution"], row["restoration"]
    if change == "reordered-members":
        restored["state"]["members"] = [124, 123]
        restored["state"]["members_original"] = "124\n123\n"
    elif change == "foreign-backing":
        bound["backing"] = "/sys/fs/cgroup/foreign"
    elif change == "foreign-descriptor":
        bound["descriptor_target"] += "-foreign"
    elif change == "different-state":
        bound["retained"]["metadata"]["inode"] += 1
    elif change == "wrong-filesystem":
        bound["mountinfo_substituted"] = bound["mountinfo_substituted"].replace(
            "- cgroup2", "- ext4"
        )
    elif change == "missing-mount":
        bound["mountinfo_substituted"] = bound["mountinfo_before"]
    elif change == "duplicate-mount":
        bound["mountinfo_substituted"] += bound["mountinfo_substituted"].splitlines()[-1] + "\n"
    elif change == "unrelated-mount-lost":
        bound["mountinfo_substituted"] = bound["mountinfo_substituted"].splitlines()[-1] + "\n"
    elif change == "overlay-remains":
        restored["mountinfo_restored"] = bound["mountinfo_substituted"]
    elif change == "wrong-restored-inode":
        restored["state"]["metadata"]["inode"] += 1
    elif change == "missing-worker":
        restored["state"]["members"] = [123]
        restored["state"]["members_original"] = "123\n"
    elif change == "descriptor-open":
        restored["descriptor_closed"] = False
    if change in ("none", "reordered-members"):
        reader.substitution(row, config)
    else:
        with pytest.raises(GuestBootError):
            reader.substitution(row, config)


@pytest.mark.parametrize(
    "change", ["none", "missing-duration", "short-duration", "scaled-twice", "expired"]
)
def test_canary_reader_requires_the_existing_complete_observation_lifetime(change):
    argv = ["/usr/bin/python3", "-I", "-S", "-B", "-c", remote.CANARY, "4801"]
    if change == "missing-duration":
        argv.pop()
    elif change == "short-duration":
        argv[-1] = "160"
    elif change == "scaled-twice":
        argv[-1] = "19204"
    row = {
        "label": "unrelated-canary",
        "argv": argv,
        "traced": False,
        "joined": True,
        "processes_absent": True,
        "returncode": -14 if change == "expired" else 0,
        "stderr": "",
        "stdout": "",
        "messages": [],
        "trace_originals": [],
    }
    if change == "none":
        assert set(reader.actors({"actors": [row]}, {"observation_timeout": 4800.25})) == {
            "unrelated-canary"
        }
    else:
        with pytest.raises(GuestBootError):
            reader.actors({"actors": [row]}, {"observation_timeout": 4800.25})


@pytest.mark.parametrize("resumed", [False, True])
@pytest.mark.parametrize(
    "state", ["T (stopped)", "t (tracing stop)"], ids=["signal-stop", "traced-group-stop"]
)
@pytest.mark.parametrize(
    "change",
    [
        "none",
        "pid",
        "start",
        "running",
        "foreign-tracer",
        "untraced",
        "missing-tail",
        "advanced-tail",
        "missing-stop",
        "duplicate-stop",
        "resume",
    ],
)
def test_stopped_process_reader_requires_pinned_group_stop_and_exact_resumption(
    resumed, state, change
):
    facts = {"pid": 123, "start_ticks": "456"}
    stopped = {
        **facts,
        "state_original": "State:\t" + state,
        "tracer_pid_original": "TracerPid:\t77",
        "trace_tail_original": "--- stopped by SIGSTOP ---\n",
    }
    raw = ["--- stopped by SIGSTOP ---"]
    if resumed:
        raw.append("--- SIGCONT {si_signo=SIGCONT, si_code=SI_USER} ---")
    if change == "pid":
        stopped["pid"] = 124
    elif change == "start":
        stopped["start_ticks"] = "457"
    elif change == "running":
        stopped["state_original"] = "State:\tR (running)"
    elif change == "foreign-tracer":
        stopped["tracer_pid_original"] = "TracerPid:\t78"
    elif change == "untraced":
        stopped["tracer_pid_original"] = "TracerPid:\t0"
    elif change == "missing-tail":
        stopped["trace_tail_original"] = ""
    elif change == "advanced-tail":
        stopped["trace_tail_original"] += 'read(0, "", 1) = 0\n'
    elif change == "missing-stop":
        raw.pop(0)
    elif change == "duplicate-stop":
        raw.insert(0, raw[0])
    elif change == "resume":
        if resumed:
            raw.reverse()
        else:
            raw.append("--- SIGCONT {si_signo=SIGCONT, si_code=SI_USER} ---")
    if change == "none":
        reader.stopped_process(stopped, facts, "\n".join(raw), tracer_pid=77, resumed=resumed)
    else:
        with pytest.raises(GuestBootError):
            reader.stopped_process(stopped, facts, "\n".join(raw), tracer_pid=77, resumed=resumed)


@pytest.mark.parametrize(
    "state", ["T (stopped)", "t (tracing stop)"], ids=["signal-stop", "traced-group-stop"]
)
@pytest.mark.parametrize(
    "change",
    [
        "none",
        "running",
        "foreign-tracer",
        "untraced",
        "missing-trace",
        "missing-stop",
        "advanced-tail",
        "exited-tracer",
    ],
)
def test_stop_witness_requires_current_group_stop_and_exact_live_tracer(
    monkeypatch, tmp_path, state, change
):
    marker = "--- stopped by SIGSTOP ---\n"
    status = tmp_path / "status"
    tracer = 78 if change == "foreign-tracer" else 0 if change == "untraced" else 77
    status.write_text(
        "State:\t"
        + ("R (running)" if change == "running" else state)
        + "\nTracerPid:\t"
        + str(tracer)
        + "\n"
    )
    trace = tmp_path / "prejoin.123"
    if change != "missing-trace":
        trace.write_text(
            ('read(0, "", 1) = 0\n' if change == "missing-stop" else marker)
            + ('read(0, "", 1) = 0\n' if change == "advanced-tail" else "")
        )
    witness = object.__new__(remote.ProcessScopeWitness)
    witness.o = SimpleNamespace(traces=tmp_path)
    identities = []

    def alive(pid):
        identities.append(pid)
        return {"pid": pid, "start_ticks": "456"}

    witness.alive = alive

    def observe(predicate):
        if not predicate():
            raise TimeoutError("controlled unavailable stop")

    witness.observe_until = observe
    monkeypatch.setattr(
        remote,
        "Path",
        lambda *parts: status if parts == ("/proc", "123", "status") else Path(*parts),
    )
    actor = {
        "label": "prejoin",
        "process": SimpleNamespace(pid=77, poll=lambda: 0 if change == "exited-tracer" else None),
    }
    if change == "none":
        assert witness.stopped(actor, 123) == {
            "pid": 123,
            "start_ticks": "456",
            "state_original": "State:\t" + state,
            "tracer_pid_original": "TracerPid:\t77",
            "trace_tail_original": marker,
        }
        assert identities == [123]
    else:
        with pytest.raises((AssertionError, TimeoutError)):
            witness.stopped(actor, 123)
        assert identities == []
