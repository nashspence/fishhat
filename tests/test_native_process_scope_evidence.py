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
    "scope": "inert fixed fixture bindings and synthetic syscall/kernel originals, with corruption controls for membership-before-exec, privilege drop, complete output and process extent, plus failed-observer cleanup with process/selector/descriptor effects replaced",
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


@pytest.mark.parametrize("change", ["none", "joined", "executed", "not-delayed"])
def test_prejoin_reader_requires_actual_interruption_before_membership(change):
    rows, config = fixture_trace()
    trace = [*rows[:5], "fstatfs(6, 0x123) = ? (DELAYED)", rows[-1]]
    if change == "joined":
        trace.insert(-1, rows[6])
    elif change == "executed":
        trace.insert(-1, rows[-2])
    elif change == "not-delayed":
        trace[5] = "fstatfs(6, 0x123) = ?"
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
    with pytest.raises(GuestBootError):
        reader.lines("<... vfork resumed>) = 124")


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
