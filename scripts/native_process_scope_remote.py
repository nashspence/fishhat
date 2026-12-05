"""Independent root observer extension, executed only in the admitted guest."""

from __future__ import annotations

import ctypes
import json
import math
import os
import re
import resource
import select
import selectors
import signal
import stat
import time
from pathlib import Path
from typing import Any

from scripts.validation_timeouts import Deadline

SCOPE = "disposable-guest-protected-process-subtree-only"
TRACE_FILTER = "trace=%file,%process,%creds,close,close_range,read,write,writev,fcntl,flistxattr,fgetxattr,fstatfs,pidfd_open,pidfd_send_signal,poll,ppoll,prctl,capset,capget,setsid,umask"
PREJOIN_STOP = "--inject=fstatfs:signal=SIGSTOP:when=1"
CANARY = r"""import json,os,signal,sys
signal.alarm(int(sys.argv[1]))
print(json.dumps({"stage":"ready","pid":os.getpid()},sort_keys=True),flush=True)
assert sys.stdin.readline()=="close\n"
"""


class ProcessScopeWitness:
    def __init__(self, parent: Any) -> None:
        self.parent = parent
        self.o = type(parent)(parent.c | {"scope": SCOPE, "trace_filter": TRACE_FILTER})
        for name in ("observer", "observer_env", "launches"):
            setattr(self.o, name, getattr(parent, name))
        self.o.traces = parent.work / "scope-traces"
        self.o.traces.mkdir(mode=0o700)
        self.binding = parent.context["process_scope"]
        self.root = Path(self.binding["root"])
        self.value: dict[str, Any] = self.o.result
        self.value["helper_before"] = parent.metadata(
            parent.inputs / "scripts/native_process_scope_remote.py"
        )
        self.value["groups"] = []
        self.value["mount_operations"] = []
        self.overlay: dict[str, Any] | None = None
        self.handles: dict[int, int] = {}
        self.groups: dict[Path, tuple[int, int]] = {}
        self.root_identity: tuple[int, int] | None = None
        self.canary: dict[str, Any] | None = None
        self.started = time.monotonic()
        self.cpu = time.process_time()
        self.children_usage = resource.getrusage(resource.RUSAGE_CHILDREN)
        self.observer_usage = resource.getrusage(resource.RUSAGE_SELF)

    def observe_until(self, predicate: Any) -> None:
        deadline = Deadline(time.monotonic() + self.o.c["child_timeout"])
        while not predicate():
            remaining = deadline.remaining()
            if not remaining:
                raise TimeoutError("native scope observation unavailable")
            time.sleep(min(0.01, remaining))

    def group(self, path: Path, *, descriptor: int | None = None) -> dict[str, Any]:
        access = path
        if descriptor is None:
            identity = self.o.identity(path)
            assert identity == self.groups[path]
            metadata = self.o.metadata(path)
        else:
            assert self.overlay is not None and descriptor == self.overlay["descriptor"]
            info = os.fstat(descriptor)
            assert stat.S_ISDIR(info.st_mode)
            assert (info.st_dev, info.st_ino) == self.overlay["original_identity"]
            metadata = {
                "device": info.st_dev,
                "inode": info.st_ino,
                "uid": info.st_uid,
                "gid": info.st_gid,
                "mode": stat.S_IMODE(info.st_mode),
                "kind": "directory",
                "links": info.st_nlink,
                "mtime_ns": info.st_mtime_ns,
                "ctime_ns": info.st_ctime_ns,
            }
            access = Path("/proc/self/fd") / str(descriptor)
        assert metadata["uid"] == metadata["gid"] == 0 and metadata["mode"] == 0o700
        raw = (access / "cgroup.events").read_text()
        events = {}
        for line in raw.splitlines():
            key, value = line.split(" ")
            assert key in ("populated", "frozen") and key not in events and value in ("0", "1")
            events[key] = int(value)
        assert set(events) == {"populated", "frozen"}
        members = (access / "cgroup.procs").read_text()
        pids = [int(value) for value in members.splitlines()]
        assert len(pids) == len(set(pids))
        return {
            "path": str(path),
            "metadata": metadata,
            "events_original": raw,
            "events": events,
            "members_original": members,
            "members": pids,
        }

    def pin(self, pid: int) -> None:
        assert type(pid) is int and pid > 1 and pid not in self.handles
        self.handles[pid] = os.pidfd_open(pid)

    def alive(self, pid: int) -> dict[str, Any]:
        handle = self.handles[pid]
        poll = select.poll()
        poll.register(handle, select.POLLIN)
        assert poll.poll(0) == []
        facts: dict[str, Any] = self.o.process(pid)
        return facts

    def absent(self, pid: int) -> None:
        handle = self.handles[pid]
        with selectors.DefaultSelector() as selector:
            selector.register(handle, selectors.EVENT_READ)
            deadline = Deadline(time.monotonic() + self.o.c["child_timeout"])
            assert selector.select(deadline.remaining())
        self.observe_until(lambda: not Path("/proc", str(pid)).exists())

    def kill(self, pid: int, number: int = signal.SIGKILL) -> None:
        signal.pidfd_send_signal(self.handles[pid], number)

    def start(self, label: str, *, prejoin: bool = False) -> dict[str, Any]:
        actor: dict[str, Any] = self.o.spawn(
            label,
            [str(self.o.launches / "scope-custodian/launch")],
            traced=True,
            inject=PREJOIN_STOP if prejoin else None,
        )
        message = self.o.message(actor)
        assert message["stage"] == "ready"
        self.o.observe(actor, message)
        actor["pid"] = message["pid"]
        self.pin(message["pid"])
        return actor

    def send(self, actor: dict[str, Any], action: str, case: str) -> None:
        self.o.send(actor, json.dumps({"action": action, "case": case}, sort_keys=True))

    def command(
        self, actor: dict[str, Any], action: str, case: str, expected: str
    ) -> dict[str, Any]:
        self.send(actor, action, case)
        value: dict[str, Any] = self.o.message(actor)
        assert value["stage"] == expected and value["pid"] == actor["pid"]
        return value

    def completed_stdout(self, actor: dict[str, Any]) -> None:
        """Wait for complete traced writes before deliberately killing their owner."""
        expected = bytes(actor["stdout"])
        assert actor["traced"] and expected and not actor["buffer"]
        path = self.o.traces / (actor["label"] + "." + str(actor["pid"]))
        deadline = Deadline(time.monotonic() + self.o.c["child_timeout"])
        offset = 0
        pieces: list[bytes] = []
        pending: bytes | None = None
        with path.open("rb") as stream:
            while offset < len(expected):
                remaining = deadline.remaining()
                if not remaining:
                    raise TimeoutError("custodian stdout trace completion unavailable")
                # Read each appended byte once. This page bounds individual reads,
                # including lines larger than one page, without limiting extent.
                piece = stream.readline(65536)
                if not piece:
                    time.sleep(min(0.01, remaining))
                    continue
                pieces.append(piece)
                if not piece.endswith(b"\n"):
                    continue
                line = b"".join(pieces).removesuffix(b"\n")
                pieces.clear()
                if line.startswith(b"<... write resumed>"):
                    assert pending is not None, "unpaired custodian stdout write"
                    line = pending + line.removeprefix(b"<... write resumed>")
                    pending = None
                elif not line.startswith(b"write(1,"):
                    continue
                else:
                    assert pending is None, "overlapping custodian stdout writes"
                if line.endswith(b" <unfinished ...>"):
                    pending = line.removesuffix(b" <unfinished ...>")
                    continue
                match = re.fullmatch(
                    rb'write\(1, "((?:\\x[0-9a-f]{2})*)", ([0-9]+)\)\s+=\s+([0-9]+)',
                    line,
                )
                assert match is not None, "custodian stdout write completion unconfirmed"
                payload = bytes.fromhex(match[1].decode().replace("\\x", ""))
                assert len(payload) == int(match[2]) == int(match[3]), "partial custodian stdout"
                end = offset + len(payload)
                assert end <= len(expected) and expected[offset:end] == payload
                offset = end

    def stopped(self, actor: dict[str, Any], pid: int) -> dict[str, Any]:
        observed: dict[str, Any] = {}
        marker = b"--- stopped by SIGSTOP ---\n"
        trace = self.o.traces / (actor["label"] + "." + str(pid))

        def available() -> bool:
            assert actor["process"].poll() is None
            raw = Path("/proc", str(pid), "status").read_text()
            fields = {line.split(":", 1)[0]: line for line in raw.splitlines() if ":" in line}
            state, tracer = fields["State"], fields["TracerPid"]
            # PTRACE_LISTEN preserves a group stop while /proc can report a
            # tracing stop. Neither state alone identifies the injected stop.
            if state.split() not in (
                ["State:", "T", "(stopped)"],
                ["State:", "t", "(tracing", "stop)"],
            ):
                return False
            if tracer.split() != ["TracerPid:", str(actor["process"].pid)]:
                return False
            try:
                with trace.open("rb") as stream:
                    stream.seek(max(0, stream.seek(0, os.SEEK_END) - len(marker)))
                    tail = stream.read(len(marker))
            except FileNotFoundError:
                return False
            if tail != marker:
                return False
            # Capture the expensive identity only after the exact stopped tail;
            # complete original traces remain checked after the actor exits.
            facts = self.alive(pid)
            assert actor["process"].poll() is None
            observed.update(
                pid=pid,
                start_ticks=facts["start_ticks"],
                state_original=state,
                tracer_pid_original=tracer,
                trace_tail_original=tail.decode(),
            )
            return True

        self.observe_until(available)
        return observed

    def commission(
        self, actor: dict[str, Any], case: str, *, prejoin: bool = False
    ) -> dict[str, Any]:
        injected: dict[str, Any] = {}
        if prejoin:
            self.send(actor, "commission", case)
            # The fixed custodian checks cgroupfs before it starts the entry.
            # Resume only its pinned, independently observed first injected stop.
            injected["injected_stop"] = self.stopped(actor, actor["pid"])
            self.kill(actor["pid"], signal.SIGCONT)
            message = self.o.message(actor)
            assert message["stage"] == "commissioned" and message["pid"] == actor["pid"]
        else:
            message = self.command(actor, "commission", case, "commissioned")
        path = self.root / case
        self.groups[path] = self.o.identity(path)
        state = self.group(path)
        assert state["events"]["populated"] == 0 and state["members"] == []
        return {"message": message, "state": state, **injected}

    def workload(self, pid: int, path: Path, *, pin: bool = False) -> dict[str, Any]:
        if pin:
            self.pin(pid)
        facts = self.alive(pid)
        self.o.native_principal(facts, self.binding["uid"], self.binding["gid"])
        assert facts["status"]["Groups"] == ""
        selected = self.parent.c["inputs"]["bindings"]["scope-entry"]
        assert facts["executable"] == selected["interpreter"]["path"]
        assert facts["executable_sha256"] == selected["interpreter"]["sha256"]
        expected = [
            selected["interpreter"]["path"],
            "-I",
            "-S",
            "-B",
            selected["program"]["path"],
            path.name,
        ]
        assert (
            bytes.fromhex(facts["cmdline_hex"])
            == b"\0".join(os.fsencode(v) for v in expected) + b"\0"
        )
        proc = Path("/proc", str(pid))
        fields = dict(line.split(":", 1) for line in (proc / "status").read_text().splitlines())
        assert fields["NoNewPrivs"].strip() == "1"
        cgroup = (proc / "cgroup").read_text()
        assert cgroup == "0::/" + str(path.relative_to("/sys/fs/cgroup")) + "\n"
        descriptors = self.o.descriptors(pid)
        assert set(descriptors) == {"0", "1", "2"}
        assert all(value.startswith("pipe:[") for value in descriptors.values())
        assert facts["start_ticks"] == self.o.process(pid)["start_ticks"]
        return facts | {
            "cgroup_original": cgroup,
            "no_new_privs": fields["NoNewPrivs"].strip(),
            "descriptors": descriptors,
        }

    def launch(self, actor: dict[str, Any], case: str, count: int) -> dict[str, Any]:
        message = self.command(actor, "launch", case, "launched")
        claims = message["workloads"]
        assert len(message["children"]) == count and len(claims) == count * 2
        path = self.root / case
        state = self.group(path)
        assert state["events"] == {"populated": 1, "frozen": 0}
        assert {row["pid"] for row in claims} == set(state["members"])
        facts = [self.workload(row["pid"], path, pin=True) for row in claims]
        by_pid = {row["pid"]: row for row in facts}
        leaders = [row for row in claims if row["role"] == "leader"]
        descendants = [row for row in claims if row["role"] == "descendant"]
        assert len(leaders) == len(descendants) == count
        leader_ids = set(message["children"])
        assert len(leader_ids) == count and {row["pid"] for row in leaders} == leader_ids
        for row in leaders:
            assert by_pid[row["pid"]]["parent_pid"] == actor["pid"]
            assert by_pid[row["pid"]]["session"] == row["pid"]
        for row in descendants:
            assert by_pid[row["pid"]]["parent_pid"] in leader_ids
            assert by_pid[row["pid"]]["session"] == row["pid"]
        return {"message": message, "state": state, "facts": facts}

    def finish(self, actor: dict[str, Any], *, killed: bool = False) -> dict[str, Any]:
        child = actor["process"]
        deadline = Deadline(time.monotonic() + self.o.c["child_timeout"])
        output, error = child.communicate(timeout=deadline.remaining())
        actor["stdout"].extend(output)
        assert not bytes(actor["buffer"]) + output, "unconsumed root actor output"
        assert killed or (child.returncode == 0 and error == b"")
        traces = []
        for path in self.o.traces.glob(actor["label"] + ".*"):
            pid = int(path.name.rsplit(".", 1)[1])
            self.observe_until(lambda pid=pid: not Path("/proc", str(pid)).exists())
            traces.append(
                {
                    "pid": pid,
                    "metadata": self.o.metadata(path),
                    "original": path.read_text(),
                    "absent": True,
                }
            )
        assert bool(traces) == actor["traced"]
        for pid, _ in actor["pidfds"]:
            self.absent(pid)
        record = {
            key: value
            for key, value in actor.items()
            if key not in ("process", "buffer", "stdout", "pidfds", "finished")
        } | {
            "tracer_or_process_pid": child.pid,
            "returncode": child.returncode,
            "stdout": bytes(actor["stdout"]).decode(),
            "stderr": error.decode(),
            "trace_originals": traces,
            "joined": True,
            "processes_absent": True,
        }
        actor["finished"] = True
        self.value["actors"].append(record)
        return record

    def retire(self, actor: dict[str, Any], case: str, launched: dict[str, Any]) -> dict[str, Any]:
        excluded = self.command(actor, "exclude", case, "excluded")
        state = self.group(self.root / case)
        assert state["events"]["populated"] == 0 and state["members"] == []
        for facts in launched["facts"]:
            self.absent(facts["pid"])
        refused = self.command(actor, "launch", case, "refused")
        closed = self.command(actor, "close", case, "closed")
        assert len(closed["child_terminals"]) == len(launched["message"]["children"])
        assert all(
            row["returncode"] == -signal.SIGKILL
            and row["stdout_tail_hex"] == row["stderr_hex"] == ""
            for row in closed["child_terminals"]
        )
        self.value["groups"].append(state | {"removed_by": "custodian", "absent": True})
        assert not (self.root / case).exists()
        del self.groups[self.root / case]
        self.send(actor, "quit", case)
        finished = self.finish(actor)
        return {
            "excluded": excluded,
            "empty": state,
            "fenced": refused,
            "closed": closed,
            "actor": finished["label"],
        }

    def surviving_pulse(self, actor: dict[str, Any], case: str, pid: int) -> dict[str, Any]:
        before = self.workload(pid, self.root / case)
        self.kill(pid, signal.SIGUSR1)
        pulse = self.command(actor, "collect", case, "collected")
        assert pulse["workload"] == {"pid": pid, "stage": "pulse"}
        after = self.workload(pid, self.root / case)
        assert before["start_ticks"] == after["start_ticks"]
        return {"before": before, "pulse": pulse, "after": after}

    def external_retire(self, path: Path) -> dict[str, Any]:
        before = self.group(path)
        (path / "cgroup.kill").write_text("1\n")
        self.observe_until(lambda: self.group(path)["events"]["populated"] == 0)
        after = self.group(path)
        assert after["members"] == []
        assert self.o.identity(path) == self.groups[path]
        path.rmdir()
        del self.groups[path]
        row = {
            "before": before,
            "after": after,
            "removed_by": "independent-observer",
            "absent": not path.exists(),
        }
        assert row["absent"]
        self.value["groups"].append(row)
        return row

    def ordinary_case(self, case: str, count: int = 1) -> None:
        started = time.monotonic_ns()
        actor = self.start(case)
        commissioned = self.commission(actor, case)
        launched = self.launch(actor, case, count)
        row: dict[str, Any] = {"name": case, "commission": commissioned, "launch": launched}
        if case == "leader-loss":
            leader = launched["message"]["children"][0]
            self.kill(leader)
            with selectors.DefaultSelector() as selector:
                selector.register(self.handles[leader], selectors.EVENT_READ)
                deadline = Deadline(time.monotonic() + self.o.c["child_timeout"])
                assert selector.select(deadline.remaining())
            descendant = next(
                v["pid"] for v in launched["message"]["workloads"] if v["role"] == "descendant"
            )
            row["surviving_work"] = self.surviving_pulse(actor, case, descendant)
        elif case == "suspended":
            path = self.root / case
            (path / "cgroup.freeze").write_text("1\n")
            self.observe_until(lambda: self.group(path)["events"]["frozen"] == 1)
            row["suspended"] = self.group(path)
            (path / "cgroup.freeze").write_text("0\n")
            self.observe_until(lambda: self.group(path)["events"]["frozen"] == 0)
            pid = launched["message"]["children"][0]
            row["resumed_work"] = self.surviving_pulse(actor, case, pid)
            (path / "cgroup.freeze").write_text("1\n")
            self.observe_until(lambda: self.group(path)["events"]["frozen"] == 1)
            row["suspended_before_retirement"] = self.group(path)
        if case == "boundary-denied":
            attempted = self.command(actor, "untrusted-entry", case, "entry-attempted")
            assert attempted["returncode"] == 126 and attempted["stdout_hex"] == ""
            assert bytes.fromhex(attempted["stderr_hex"]) == b"Protected scope unavailable\n"
            row["untrusted_entry"] = attempted
            row["still_live"] = [
                self.workload(facts["pid"], self.root / case) for facts in launched["facts"]
            ]
        row["retirement"] = self.retire(actor, case, launched)
        row["elapsed_ns"] = time.monotonic_ns() - started
        self.value["cases"].append(row)

    def contender(self) -> None:
        case = "contender"
        actors = [self.start("contender-" + str(index)) for index in (1, 2)]
        for actor in actors:
            self.send(actor, "commission", case)
        replies = [self.o.message(actor) for actor in actors]
        assert sorted(row["stage"] for row in replies) == ["commissioned", "refused"]
        winner = next(
            actor
            for actor, reply in zip(actors, replies, strict=True)
            if reply["stage"] == "commissioned"
        )
        loser = next(actor for actor in actors if actor is not winner)
        self.groups[self.root / case] = self.o.identity(self.root / case)
        commissioned = self.group(self.root / case)
        launched = self.launch(winner, case, 1)
        refused = self.command(loser, "commission", case, "refused")
        live = [self.workload(row["pid"], self.root / case) for row in launched["facts"]]
        self.send(loser, "quit", case)
        self.finish(loser)
        self.value["cases"].append(
            {
                "name": case,
                "commission": replies,
                "initial_state": commissioned,
                "both_commands_sent_before_read": True,
                "winner": winner["label"],
                "loser": loser["label"],
                "premature_reuse": refused,
                "still_live": live,
                "launch": launched,
                "retirement": self.retire(winner, case, launched),
            }
        )

    def mount_call(self, operation: str, path: Path, source: Path | None = None) -> None:
        # Only the admitted disposable guest observer invokes these native calls.
        libc = ctypes.CDLL(None, use_errno=True)
        ctypes.set_errno(0)
        if operation == "bind":
            assert source is not None
            call = libc.mount
            call.argtypes = [
                ctypes.c_char_p,
                ctypes.c_char_p,
                ctypes.c_char_p,
                ctypes.c_ulong,
                ctypes.c_void_p,
            ]
            call.restype = ctypes.c_int
            result = call(os.fsencode(source), os.fsencode(path), None, 4096, None)
        else:
            assert operation == "unmount" and source is None
            call = libc.umount2
            call.argtypes = [ctypes.c_char_p, ctypes.c_int]
            call.restype = ctypes.c_int
            result = call(os.fsencode(path), 0)
        error = ctypes.get_errno() if result else 0
        self.value["mount_operations"].append(
            {
                "operation": operation,
                "target": str(path),
                "source": str(source) if source is not None else None,
                "returncode": result,
                "errno": error,
            }
        )
        if result:
            raise OSError(error, "owned scope substitution unavailable")

    def substitute_scope(self, path: Path) -> dict[str, Any]:
        assert self.overlay is None
        backing = path.with_name("replacement-" + path.name)
        backing.mkdir(mode=0o700)
        backing.chmod(0o700)
        self.groups[backing] = self.o.identity(backing)
        descriptor = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
        self.overlay = {
            "path": path,
            "backing": backing,
            "descriptor": descriptor,
            "original_identity": self.groups[path],
            "backing_identity": self.groups[backing],
            "mounted": False,
        }
        before = Path("/proc/self/mountinfo").read_text()
        self.mount_call("bind", path, backing)
        self.overlay["mounted"] = True
        self.groups[path] = self.groups[backing]
        assert self.o.identity(path) == self.groups[backing] != self.overlay["original_identity"]
        return {
            "mountinfo_before": before,
            "mountinfo_substituted": Path("/proc/self/mountinfo").read_text(),
            "backing": str(backing),
            "descriptor": descriptor,
            "descriptor_target": os.readlink(Path("/proc/self/fd") / str(descriptor)),
            "retained": self.group(path, descriptor=descriptor),
            "replacement": self.group(path),
        }

    def restore_scope(self) -> dict[str, Any] | None:
        overlay = self.overlay
        if overlay is None:
            return None
        path, backing = overlay["path"], overlay["backing"]
        current = self.o.identity(path)
        if current == overlay["backing_identity"]:
            rows = [line.split() for line in Path("/proc/self/mountinfo").read_text().splitlines()]
            selected = [row for row in rows if row[4] == str(path)]
            assert len(selected) == 1
            row = selected[0]
            assert row[3] == "/" + str(backing.relative_to("/sys/fs/cgroup"))
            assert row[row.index("-") + 1] == "cgroup2"
            self.mount_call("unmount", path)
        else:
            assert not overlay["mounted"] and current == overlay["original_identity"]
        assert self.o.identity(path) == overlay["original_identity"]
        self.groups[path] = overlay["original_identity"]
        restored = self.group(path)
        after = Path("/proc/self/mountinfo").read_text()
        assert not any(line.split()[4] == str(path) for line in after.splitlines())
        os.close(overlay["descriptor"])
        self.overlay = None
        return {"state": restored, "mountinfo_restored": after, "descriptor_closed": True}

    def lost_custody(self, *, changed: bool) -> None:
        case = "changed-identity" if changed else "custodian-loss"
        actor = self.start(case)
        commissioned = self.commission(actor, case)
        launched = self.launch(actor, case, 1)
        row: dict[str, Any] = {"name": case, "commission": commissioned, "launch": launched}
        path = self.root / case
        if changed:
            row["substitution"] = self.substitute_scope(path)
            row["replacement"] = row["substitution"]["replacement"]
            row["retained"] = row["substitution"]["retained"]
            row["refused_launch"] = self.command(actor, "launch", case, "refused")
            row["refused_exclusion"] = self.command(actor, "exclude", case, "refused")
        self.completed_stdout(actor)
        self.kill(actor["pid"])
        with selectors.DefaultSelector() as selector:
            selector.register(self.handles[actor["pid"]], selectors.EVENT_READ)
            deadline = Deadline(time.monotonic() + self.o.c["child_timeout"])
            assert selector.select(deadline.remaining())
        row["still_live"] = [self.workload(facts["pid"], path) for facts in launched["facts"]]
        contender = self.start(case + "-contender")
        row["premature_reuse"] = self.command(contender, "commission", case, "refused")
        self.send(contender, "quit", case)
        self.finish(contender)
        if changed:
            row["restoration"] = self.restore_scope()
        row["external_retirement"] = self.external_retire(path)
        for facts in launched["facts"]:
            self.absent(facts["pid"])
        if changed:
            row["replacement_retirement"] = self.external_retire(
                self.root / ("replacement-" + case)
            )
        finished = self.finish(actor, killed=True)
        row["actor"] = finished["label"]
        self.value["cases"].append(row)

    def prejoin(self) -> None:
        case = "prejoin"
        actor = self.start(case, prejoin=True)
        commissioned = self.commission(actor, case, prejoin=True)
        launched = self.command(actor, "start", case, "launched")
        assert len(launched["children"]) == 1
        pid = launched["children"][0]
        self.pin(pid)
        stopped = self.stopped(actor, pid)
        facts = self.alive(pid)
        self.o.native_principal(facts, 0, 0)
        assert (
            facts["parent_pid"] == actor["pid"]
            and facts["process_group"] == facts["session"] == pid
        )
        scope_entry = self.parent.c["inputs"]["bindings"]["scope-entry"]
        assert facts["executable"] == str(Path(self.binding["launcher"]))
        assert facts["executable_sha256"] == self.binding["launcher_sha256"]
        assert facts["executable_sha256"] != scope_entry["interpreter"]["sha256"]
        state = self.group(self.root / case)
        assert state["members"] == [] and state["events"]["populated"] == 0
        before = {
            "facts": facts,
            "stopped": stopped,
            "cgroup_original": Path("/proc", str(pid), "cgroup").read_text(),
            "scope": state,
        }
        assert (
            str((self.root / case).relative_to("/sys/fs/cgroup")) not in before["cgroup_original"]
        )
        retirement = self.retire(actor, case, {"facts": [facts], "message": launched})
        self.value["cases"].append(
            {
                "name": case,
                "commission": commissioned,
                "launch": launched,
                "before_join": before,
                "retirement": retirement,
            }
        )

    def run_cases(self) -> None:
        assert self.root.parent == Path("/sys/fs/cgroup")
        self.root.mkdir(mode=0o700)
        self.root.chmod(0o700)
        self.root_identity = self.o.identity(self.root)
        self.value["root_before"] = self.o.metadata(self.root)
        self.value["mountinfo_original"] = Path("/proc/self/mountinfo").read_text()
        self.canary = self.o.spawn(
            "unrelated-canary",
            [
                "/usr/bin/python3",
                "-I",
                "-S",
                "-B",
                "-c",
                CANARY,
                str(math.ceil(self.o.c["observation_timeout"])),
            ],
        )
        ready = self.o.message(self.canary)
        assert ready["stage"] == "ready"
        self.o.observe(self.canary, ready)
        self.canary["pid"] = ready["pid"]
        self.pin(ready["pid"])
        self.value["canary_before"] = self.alive(ready["pid"])
        for count in (1, 2, 4):
            self.ordinary_case("extent-" + str(count), count)
        for case in ("leader-loss", "suspended", "boundary-denied"):
            self.ordinary_case(case)
        self.contender()
        self.lost_custody(changed=False)
        self.lost_custody(changed=True)
        self.prejoin()
        self.value["canary_after"] = self.alive(ready["pid"])
        assert self.value["canary_before"] == self.value["canary_after"]
        self.o.send(self.canary, "close")
        self.finish(self.canary)
        self.value["status"] = "observed"

    def retire_owned_groups(self) -> None:
        try:
            self.restore_scope()
        except BaseException as error:
            self.value["cleanup_errors"].append(
                {"stage": "scope-unmount", "type": type(error).__name__}
            )
        for path in tuple(self.groups):
            if self.overlay is not None:
                break
            try:
                self.external_retire(path)
            except BaseException as error:
                self.value["cleanup_errors"].append(
                    {"stage": "scope-retire", "path": str(path), "type": type(error).__name__}
                )

    def cleanup(self) -> None:
        # Stop the pinned custodians first: a pending direct child must not enter
        # after an observer's empty-subtree observation. Unknown state stays failed.
        for actor in self.o.children:
            if actor.get("finished"):
                continue
            try:
                if "pid" in actor and actor["pid"] in self.handles:
                    try:
                        self.kill(actor["pid"])
                    except ProcessLookupError:
                        pass
                    with selectors.DefaultSelector() as selector:
                        selector.register(self.handles[actor["pid"]], selectors.EVENT_READ)
                        deadline = Deadline(time.monotonic() + self.o.c["child_timeout"])
                        assert selector.select(deadline.remaining())
                if actor["traced"] and actor["process"].poll() is None:
                    # Failure cleanup only: the exact owned tracer's exit kills
                    # every tracee, including an entry not yet reported by its
                    # dying parent. This never supplies a successful case proof.
                    actor["process"].kill()
                    deadline = Deadline(time.monotonic() + self.o.c["child_timeout"])
                    actor["process"].wait(timeout=deadline.remaining())
            except BaseException as error:
                self.value["cleanup_errors"].append(
                    {"stage": "custodian-stop", "type": type(error).__name__}
                )
        self.retire_owned_groups()
        for actor in self.o.children:
            try:
                if not actor["finished"]:
                    self.finish(actor, killed=True)
            except BaseException as error:
                self.value["cleanup_errors"].append(
                    {"stage": "actor-join", "label": actor["label"], "type": type(error).__name__}
                )
            finally:
                for _, descriptor in actor["pidfds"]:
                    os.close(descriptor)
                for stream in (
                    actor["process"].stdin,
                    actor["process"].stdout,
                    actor["process"].stderr,
                ):
                    if stream is not None:
                        stream.close()
        for descriptor in self.handles.values():
            os.close(descriptor)
        if self.root_identity is not None:
            try:
                assert self.o.identity(self.root) == self.root_identity and not self.groups
                self.root.rmdir()
                self.value["root_after"] = {
                    "path": str(self.root),
                    "identity": list(self.root_identity),
                    "absent": not self.root.exists(),
                }
                assert self.value["root_after"]["absent"]
            except BaseException as error:
                self.value["cleanup_errors"].append(
                    {"stage": "scope-parent", "type": type(error).__name__}
                )
        self.value["helper_after"] = self.parent.metadata(
            self.parent.inputs / "scripts/native_process_scope_remote.py"
        )
        assert self.value["helper_before"] == self.value["helper_after"]
        if self.value["cleanup_errors"]:
            self.value["status"] = "failed"

    def run(self) -> dict[str, Any]:
        try:
            self.run_cases()
        except BaseException as error:
            self.value["primary_error"] = {"stage": "process-scope", "type": type(error).__name__}
        finally:
            self.cleanup()
            children = resource.getrusage(resource.RUSAGE_CHILDREN)
            observer = resource.getrusage(resource.RUSAGE_SELF)
            self.value["statistics"] = {
                "non_contractual": True,
                "scope": "process-scope-observer-extension-and-waited-children; parent guest scope also includes this work",
                "elapsed_seconds": time.monotonic() - self.started,
                "observer_cpu_seconds": time.process_time() - self.cpu,
                "waited_children_cpu_seconds": children.ru_utime
                + children.ru_stime
                - self.children_usage.ru_utime
                - self.children_usage.ru_stime,
                "children_maxrss_bytes": children.ru_maxrss * 1024,
                "io_read_bytes": 512
                * (
                    children.ru_inblock
                    - self.children_usage.ru_inblock
                    + observer.ru_inblock
                    - self.observer_usage.ru_inblock
                ),
                "io_write_bytes": 512
                * (
                    children.ru_oublock
                    - self.children_usage.ru_oublock
                    + observer.ru_oublock
                    - self.observer_usage.ru_oublock
                ),
                "io_scope": "Linux rusage block-I/O deltas for observer extension and waited children; excludes cached I/O",
                "memory_scope": "maximum waited child peak since guest observer start; not aggregate or extension-only",
                "trace_bytes": sum(
                    row["metadata"]["bytes"]
                    for actor in self.value["actors"]
                    for row in actor["trace_originals"]
                ),
            }
        return self.value


def exercise(parent: Any) -> None:
    witness = ProcessScopeWitness(parent)
    parent.result["process_scope"] = witness.value
    witness.run()
    assert witness.value["status"] == "observed" and witness.value["primary_error"] is None
