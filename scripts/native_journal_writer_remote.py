"""Independent native journal-writer observations inside the admitted guest only."""

from __future__ import annotations

import os
import resource
import selectors
import signal
import time
from pathlib import Path
from typing import Any

from scripts.native_process_scope_remote import CANARY, ProcessScopeWitness
from scripts.validation_timeouts import Deadline

SCOPE = "disposable-guest-protected-journal-writer-lifetime-only"
TRACE_FILTER = "trace=%file,%process,%creds,%network,close,close_range,read,write,writev,fsync,fdatasync,flock,fchmod,fcntl,dup,dup2,dup3,getdents64,flistxattr,fgetxattr,fstatfs,pidfd_open,pidfd_send_signal,poll,ppoll,prctl,capset,capget,setsid,umask"
NAMES = (
    "valid",
    "stale",
    "missing",
    "scope-change",
    "journal-change",
    "authority-change",
    "fence-change",
    "death",
    "reply-loss",
    "fsync-5",
    "fsync-6",
    "fsync-7",
    "fsync-8",
    "fsync-9",
    "extent-1",
    "extent-2",
    "extent-4",
)


class JournalWriterWitness(ProcessScopeWitness):
    """Reuse qualified group/PID/trace custody, with distinct owned actors and paths."""

    def __init__(self, parent: Any) -> None:
        self.parent = parent
        self.o = type(parent)(parent.c | {"scope": SCOPE, "trace_filter": TRACE_FILTER})
        for name in ("observer", "observer_env", "launches", "context", "inputs"):
            setattr(self.o, name, getattr(parent, name))
        self.o.traces = parent.work / "journal-writer-traces"
        self.o.traces.mkdir(mode=0o700)
        self.binding = parent.context["journal_writer_scope"]
        self.contexts = parent.context["journal_writer_contexts"]
        self.root = Path(self.binding["root"])
        self.value: dict[str, Any] = self.o.result
        self.value.update(
            contexts={},
            groups=[],
            mount_operations=[],
            transport_qualified=False,
            writer_admission_qualified=False,
            retirement_qualified=False,
        )
        self.value["helper_before"] = parent.metadata(
            parent.inputs / "scripts/native_process_scope_remote.py"
        )
        self.value["writer_helper_before"] = parent.metadata(
            parent.inputs / "scripts/native_journal_writer_remote.py"
        )
        self.overlay: dict[str, Any] | None = None
        self.handles: dict[int, int] = {}
        self.groups: dict[Path, tuple[int, int]] = {}
        self.root_identity: tuple[int, int] | None = None
        self.canary: dict[str, Any] | None = None
        self.started, self.cpu = time.monotonic(), time.process_time()
        self.children_usage = resource.getrusage(resource.RUSAGE_CHILDREN)
        self.observer_usage = resource.getrusage(resource.RUSAGE_SELF)

    def snapshot(self, name: str) -> dict[str, Any]:
        context = self.contexts[name]
        return {
            role: self.o.snapshot(Path(context[role])) for role in ("authority", "journal", "fence")
        }

    def peer(self, pid: int, path: Path, *, pin: bool = False) -> dict[str, Any]:
        if pin:
            self.pin(pid)
        facts = self.alive(pid)
        self.o.native_principal(facts, self.binding["uid"], self.binding["gid"])
        assert facts["status"]["Groups"] == ""
        selected = self.parent.c["inputs"]["bindings"]["journal-writer-peer-entry"]
        expected = [selected["interpreter"]["path"], "-I", "-S", "-B", selected["program"]["path"]]
        assert facts["executable"] == selected["interpreter"]["path"]
        assert facts["executable_sha256"] == selected["interpreter"]["sha256"]
        assert (
            bytes.fromhex(facts["cmdline_hex"])
            == b"\0".join(os.fsencode(item) for item in expected) + b"\0"
        )
        proc = Path("/proc", str(pid))
        fields = dict(line.split(":", 1) for line in (proc / "status").read_text().splitlines())
        cgroup = (proc / "cgroup").read_text()
        assert fields["NoNewPrivs"].strip() == "1"
        assert cgroup == "0::/" + str(path.relative_to("/sys/fs/cgroup")) + "\n"
        descriptors = self.o.descriptors(pid)
        assert set(descriptors) == {"0", "1", "2"} and all(
            value.startswith("pipe:[") for value in descriptors.values()
        )
        assert facts["start_ticks"] == self.o.process(pid)["start_ticks"]
        return facts | {"cgroup_original": cgroup, "no_new_privs": "1", "descriptors": descriptors}

    def seed_all(self) -> None:
        for context in self.contexts.values():
            for role in ("authority", "journal", "fence"):
                path = Path(context[role])
                path.mkdir(parents=True, mode=0o700)
                path.chmod(0o700)
        actor: dict[str, Any] = self.o.spawn(
            "journal-writer-fixture-seed",
            [str(self.o.launches / "journal-writer-fixture-seed/launch")],
            traced=True,
        )
        for index, name in enumerate(NAMES):
            message = self.o.message(actor)
            assert message["stage"] == "seeded" and message["fixture_only"] is True
            assert message["journal_id"] == self.contexts[name]["journal_id"]
            if index == 0:
                self.o.observe(actor, message)
                actor["pid"] = message["pid"]
                self.pin(message["pid"])
            assert message["pid"] == actor["pid"]
            self.value["contexts"][name] = {
                "seed_actor": actor["label"],
                "seed_message_index": len(actor["messages"]) - 1,
                "seed": message,
                "before": self.snapshot(name),
            }
            self.o.send(actor, "close")
        self.finish(actor)

    def start_writer(
        self, name: str, label: str, *, failed: bool = False, inject: int = 0
    ) -> dict[str, Any]:
        actor: dict[str, Any] = self.o.spawn(
            label,
            [str(self.o.launches / ("journal-writer-" + name) / "launch")],
            traced=True,
            inject=f"--inject=fsync:error=EIO:when={inject}" if inject else None,
        )
        ready = self.o.message(actor)
        actor["pid"] = ready["pid"]
        actor["journal_context"] = name
        if failed:
            assert ready["stage"] == "failed"
            terminal = self.o.message(actor)
            assert terminal["stage"] == "closed"
            self.finish(actor, killed=True)
            return actor
        assert ready["stage"] == "ready"
        self.o.observe(actor, ready)
        self.pin(ready["pid"])
        path = Path(self.contexts[name]["scope"])
        self.groups[path] = self.o.identity(path)
        assert list(self.groups[path]) == ready["scope_identity"]
        initial = self.group(path)
        workloads = ready["workloads"]
        assert len(workloads) == 2 and {row["role"] for row in workloads} == {
            "leader",
            "descendant",
        }
        assert all(
            row["stage"] == "workload" and row["receiver_refused"] is True for row in workloads
        )
        assert all(set(row["descriptors"]) == {"0", "1", "2"} for row in workloads)
        peers = [self.peer(row["pid"], path, pin=True) for row in workloads]
        assert set(initial["members"]) == {row["pid"] for row in peers}
        actor["worker_facts"] = peers
        actor["initial_scope"] = initial
        return actor

    def exchange(
        self, actor: dict[str, Any], action: str, case: str, expected: str
    ) -> dict[str, Any]:
        name = actor["journal_context"]
        before = self.snapshot(name)
        self.o.send(actor, action)
        response: dict[str, Any] = self.o.message(actor)
        assert response["stage"] == expected and response["pid"] == actor["pid"]
        self.value["cases"].append(
            {
                "name": case,
                "context": name,
                "actor": actor["label"],
                "action": action,
                "message_index": len(actor["messages"]) - 1,
                "response": response,
                "before": before,
                "after": self.snapshot(name),
            }
        )
        self.parent.unchanged()
        return response

    def close_writer(self, actor: dict[str, Any]) -> dict[str, Any]:
        self.o.send(actor, "close")
        terminal = self.o.message(actor)
        assert terminal["stage"] == "closed" and terminal["pid"] == actor["pid"]
        assert all(
            row["returncode"] == -signal.SIGKILL
            and row["stdout_tail_hex"] == row["stderr_hex"] == ""
            for row in terminal["child_terminals"]
        )
        path = Path(self.contexts[actor["journal_context"]]["scope"])
        for facts in actor["worker_facts"]:
            self.absent(facts["pid"])
        assert not path.exists() and not path.is_symlink()
        if path in self.groups:
            self.value["groups"].append(
                {
                    "before": actor["initial_scope"],
                    "path": str(path),
                    "removed_by": "custodian",
                    "actor": actor["label"],
                    "absent": True,
                }
            )
            del self.groups[path]
        actor["terminal"] = terminal
        return self.finish(actor)

    def anchor_probe(self, holder: dict[str, Any]) -> dict[str, Any]:
        actor: dict[str, Any] = self.o.spawn(
            "journal-writer-anchor-contender",
            [str(self.o.launches / "journal-writer-anchor-valid/launch")],
            traced=True,
        )
        ready = self.o.message(actor)
        assert ready["stage"] == "ready"
        self.o.observe(actor, ready)
        actor["pid"] = ready["pid"]
        self.pin(ready["pid"])
        before = self.snapshot("valid")
        self.o.send(actor, "probe")
        response: dict[str, Any] = self.o.message(actor)
        assert response["stage"] == "refused" and response["errno"] in (11, 35)
        self.value["cases"].append(
            {
                "name": "held-anchor-contender",
                "context": "valid",
                "actor": actor["label"],
                "holder_actor": holder["label"],
                "action": "probe",
                "message_index": len(actor["messages"]) - 1,
                "response": response,
                "before": before,
                "after": self.snapshot("valid"),
            }
        )
        return self.finish(actor)

    def valid(self) -> None:
        actor = self.start_writer("valid", "journal-writer-valid-holder")
        self.exchange(actor, "open", "valid-open", "opened")
        self.o.send(actor, "guard")
        guarded = self.o.message(actor)
        assert guarded["stage"] == "guarded"
        before = self.snapshot("valid")
        self.anchor_probe(actor)
        self.o.send(actor, "release")
        completed = self.o.message(actor)
        assert completed["stage"] == "guard-complete"
        self.value["cases"].append(
            {
                "name": "held-guard",
                "context": "valid",
                "actor": actor["label"],
                "before": before,
                "after": self.snapshot("valid"),
                "guarded": guarded,
                "response": completed,
                "message_index": len(actor["messages"]) - 1,
            }
        )
        self.exchange(actor, "append", "valid-append", "appended")
        self.exchange(actor, "replay", "exact-replay", "replayed")
        self.exchange(actor, "changed-replay", "changed-replay", "refused")
        self.exchange(actor, "stale-predecessor", "stale-predecessor", "refused")
        self.exchange(actor, "fork", "inherited-refusal", "fork-refused")
        self.exchange(actor, "current", "parent-remains-current", "current")
        before = self.snapshot("valid")
        self.close_writer(actor)
        self.value["cases"].append(
            {
                "name": "clean-close-retains-active",
                "context": "valid",
                "actor": actor["label"],
                "before": before,
                "after": self.snapshot("valid"),
                "response": actor["terminal"],
            }
        )
        successor = self.start_writer("valid", "journal-writer-clean-close-successor")
        self.exchange(successor, "open", "clean-close-regrant-refused", "refused")
        self.close_writer(successor)

    def extents(self) -> None:
        for count in (1, 2, 4):
            name = "extent-" + str(count)
            actor = self.start_writer(name, "journal-writer-" + name)
            self.exchange(actor, "open", name + "-open", "opened")
            for index in range(count):
                self.exchange(actor, "append", name + "-append-" + str(index), "appended")
                self.exchange(actor, "replay", name + "-replay-" + str(index), "replayed")
            self.exchange(actor, "current", name + "-current", "current")
            self.close_writer(actor)

    def refusals(self) -> None:
        for name in ("stale", "missing"):
            moved = None
            if name == "missing":
                target = Path(self.contexts[name]["authority"]) / "current"
                moved = target.parent.parent / "retained-current"
                target.rename(moved)
            actor = self.start_writer(name, "journal-writer-" + name)
            self.exchange(actor, "open", name + "-open-refused", "refused")
            self.close_writer(actor)
            if moved is not None:
                assert moved.exists() and not target.exists()
                self.value["missing_checkpoint"] = {
                    "selected": str(target),
                    "retained": str(moved),
                    "retained_metadata": self.o.metadata(moved),
                    "retained_original": moved.read_bytes().hex(),
                }

    def changed_custody(self) -> None:
        for name, role in (
            ("journal-change", "journal"),
            ("authority-change", "authority"),
            ("fence-change", "fence"),
        ):
            actor = self.start_writer(name, "journal-writer-" + name)
            self.exchange(actor, "open", name + "-open", "opened")
            directory = Path(self.contexts[name][role])
            original = self.o.snapshot(directory)
            retained = directory.with_name("retained-" + directory.name)
            directory.rename(retained)
            directory.mkdir(mode=0o700)
            for path in retained.iterdir():
                if path.is_file() and not path.is_symlink():
                    target = directory / path.name
                    target.write_bytes(path.read_bytes())
                    target.chmod(0o600)
            replacement = self.o.snapshot(directory)
            self.exchange(actor, "current", name + "-refused", "refused")
            after = self.o.snapshot(directory)
            retained_after = self.o.snapshot(retained)
            for path in directory.iterdir():
                path.unlink()
            directory.rmdir()
            retained.rename(directory)
            self.exchange(actor, "current", name + "-poisoned", "refused")
            self.close_writer(actor)
            self.value.setdefault("namespace_changes", []).append(
                {
                    "name": name,
                    "role": role,
                    "original": original,
                    "replacement_before": replacement,
                    "replacement_after": after,
                    "retained_after": retained_after,
                    "restored": self.o.snapshot(directory),
                }
            )
        name = "scope-change"
        actor = self.start_writer(name, "journal-writer-scope-change")
        self.exchange(actor, "open", name + "-open", "opened")
        path = Path(self.contexts[name]["scope"])
        substitution = self.substitute_scope(path)
        self.exchange(actor, "current", name + "-refused", "refused")
        restoration = self.restore_scope()
        self.exchange(actor, "current", name + "-poisoned", "refused")
        self.close_writer(actor)
        self.value["scope_substitution"] = {
            "substitution": substitution,
            "restoration": restoration,
        }

    def uncertainty(self) -> None:
        for number in (5, 6, 7, 8, 9):
            name = "fsync-" + str(number)
            actor = self.start_writer(name, "journal-writer-" + name, inject=number)
            self.exchange(actor, "open", name + "-open", "opened")
            self.exchange(actor, "append", name + "-append-refused", "refused")
            self.exchange(actor, "current", name + "-poisoned", "refused")
            self.close_writer(actor)
            successor = self.start_writer(name, "journal-writer-" + name + "-successor")
            self.exchange(successor, "open", name + "-regrant-refused", "refused")
            self.close_writer(successor)

    def lost_custodian(self) -> None:
        for name in ("death", "reply-loss"):
            actor = self.start_writer(name, "journal-writer-" + name)
            self.exchange(actor, "open", name + "-open", "opened")
            before = self.snapshot(name)
            self.completed_stdout(actor)
            if name == "death":
                self.kill(actor["pid"])
            else:
                self.o.send(actor, "append-without-reply")
            with selectors.DefaultSelector() as selector:
                selector.register(self.handles[actor["pid"]], selectors.EVENT_READ)
                deadline = Deadline(time.monotonic() + self.o.c["child_timeout"])
                assert selector.select(deadline.remaining())
            path = Path(self.contexts[name]["scope"])
            live = [self.peer(row["pid"], path) for row in actor["worker_facts"]]
            premature = self.start_writer(
                name, "journal-writer-" + name + "-premature", failed=True
            )
            external = self.external_retire(path)
            external["actor"] = actor["label"]
            for facts in actor["worker_facts"]:
                self.absent(facts["pid"])
            self.finish(actor, killed=True)
            self.value["cases"].append(
                {
                    "name": name + "-retained-active",
                    "context": name,
                    "actor": actor["label"],
                    "before": before,
                    "after": self.snapshot(name),
                    "still_live": live,
                    "premature_actor": premature["label"],
                    "external_retirement": external,
                }
            )
            successor = self.start_writer(name, "journal-writer-" + name + "-successor")
            self.exchange(successor, "open", name + "-regrant-refused", "refused")
            self.close_writer(successor)

    def run_cases(self) -> None:
        assert set(self.contexts) == set(NAMES)
        self.root.mkdir(mode=0o700)
        self.root.chmod(0o700)
        self.root_identity = self.o.identity(self.root)
        self.value["root_before"] = self.o.metadata(self.root)
        self.value["mountinfo_original"] = Path("/proc/self/mountinfo").read_text()
        self.canary = self.o.spawn(
            "journal-writer-unrelated-canary",
            [
                "/usr/bin/python3",
                "-I",
                "-S",
                "-B",
                "-c",
                CANARY,
                str(round(self.o.c["observation_timeout"])),
            ],
        )
        ready = self.o.message(self.canary)
        assert ready["stage"] == "ready"
        self.o.observe(self.canary, ready)
        self.canary["pid"] = ready["pid"]
        self.pin(ready["pid"])
        self.value["canary_before"] = self.alive(ready["pid"])
        self.seed_all()
        self.valid()
        self.extents()
        self.refusals()
        self.changed_custody()
        self.uncertainty()
        self.lost_custodian()
        for name in NAMES:
            self.value["contexts"][name]["after"] = self.snapshot(name)
        self.value["canary_after"] = self.alive(ready["pid"])
        assert self.value["canary_before"] == self.value["canary_after"]
        self.o.send(self.canary, "close")
        self.finish(self.canary)
        self.value["status"] = "observed"

    def run(self) -> dict[str, Any]:
        try:
            self.run_cases()
        except BaseException as error:
            self.value["primary_error"] = {"stage": "journal-writer", "type": type(error).__name__}
        finally:
            self.cleanup()
            self.value["writer_helper_after"] = self.parent.metadata(
                self.parent.inputs / "scripts/native_journal_writer_remote.py"
            )
            assert self.value["writer_helper_before"] == self.value["writer_helper_after"]
            children = resource.getrusage(resource.RUSAGE_CHILDREN)
            observer = resource.getrusage(resource.RUSAGE_SELF)
            self.value["statistics"] = {
                "non_contractual": True,
                "scope": "journal-writer-observer-extension-and-waited-children; parent guest scope also includes this work",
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
    witness = JournalWriterWitness(parent)
    parent.result["journal_writer"] = witness.value
    witness.run()
    assert witness.value["status"] == "observed" and witness.value["primary_error"] is None
