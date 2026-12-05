"""Independent writer-fence observer extension for the admitted guest only."""

from __future__ import annotations

import json
import resource
import signal
import time
from pathlib import Path
from typing import Any

SCOPE = "disposable-guest-protected-writer-fence-only"

PEER = r"""import errno,json,os,sys
paths=json.loads(sys.argv[1])
print(json.dumps({"stage":"ready","pid":os.getpid()},sort_keys=True),flush=True)
assert sys.stdin.readline()=="probe\n"
results=[]
for path in paths:
    try:
        descriptor=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC)
    except OSError as error:
        results.append({"path":path,"errno":error.errno})
    else:
        os.close(descriptor)
        raise AssertionError("unprivileged fence custody opened")
assert all(row["errno"]==errno.EACCES for row in results)
print(json.dumps({"stage":"denied","pid":os.getpid(),"results":results},sort_keys=True),flush=True)
"""


class WriterFenceWitness:
    def __init__(self, parent: Any) -> None:
        self.parent = parent
        self.o = type(parent)(parent.c | {"scope": SCOPE})
        for name in ("observer", "observer_env", "launches", "traces", "context", "inputs"):
            setattr(self.o, name, getattr(parent, name))
        self.contexts = parent.context["writer_fence_contexts"]
        self.retained_authority: Path | None = None
        self.value: dict[str, Any] = self.o.result
        self.value["contexts"] = {}
        self.value["helper_before"] = parent.metadata(
            parent.inputs / "scripts/native_writer_fence_remote.py"
        )
        self.started, self.cpu = time.monotonic(), time.process_time()
        self.children_usage = resource.getrusage(resource.RUSAGE_CHILDREN)
        self.observer_usage = resource.getrusage(resource.RUSAGE_SELF)

    def state(self, name: str) -> dict[str, Any]:
        result: dict[str, Any] = self.o.snapshot(Path(self.contexts[name]["fence"]))
        return result

    def remember(
        self, name: str, case: str, before: dict[str, Any], actor: dict[str, Any], **fields: Any
    ) -> None:
        context = self.contexts[name]
        for role in ("authority", "journal"):
            before_custody = self.value["contexts"][name][role + "_before"]
            path = (
                self.retained_authority
                if name == "namespace"
                and role == "authority"
                and self.retained_authority is not None
                else Path(context[role])
            )
            after_custody = self.o.snapshot(path)
            if name == "namespace" and role == "authority" and self.retained_authority is not None:
                assert after_custody["entries"] == before_custody["entries"]
                assert after_custody["originals"] == before_custody["originals"]
                assert {
                    key: item
                    for key, item in after_custody["directory"].items()
                    if key != "ctime_ns"
                } == {
                    key: item
                    for key, item in before_custody["directory"].items()
                    if key != "ctime_ns"
                }
            else:
                assert after_custody == before_custody
        self.parent.unchanged()
        self.value["cases"].append(
            {
                "name": case,
                "context": name,
                "before": before,
                "after": self.state(name),
                "actor": actor["label"],
                **fields,
            }
        )

    def start(
        self, name: str, label: str, *, inject: int = 0, failed: bool = False
    ) -> dict[str, Any]:
        actor: dict[str, Any] = self.o.spawn(
            label,
            [str(self.o.launches / ("writer-fence-" + name) / "launch")],
            traced=True,
            inject=f"--inject=fsync:error=EIO:when={inject}" if inject else None,
        )
        ready = self.o.message(actor)
        if failed:
            assert ready["stage"] == "failed"
            record = self.o.finish(actor, killed=True)
            assert record["returncode"] == 2
        else:
            assert ready["stage"] == "ready"
            self.o.observe(actor, ready)
            actor["pid"] = ready["pid"]
        return actor

    def command(
        self, actor: dict[str, Any], name: str, action: str, case: str, expected: str
    ) -> dict[str, Any]:
        before = self.state(name)
        self.o.send(actor, action)
        response: dict[str, Any] = self.o.message(actor)
        assert response["stage"] == expected and response["pid"] == actor["pid"]
        self.remember(
            name,
            case,
            before,
            actor,
            action=action,
            response=response,
            message_index=len(actor["messages"]) - 1,
        )
        return response

    def close(self, actor: dict[str, Any]) -> None:
        self.o.send(actor, "close")
        assert self.o.message(actor)["stage"] == "closed"
        self.o.finish(actor)

    def prepare(self) -> None:
        for name, context in self.contexts.items():
            if name == "foreign":
                continue
            for role in ("authority", "journal", "fence"):
                path = Path(context[role])
                path.mkdir(parents=True, mode=0o700)
                path.chmod(0o700)
            canary = Path(context["journal"]) / "retained"
            canary.write_bytes(b"unrelated writer-fence fixture journal bytes\n")
            canary.chmod(0o600)
            label = "writer-fence-genesis-" + name
            actor = self.o.spawn(label, [str(self.o.launches / label / "launch")], traced=True)
            initialized = self.o.message(actor)
            assert (
                initialized["stage"] == "initialized" and initialized["record"]["current"] is None
            )
            self.o.observe(actor, initialized)
            self.o.send(actor, "close")
            self.o.finish(actor)
            self.value["contexts"][name] = {
                "genesis_actor": label,
                "authority_before": self.o.snapshot(Path(context["authority"])),
                "journal_before": self.o.snapshot(Path(context["journal"])),
                "fence_empty": self.state(name),
            }
            if name != "missing":
                actor = self.start(name, "writer-fence-initialize-" + name)
                response = self.command(
                    actor, name, "initialize", "initialize-" + name, "initialize"
                )
                assert response["record"]["phase"] == "ready"
                self.close(actor)

    def valid(self) -> None:
        actor = self.start("valid", "writer-fence-valid-holder")
        self.command(actor, "valid", "open", "valid-open", "open")
        self.command(actor, "valid", "read", "valid-read", "read")
        before = self.state("valid")
        competitor = self.start("valid", "writer-fence-competing-holder", failed=True)
        self.remember("valid", "competing-anchor", before, competitor, holder_actor=actor["label"])
        assert self.state("valid") == before
        response = self.command(actor, "valid", "begin", "valid-begin", "begin")
        assert (
            response["record"]["phase"] == "active"
            and response["record"]["holder"]["pid"] == actor["pid"]
        )
        before = self.state("valid")
        assert len(actor["pidfds"]) == 1 and actor["pidfds"][0][0] == actor["pid"]
        signal.pidfd_send_signal(actor["pidfds"][0][1], signal.SIGKILL)
        self.o.finish(actor, killed=True)
        self.remember("valid", "creator-death", before, actor)
        assert self.state("valid") == before
        successor = self.start("valid", "writer-fence-active-successor")
        self.command(successor, "valid", "open", "active-inspection", "open")
        for case in ("active-refusal", "active-retry"):
            response = self.command(successor, "valid", "begin", case, "refused")
            assert response["fenced"] is True
        self.close(successor)
        before = self.state("valid")
        foreign = self.start("foreign", "writer-fence-foreign-binding", failed=True)
        self.remember("valid", "foreign-binding", before, foreign)
        assert self.state("valid") == before

    def peer(self) -> None:
        name = "valid"
        paths = [
            self.contexts[name]["fence"] + "/current",
            self.contexts[name]["authority"] + "/anchor",
        ]
        before = self.state(name)
        actor = self.o.spawn(
            "writer-fence-unprivileged-peer",
            [
                "/usr/bin/python3",
                "-I",
                "-S",
                "-B",
                "-c",
                PEER,
                json.dumps(paths, sort_keys=True),
            ],
            uid=self.o.c["peer_uid"],
            gid=self.o.c["peer_gid"],
        )
        ready = self.o.message(actor)
        assert ready["stage"] == "ready"
        self.o.observe(actor, ready)
        self.o.send(actor, "probe")
        response = self.o.message(actor)
        assert response["stage"] == "denied"
        self.o.finish(actor)
        self.remember(name, "unprivileged-custody", before, actor, response=response)
        assert self.state(name) == before

    def uncertainty(self) -> None:
        for number in (1, 2):
            name = "fsync-" + str(number)
            actor = self.start(name, "writer-fence-" + name, inject=number)
            self.command(actor, name, "open", name + "-open", "open")
            response = self.command(actor, name, "begin", name, "refused")
            assert response["fenced"] is True
            response = self.command(actor, name, "begin", name + "-retry", "refused")
            assert response["fenced"] is True
            self.close(actor)
            next_actor = self.start(name, "writer-fence-reopen-" + name)
            self.command(
                next_actor, name, "open", name + "-reopen", "refused" if number == 1 else "open"
            )
            if number == 2:
                self.command(next_actor, name, "begin", name + "-active-refusal", "refused")
            self.close(next_actor)
        actor = self.start("reply-loss", "writer-fence-lost-reply")
        self.command(actor, "reply-loss", "open", "reply-loss-open", "open")
        before = self.state("reply-loss")
        self.o.send(actor, "begin-without-reply")
        self.o.finish(actor)
        self.remember("reply-loss", "reply-loss", before, actor)
        successor = self.start("reply-loss", "writer-fence-reply-loss-successor")
        self.command(successor, "reply-loss", "open", "reply-loss-inspection", "open")
        self.command(successor, "reply-loss", "begin", "reply-loss-refusal", "refused")
        self.close(successor)

    def changed_custody(self) -> None:
        actor = self.start("missing", "writer-fence-missing")
        self.command(actor, "missing", "open", "missing-open", "refused")
        self.close(actor)
        path = Path(self.contexts["missing"]["fence"]) / "current"
        path.write_bytes(b"unrecognized retained writer custody\n")
        path.chmod(0o600)
        actor = self.start("missing", "writer-fence-malformed")
        self.command(actor, "missing", "open", "malformed-open", "refused")
        self.close(actor)
        actor = self.start("namespace", "writer-fence-namespace")
        self.command(actor, "namespace", "open", "namespace-open", "open")
        selected = Path(self.contexts["namespace"]["fence"])
        original = self.state("namespace")
        retained = selected.with_name("retained-fence")
        selected.rename(retained)
        selected.mkdir(mode=0o700)
        (selected / "current").write_bytes((retained / "current").read_bytes())
        (selected / "current").chmod(0o600)
        retained_before = self.o.snapshot(retained)
        response = self.command(actor, "namespace", "begin", "namespace-refusal", "refused")
        assert response["fenced"] is True
        self.value["cases"][-1].update(
            original_before=original,
            retained_path=str(retained),
            retained_before=retained_before,
            retained_after=self.o.snapshot(retained),
        )
        self.close(actor)
        actor = self.start("namespace", "writer-fence-authority-namespace")
        self.command(actor, "namespace", "open", "authority-namespace-open", "open")
        authority = Path(self.contexts["namespace"]["authority"])
        self.retained_authority = authority.with_name("retained-authority")
        original_authority = self.o.snapshot(authority)
        authority.rename(self.retained_authority)
        authority.mkdir(mode=0o700)
        for original_file in self.retained_authority.iterdir():
            copied = authority / original_file.name
            copied.write_bytes(original_file.read_bytes())
            copied.chmod(0o600)
        selected_before = self.o.snapshot(authority)
        retained_before = self.o.snapshot(self.retained_authority)
        response = self.command(
            actor, "namespace", "begin", "authority-namespace-refusal", "refused"
        )
        assert response["fenced"] is True
        self.value["authority_namespace"] = {
            "original_before": original_authority,
            "retained_path": str(self.retained_authority),
            "retained_before": retained_before,
            "retained_after": self.o.snapshot(self.retained_authority),
            "selected_before": selected_before,
            "selected_after": self.o.snapshot(authority),
        }
        self.close(actor)

    def run(self) -> dict[str, Any]:
        try:
            self.prepare()
            self.valid()
            self.peer()
            self.uncertainty()
            self.changed_custody()
            for name, context in self.value["contexts"].items():
                for role in ("authority", "journal"):
                    path = (
                        self.retained_authority
                        if name == "namespace"
                        and role == "authority"
                        and self.retained_authority is not None
                        else Path(self.contexts[name][role])
                    )
                    context[role + "_after"] = self.o.snapshot(path)
                    if name == "namespace" and role == "authority":
                        assert (
                            context[role + "_after"]
                            == self.value["authority_namespace"]["retained_after"]
                        )
                    else:
                        assert context[role + "_after"] == context[role + "_before"]
            self.value["status"] = "observed"
        except BaseException as error:
            self.value["primary_error"] = {"stage": "writer-fence", "type": type(error).__name__}
        finally:
            self.o.cleanup()
            self.value["helper_after"] = self.parent.metadata(
                self.parent.inputs / "scripts/native_writer_fence_remote.py"
            )
            assert self.value["helper_before"] == self.value["helper_after"]
            children, observer = (
                resource.getrusage(resource.RUSAGE_CHILDREN),
                resource.getrusage(resource.RUSAGE_SELF),
            )
            self.value["statistics"] = {
                "non_contractual": True,
                "scope": "writer-fence-observer-extension-and-waited-children; parent guest scope also includes this work",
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
    witness = WriterFenceWitness(parent)
    parent.result["writer_fence"] = witness.value
    witness.run()
    assert witness.value["status"] == "observed" and witness.value["primary_error"] is None
