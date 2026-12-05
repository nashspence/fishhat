"""Inert fixed programs for the admitted disposable process-scope witness."""

from __future__ import annotations

import math
import uuid
from pathlib import Path
from typing import Any

CASES = {
    "extent-1": 1,
    "extent-2": 2,
    "extent-4": 4,
    "leader-loss": 1,
    "custodian-loss": 1,
    "suspended": 1,
    "boundary-denied": 1,
    "changed-identity": 1,
    "prejoin": 1,
    "contender": 1,
}
FIELDS = {"root", "boot_id", "launcher", "launcher_sha256", "contact_seconds", "uid", "gid"}


def selected(binding: dict[str, Any]) -> None:
    if set(binding) != FIELDS:
        raise ValueError("closed installed scope material required")
    for key in ("root", "launcher"):
        value = binding[key]
        if (
            type(value) is not str
            or not Path(value).is_absolute()
            or ".." in Path(value).parts
            or "\0" in value
        ):
            raise ValueError("absolute installed scope material required")
    if (
        str(uuid.UUID(binding["boot_id"])) != binding["boot_id"]
        or type(binding["launcher_sha256"]) is not str
        or len(binding["launcher_sha256"]) != 64
        or any(c not in "0123456789abcdef" for c in binding["launcher_sha256"])
        or type(binding["contact_seconds"]) not in (int, float)
        or not math.isfinite(binding["contact_seconds"])
        or binding["contact_seconds"] <= 0
        or any(
            type(binding[key]) is not int or not 0 < binding[key] < 2**32 - 1
            for key in ("uid", "gid")
        )
    ):
        raise ValueError("installed scope identity required")


def worker_program(root: Path) -> bytes:
    """Finite fork/detach and denied-boundary actor; never executed by ordinary tests."""
    if not root.is_absolute() or ".." in root.parts or "\0" in str(root):
        raise ValueError("absolute installed scope root required")
    return (
        "import errno,json,os,signal,sys,time\n"
        "from pathlib import Path\n"
        f"root=Path({str(root)!a})\n"
        f"cases={CASES!a}\n"
        + r"""
assert len(sys.argv)==2 and sys.argv[1] in cases
case=sys.argv[1]
assert os.geteuid()!=0 and os.getegid()!=0
def report(stage, **data):
    raw=(json.dumps({"pid":os.getpid(),"stage":stage}|data,sort_keys=True)+"\n").encode()
    assert len(raw)<4096 and os.write(1,raw)==len(raw)
signal.signal(signal.SIGUSR1, lambda *_: report("pulse"))
signal.alarm(120)
role="leader"
if os.fork()==0:
    os.setsid()
    role="descendant"
denied=[]
if case=="boundary-denied":
    for path in (root/case/"cgroup.procs", root/"cgroup.procs", root.parent/"cgroup.procs",
                 root/case/"cgroup.kill", root/case/"cgroup.freeze"):
        descriptor=None
        try:
            descriptor=os.open(path,os.O_WRONLY|os.O_CLOEXEC|os.O_NOFOLLOW)
            os.write(descriptor,b"0\n")
        except OSError as error:
            denied.append({"path":str(path),"errno":error.errno})
        else:
            raise RuntimeError("unprivileged scope control succeeded")
        finally:
            if descriptor is not None:
                os.close(descriptor)
    try:
        (root/case/"delegated").mkdir()
    except OSError as error:
        denied.append({"path":str(root/case/"delegated"),"errno":error.errno})
    else:
        raise RuntimeError("unprivileged delegation succeeded")
    assert all(row["errno"] in (errno.EACCES,errno.EPERM) for row in denied)
report("workload",role=role,denied=denied)
end=time.monotonic()+120
while time.monotonic()<end:
    time.sleep(0.1)
os._exit(0)
"""
    ).encode("ascii")


def custodian_program(library: Path, binding: dict[str, Any]) -> bytes:
    """Private root-observer pipe controls a fixed installation, never a product CLI."""
    selected(binding)
    if not library.is_absolute() or ".." in library.parts or "\0" in str(library):
        raise ValueError("absolute installed library required")
    return (
        "import json,os,selectors,signal,subprocess,sys,time\n"
        "from pathlib import Path\n"
        f"sys.path.insert(0,{str(library)!a})\n"
        "from fishhat_contracts import ContractError\n"
        "from fishhat_owner.process_scope import _InstalledScope,_ProcessScope\n"
        f"installed={binding!a}\n"
        f"cases={CASES!a}\n"
        + r"""
assert len(sys.argv)==1 and os.getresuid()==os.getresgid()==(0,0,0)
signal.alarm(160)
metrics={}
scope=None
children=[]
buffers={}
def report(stage, **data):
    print(json.dumps({"pid":os.getpid(),"stage":stage}|data,sort_keys=True),flush=True)
def read(child):
    assert child.stdout is not None
    buffer=buffers.setdefault(child.pid,bytearray())
    end=time.monotonic()+installed["contact_seconds"]
    with selectors.DefaultSelector() as selector:
        selector.register(child.stdout,selectors.EVENT_READ)
        while b"\n" not in buffer:
            remaining=end-time.monotonic()
            if remaining<=0 or not selector.select(remaining):
                raise TimeoutError("workload observation unavailable")
            raw=os.read(child.stdout.fileno(),65536)
            if not raw:
                raise EOFError("workload closed before observation")
            buffer.extend(raw)
    raw,_,tail=buffer.partition(b"\n")
    buffers[child.pid]=bytearray(tail)
    return json.loads(raw)
report("ready")
for raw in sys.stdin:
    command=json.loads(raw)
    assert isinstance(command,dict) and set(command)=={"action","case"}
    action,case=command["action"],command["case"]
    assert case in cases
    if action=="quit":
        assert scope is None or scope._closed
        break
    try:
        if action=="commission":
            assert scope is None
            scope=_ProcessScope.commission(_InstalledScope(
                Path(installed["root"])/case,installed["boot_id"],Path(installed["launcher"]),
                installed["launcher_sha256"],(case,),installed["contact_seconds"]),metrics)
            stage="commissioned"
            data={}
        else:
            assert scope is not None and scope._binding.directory.name==case
            data={}
            if action in ("launch","start"):
                for _ in range(cases[case]):
                    children.append(scope.launch())
                data={"children":[child.pid for child in children]}
                if action=="launch":
                    data["workloads"]=[read(child) for child in children for _ in range(2)]
                stage="launched"
            elif action=="collect":
                assert len(children)==1
                data={"workload":read(children[0])}
                stage="collected"
            elif action=="untrusted-entry":
                assert case=="boundary-denied"
                attempted=subprocess.Popen([installed["launcher"],"0",case],
                    stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.PIPE,
                    close_fds=True,cwd="/",env={"LANG":"C.UTF-8","LC_ALL":"C.UTF-8"},
                    user=installed["uid"],group=installed["gid"],extra_groups=[])
                output,error=attempted.communicate(timeout=installed["contact_seconds"])
                data={"attempt_pid":attempted.pid,"returncode":attempted.returncode,
                    "stdout_hex":output.hex(),"stderr_hex":error.hex()}
                stage="entry-attempted"
            elif action=="exclude":
                scope.exclude()
                stage="excluded"
            else:
                assert action=="close"
                terminals=[]
                for child in children:
                    output,error=child.communicate(timeout=installed["contact_seconds"])
                    terminals.append({"pid":child.pid,"returncode":child.returncode,
                        "stdout_tail_hex":(bytes(buffers.get(child.pid,b""))+output).hex(),
                        "stderr_hex":error.hex()})
                data={"child_terminals":terminals}
                scope.close()
                stage="closed"
        report(stage,metrics=dict(metrics),**data)
    except (ContractError,OSError,TimeoutError) as error:
        report("refused",error=type(error).__name__,metrics=dict(metrics))
"""
    ).encode("ascii")
