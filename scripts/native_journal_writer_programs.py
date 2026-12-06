"""Inert installed journal-writer witnesses and independently assembled fixture bytes."""

from __future__ import annotations

import base64
import hashlib
import json
import struct
import uuid
from pathlib import Path
from typing import Any

from scripts.native_checkpoint_inspection_programs import BINDING_FIELDS, _preamble

EXTRA = {
    "fence",
    "boot_id",
    "scope",
    "scope_launcher",
    "scope_launcher_sha256",
    "schema",
    "seed_count",
    "local_count",
}


def selected(library: Path, installed: dict[str, Any]) -> str:
    if set(installed) != set(BINDING_FIELDS) | EXTRA:
        raise ValueError("closed installed journal-writer fixture required")
    prefix = _preamble(library, {key: installed[key] for key in BINDING_FIELDS})
    for name in ("fence", "scope", "scope_launcher"):
        value = installed[name]
        if (
            type(value) is not str
            or not Path(value).is_absolute()
            or ".." in Path(value).parts
            or "\0" in value
        ):
            raise ValueError("absolute installed journal-writer path required")
    if (
        str(uuid.UUID(installed["boot_id"])) != installed["boot_id"]
        or type(installed["seed_count"]) is not int
        or type(installed["local_count"]) is not int
        or not 0 < installed["local_count"] <= installed["seed_count"]
        or type(installed["scope_launcher_sha256"]) is not str
        or len(installed["scope_launcher_sha256"]) != 64
        or any(c not in "0123456789abcdef" for c in installed["scope_launcher_sha256"])
        or not isinstance(installed["schema"], dict)
        or set(installed["schema"]) != {"uri", "digest"}
    ):
        raise ValueError("installed journal-writer identities required")
    return prefix + f"installed={installed!a}\n"


def canonical(value: Any) -> bytes:
    """Fixture values are ASCII strings, integer ordinals and closed dictionaries."""
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def fixture(installed: dict[str, Any], *, local: bool = False) -> dict[str, Any]:
    """Assemble public immutable framing only; this is no commissioning/writer proof."""
    owner = {"tool": installed["tool"], "id": installed["owner_id"], "epoch": installed["epoch"]}
    genesis = {
        "format": "fishhat.workflow-journal-store/v1",
        "kind": "genesis",
        "journal_id": installed["journal_id"],
        "owner": owner,
        "schema": installed["schema"],
    }
    data = bytearray(b"fishhat.workflow-journal-store/v1\n")
    previous = bytes(32)
    count = installed["local_count"] if local else installed["seed_count"]
    for index in range(count + 1):
        value = (
            genesis
            if index == 0
            else {
                "kind": "event",
                "sequence": index,
                "previous": "sha256:" + previous.hex(),
                "event_id": "seed-" + str(index - 1),
                "request": {"fixture": index - 1},
                "outcome": {"effect": "unknown", "hold": "retained"},
            }
        )
        raw = canonical(value)
        length = struct.pack(">Q", len(raw))
        previous = hashlib.sha256(
            b"fishhat.workflow-journal-frame/v1\0" + previous + length + raw
        ).digest()
        data.extend(length + raw + previous)
    body = (
        b"fishhat.workflow-journal-head/v1\n"
        + uuid.UUID(installed["journal_id"]).bytes
        + struct.pack(">QQ", count, len(data))
        + previous
    )
    head = body + hashlib.sha256(b"fishhat.workflow-journal-head-checksum/v1\0" + body).digest()
    return {
        "journal_base64": base64.b64encode(data).decode(),
        "head_base64": base64.b64encode(head).decode(),
        "current": previous.hex(),
        "journal_bytes": len(data),
        "journal_sha256": hashlib.sha256(data).hexdigest(),
        "head_sha256": hashlib.sha256(head).hexdigest(),
        "events": count,
    }


def seed_program(library: Path, installed: dict[str, Any]) -> bytes:
    """Explicit synthetic starting bytes and fresh authority; not production setup."""
    return (
        selected(library, installed)
        + "import base64,hashlib\n"
        + "from fishhat_owner.writer_fence import _InstalledFence,_WriterFence\n"
        + f"full={fixture(installed)!a}\nlocal={fixture(installed, local=True)!a}\n"
        + r"""
assert os.getresuid()==os.getresgid()==(0,0,0)
def write(path, raw):
    descriptor=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW|os.O_CLOEXEC,0o600)
    try:
        remaining=memoryview(raw)
        while remaining:
            count=os.write(descriptor,remaining[:65536])
            assert count>0
            remaining=remaining[count:]
        os.fsync(descriptor)
    finally:
        os.close(descriptor)
for name,key in (("owner.journal","journal_base64"),("owner.journal.head","head_base64")):
    write(binding.journal/name,base64.b64decode(local[key],validate=True))
if local!=full:
    write(binding.journal/"retained-full.journal",base64.b64decode(full["journal_base64"],validate=True))
    write(binding.journal/"retained-full.journal.head",base64.b64decode(full["head_base64"],validate=True))
descriptor=os.open(binding.journal,os.O_RDONLY|os.O_DIRECTORY|os.O_CLOEXEC|os.O_NOFOLLOW)
try:
    os.fsync(descriptor)
finally:
    os.close(descriptor)
CheckpointStore.initialize(binding.authority,binding.journal,owner=binding.owner(),journal_id=binding.journal_id)
with CheckpointStore.open(binding.authority,binding.journal,owner=binding.owner(),journal_id=binding.journal_id) as checkpoint, checkpoint.locked():
    fence=_InstalledFence(Path(installed["fence"]),binding.authority,binding.tool,binding.owner_id,binding.epoch,binding.journal_id,installed["boot_id"],Path(installed["scope"]))
    _WriterFence.initialize(fence,checkpoint)
    checkpoint.compare_and_swap(None,full["current"])
print(json.dumps({"stage":"seeded","pid":os.getpid(),"fixture_only":True,"journal_id":binding.journal_id,"current":full["current"],"local":local["current"]},sort_keys=True),flush=True)
assert sys.stdin.readline()=="close\n"
"""
    ).encode("ascii")


def peer_program(library: Path) -> bytes:
    """No-privilege fixed role: refuse receiver construction and retain no authority FD."""
    if not library.is_absolute() or ".." in library.parts or "\0" in str(library):
        raise ValueError("absolute installed journal-writer library required")
    return (
        "import json,os,signal,sys,time\nfrom pathlib import Path\n"
        + f"sys.path.insert(0,{str(library)!a})\n"
        + "from fishhat_contracts import ContractError\nfrom fishhat_owner.journal_writer import _JournalWriter\n"
        + r"""
assert len(sys.argv)==1 and os.geteuid()!=0 and os.getegid()!=0
try:
    _JournalWriter.open(None,None)
except ContractError:
    pass
else:
    raise AssertionError("unprivileged receiver constructed")
signal.alarm(120)
role="leader"
if os.fork()==0:
    os.setsid()
    role="descendant"
descriptors={}
for name in os.listdir("/proc/self/fd"):
    try:
        descriptors[name]=os.readlink(Path("/proc/self/fd")/name)
    except FileNotFoundError:
        pass
assert set(descriptors)=={"0","1","2"}
raw=(json.dumps({"stage":"workload","pid":os.getpid(),"parent_pid":os.getppid(),"role":role,"receiver_refused":True,"descriptors":descriptors},sort_keys=True)+"\n").encode()
assert len(raw)<4096 and os.write(1,raw)==len(raw)
while True:
    time.sleep(0.1)
"""
    ).encode("ascii")


def anchor_program(library: Path, installed: dict[str, Any]) -> bytes:
    """Independent installed contender; no write attempt or scope adoption."""
    return (
        selected(library, installed)
        + r"""
def report(stage, **data):
    print(json.dumps({"stage":stage,"pid":os.getpid()}|data,sort_keys=True),flush=True)
report("ready")
assert sys.stdin.readline()=="probe\n"
try:
    with CheckpointStore.open(binding.authority,binding.journal,owner=binding.owner(),journal_id=binding.journal_id) as checkpoint, checkpoint.locked():
        report("unblocked")
except (ContractError,OSError) as error:
    report("refused",error=type(error).__name__,errno=getattr(error,"errno",None))
"""
    ).encode("ascii")


def receiver_program(library: Path, installed: dict[str, Any]) -> bytes:
    """A fixed receiving construction, controlled solely by the private root observer."""
    return (
        selected(library, installed)
        + "import selectors,signal,time\n"
        + "from fishhat_owner.journal_writer import _InstalledWriter,_JournalWriter\n"
        + "from fishhat_owner.writer_fence import _InstalledFence\n"
        + "from fishhat_owner.process_scope import _InstalledScope,_ProcessScope\n"
        + r"""
assert os.getresuid()==os.getresgid()==(0,0,0)
signal.alarm(160)
metrics={}
current=None
scope=None
child=None
last=None
ordinal=0
buffer=bytearray()
output_descriptors=[]
def report(stage, **data):
    print(json.dumps({"stage":stage,"pid":os.getpid(),"metrics":dict(metrics)}|data,sort_keys=True),flush=True)
def workload():
    end=time.monotonic()+binding.contact_timeout_seconds
    assert child.stdout is not None
    with selectors.DefaultSelector() as selector:
        selector.register(child.stdout,selectors.EVENT_READ)
        while b"\n" not in buffer:
            remaining=end-time.monotonic()
            if remaining<=0 or not selector.select(remaining):
                raise TimeoutError("owned role observation unavailable")
            raw=os.read(child.stdout.fileno(),65536)
            if not raw:
                raise EOFError("owned role closed before observation")
            buffer.extend(raw)
    raw,_,tail=buffer.partition(b"\n")
    buffer[:]=tail
    return json.loads(raw)
try:
    scope=_ProcessScope.commission(_InstalledScope(Path(installed["scope"]),installed["boot_id"],Path(installed["scope_launcher"]),installed["scope_launcher_sha256"],(),binding.contact_timeout_seconds),metrics)
    child=scope.launch()
    assert child.stdout is not None and child.stderr is not None
    output_descriptors=[os.dup(child.stdout.fileno()),os.dup(child.stderr.fileno())]
    workloads=[workload(),workload()]
    report("ready",workloads=workloads,scope_identity=list(scope._scope_identity))
    for command in sys.stdin:
        if command=="close\n":
            break
        assert command in ("open\n","current\n","append\n","replay\n","changed-replay\n","stale-predecessor\n","append-without-reply\n","guard\n","fork\n")
        try:
            if command=="open\n":
                assert current is None
                selected_fence=_InstalledFence(Path(installed["fence"]),binding.authority,binding.tool,binding.owner_id,binding.epoch,binding.journal_id,installed["boot_id"],Path(installed["scope"]))
                current=_JournalWriter.open(_InstalledWriter(selected_fence,binding.journal/"owner.journal",installed["schema"]),scope,metrics)
                report("opened",head=current.journal.head)
                continue
            assert current is not None
            if command=="current\n":
                current.current()
                report("current")
            elif command=="guard\n":
                with current.journal.guard(current.journal.head):
                    report("guarded")
                    assert sys.stdin.readline()=="release\n"
                report("guard-complete")
            elif command=="fork\n":
                reader,output=os.pipe()
                pid=os.fork()
                if pid==0:
                    os.close(reader)
                    passed=True
                    for action in (current.current,current.close,lambda:current._journal.append("inherited",{},{},expected_head=current._journal.head)):
                        try:
                            action()
                        except ContractError:
                            pass
                        else:
                            passed=False
                    os.write(output,b"1" if passed else b"0")
                    os._exit(0 if passed else 1)
                os.close(output)
                observed,status=os.waitpid(pid,0)
                assert observed==pid and os.waitstatus_to_exitcode(status)==0 and os.read(reader,1)==b"1"
                os.close(reader)
                current.current()
                report("fork-refused",child_pid=pid)
            else:
                journal=current.journal
                if command in ("replay\n","changed-replay\n"):
                    assert last is not None
                    event_id,request,outcome,previous=last
                    if command=="changed-replay\n":
                        request={"changed":True}
                else:
                    event_id="new-"+str(ordinal)
                    request={"payload":"x"*256,"ordinal":ordinal}
                    outcome={"effect":"unknown","hold":"retained","ordinal":ordinal}
                    previous=journal.head
                    if command=="stale-predecessor\n":
                        previous="sha256:"+"0"*64
                result=journal.append(event_id,request,outcome,expected_head=previous)
                if command=="append-without-reply\n":
                    os._exit(0)
                if command=="append\n":
                    last=(event_id,request,outcome,previous)
                    ordinal+=1
                report("replayed" if command=="replay\n" else "appended",head=journal.head,result=result)
        except (ContractError,OSError) as error:
            report("refused",action=command.strip(),error=type(error).__name__,poisoned=None if current is None else current._poisoned)
except (ContractError,OSError,TimeoutError) as error:
    report("failed",error=type(error).__name__)
    raise SystemExit(2)
finally:
    error=None
    if current is not None:
        try:
            current.close()
        except (ContractError,OSError) as failure:
            error=type(failure).__name__
    if scope is not None and not scope._closed:
        scope.close()
    terminals=[]
    if child is not None:
        tails=[]
        for descriptor in output_descriptors:
            chunks=[]
            try:
                while raw:=os.read(descriptor,65536):
                    chunks.append(raw)
            finally:
                os.close(descriptor)
            tails.append(b"".join(chunks))
        assert len(tails)==2
        terminals.append({"pid":child.pid,"returncode":child.returncode,"stdout_tail_hex":(bytes(buffer)+tails[0]).hex(),"stderr_hex":tails[1].hex()})
    report("closed",cleanup_error=error,child_terminals=terminals)
"""
    ).encode("ascii")


def batch_seed_program(library: Path, contexts: dict[str, dict[str, Any]]) -> bytes:
    """Amortize fixture-only interpreter/import work across the fixed selected contexts."""
    if not contexts:
        raise ValueError("selected native fixture contexts required")
    programs = tuple(seed_program(library, value) for value in contexts.values())
    return (
        "import os,sys\n"
        "assert len(sys.argv)==1 and os.getresuid()==os.getresgid()==(0,0,0)\n"
        + f"for _source in {programs!a}:\n"
        + "    exec(compile(_source,'<fixed-installed-fixture-seed>','exec'),{'__name__':'__fixed_installed_fixture_seed__'})\n"
    ).encode("ascii")
