"""Inert program material for the admitted disposable inspection fixture only."""

from __future__ import annotations

import math
from pathlib import Path
from typing import Any

BINDING_FIELDS = (
    "endpoint",
    "authority",
    "journal",
    "tool",
    "owner_id",
    "epoch",
    "journal_id",
    "uid",
    "gid",
    "contact_timeout_seconds",
)


def _preamble(library: Path, binding: dict[str, Any]) -> str:
    if (
        not library.is_absolute()
        or ".." in library.parts
        or "\0" in str(library)
        or set(binding) != set(BINDING_FIELDS)
    ):
        raise ValueError("closed installed inspection material required")
    values = []
    for name in BINDING_FIELDS:
        value = binding[name]
        if name in ("endpoint", "authority", "journal"):
            if (
                type(value) is not str
                or not Path(value).is_absolute()
                or ".." in Path(value).parts
                or "\0" in value
            ):
                raise ValueError("absolute installed inspection path required")
            literal = f"Path({value!a})"
        elif name in ("uid", "gid"):
            if type(value) is not int or not 0 < value < 2**32:
                raise ValueError("native inspection role required")
            literal = repr(value)
        elif name == "contact_timeout_seconds":
            if type(value) not in (int, float) or not math.isfinite(value) or value <= 0:
                raise ValueError("installed inspection contact policy required")
            literal = repr(value)
        else:
            if type(value) is not str:
                raise ValueError("installed inspection identity required")
            literal = ascii(value)
        values.append(f"    {name}={literal},\n")
    return (
        "import json, os, sys\n"
        "from pathlib import Path\n"
        f"sys.path.insert(0, {str(library)!a})\n"
        "from fishhat_contracts import ContractError\n"
        "from fishhat_owner.checkpoint_store import CheckpointStore\n"
        "from fishhat_owner.checkpoint_inspection import _InstalledBinding, _InspectionCustodian\n"
        "assert len(sys.argv) == 1\n"
        "binding = _InstalledBinding(\n" + "".join(values) + ")\n"
    )


def initialization_program(library: Path, binding: dict[str, Any]) -> bytes:
    """Render explicit root fixture genesis, separate from the inspection listener."""
    return (
        _preamble(library, binding)
        + "value = CheckpointStore.initialize(binding.authority, binding.journal,\n"
        "    owner=binding.owner(), journal_id=binding.journal_id)\n"
        'print(json.dumps({"stage":"initialized","pid":os.getpid(),"record":value}, sort_keys=True), flush=True)\n'
        'assert sys.stdin.readline() == "close\\n"\n'
    ).encode("ascii")


def server_program(library: Path, binding: dict[str, Any]) -> bytes:
    """Render a fixed binding with a private observer control pipe, not a product CLI."""
    return (
        _preamble(library, binding)
        + r"""
metrics = {}
try:
    with _InspectionCustodian(binding, metrics) as custodian:
        print(json.dumps({"stage":"ready","pid":os.getpid()},sort_keys=True),flush=True)
        for command in sys.stdin:
            if command == "close\n":
                break
            assert command == "inspect\n"
            try:
                custodian.inspect_once()
            except (ContractError, OSError) as error:
                result={"stage":"refused","error":type(error).__name__}
            else:
                result={"stage":"inspected","error":None}
            print(json.dumps(result|{"pid":os.getpid(),"metrics":dict(metrics)},sort_keys=True),flush=True)
    print(json.dumps({"stage":"closed","pid":os.getpid()},sort_keys=True),flush=True)
except (ContractError, OSError) as error:
    print(json.dumps({"stage":"failed","pid":os.getpid(),"error":type(error).__name__},sort_keys=True),flush=True)
    raise SystemExit(2)
"""
    ).encode("ascii")


def publication_program(library: Path, binding: dict[str, Any]) -> bytes:
    """Fixed publication action, with a separate private observer control pipe."""
    return (
        _preamble(library, binding)
        + "from fishhat_owner.checkpoint_publication import _PublicationCustodian\n"
        + r"""
metrics = {}
try:
    with _PublicationCustodian(binding, metrics) as custodian:
        print(json.dumps({"stage":"ready","pid":os.getpid()},sort_keys=True),flush=True)
        for command in sys.stdin:
            if command == "close\n":
                break
            assert command in ("inspect\n", "publish\n")
            try:
                if command == "inspect\n":
                    custodian.inspect_once()
                else:
                    custodian.publish_once()
            except (ContractError, OSError) as error:
                result={"stage":"refused","error":type(error).__name__}
            else:
                result={"stage":"inspected" if command == "inspect\n" else "published","error":None}
            print(json.dumps(result|{"pid":os.getpid(),"metrics":dict(metrics),
                "fenced":custodian._publication_fenced},sort_keys=True),flush=True)
    print(json.dumps({"stage":"closed","pid":os.getpid()},sort_keys=True),flush=True)
except (ContractError, OSError) as error:
    print(json.dumps({"stage":"failed","pid":os.getpid(),"error":type(error).__name__},sort_keys=True),flush=True)
    raise SystemExit(2)
"""
    ).encode("ascii")


CLIENT = r"""
import array, errno, json, os, socket, struct, sys
c=json.loads(sys.argv[1])
def report(value):
    print(json.dumps(value|{"pid":os.getpid()},sort_keys=True),flush=True)
def exchange(channel):
    assert sys.stdin.readline()=="send\n"
    descriptors=[]
    try:
        ancillary=[]
        if c.get("rights"):
            descriptors=[os.open("/dev/null",os.O_RDONLY|os.O_CLOEXEC) for _ in range(c["rights"])]
            ancillary.append((socket.SOL_SOCKET,socket.SCM_RIGHTS,array.array("i",descriptors).tobytes()))
        if c.get("spoof"):
            ancillary.append((socket.SOL_SOCKET,socket.SCM_CREDENTIALS,struct.pack("=iII",os.getpid(),0,0)))
        if c.get("malformed"):
            ancillary.append((socket.SOL_SOCKET,socket.SCM_CREDENTIALS,b"x"))
        sent=[]
        try:
            for index,part in enumerate(c["parts"]):
                raw=bytes.fromhex(part)
                count=channel.sendmsg([raw],ancillary if index==0 else [])
                sent.append(count)
                assert count==len(raw)
        except OSError as error:
            report({"stage":"send-rejected","errno":error.errno,"sent":sent})
            return
        channel.shutdown(socket.SHUT_WR)
        if c.get("discard"):
            report({"stage":"discarded","sent":sent})
            return
        parts=[]
        try:
            while part:=channel.recv(65536):
                parts.append(part)
        except OSError as error:
            report({"stage":"receive-error","errno":error.errno,"sent":sent,"reply_hex":b"".join(parts).hex()})
        else:
            report({"stage":"reply","sent":sent,"reply_hex":b"".join(parts).hex()})
    finally:
        for descriptor in descriptors:
            os.close(descriptor)
report({"stage":"ready"})
assert sys.stdin.readline()=="connect\n"
channel=socket.socket(fileno=c["connection_fd"]) if "connection_fd" in c else socket.socket(socket.AF_UNIX,socket.SOCK_STREAM)
with channel:
    channel.settimeout(c["timeout"])
    if "connection_fd" not in c:
        try:
            channel.connect(c["endpoint"])
        except OSError as error:
            report({"stage":"connect-rejected","errno":error.errno})
            raise SystemExit(0)
    report({"stage":"connected"})
    if c.get("prefix"):
        prefix=bytes.fromhex(c["prefix"])
        assert channel.sendmsg([prefix])==len(prefix)
        report({"stage":"prefixed","bytes":len(prefix)})
    if c.get("export"):
        with socket.socket(fileno=c["control_fd"]) as control:
            assert control.sendmsg([b"F"],[(socket.SOL_SOCKET,socket.SCM_RIGHTS,array.array("i",[channel.fileno()]).tobytes())])==1
        assert sys.stdin.readline()=="close\n"
        report({"stage":"exported"})
    elif c.get("inherit"):
        child=os.fork()
        if child:
            joined,status=os.waitpid(child,0)
            assert joined==child
            report({"stage":"joined","child":child,"wait_status":status})
        else:
            report({"stage":"inherited"})
            try:
                exchange(channel)
            finally:
                channel.close()
            os._exit(0)
    else:
        exchange(channel)
"""
