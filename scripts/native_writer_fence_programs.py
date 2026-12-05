"""Fixed inert fence programs for the already admitted disposable guest."""

from __future__ import annotations

import uuid
from pathlib import Path
from typing import Any

from scripts.native_checkpoint_inspection_programs import BINDING_FIELDS, _preamble


def program(library: Path, installed: dict[str, Any]) -> bytes:
    """Render protected constants and a private observer control pipe only."""
    if set(installed) != set(BINDING_FIELDS) | {"fence", "boot_id", "scope"}:
        raise ValueError("closed installed fence fixture required")
    for name in ("fence", "scope"):
        value = installed[name]
        if (
            type(value) is not str
            or not Path(value).is_absolute()
            or ".." in Path(value).parts
            or "\0" in value
        ):
            raise ValueError("absolute installed fence path required")
    if str(uuid.UUID(installed["boot_id"])) != installed["boot_id"]:
        raise ValueError("installed fence boot required")
    base = {name: installed[name] for name in BINDING_FIELDS}
    return (
        _preamble(library, base)
        + "from fishhat_owner.writer_fence import _InstalledFence, _WriterFence\n"
        + f"installed = {installed!a}\n"
        + r"""
selected = _InstalledFence(directory=Path(installed["fence"]), authority=binding.authority,
    tool=binding.tool, owner_id=binding.owner_id, epoch=binding.epoch,
    journal_id=binding.journal_id, boot_id=installed["boot_id"], scope=Path(installed["scope"]))
metrics = {}
def report(stage, **values):
    print(json.dumps({"stage":stage,"pid":os.getpid(),"metrics":dict(metrics)}|values,sort_keys=True),flush=True)
try:
    with CheckpointStore.open(binding.authority,binding.journal,
        owner=binding.owner(),journal_id=binding.journal_id) as checkpoint, checkpoint.locked():
        current = None
        report("ready")
        try:
            for command in sys.stdin:
                if command == "close\n":
                    break
                assert command in ("initialize\n","open\n","read\n","begin\n","begin-without-reply\n")
                try:
                    if command == "initialize\n":
                        assert current is None
                        value = _WriterFence.initialize(selected,checkpoint,metrics)
                    elif command == "open\n":
                        assert current is None
                        current = _WriterFence.open(selected,checkpoint,metrics)
                        value = current.read()
                    else:
                        assert current is not None
                        value = current.read() if command == "read\n" else current.begin()
                    if command == "begin-without-reply\n":
                        os._exit(0)
                    report(command.strip(),record=value)
                except (ContractError,OSError) as error:
                    report("refused",error=type(error).__name__,
                        fenced=None if current is None else current._poisoned)
        finally:
            if current is not None:
                current.close()
    report("closed")
except (ContractError,OSError) as error:
    report("failed",error=type(error).__name__)
    raise SystemExit(2)
"""
    ).encode("ascii")
