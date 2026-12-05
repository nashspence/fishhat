"""Fixed-source build data for the internal administrative scope entry."""

from pathlib import Path
from typing import Any

from scripts.native_linux_images import Command
from scripts.owner_launcher import FLAGS, _build

SOURCE = Path(__file__).resolve().parents[1] / "fishhat/owner-support/native/scope-entry.c"


def build(
    command: Command,
    directory: Path,
    *,
    interpreter: dict[str, str],
    program: dict[str, str],
    tools: dict[str, Any],
    uid: int,
    gid: int,
) -> dict[str, Any]:
    """Build the installation-selected principal; never execute the result here."""
    if any(type(value) is not int or not 0 < value < 2**32 - 1 for value in (uid, gid)):
        raise ValueError("unprivileged installed scope principal required")
    return _build(
        command,
        directory,
        interpreter=interpreter,
        program=program,
        tools=tools,
        source=SOURCE.read_bytes(),
        flags=(*FLAGS, f"-DSCOPE_UID={uid}U", f"-DSCOPE_GID={gid}U"),
    )
