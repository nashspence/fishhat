"""Controlled service workload; execute only inside an admitted disposable fixture.

This is a test target, not a Fishhat executor, observer or authority source.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import signal
import socket
from pathlib import Path
from typing import Any


def material(config: Path, loads: int) -> dict[str, Any]:
    return {
        "sha256": hashlib.sha256(config.read_bytes()).hexdigest(),
        "loads": loads,
        "pid": os.getpid(),
    }


def response(config: Path, state: dict[str, Any], request: bytes) -> tuple[dict[str, Any], bytes]:
    if request == b"reload\n":
        state = material(config, state["loads"] + 1)
    elif request != b"health\n":
        raise ValueError("invalid fixture command")
    return state, json.dumps(state, sort_keys=True, separators=(",", ":")).encode() + b"\n"


def stop(unused_signal: int, unused_frame: Any) -> None:
    raise SystemExit(0)


def serve(config: Path, path: Path) -> None:
    state = material(config, 1)
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as server:
        # bind refuses an existing pathname; never remove a preexisting object.
        server.bind(str(path))
        original = path.lstat()
        try:
            path.chmod(0o600)
            server.listen(1)
            signal.signal(signal.SIGTERM, stop)
            while True:
                connection, _ = server.accept()
                with connection:
                    connection.settimeout(5)
                    with connection.makefile("rb") as stream:
                        request = stream.readline(64)
                    state, raw = response(config, state, request)
                    connection.sendall(raw)
        finally:
            current = path.lstat()
            if (current.st_dev, current.st_ino) != (original.st_dev, original.st_ino):
                raise RuntimeError("fixture socket identity changed; replacement retained")
            path.unlink()


def client(path: Path, command: str) -> bytes:
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as connection:
        connection.settimeout(5)
        connection.connect(str(path))
        connection.sendall(command.encode("ascii") + b"\n")
        with connection.makefile("rb") as stream:
            raw = stream.readline(65536)
    if not raw.endswith(b"\n"):
        raise ValueError("incomplete fixture response")
    json.loads(raw)
    return raw


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    server = sub.add_parser("serve")
    server.add_argument("config", type=Path)
    server.add_argument("socket", type=Path)
    for command in ("health", "reload"):
        child = sub.add_parser(command)
        child.add_argument("socket", type=Path)
    args = parser.parse_args()
    if args.command == "serve":
        serve(args.config, args.socket)
    else:
        print(client(args.socket, args.command).decode("ascii"), end="")


if __name__ == "__main__":
    main()
