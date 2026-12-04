"""Internal Linux inspection of one independently installed checkpoint binding.

Only the protected receiving installation constructs the binding. The socket
exchange has no selectors, initialization or publication operation. Kernel
credentials authenticate each input fragment; a connected descriptor alone is
not permission. This component supplies neither continuity nor a writer lease.
"""

from __future__ import annotations

import array
import math
import os
import socket
import stat
import struct
import sys
import threading
from collections.abc import Callable, MutableMapping
from contextlib import ExitStack
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from fishhat_contracts.bounds import Bounds, bounds
from fishhat_contracts.validation import ContractError, canonical

from fishhat_owner.checkpoint_store import CheckpointStore

_REQUEST = b"inspect\n"
_CREDENTIAL = struct.Struct("=iII")


def _bounds(name: str) -> Bounds:
    prefix = "tests/test_checkpoint_inspection.py::"
    complete = prefix + "test_complete_custodian_exchanges_preserve_record_and_linear_work"
    record = prefix + "test_complete_checkpoint_refusal_bytes_are_retained"
    return Bounds(
        id="owner.checkpoint-inspection." + name,
        work="O(P + B) protected path bytes and complete selected record/request/reply bytes per exchange",
        extent="One exact installed binding and complete current checkpoint; no journal-history scan",
        limits=(("request_receive_bytes", len(_REQUEST) + 1),),
        capacity=(
            "Installed contact timeout and native socket/descriptor capacity; unavailable evidence refuses",
        ),
        proofs=(complete,),
        linear_proofs=(complete, record) if name in ("open", "inspect") else (complete,),
    )


def _require(value: bool, reason: str) -> None:
    if not value:
        raise ContractError(reason)


def _count(metrics: MutableMapping[str, int], name: str, amount: int = 1) -> None:
    metrics[name] = metrics.get(name, 0) + amount


def _administrative() -> None:
    _require(
        sys.platform == "linux" and os.getresuid() == (0, 0, 0) and os.getresgid() == (0, 0, 0),
        "administrative checkpoint inspection custody required",
    )


@dataclass(frozen=True)
class _InstalledBinding:
    """Installation-selected context; never decoded from the inspection channel."""

    endpoint: Path
    authority: Path
    journal: Path
    tool: str
    owner_id: str
    epoch: str
    journal_id: str
    uid: int
    gid: int
    contact_timeout_seconds: float

    def owner(self) -> dict[str, str]:
        return {"tool": self.tool, "id": self.owner_id, "epoch": self.epoch}


def _directory_metadata(descriptor: int) -> None:
    row = os.fstat(descriptor)
    _require(
        stat.S_ISDIR(row.st_mode)
        and row.st_uid == row.st_gid == 0
        and not row.st_mode & 0o7022
        and "security.capability" not in os.listxattr(descriptor),
        "protected checkpoint endpoint ancestry required",
    )


def _parent(path: Path, metrics: MutableMapping[str, int]) -> int:
    _require(
        path.is_absolute() and ".." not in path.parts and "\0" not in str(path),
        "absolute installed checkpoint endpoint required",
    )
    descriptor = os.open("/", os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        _directory_metadata(descriptor)
        for part in path.parent.parts[1:]:
            child = os.open(
                part,
                os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC,
                dir_fd=descriptor,
            )
            previous, descriptor = descriptor, child
            os.close(previous)
            _count(metrics, "endpoint_path_components")
            _count(metrics, "endpoint_path_bytes", len(os.fsencode(part)))
            _directory_metadata(descriptor)
        return descriptor
    except BaseException:
        os.close(descriptor)
        raise


def _identity(row: os.stat_result) -> tuple[int, int, int]:
    return row.st_dev, row.st_ino, row.st_ctime_ns


def _credentials(ancillary: list[tuple[int, int, bytes]]) -> tuple[int, int, int] | None:
    """Close every delivered descriptor even when another control item is invalid."""
    credentials = []
    rejected = False
    for level, kind, raw in ancillary:
        if level == socket.SOL_SOCKET and kind == socket.SCM_RIGHTS:
            descriptors = array.array("i")
            whole = len(raw) - len(raw) % descriptors.itemsize
            descriptors.frombytes(raw[:whole])
            for descriptor in descriptors:
                try:
                    os.close(descriptor)
                except OSError:
                    rejected = True
            rejected = True
        elif level == socket.SOL_SOCKET and kind == socket.SCM_CREDENTIALS:
            if len(raw) != _CREDENTIAL.size:
                rejected = True
            else:
                credentials.append(_CREDENTIAL.unpack(raw))
        else:
            rejected = True
    _require(not rejected and len(credentials) <= 1, "checkpoint ancillary evidence rejected")
    return credentials[0] if credentials else None


def _message(
    connection: socket.socket,
    binding: _InstalledBinding,
    metrics: MutableMapping[str, int],
    *,
    length: int,
    valid_fragment: Callable[[int, bytes], bool],
) -> bytes:
    _require(
        connection.family == socket.AF_UNIX
        and connection.type == socket.SOCK_STREAM
        and connection.getsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED) == 1,
        "credential-bearing local checkpoint connection required",
    )
    peer_raw = connection.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, _CREDENTIAL.size)
    _require(len(peer_raw) == _CREDENTIAL.size, "checkpoint peer evidence unavailable")
    peer = _CREDENTIAL.unpack(peer_raw)
    _require(
        peer[0] > 0 and peer[1:] == (binding.uid, binding.gid),
        "checkpoint principal rejected",
    )
    position = 0
    received = bytearray()
    # One descriptor slot permits closing any delivered prefix. The protocol
    # accepts no descriptors; the kernel closes excess truncated rights.
    control_size = socket.CMSG_SPACE(_CREDENTIAL.size) + socket.CMSG_SPACE(
        array.array("i").itemsize
    )
    while True:
        payload, ancillary, flags, _ = connection.recvmsg(
            length - position + 1, control_size, socket.MSG_CMSG_CLOEXEC
        )
        _count(metrics, "request_receives")
        _count(metrics, "request_bytes", len(payload))
        _count(metrics, "ancillary_bytes", sum(len(raw) for _, _, raw in ancillary))
        credentials = _credentials(ancillary)
        _require(
            not flags & ~socket.MSG_CMSG_CLOEXEC,
            "checkpoint message or ancillary extent truncated",
        )
        if not payload:
            # Linux can attach its zero-initialized SCM cookie to stream EOF.
            # An end marker contributes no bytes and never grants permission.
            _require(
                credentials in (None, peer, (0, 0, 0)),
                "checkpoint sender changed",
            )
            _require(position == length, "incomplete checkpoint request")
            return bytes(received)
        _require(credentials == peer, "checkpoint sender changed or unavailable")
        _require(
            len(payload) <= length - position and valid_fragment(position, payload),
            "closed checkpoint request required",
        )
        received.extend(payload)
        position += len(payload)


def _request(
    connection: socket.socket,
    binding: _InstalledBinding,
    metrics: MutableMapping[str, int],
) -> None:
    _message(
        connection,
        binding,
        metrics,
        length=len(_REQUEST),
        valid_fragment=lambda position, payload: (
            payload == _REQUEST[position : position + len(payload)]
        ),
    )


class _InspectionCustodian:
    """One protected listener and existing storage handle, owned by one process."""

    @bounds(_bounds("open"))
    def __init__(
        self, binding: _InstalledBinding, metrics: MutableMapping[str, int] | None = None
    ) -> None:
        _administrative()
        _require(
            type(binding.uid) is int
            and 0 < binding.uid < 2**32
            and type(binding.gid) is int
            and 0 < binding.gid < 2**32
            and type(binding.contact_timeout_seconds) in (float, int)
            and math.isfinite(binding.contact_timeout_seconds)
            and binding.contact_timeout_seconds > 0,
            "installed checkpoint contact policy required",
        )
        self._binding = binding
        self._metrics = metrics if metrics is not None else {}
        self._pid = os.getpid()
        self._stack = ExitStack()
        self._closed = False
        self._mutex = threading.Lock()
        self._socket_identity: tuple[int, int, int] | None = None
        self._directory = -1
        try:
            self._store = self._stack.enter_context(
                CheckpointStore.open(
                    binding.authority,
                    binding.journal,
                    owner=binding.owner(),
                    journal_id=binding.journal_id,
                    metrics=self._metrics,
                )
            )
            self._directory = _parent(binding.endpoint, self._metrics)
            self._stack.callback(os.close, self._directory)
            self._directory_identity = _identity(os.fstat(self._directory))[:2]
            self._listener = self._stack.enter_context(
                socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            )
            self._listener.setsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED, 1)
            self._listener.bind(f"/proc/self/fd/{self._directory}/{binding.endpoint.name}")
            created = os.stat(binding.endpoint.name, dir_fd=self._directory, follow_symlinks=False)
            self._stack.callback(self._remove_unfinished_endpoint, _identity(created)[:2])
            # Existing entries are never unlinked or adopted. No connection can
            # be accepted before this newly bound socket has its final policy.
            os.chown(
                binding.endpoint.name, 0, binding.gid, dir_fd=self._directory, follow_symlinks=False
            )
            os.chmod(binding.endpoint.name, 0o660, dir_fd=self._directory, follow_symlinks=False)
            row = os.stat(binding.endpoint.name, dir_fd=self._directory, follow_symlinks=False)
            self._socket_identity = _identity(row)
            self._current_endpoint()
            self._listener.settimeout(binding.contact_timeout_seconds)
            self._listener.listen()
        except BaseException:
            self.close()
            raise

    def _remove_unfinished_endpoint(self, created: tuple[int, int]) -> None:
        if self._socket_identity is not None:
            return
        # Constructor failure still owns the just-created node. Check the
        # pinned parent and inode before removing it, including failures while
        # installing final permissions. A replacement node remains untouched.
        current = _parent(self._binding.endpoint, self._metrics)
        try:
            _require(
                _identity(os.fstat(current))[:2] == self._directory_identity,
                "checkpoint endpoint parent changed",
            )
            row = os.stat(self._binding.endpoint.name, dir_fd=current, follow_symlinks=False)
            _require(
                stat.S_ISSOCK(row.st_mode) and row.st_uid == 0 and _identity(row)[:2] == created,
                "checkpoint endpoint changed",
            )
            os.unlink(self._binding.endpoint.name, dir_fd=current)
        finally:
            os.close(current)

    def _live(self) -> None:
        _administrative()
        _require(
            os.getpid() == self._pid and not self._closed,
            "checkpoint inspection handle unavailable",
        )

    def _current_endpoint(self) -> None:
        self._live()
        current = _parent(self._binding.endpoint, self._metrics)
        try:
            _require(
                _identity(os.fstat(current))[:2] == self._directory_identity,
                "checkpoint endpoint parent changed",
            )
            row = os.stat(self._binding.endpoint.name, dir_fd=current, follow_symlinks=False)
            _require(
                stat.S_ISSOCK(row.st_mode)
                and row.st_uid == 0
                and row.st_gid == self._binding.gid
                and stat.S_IMODE(row.st_mode) == 0o660
                and row.st_nlink == 1
                and _identity(row) == self._socket_identity,
                "checkpoint endpoint changed",
            )
        finally:
            os.close(current)

    @bounds(_bounds("inspect"))
    def inspect_once(self) -> None:
        """Authenticate a complete closed request before reading any checkpoint."""
        self._live()
        _require(self._mutex.acquire(blocking=False), "checkpoint inspection handle already in use")
        try:
            self._current_endpoint()
            connection, _ = self._listener.accept()
            with connection:
                connection.settimeout(self._binding.contact_timeout_seconds)
                _request(connection, self._binding, self._metrics)
                self._current_endpoint()
                record = self._store.read()
                self._current_endpoint()
                raw = canonical(record) + b"\n"
                _count(self._metrics, "response_bytes", len(raw))
                connection.sendall(raw)
        finally:
            self._mutex.release()

    @bounds(_bounds("close"))
    def close(self) -> None:
        """Remove only this process's unchanged socket; never alter authority."""
        if self._closed:
            return
        _require(os.getpid() == self._pid, "inherited checkpoint inspection handle unavailable")
        _require(self._mutex.acquire(blocking=False), "checkpoint inspection handle already in use")
        try:
            try:
                if self._socket_identity is not None:
                    self._current_endpoint()
                    os.unlink(self._binding.endpoint.name, dir_fd=self._directory)
            finally:
                self._closed = True
                self._stack.close()
        finally:
            self._mutex.release()

    def __enter__(self) -> _InspectionCustodian:
        self._live()
        return self

    def __exit__(self, *arguments: Any) -> None:
        self.close()
