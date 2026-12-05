"""Internal current-boot process-subtree custody, without journal authority.

Only protected receiving installation constructs this binding. A new scope is
explicitly created; existing or missing old scope state is never adopted. This
component cannot discharge work already submitted to an external executor.
"""

from __future__ import annotations

import ctypes
import errno
import hashlib
import math
import os
import platform
import select
import signal
import stat
import subprocess
import sys
import threading
import time
import uuid
from _thread import LockType
from collections.abc import MutableMapping
from contextlib import ExitStack
from dataclasses import dataclass
from functools import cache
from pathlib import Path

from fishhat_contracts.bounds import Bounds, bounds
from fishhat_contracts.validation import ContractError

_CHUNK = 65536
_CGROUP = 0x63677270


def _directory_flags() -> int:
    return os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC


def _require(value: bool, message: str) -> None:
    if not value:
        raise ContractError(message)


def _bounds(name: str) -> Bounds:
    proof = "tests/test_process_scope.py::test_complete_scope_work_and_refused_retries_are_linear"
    return Bounds(
        id="owner.process-scope." + name,
        work="O(sum selected path, launcher and argument bytes + tracked launches + state polls); kernel subtree retirement remains a separate native growth obligation",
        extent="Complete installation-selected process subtree and every tracked direct launch; no process-count ceiling",
        limits=(("control_read_chunk_bytes", _CHUNK),),
        capacity=("Installed scope contact deadline and native process/descriptor capacity",),
        proofs=(proof,),
        linear_proofs=(proof,),
    )


def _administrative() -> None:
    _require(
        sys.platform == "linux"
        and platform.machine().lower() == "x86_64"
        and os.getresuid() == os.getresgid() == (0, 0, 0)
        and signal.getsignal(signal.SIGCHLD) == signal.SIG_DFL
        and hasattr(os, "pidfd_open")
        and hasattr(signal, "pidfd_send_signal"),
        "protected Linux process custody required",
    )


def _boot() -> str:
    value = Path("/proc/sys/kernel/random/boot_id").read_text().strip()
    _require(str(uuid.UUID(value)) == value, "current kernel boot identity unavailable")
    return value


@cache
def _native_library() -> ctypes.CDLL:
    library = ctypes.CDLL(None, use_errno=True)
    library.fstatfs.argtypes = [ctypes.c_int, ctypes.c_void_p]
    library.fstatfs.restype = ctypes.c_int
    return library


def _cgroup(descriptor: int) -> None:
    # Linux x86-64 statfs is smaller than this aligned fixed buffer. Read only
    # its first native long, f_type; do not interpret unrelated ABI fields.
    result = (ctypes.c_long * 32)()
    if _native_library().fstatfs(descriptor, ctypes.byref(result)) != 0:
        value = ctypes.get_errno()
        raise OSError(value, os.strerror(value))
    _require(result[0] == _CGROUP, "kernel cgroup-v2 custody required")


def _identity(descriptor: int) -> tuple[int, int]:
    row = os.fstat(descriptor)
    return row.st_dev, row.st_ino


def _directory(descriptor: int) -> None:
    row = os.fstat(descriptor)
    _require(
        stat.S_ISDIR(row.st_mode) and row.st_uid == row.st_gid == 0 and not row.st_mode & 0o7022,
        "protected process-scope ancestry required",
    )


def _parent(path: Path, metrics: MutableMapping[str, int]) -> int:
    _require(
        path.is_absolute()
        and path.name not in ("", ".", "..")
        and ".." not in path.parts
        and "\0" not in str(path),
        "absolute installed process-scope path required",
    )
    descriptor = os.open("/", _directory_flags())
    try:
        _directory(descriptor)
        for part in path.parent.parts[1:]:
            child = os.open(part, _directory_flags(), dir_fd=descriptor)
            previous, descriptor = descriptor, child
            os.close(previous)
            metrics["path_components"] = metrics.get("path_components", 0) + 1
            metrics["path_bytes"] = metrics.get("path_bytes", 0) + len(os.fsencode(part))
            _directory(descriptor)
        return descriptor
    except BaseException:
        os.close(descriptor)
        raise


@dataclass(frozen=True)
class _InstalledScope:
    """Protected installation input; there is no request decoder for this type."""

    directory: Path
    boot_id: str
    launcher: Path
    launcher_sha256: str
    arguments: tuple[str, ...]
    contact_seconds: float


class _ProcessScope:
    """One explicit new subtree and its unreaped direct-child launch handles."""

    _binding: _InstalledScope
    _metrics: MutableMapping[str, int]
    _pid: int
    _mutex: LockType
    _children: list[tuple[subprocess.Popen[bytes], int | None]]
    _closed: bool
    _fenced: bool
    _excluded: bool
    _parent_fd: int
    _fd: int
    _parent_identity: tuple[int, int] | None
    _scope_identity: tuple[int, int] | None

    @classmethod
    @bounds(_bounds("commission"))
    def commission(
        cls, binding: _InstalledScope, metrics: MutableMapping[str, int] | None = None
    ) -> _ProcessScope:
        """Explicit installed creation only; there is no ordinary reopen/adoption path."""
        _administrative()
        self = object.__new__(cls)
        _require(
            str(uuid.UUID(binding.boot_id)) == binding.boot_id
            and binding.boot_id == _boot()
            and len(binding.launcher_sha256) == 64
            and all(c in "0123456789abcdef" for c in binding.launcher_sha256)
            and type(binding.contact_seconds) in (int, float)
            and math.isfinite(binding.contact_seconds)
            and binding.contact_seconds > 0
            and type(binding.arguments) is tuple
            and all(type(value) is str and "\0" not in value for value in binding.arguments),
            "installed process-scope binding required",
        )
        self._binding = binding
        self._metrics = metrics if metrics is not None else {}
        self._pid = os.getpid()
        self._mutex = threading.Lock()
        self._children = []
        self._closed = False
        self._fenced = False
        self._excluded = False
        self._parent_fd = self._fd = -1
        self._parent_identity = None
        self._scope_identity = None
        try:
            self._parent_fd = _parent(binding.directory, self._metrics)
            _cgroup(self._parent_fd)
            self._parent_identity = _identity(self._parent_fd)
            # Existing state never becomes an empty/new authority namespace.
            os.mkdir(binding.directory.name, mode=0o700, dir_fd=self._parent_fd)
            self._fd = os.open(binding.directory.name, _directory_flags(), dir_fd=self._parent_fd)
            self._scope_identity = _identity(self._fd)
            os.fchmod(self._fd, 0o700)
            self._current()
            _require(self._events()["populated"] == 0, "new process scope is not empty")
        except BaseException:
            # Preserve any created scope, including uncertain initialization.
            # No launch has occurred. Explicit protected recovery owns it.
            self._fenced = self._closed = True
            for descriptor in (self._fd, self._parent_fd):
                if descriptor >= 0:
                    os.close(descriptor)
            raise
        return self

    def _count(self, name: str, amount: int = 1) -> None:
        self._metrics[name] = self._metrics.get(name, 0) + amount

    def _live(self) -> None:
        _administrative()
        _require(
            not self._closed and os.getpid() == self._pid,
            "inherited or closed process scope unavailable",
        )
        _require(_boot() == self._binding.boot_id, "process-scope boot changed")

    def _current(self) -> None:
        self._live()
        parent = _parent(self._binding.directory, self._metrics)
        try:
            _cgroup(parent)
            _require(_identity(parent) == self._parent_identity, "process-scope parent changed")
            current = os.open(self._binding.directory.name, _directory_flags(), dir_fd=parent)
            try:
                _directory(current)
                _cgroup(current)
                row = os.fstat(current)
                _require(
                    _identity(current) == _identity(self._fd) == self._scope_identity
                    and row.st_uid == row.st_gid == 0
                    and stat.S_IMODE(row.st_mode) == 0o700,
                    "process scope changed",
                )
            finally:
                os.close(current)
        finally:
            os.close(parent)

    def _control(self, name: str, flags: int) -> int:
        self._current()
        descriptor = os.open(name, flags | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=self._fd)
        try:
            row = os.fstat(descriptor)
            _require(
                stat.S_ISREG(row.st_mode)
                and row.st_uid == row.st_gid == 0
                and not row.st_mode & 0o7022,
                "protected kernel process control required",
            )
            _cgroup(descriptor)
            return descriptor
        except BaseException:
            os.close(descriptor)
            raise

    def _events(self) -> dict[str, int]:
        descriptor = self._control("cgroup.events", os.O_RDONLY)
        try:
            chunks = []
            while raw := os.read(descriptor, _CHUNK):
                self._count("control_bytes", len(raw))
                chunks.append(raw)
            text = b"".join(chunks).decode("ascii")
            result = {}
            for line in text.splitlines():
                key, value = line.split(" ")
                _require(
                    key in ("populated", "frozen") and key not in result and value in ("0", "1"),
                    "kernel scope state rejected",
                )
                result[key] = int(value)
            _require(set(result) == {"populated", "frozen"}, "incomplete kernel scope state")
            self._count("state_observations")
            self._current()
            return result
        finally:
            os.close(descriptor)

    def _launcher(self) -> int:
        parent = _parent(self._binding.launcher, self._metrics)
        try:
            descriptor = os.open(
                self._binding.launcher.name,
                os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC,
                dir_fd=parent,
            )
        finally:
            os.close(parent)
        try:
            row = os.fstat(descriptor)
            _require(
                stat.S_ISREG(row.st_mode)
                and row.st_uid == row.st_gid == 0
                and stat.S_IMODE(row.st_mode) == 0o555
                and row.st_nlink == 1
                and "security.capability" not in os.listxattr(descriptor),
                "protected installed scope entry required",
            )
            digest = hashlib.sha256()
            while raw := os.read(descriptor, _CHUNK):
                self._count("launcher_bytes", len(raw))
                digest.update(raw)
            after = os.fstat(descriptor)
            _require(
                digest.hexdigest() == self._binding.launcher_sha256
                and (row.st_dev, row.st_ino, row.st_size, row.st_mtime_ns, row.st_ctime_ns)
                == (
                    after.st_dev,
                    after.st_ino,
                    after.st_size,
                    after.st_mtime_ns,
                    after.st_ctime_ns,
                ),
                "installed scope entry changed",
            )
            return descriptor
        except BaseException:
            os.close(descriptor)
            raise

    @bounds(_bounds("launch"))
    def launch(self) -> subprocess.Popen[bytes]:
        """Launch only the installed entry; no target or scope selectors arrive here."""
        self._live()
        _require(self._mutex.acquire(blocking=False), "process scope already in use")
        try:
            _require(not self._fenced, "process scope fenced")
            self._current()
            descriptor = self._launcher()
            try:
                self._current()
                child = subprocess.Popen(
                    [f"/proc/self/fd/{descriptor}", str(self._fd), *self._binding.arguments],
                    stdin=subprocess.PIPE,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    close_fds=True,
                    pass_fds=(descriptor, self._fd),
                    cwd="/",
                    env={"LANG": "C.UTF-8", "LC_ALL": "C.UTF-8"},
                    start_new_session=True,
                )
                self._children.append((child, None))
                handle = os.pidfd_open(child.pid, 0)
                self._children[-1] = (child, handle)
                self._count("launches")
                self._count(
                    "argument_bytes", sum(len(os.fsencode(v)) for v in self._binding.arguments)
                )
                self._current()
                return child
            finally:
                os.close(descriptor)
        except BaseException:
            self._fenced = True
            raise
        finally:
            self._mutex.release()

    def _remaining(self, end: float) -> float:
        remaining = end - time.monotonic()
        _require(remaining > 0, "process exclusion remains uncertain")
        return remaining

    @bounds(_bounds("exclude"))
    def exclude(self) -> None:
        """Fence new launches, reap pre-join children, then observe complete cessation."""
        self._live()
        _require(self._mutex.acquire(blocking=False), "process scope already in use")
        self._fenced = True
        self._excluded = False
        end = time.monotonic() + self._binding.contact_seconds
        try:
            self._current()
            for child, handle in self._children:
                self._count("child_handle_visits")
                self._remaining(end)
                if handle is not None:
                    try:
                        signal.pidfd_send_signal(handle, signal.SIGKILL)
                    except OSError as error:
                        if error.errno != errno.ESRCH:
                            raise
                else:
                    # pidfd acquisition failed after Popen returned. This exact
                    # unreaped direct-child handle still prevents PID reuse;
                    # no caller-reported PID or process discovery is used.
                    child.kill()
                child.wait(timeout=self._remaining(end))
                if handle is not None:
                    observed = select.poll()
                    observed.register(handle, select.POLLIN)
                    ready = observed.poll(0)
                    _require(
                        len(ready) == 1
                        and ready[0][0] == handle
                        and bool(ready[0][1] & select.POLLIN)
                        and not ready[0][1] & ~(select.POLLIN | select.POLLHUP),
                        "direct child cessation unavailable",
                    )
            self._current()
            descriptor = self._control("cgroup.kill", os.O_WRONLY)
            try:
                _require(os.write(descriptor, b"1\n") == 2, "kernel group kill uncertain")
                self._count("group_kill_requests")
            finally:
                os.close(descriptor)
            while self._events()["populated"]:
                time.sleep(min(0.01, self._remaining(end)))
            self._remaining(end)
            self._current()
            self._excluded = True
        finally:
            self._mutex.release()

    @bounds(_bounds("close"))
    def close(self) -> None:
        """Retire only an unchanged, positively excluded scope; preserve uncertain state."""
        if self._closed:
            _require(os.getpid() == self._pid, "inherited process scope unavailable")
            return
        if not self._excluded:
            self.exclude()
        _require(self._mutex.acquire(blocking=False), "process scope already in use")
        try:
            self._current()
            _require(
                self._excluded and self._events()["populated"] == 0, "process scope not excluded"
            )
            os.rmdir(self._binding.directory.name, dir_fd=self._parent_fd)
            self._closed = True
            cleanup = ExitStack()
            for child, handle in self._children:
                for stream in (child.stdin, child.stdout, child.stderr):
                    if stream is not None:
                        cleanup.callback(stream.close)
                if handle is not None:
                    cleanup.callback(os.close, handle)
            cleanup.callback(os.close, self._fd)
            cleanup.callback(os.close, self._parent_fd)
            # Every callback is attempted even when one close fails. The
            # original cleanup failure still propagates; no launch is restored.
            cleanup.close()
        finally:
            self._mutex.release()
