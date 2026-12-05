"""Protected current writer-lifetime custody, without journal admission or reset.

Installation supplies the binding and an existing checkpoint handle. Its stable
exclusive anchor must already be held and stays owned by the caller. An active
record survives creator failure; it never establishes safe retirement or grants
permission to write a journal.
"""

from __future__ import annotations

import copy
import os
import threading
import uuid
from collections.abc import MutableMapping
from contextlib import ExitStack
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Self

from fishhat_contracts.bounds import Bounds, bounds
from fishhat_contracts.validation import ContractError, canonical, strict_json

from fishhat_owner import checkpoint_store as storage

FORMAT = "fishhat.writer-lifetime-fence/v1"


def _bounds(name: str) -> Bounds:
    proof = "tests/test_writer_fence.py::test_complete_fence_work_and_rejected_retries_are_linear"
    return Bounds(
        id="owner.writer-fence." + name,
        work="O(P + B) complete selected protected path bytes and current fence/checkpoint bytes read or written per handle/attempt; initialization reads the current checkpoint once",
        extent="Complete single current exclusion record and selected attempts; no history or record-size ceiling",
        limits=(("io_chunk_bytes", 65536),),
        capacity=(
            "Protected installed filesystem and descriptor capacity; unavailable custody refuses",
        ),
        proofs=(proof,),
        linear_proofs=(
            proof,
            "tests/test_writer_fence.py::test_complete_protected_path_work_is_linear",
        ),
    )


def _boot() -> str:
    return str(uuid.UUID(Path("/proc/sys/kernel/random/boot_id").read_text().strip()))


def _start_ticks() -> int:
    raw = Path("/proc/self/stat").read_text()
    storage._require(int(raw.split(" ", 1)[0]) == os.getpid(), "writer process identity changed")
    value = int(raw.rsplit(")", 1)[1].split()[19])
    storage._require(value > 0, "writer process start identity unavailable")
    return value


@dataclass(frozen=True)
class _InstalledFence:
    """Protected receiving context; there is no request decoder for this type."""

    directory: Path
    authority: Path
    tool: str
    owner_id: str
    epoch: str
    journal_id: str
    boot_id: str
    scope: Path

    def owner(self) -> dict[str, str]:
        return {"tool": self.tool, "id": self.owner_id, "epoch": self.epoch}


def _token(row: os.stat_result) -> tuple[int, ...]:
    return (
        row.st_dev,
        row.st_ino,
        row.st_uid,
        row.st_gid,
        row.st_mode,
        row.st_nlink,
        row.st_size,
        row.st_mtime_ns,
        row.st_ctime_ns,
    )


class _WriterFence:
    """One process-owned handle; closing it does not retire an active lifetime."""

    def __init__(self) -> None:
        self._stack = ExitStack()
        self._pid = os.getpid()
        self._closed = False
        self._poisoned = False
        self._begun = False
        self._directory = -1
        self._metrics: MutableMapping[str, int] = {}
        self._context: _InstalledFence
        self._checkpoint: storage.CheckpointStore
        self._binding: dict[str, Any] = {}
        self._directory_identity: tuple[int, int] | None = None

    @classmethod
    def _pin(
        cls,
        binding: _InstalledFence,
        checkpoint: storage.CheckpointStore,
        metrics: MutableMapping[str, int] | None,
    ) -> Self:
        self = cls()
        self._context, self._checkpoint = binding, checkpoint
        self._metrics = metrics if metrics is not None else {}
        try:
            expected = storage._binding(binding.owner(), binding.journal_id)
            storage._require(
                binding.directory.is_absolute()
                and ".." not in binding.directory.parts
                and binding.authority.is_absolute()
                and ".." not in binding.authority.parts
                and binding.scope.is_absolute()
                and binding.scope != Path("/")
                and ".." not in binding.scope.parts
                and "\0" not in str(binding.scope)
                and str(uuid.UUID(binding.boot_id)) == binding.boot_id,
                "installed writer-fence context required",
            )
            self._binding = expected | {
                "anchor": copy.deepcopy(checkpoint._anchor_identity),
                "context": {"boot_id": binding.boot_id, "scope": str(binding.scope)},
            }
            self._live()
            self._directory = self._stack.enter_context(
                storage._directory(binding.directory, self._metrics)
            )
            row = os.fstat(self._directory)
            authority = os.fstat(checkpoint._directory)
            storage._require(
                row.st_dev == authority.st_dev
                and (row.st_dev, row.st_ino) != (authority.st_dev, authority.st_ino),
                "separate writer fence on the authority filesystem required",
            )
            self._directory_identity = row.st_dev, row.st_ino
            self._current()
            return self
        except BaseException:
            self.close()
            raise

    def _live(self) -> None:
        storage._require(
            os.getpid() == self._pid and not self._closed and not self._poisoned,
            "writer-fence handle unavailable",
        )
        self._checkpoint._live()
        storage._require(
            not self._checkpoint._poisoned
            and self._checkpoint._exclusive
            and self._checkpoint._thread == threading.get_ident(),
            "exclusive current checkpoint anchor required",
        )
        storage._require(
            self._checkpoint._binding
            == {key: self._binding[key] for key in ("owner", "journal_id")}
            and self._checkpoint._anchor_identity == self._binding["anchor"]
            and _boot() == self._context.boot_id,
            "writer-fence installed binding changed",
        )
        with storage._directory(self._context.authority, self._metrics) as current:
            row, held = os.fstat(current), os.fstat(self._checkpoint._directory)
            storage._require(
                (row.st_dev, row.st_ino) == (held.st_dev, held.st_ino),
                "writer-fence authority namespace changed",
            )
        self._checkpoint._anchor_current()
        storage._count(self._metrics, "current_custody_checks")

    def _current(self) -> None:
        self._live()
        with storage._directory(self._context.directory, self._metrics) as current:
            row, held = os.fstat(current), os.fstat(self._directory)
            storage._require(
                (row.st_dev, row.st_ino) == (held.st_dev, held.st_ino) == self._directory_identity,
                "writer-fence directory changed",
            )

    def _layout(self, *, fresh: bool = False) -> None:
        with os.scandir(self._directory) as entries:
            for entry in entries:
                storage._require(
                    not fresh and entry.name == storage.CURRENT,
                    "fresh writer-fence custody required"
                    if fresh
                    else "incomplete writer-fence custody retained",
                )

    def _decode(self, raw: bytes) -> dict[str, Any]:
        value = strict_json(raw, max_bytes=len(raw))
        if not isinstance(value, dict):
            raise ContractError("writer-fence record format changed")
        storage._require(
            set(value) == {"format", "owner", "journal_id", "anchor", "context", "phase", "holder"},
            "writer-fence record format changed",
        )
        storage._require(
            value["format"] == FORMAT
            and all(value[key] == expected for key, expected in self._binding.items())
            and all(type(n) is int for n in value["anchor"].values()),
            "writer-fence record binding changed",
        )
        holder = value["holder"]
        storage._require(
            (value["phase"] == "ready" and holder is None)
            or (
                value["phase"] == "active"
                and isinstance(holder, dict)
                and set(holder) == {"pid", "start_ticks"}
                and type(holder["pid"]) is int
                and holder["pid"] > 1
                and type(holder["start_ticks"]) is int
                and holder["start_ticks"] > 0
            ),
            "writer-fence lifetime state changed",
        )
        storage._require(raw == canonical(value) + b"\n", "noncanonical writer-fence custody")
        return value

    def _read(self) -> tuple[dict[str, Any], tuple[int, ...]]:
        self._current()
        self._layout()
        descriptor = os.open(
            storage.CURRENT, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=self._directory
        )
        try:
            before = storage._regular(descriptor)
            chunks = []
            while raw := os.read(descriptor, 65536):
                storage._count(self._metrics, "fence_bytes_read", len(raw))
                chunks.append(raw)
            after = storage._regular(descriptor)
            linked = os.stat(storage.CURRENT, dir_fd=self._directory, follow_symlinks=False)
            storage._require(
                _token(before) == _token(after) == _token(linked), "writer-fence record changed"
            )
            self._current()
            complete = b"".join(chunks)
            storage._count(self._metrics, "fence_bytes_parsed", len(complete))
            return self._decode(complete), _token(after)
        finally:
            os.close(descriptor)

    def _publish(self, value: dict[str, Any], previous: tuple[int, ...] | None) -> None:
        try:
            self._current()
            storage._absent(self._directory, storage.PENDING)
            if previous is None:
                storage._absent(self._directory, storage.CURRENT)
            storage._write_pending(self._directory, value, self._metrics)
            self._current()
            if previous is None:
                storage._absent(self._directory, storage.CURRENT)
            else:
                row = os.stat(storage.CURRENT, dir_fd=self._directory, follow_symlinks=False)
                storage._require(_token(row) == previous, "writer-fence predecessor changed")
            os.replace(
                storage.PENDING,
                storage.CURRENT,
                src_dir_fd=self._directory,
                dst_dir_fd=self._directory,
            )
            self._current()
            storage._sync(self._directory, self._metrics)
            published, _ = self._read()
            storage._require(published == value, "writer-fence publication changed")
        except BaseException:
            self._poisoned = True
            raise

    @classmethod
    @bounds(_bounds("initialize"))
    def initialize(
        cls,
        binding: _InstalledFence,
        checkpoint: storage.CheckpointStore,
        metrics: MutableMapping[str, int] | None = None,
    ) -> dict[str, Any]:
        """Explicit fresh commissioning only; never adopt accepted checkpoint custody."""
        with cls._pin(binding, checkpoint, metrics) as fence:
            record = checkpoint._read()
            storage._require(
                record["previous"] is None and record["current"] is None,
                "fresh independent checkpoint required for writer-fence commissioning",
            )
            fence._layout(fresh=True)
            value = {"format": FORMAT, **fence._binding, "phase": "ready", "holder": None}
            fence._publish(value, None)
            return value

    @classmethod
    @bounds(_bounds("open"))
    def open(
        cls,
        binding: _InstalledFence,
        checkpoint: storage.CheckpointStore,
        metrics: MutableMapping[str, int] | None = None,
    ) -> Self:
        """Validate existing custody without initializing, adopting or resetting it."""
        fence = cls._pin(binding, checkpoint, metrics)
        try:
            fence._read()
            return fence
        except BaseException:
            fence.close()
            raise

    @bounds(_bounds("read"))
    def read(self) -> dict[str, Any]:
        value, _ = self._read()
        return value

    @bounds(_bounds("begin"))
    def begin(self) -> dict[str, Any]:
        """Durably fence another begin; this return value is not a writer capability."""
        try:
            self._live()
            storage._require(not self._begun, "writer-fence handle already began a lifetime")
            value, previous = self._read()
            storage._require(value["phase"] == "ready", "active writer lifetime remains fenced")
            value.update(phase="active", holder={"pid": self._pid, "start_ticks": _start_ticks()})
            self._publish(value, previous)
            self._begun = True
            return value
        except BaseException:
            self._poisoned = True
            raise

    @bounds(_bounds("close"))
    def close(self) -> None:
        if self._closed:
            return
        storage._require(os.getpid() == self._pid, "inherited writer-fence handle unavailable")
        self._closed = True
        self._stack.close()

    def __enter__(self) -> Self:
        self._live()
        return self

    def __exit__(self, *_: Any) -> None:
        self.close()
