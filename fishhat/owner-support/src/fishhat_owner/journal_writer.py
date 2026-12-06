"""One protected receiving-side journal lifetime; no transport or regrant.

The administrative receiver owns writable journal descriptors and independently
commissioned checkpoint custody. Closing leaves the active fence intact. This
construction supplies no external request authorization or effect capability.
"""

from __future__ import annotations

import copy
import os
import stat
import threading
from collections.abc import Iterator, MutableMapping
from contextlib import ExitStack, contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Self

from fishhat_contracts.bounds import Bounds, bounds
from fishhat_contracts.validation import validate

from fishhat_owner import checkpoint_store as storage
from fishhat_owner.process_scope import _administrative, _ProcessScope
from fishhat_owner.workflow_journal import WorkflowJournal, WriterAuthority
from fishhat_owner.writer_fence import _InstalledFence, _WriterFence


def _bounds(name: str) -> Bounds:
    proof = (
        "tests/test_journal_writer.py::test_complete_history_appends_and_retries_have_linear_work"
    )
    return Bounds(
        id="owner.journal-writer." + name,
        work="O(P + B) selected protected path and current record bytes per boundary; one cold history pass and linear complete new/retry bytes and calls; scope cleanup retains its tracked-launch/state-poll costs",
        extent="Complete installed journal history, selected records and owned execution scope; no history or record-count ceiling",
        limits=(("io_chunk_bytes", 65536),),
        capacity=(
            "Protected installed storage, descriptors and scope capacity; unavailable custody refuses",
        ),
        proofs=(proof,),
        linear_proofs=(proof,),
    )


@dataclass(frozen=True)
class _InstalledWriter:
    """Protected receiving installation values, never decoded from a request."""

    fence: _InstalledFence
    journal: Path
    schema: dict[str, Any]


def _private(row: os.stat_result) -> None:
    storage._require(
        stat.S_ISREG(row.st_mode)
        and row.st_uid == os.geteuid()
        and row.st_gid == os.getegid()
        and stat.S_IMODE(row.st_mode) == 0o600
        and row.st_nlink == 1,
        "private single-link installed journal custody required",
    )


def _identity(row: os.stat_result) -> tuple[int, int]:
    return row.st_dev, row.st_ino


def _token(row: os.stat_result) -> tuple[int, ...]:
    return (*_identity(row), row.st_size, row.st_mtime_ns, row.st_ctime_ns)


def _digest(value: str | None) -> str | None:
    if value is None:
        return None
    storage._require(
        isinstance(value, str) and value.startswith("sha256:"),
        "canonical journal checkpoint digest required",
    )
    result = value[len("sha256:") :]
    storage._head(result)
    return result


class _JournalWriter:
    """One process/thread owns the journal, anchor, active fence and scope."""

    def __init__(self) -> None:
        self._stack = ExitStack()
        self._pid, self._thread = os.getpid(), threading.get_ident()
        self._closed = self._poisoned = False
        self._scope_locked = self._scope_owned = False
        self._lease_entered = self._lease_ended = False
        self._journal: WorkflowJournal | None = None
        self._active: dict[str, Any] | None = None
        self._metrics: MutableMapping[str, int] = {}
        self._binding: _InstalledWriter
        self._schema: dict[str, Any]
        self._scope: _ProcessScope
        self._checkpoint: storage.CheckpointStore
        self._fence: _WriterFence
        self._directory = -1
        self._directory_identity: tuple[int, int]
        self._journal_identity: tuple[int, int]
        self._head: str

    @classmethod
    @bounds(_bounds("open"))
    def open(
        cls,
        binding: _InstalledWriter,
        scope: _ProcessScope,
        metrics: MutableMapping[str, int] | None = None,
    ) -> Self:
        """Open existing custody only; consume a scope only after exclusive claim."""
        _administrative()
        self = cls()
        self._binding, self._scope = binding, scope
        self._metrics = metrics if metrics is not None else {}
        try:
            selected = binding.fence
            storage._binding(selected.owner(), selected.journal_id)
            validate("common.schema.json", binding.schema, "SchemaIdentity")
            self._schema = copy.deepcopy(binding.schema)
            storage._require(
                binding.journal.is_absolute()
                and ".." not in binding.journal.parts
                and "\0" not in str(binding.journal)
                and type(scope) is _ProcessScope,
                "installed journal and current process scope required",
            )
            self._directory = self._stack.enter_context(
                storage._directory(binding.journal.parent, self._metrics)
            )
            self._directory_identity = _identity(os.fstat(self._directory))
            before = binding.journal.lstat()
            _private(before)
            self._journal_identity = _identity(before)
            self._checkpoint = self._stack.enter_context(
                storage.CheckpointStore.open(
                    selected.authority,
                    binding.journal.parent,
                    owner=selected.owner(),
                    journal_id=selected.journal_id,
                    metrics=self._metrics,
                )
            )
            self._stack.enter_context(self._checkpoint.locked())
            storage._require(scope._mutex.acquire(blocking=False), "process scope already retained")
            self._scope_locked = True
            scope._current()
            storage._require(
                not scope._fenced
                and not scope._excluded
                and scope._binding.boot_id == selected.boot_id
                and scope._binding.directory == selected.scope,
                "installed journal execution scope changed",
            )
            self._scope_owned = True
            self._fence = self._stack.enter_context(
                _WriterFence.open(selected, self._checkpoint, self._metrics)
            )
            record = self._checkpoint._read()
            storage._require(record["current"] is not None, "existing journal checkpoint required")
            self._head = record["current"]
            self._preflight_head()
            self._active = self._fence.begin()
            self._journal = WorkflowJournal.open(
                binding.journal,
                expected_owner=selected.owner(),
                expected_schema=self._schema,
                writer_lease=self._lease(),
                metrics=self._metrics,
            )
            storage._require(
                self._journal.journal_id == selected.journal_id,
                "installed logical journal changed",
            )
            self.current()
            return self
        except BaseException as primary:
            try:
                self.close()
            except BaseException as cleanup:
                primary.add_note("Writer cleanup also failed: " + type(cleanup).__name__)
            raise

    def _namespace(self) -> None:
        with storage._directory(self._binding.journal.parent, self._metrics) as current:
            storage._require(
                _identity(os.fstat(current))
                == _identity(os.fstat(self._directory))
                == self._directory_identity,
                "installed journal directory changed",
            )
            row = self._binding.journal.lstat()
            _private(row)
            storage._require(_identity(row) == self._journal_identity, "installed journal changed")
            if self._journal is not None and not self._journal._closed:
                held = os.fstat(self._journal._fd)
                _private(held)
                storage._require(
                    _identity(held) == self._journal_identity, "journal handle changed"
                )

    def _preflight_head(self) -> None:
        self._namespace()
        path = self._binding.journal.with_name(self._binding.journal.name + ".head")
        before = path.lstat()
        _private(before)
        reader = WorkflowJournal(-1, self._metrics)
        reader._path = self._binding.journal
        identity, _sequence, size, digest = reader._read_head()
        after = path.lstat()
        _private(after)
        storage._require(
            _token(before) == _token(after)
            and identity == self._binding.fence.journal_id
            and size == self._binding.journal.lstat().st_size
            and digest.hex() == self._head,
            "installed journal checkpoint continuity changed",
        )
        self._namespace()
        storage._count(self._metrics, "preflight_head_comparisons")

    @contextmanager
    def _lease(self) -> Iterator[WriterAuthority]:
        storage._require(not self._lease_entered, "journal writer lease already consumed")
        self._lease_entered = True
        try:
            self.current()
            yield WriterAuthority(current=self.current, checkpoint=self.checkpoint)
        finally:
            try:
                self.current()
            finally:
                self._lease_ended = True

    @bounds(_bounds("current"))
    def current(self) -> None:
        """Validate current native custody; no retained-history reconstruction."""
        try:
            _administrative()
            storage._require(
                os.getpid() == self._pid
                and threading.get_ident() == self._thread
                and not self._closed
                and not self._poisoned
                and self._lease_entered
                and not self._lease_ended
                and (self._journal is None or not self._journal._failed),
                "journal writer lifetime unavailable",
            )
            self._namespace()
            self._scope._current()
            storage._require(
                self._scope_locked
                and self._scope_owned
                and self._scope._mutex.locked()
                and not self._scope._fenced
                and not self._scope._excluded
                and self._binding.schema == self._schema,
                "journal writer execution custody changed",
            )
            storage._require(
                self._fence.read() == self._active, "active journal writer fence changed"
            )
            storage._require(
                self._checkpoint._read()["current"] == self._head,
                "current independent journal checkpoint changed",
            )
            storage._count(self._metrics, "writer_current_checks")
        except BaseException:
            self._poisoned = True
            raise

    @bounds(_bounds("checkpoint"))
    def checkpoint(self, expected: str | None, current: str) -> None:
        """Keep durable journal then actual independent CAS then return ordering."""
        try:
            self.current()
            previous, following = _digest(expected), _digest(current)
            storage._require(previous == self._head, "journal writer predecessor changed")
            storage._require(following is not None, "journal checkpoint digest required")
            assert following is not None
            result = self._checkpoint.compare_and_swap(previous, following)
            storage._require(result["current"] == following, "journal checkpoint result changed")
            self._head = following
            self.current()
        except BaseException:
            self._poisoned = True
            raise

    @property
    def journal(self) -> WorkflowJournal:
        """Expose only to the protected receiver, never to an external child."""
        self.current()
        storage._require(self._journal is not None, "journal writer unavailable")
        assert self._journal is not None
        return self._journal

    def _settle_scope(self) -> None:
        if not self._scope_locked:
            return
        if self._scope_owned:
            self._scope._fenced = True
        self._scope._mutex.release()
        self._scope_locked = False
        if self._scope_owned:
            self._scope.close()
            self._scope_owned = False

    @bounds(_bounds("close"))
    def close(self) -> None:
        """Settle owned handles; leave the active durable fence untouched."""
        storage._require(
            os.getpid() == self._pid and threading.get_ident() == self._thread,
            "inherited journal writer cleanup unavailable",
        )
        if self._closed:
            return
        primary: BaseException | None = None
        try:
            if self._journal is not None:
                self._journal.close()
        except BaseException as error:
            primary = error
        self._closed = True
        for cleanup in (self._settle_scope, self._stack.close):
            try:
                cleanup()
            except BaseException as error:
                if primary is None:
                    primary = error
                else:
                    primary.add_note("Writer cleanup also failed: " + type(error).__name__)
        if primary is not None:
            raise primary

    def __enter__(self) -> Self:
        self.current()
        return self

    def __exit__(self, *_: Any) -> None:
        self.close()
