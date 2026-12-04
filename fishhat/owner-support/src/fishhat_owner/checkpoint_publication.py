"""Internal authenticated CAS into existing independently commissioned storage.

The protected receiving installation selects this action, its context and native
principal. The exchange grants no journal lease, continuity or execution right.
"""

from __future__ import annotations

import socket
from collections.abc import MutableMapping
from typing import Self

from fishhat_contracts.bounds import Bounds, bounds
from fishhat_contracts.validation import canonical

from fishhat_owner.checkpoint_inspection import (
    _count,
    _InspectionCustodian,
    _InstalledBinding,
    _message,
    _require,
)

_TOKEN = b"publish "
_NULL = b"-" * 64
_HEX = frozenset(b"0123456789abcdef")
_EXPECTED_END = len(_TOKEN) + 64
_CURRENT_START = _EXPECTED_END + 1
_CURRENT_END = _CURRENT_START + 64
_LENGTH = _CURRENT_END + 1


def _bounds(name: str) -> Bounds:
    proof = "tests/test_checkpoint_publication.py::test_complete_publications_have_linear_path_and_record_work"
    return Bounds(
        id="owner.checkpoint-publication." + name,
        work="O(P + B) complete protected path and current-record bytes per exchange; linear complete serial exchanges",
        extent="One exact installation-selected context and complete current record; no history scan",
        limits=(("request_receive_bytes", _LENGTH + 1),),
        capacity=(
            "Installed contact policy and native socket/storage capacity; unavailable custody refuses",
        ),
        proofs=(proof,),
        linear_proofs=(
            proof,
            "tests/test_checkpoint_publication.py::test_publication_retains_complete_refused_record_bytes",
        ),
    )


def _fragment(position: int, payload: bytes) -> bool:
    for offset, value in enumerate(payload, position):
        if offset < len(_TOKEN):
            if value != _TOKEN[offset]:
                return False
        elif offset < _EXPECTED_END:
            if value not in _HEX and value != ord("-"):
                return False
        elif offset == _EXPECTED_END:
            if value != ord(" "):
                return False
        elif offset < _CURRENT_END:
            if value not in _HEX:
                return False
        elif offset != _CURRENT_END or value != ord("\n"):
            return False
    return True


def _request(
    connection: socket.socket,
    binding: _InstalledBinding,
    metrics: MutableMapping[str, int],
) -> tuple[str | None, str]:
    raw = _message(connection, binding, metrics, length=_LENGTH, valid_fragment=_fragment)
    expected = raw[len(_TOKEN) : _EXPECTED_END]
    _require(
        expected == _NULL or all(value in _HEX for value in expected), "checkpoint head rejected"
    )
    return None if expected == _NULL else expected.decode("ascii"), raw[
        _CURRENT_START:_CURRENT_END
    ].decode("ascii")


class _PublicationCustodian(_InspectionCustodian):
    """Action selected only by protected receiving code; never by channel input."""

    _publication_fenced = False

    @bounds(_bounds("publish"))
    def publish_once(self) -> None:
        """Reply only after authenticated complete CAS and durable backend return."""
        self._live()
        _require(not self._publication_fenced, "checkpoint publication fenced")
        _require(
            self._mutex.acquire(blocking=False), "checkpoint publication handle already in use"
        )
        attempted = False
        try:
            _require(not self._publication_fenced, "checkpoint publication fenced")
            self._current_endpoint()
            connection, _ = self._listener.accept()
            with connection:
                connection.settimeout(self._binding.contact_timeout_seconds)
                expected, current = _request(connection, self._binding, self._metrics)
                self._current_endpoint()
                attempted = True
                with self._store.locked():
                    record = self._store.compare_and_swap(expected, current)
                self._current_endpoint()
                raw = canonical(record) + b"\n"
                _count(self._metrics, "response_bytes", len(raw))
                connection.sendall(raw)
        except BaseException:
            if attempted:
                # A failed durable exchange or reply cannot grant another write.
                # Inspection stays distinct; no request clears this fence.
                self._publication_fenced = True
            raise
        finally:
            self._mutex.release()

    def __enter__(self) -> Self:
        self._live()
        return self
