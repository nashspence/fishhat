"""Finite Linux byte-verification witness, not a native or durable product gate.

Run from the Fishhat checkout with its installed environment:
  .venv/bin/python ../audit-evidence/adapter_custody_probe.py

The baseline invokes the actual process input/output byte helpers. The second
arm demonstrates one possible native condition for safe content-proof reuse:
Linux memfd seals with a continuously held original descriptor. It is volatile,
uses an explicit synthetic current-authorization callback, and neither launches
an adapter nor claims persistent custody, product speedup, or production timing.
"""
from __future__ import annotations

import ctypes
import errno
import fcntl
import hashlib
import io
import json
import os
import platform
import subprocess
import sys
import time
from pathlib import Path

# Add the observed checkout solely to reuse its existing fixture helpers.
sys.path.insert(0, str(Path.cwd()))
from fishhat_adapters.process import verify_process_inputs, verify_process_outputs
from fishhat_contracts.artifact_custody import verify_artifact_stream
from fishhat_contracts.validation import ContractError, canonical

PAYLOAD = b"source-header:" + b"x" * (1_048_576 - len(b"source-header:"))
# UAPI constants read from /usr/include/linux/fcntl.h and linux/memfd.h.
# The pinned standalone Python lacks the optional memfd/seal constants.
F_ADD_SEALS, F_GET_SEALS = 1033, 1034
SEALS = 0x0008 | 0x0004 | 0x0002 | 0x0001
LIBC = ctypes.CDLL(None, use_errno=True)
LIBC.memfd_create.argtypes = [ctypes.c_char_p, ctypes.c_uint]
LIBC.memfd_create.restype = ctypes.c_int


def artifact(data: bytes, media_type: str = "application/octet-stream") -> dict:
    return {"digest": "sha256:" + hashlib.sha256(data).hexdigest(),
            "media_type": media_type, "size_bytes": len(data)}


IDENTITY = artifact(PAYLOAD)
MANIFEST = canonical({"artifact": IDENTITY, "path": "inputs/" + IDENTITY["digest"][7:]}) + b"\n"
MANIFEST_IDENTITY = artifact(MANIFEST, "application/x-ndjson")


class Counted(io.BytesIO):
    def __init__(self, data: bytes, meter: dict, label: str):
        super().__init__(data)
        self.meter, self.label = meter, label

    def read(self, count: int = -1) -> bytes:
        result = super().read(count)
        self.meter[self.label + "_reads"] += 1
        self.meter[self.label + "_bytes"] += len(result)
        return result


def baseline(uses: int) -> dict:
    meter = {"input_reads": 0, "input_bytes": 0,
             "retained_output_reads": 0, "retained_output_bytes": 0}
    for _ in range(uses):
        verify_process_inputs(
            io.BytesIO(MANIFEST), identity=MANIFEST_IDENTITY,
            expected_artifacts=[IDENTITY],
            open_artifact=lambda _: Counted(PAYLOAD, meter, "input"),
        )
        verify_process_outputs(
            [IDENTITY],
            open_artifact=lambda _: (_ for _ in ()).throw(AssertionError("redundant output")),
            retained_artifact=lambda _: Counted(PAYLOAD, meter, "retained_output"),
        )
    return {"uses": uses, "artifact_bytes": len(PAYLOAD),
            "manifest_bytes": len(MANIFEST), **meter}


def new_file(data: bytes, *, sealed: bool = True) -> int:
    fd = LIBC.memfd_create(b"fishhat-contract-byte-witness", 0x0002 | 0x0001)
    if fd < 0:
        raise OSError(ctypes.get_errno(), "memfd_create failed")
    view = memoryview(data)
    while view:
        written = os.write(fd, view)
        assert written > 0
        view = view[written:]
    if sealed:
        fcntl.fcntl(fd, F_ADD_SEALS, SEALS)
    return fd


def original_identity(fd: int) -> tuple[int, int, int]:
    st = os.fstat(fd)
    return st.st_dev, st.st_ino, st.st_size


def require_held_object(fd: int, original: tuple[int, int, int], *, current_authorized: bool) -> None:
    # Model only the authorization decision; this is not Fishhat's permission engine.
    if not current_authorized:
        raise PermissionError("current authorization absent")
    if original_identity(fd) != original:
        raise ValueError("held object replaced")
    if fcntl.fcntl(fd, F_GET_SEALS) & SEALS != SEALS:
        raise ValueError("immutable lifetime absent")


def native_witness(uses: int) -> dict:
    fd = new_file(PAYLOAD)
    try:
        original = original_identity(fd)
        require_held_object(fd, original, current_authorized=True)
        # The actual production byte helper verifies the complete sealed object.
        with os.fdopen(os.dup(fd), "rb") as source:
            source.seek(0)
            verify_artifact_stream(IDENTITY, source)
        results = []
        for _ in range(uses):
            require_held_object(fd, original, current_authorized=True)
            results.append(os.pread(fd, 64, 0))
        assert results == [PAYLOAD[:64]] * uses
        controls = {}
        try:
            os.pwrite(fd, b"changed", 0)
        except OSError as exc:
            assert exc.errno == errno.EPERM
            controls["in_place_write_refused_by_kernel"] = True
        else:
            raise AssertionError("sealed object changed")
        replacement = new_file(b"y" * len(PAYLOAD))
        try:
            try:
                require_held_object(replacement, original, current_authorized=True)
            except ValueError:
                controls["same_size_replacement_refused"] = True
            else:
                raise AssertionError("replacement accepted")
        finally:
            os.close(replacement)
        unsealed = new_file(PAYLOAD, sealed=False)
        try:
            try:
                require_held_object(unsealed, original_identity(unsealed), current_authorized=True)
            except ValueError:
                controls["unsealed_object_refused"] = True
            else:
                raise AssertionError("unsealed object accepted")
        finally:
            os.close(unsealed)
        try:
            require_held_object(fd, original, current_authorized=False)
        except PermissionError:
            controls["revoked_current_authorization_refused"] = True
        else:
            raise AssertionError("cached content proof supplied authority")
        return {"uses": uses, "initial_memfd_population_bytes": len(PAYLOAD),
                "initial_full_byte_verification": len(PAYLOAD),
                "per_use_content_rehash_bytes": 0, "per_use_authorization_checks": uses,
                "per_use_fstat_calls": uses, "per_use_seal_checks": uses,
                "useful_header_bytes_read": 64 * uses, "controls": controls}
    finally:
        os.close(fd)


def raw_helper_negative_controls() -> dict:
    controls = {}
    for name, data in (("same_size_substitution", b"y" * len(PAYLOAD)),
                       ("truncated_bytes", PAYLOAD[:-1]), ("trailing_bytes", PAYLOAD + b"x")):
        try:
            verify_process_outputs([IDENTITY], open_artifact=lambda _: io.BytesIO(data),
                                   retained_artifact=lambda _: io.BytesIO(data))
        except ContractError:
            controls[name] = True
        else:
            raise AssertionError(name + " accepted")
    return controls


started = time.perf_counter()
result = {
    "format": "fishhat-contract-cost-byte-witness/v1",
    "baseline_commit": subprocess.check_output(["git", "rev-parse", "HEAD"], text=True).strip(),
    "python": platform.python_version(), "system": platform.system(),
    "scope": "real raw-stream helper byte counts plus volatile Linux sealed-descriptor witness; no native adapter, persistent custody, crash, or product timing qualification",
    "authorization_scope": "explicit synthetic current-authorization decision, not the Fishhat permission engine",
    "retained_contract_checks": "per-launch current authority, exact closure, manifest, configuration and applicable schema/role validation remain required; native witness does not implement or measure those complete checks",
    "baseline": [baseline(n) for n in (1, 2, 16)],
    "native_witness": [native_witness(n) for n in (1, 2, 16)],
    "raw_helper_negative_controls": raw_helper_negative_controls(),
}
result["experiment_elapsed_seconds"] = time.perf_counter() - started
print(json.dumps(result, sort_keys=True, indent=2))
