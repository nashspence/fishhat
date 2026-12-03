"""Inert observation-storage custody controls; no guest or filesystem is mounted."""

import ast
import hashlib
import json
import os
import uuid
from types import SimpleNamespace

import pytest

from scripts import native_checkpoint_sink as sink
from scripts.native_linux_images import GuestInputError, identity
from scripts.run_stats import valid_stats

CHECK_PURPOSE = {
    "purpose": "validation-tooling",
    "authority": ["scripts/native_checkpoint_sink.py", "scripts/native_linux_guest.py"],
    "scope": "synthetic observation device/mount originals, owned ordinary-file disk lifecycle and mocked guest preparation/verification/cleanup",
    "relationship": "no-product-claim",
    "reason": "Controlled file/tool responses challenge admission, source/capture separation, error retention and positive cleanup. No QEMU, guest payload, privilege change, formatting or mount executes.",
    "claims": [],
}

ENROLLMENT = "09f38a1c-2c2b-4753-8107-3b39b08aeb54"
BOOT = "3535e5f7-240b-402b-b6cf-650944061b98"
TOKEN = str(uuid.UUID(int=2))


def configuration():
    return {
        "token": TOKEN,
        "serial": "fhe-" + uuid.UUID(TOKEN).hex[:16],
        "mount": "/run/fhe-" + uuid.UUID(TOKEN).hex,
        "virtual_bytes": sink.DISK_BYTES,
        "minimum_free_bytes": sink.MIN_FREE_BYTES,
    }


def observation(mode):
    c = configuration()
    raw = (ENROLLMENT + "\n" + TOKEN + "\n").encode()
    state = {
        "device": {
            "path": "/dev/vdd",
            "device": os.makedev(252, 48),
            "major": 252,
            "minor": 48,
            "serial": c["serial"],
            "bytes": sink.DISK_BYTES,
        },
        "directory": {"device": os.makedev(252, 48), "inode": 2, "uid": 0, "gid": 0, "mode": 0o700},
        "marker": {
            "device": os.makedev(252, 48),
            "inode": 12,
            "uid": 0,
            "gid": 0,
            "mode": 0o600,
            "links": 1,
            "bytes": len(raw),
            "sha256": hashlib.sha256(raw).hexdigest(),
        },
        "filesystem": "ext4",
        "uuid": TOKEN,
        "mount_options": ["nodev", "noexec", "nosuid", "rw"],
    }
    original_rows = [
        (
            [
                "/usr/bin/lsblk",
                "--json",
                "--bytes",
                "--paths",
                "--output",
                "NAME,PATH,TYPE,SIZE,SERIAL,MAJ:MIN,RO,MOUNTPOINTS",
                "/dev/vdd",
            ],
            json.dumps(
                {
                    "blockdevices": [
                        {
                            "path": "/dev/vdd",
                            "type": "disk",
                            "serial": c["serial"],
                            "size": sink.DISK_BYTES,
                            "maj:min": "252:48",
                            "ro": False,
                            "mountpoints": [c["mount"]],
                        }
                    ]
                }
            ),
        ),
        (
            ["/usr/sbin/blkid", "--probe", "--output", "export", "/dev/vdd"],
            "DEVNAME=/dev/vdd\nTYPE=ext4\nUUID=" + TOKEN + "\n",
        ),
        (
            [
                "/usr/bin/findmnt",
                "--json",
                "--mountpoint",
                c["mount"],
                "--output",
                "SOURCE,TARGET,FSTYPE,OPTIONS,MAJ:MIN,UUID",
            ],
            json.dumps(
                {
                    "filesystems": [
                        {
                            "source": "/dev/vdd",
                            "target": c["mount"],
                            "fstype": "ext4",
                            "uuid": TOKEN,
                            "maj:min": "252:48",
                            "options": "rw,nosuid,nodev,noexec",
                        }
                    ]
                }
            ),
        ),
    ]
    return {
        "status": "passed",
        "mode": mode,
        "enrollment": ENROLLMENT,
        "boot_id": BOOT,
        "configuration": c,
        "observer_pid": 100,
        "observer_uid": 0,
        "originals": [
            {"arguments": argv, "returncode": 0, "stdout": raw, "stderr": ""}
            for argv, raw in original_rows
        ],
        "primary_error": None,
        "cleanup_error": None,
        "state": state,
        "mountpoint_before": {"device": 30, "inode": 20, "uid": 0, "gid": 0, "mode": 0o700},
        "free_bytes": sink.MIN_FREE_BYTES + 1,
        "unmounted": True,
        "mountpoint_removed": True,
    }


@pytest.fixture
def owned(tmp_path, monkeypatch):
    images = tmp_path / "images"
    images.mkdir(mode=0o700)
    base = images / "root.qcow2"
    base.write_bytes(b"unrelated state")
    base.chmod(0o600)
    inputs = SimpleNamespace(
        enrollment=ENROLLMENT, directory=images, files={"root.qcow2": identity(base)}
    )
    tool = tmp_path / "qemu-img"
    tool.write_bytes(b"inert tool")
    monkeypatch.setattr(sink, "QEMU_IMG", tool)
    state = {"mode": "normal", "calls": [], "writer_absent": True}

    def command(argv, name, nominal, *, capture=False):
        state["calls"].append((argv, name))
        if name == "guest-observation-create":
            assert argv[:5] == [str(tool), "create", "-q", "-f", "qcow2"]
            assert argv[-1] == str(sink.DISK_BYTES) and not capture
            if state["mode"] == "create-failure":
                raise RuntimeError("controlled-create-failure")
            from pathlib import Path

            Path(argv[-2]).write_bytes(b"inert qcow2")
            return ""
        assert name == "guest-image-inspect" and capture
        return json.dumps(
            {
                "format": "qcow2",
                "virtual-size": sink.DISK_BYTES,
                **({"backing-filename": str(base)} if state["mode"] == "backing" else {}),
            }
        )

    return inputs, tmp_path, command, state, base


def context(owned, report):
    inputs, temporary, command, state, _ = owned
    return sink.observation_disk(inputs, temporary, command, report, lambda: state["writer_absent"])


def test_owned_observer_disk_is_not_a_captured_input_and_is_removed_after_settlement(owned):
    report = {}
    with context(owned, report) as disk:
        path = disk.path(owned[0])
        assert not path.is_relative_to(owned[0].directory)
        assert set(owned[0].files) == {"root.qcow2"}
        assert len(disk.serial) == 20 and disk.configuration()["virtual_bytes"] == 4 * 1024**3
        path.write_bytes(b"mutable observation bytes")
        disk.verify(owned[0])
    assert not path.exists() and owned[4].read_bytes() == b"unrelated state"
    assert report["status"] == "passed" and not report["captured"]
    assert report["writer_absence_verified"] and report["temporary_resources_removed"]
    assert valid_stats(report["statistics"])


@pytest.mark.parametrize(
    "mutation", ["replace", "missing", "mode", "hardlink", "symlink", "extra", "tool", "foreign"]
)
def test_changed_or_foreign_sink_never_passes_and_preserves_foreign_state(owned, mutation):
    report = {}
    with pytest.raises((GuestInputError, OSError)):
        with context(owned, report) as disk:
            path = disk.path(owned[0])
            if mutation == "replace":
                replacement = path.parent / "replacement"
                replacement.write_bytes(b"foreign")
                replacement.chmod(0o600)
                replacement.replace(path)
            elif mutation == "missing":
                path.unlink()
            elif mutation == "mode":
                path.chmod(0o644)
            elif mutation == "hardlink":
                os.link(path, owned[1] / "retained-alias")
            elif mutation == "symlink":
                path.unlink()
                path.symlink_to(owned[4])
            elif mutation == "extra":
                (path.parent / "foreign").write_bytes(b"foreign")
            elif mutation == "tool":
                sink.QEMU_IMG.write_bytes(b"changed tool")
            else:
                owned[0].enrollment = str(uuid.uuid4())
            disk.verify(owned[0])
    assert report["status"] == "failed" and valid_stats(report["statistics"])
    assert owned[4].read_bytes() == b"unrelated state"


@pytest.mark.parametrize("mode", ["create-failure", "backing"])
def test_partial_disk_preparation_is_cleaned_without_acceptance(owned, mode):
    report = {}
    owned[3]["mode"] = mode
    with pytest.raises(RuntimeError):
        with context(owned, report):
            pytest.fail("unadmitted disk yielded")
    assert report["status"] == "failed" and report["temporary_resources_removed"]
    assert report["writer_absence_verified"] and valid_stats(report["statistics"])
    assert owned[4].read_bytes() == b"unrelated state"


@pytest.mark.parametrize("primary_failure", [False, True])
def test_uncertain_writer_holds_observation_bytes_and_preserves_primary_error(
    owned, primary_failure
):
    owned[3]["writer_absent"] = False
    report = {}
    original = RuntimeError("original failure")
    with pytest.raises(RuntimeError) as error:
        with context(owned, report) as disk:
            path = disk.path(owned[0])
            if primary_failure:
                raise original
    if primary_failure:
        assert error.value is original
    else:
        assert isinstance(error.value, sink.ObservationSinkError)
    assert path.exists() and report["status"] == "failed"
    assert not report["temporary_resources_removed"] and not report["writer_absence_verified"]


@pytest.mark.parametrize(
    "mutation",
    [
        "alias",
        "serial",
        "size",
        "uuid",
        "mode",
        "owner",
        "options",
        "identity",
        "original-device",
        "original-mount",
        "original-uuid",
        "missing-original",
    ],
)
def test_snapshot_and_originals_reject_substitution_aliases_and_incomplete_evidence(mutation):
    value = observation("prepare")
    state = value["state"]
    sink.verify_snapshot(state, configuration(), [10, 20])
    sink.verify_originals(value, configuration())
    if mutation == "alias":
        state["device"].update(device=10, major=0, minor=10)
    elif mutation == "serial":
        state["device"]["serial"] = "fh-control"
    elif mutation == "size":
        state["device"]["bytes"] -= 1
    elif mutation == "uuid":
        state["uuid"] = str(uuid.uuid4())
    elif mutation == "mode":
        state["directory"]["mode"] = 0o755
    elif mutation == "owner":
        state["marker"]["uid"] = 1000
    elif mutation == "options":
        state["mount_options"].append("exec")
    elif mutation == "identity":
        state["marker"]["device"] = 10
    elif mutation == "original-device":
        value["originals"][0]["stdout"] = value["originals"][0]["stdout"].replace(
            "252:48", "252:32"
        )
    elif mutation == "original-mount":
        value["originals"][2]["stdout"] = value["originals"][2]["stdout"].replace(
            "/dev/vdd", "/dev/vdc"
        )
    elif mutation == "original-uuid":
        value["originals"][1]["stdout"] = value["originals"][1]["stdout"].replace(
            TOKEN, str(uuid.uuid4())
        )
    else:
        value["originals"].pop()
    with pytest.raises(sink.ObservationSinkError):
        sink.verify_snapshot(state, configuration(), [10, 20])
        sink.verify_originals(value, configuration())


@pytest.mark.parametrize(
    "failure",
    [None, "prepare", "body", "verify", "cleanup", "body-and-cleanup", "marker", "changed-sink"],
)
def test_guest_coordinator_preserves_error_originals_and_exact_sink_lifetime(failure):
    phases = []
    report = {}
    original = TimeoutError("inert fixture timeout")
    disk = SimpleNamespace(configuration=configuration, verify=lambda _: None)
    guest = SimpleNamespace(
        enrollment=ENROLLMENT, observed={"boot_id": BOOT}, observation=disk, inputs=None
    )

    def guarded(argv, enrollment, boot, **kwargs):
        assert enrollment == ENROLLMENT and boot == BOOT
        assert argv[:6] == ["/usr/bin/python3", "-I", "-S", "-B", "-c", sink.PROGRAM]
        request = json.loads(argv[-1])
        mode = request["mode"]
        phases.append(mode)
        value = observation(mode)
        if failure == mode or (failure == "body-and-cleanup" and mode == "cleanup"):
            value["status"] = "failed"
            value["primary_error"] = {"type": "ControlledError"}
        if failure == "marker" and mode == "prepare":
            value["state"]["marker"]["sha256"] = "a" * 64
        if failure == "changed-sink" and mode == "verify":
            value["state"]["directory"]["inode"] += 1
        return json.dumps(value)

    guest.guarded = guarded
    storage = {"control": {"directory": {"device": 10}}, "data": {"directory": {"device": 20}}}
    if failure is None:
        with sink.checkpoint_sink(guest, storage, report) as prepared:
            assert prepared["state"] == observation("prepare")["state"]
    else:
        with pytest.raises((sink.ObservationSinkError, TimeoutError)) as error:
            with sink.checkpoint_sink(guest, storage, report):
                if failure in ("body", "body-and-cleanup"):
                    raise original
        if failure in ("body", "body-and-cleanup"):
            assert error.value is original
    assert report["status"] == ("passed" if failure is None else "failed")
    assert phases == (
        ["prepare"]
        if failure in ("prepare", "marker")
        else ["prepare", "cleanup"]
        if failure in ("body", "body-and-cleanup")
        else ["prepare", "verify", "cleanup"]
    )
    for mode in phases:
        assert (
            report[mode]["original_reply_sha256"]
            == hashlib.sha256(report[mode]["original_reply"].encode()).hexdigest()
        )
    assert not report["authority_or_recovery_storage"]


def test_guest_program_is_parsed_without_executing_format_or_mount():
    tree = ast.parse(sink.PROGRAM)
    literals = {
        node.value
        for node in ast.walk(tree)
        if isinstance(node, ast.Constant) and isinstance(node.value, str)
    }
    assert {
        "/usr/sbin/mkfs.ext4",
        "/usr/bin/mount",
        "/usr/bin/umount",
        "/usr/bin/findmnt",
        "/usr/bin/lsblk",
    } <= literals
    assert {"prepare", "verify", "cleanup"} <= literals
