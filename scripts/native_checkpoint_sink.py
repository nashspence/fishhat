"""Own disposable observation storage independently of captured guest state."""

from __future__ import annotations

import os
import shutil
import tempfile
import uuid
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, Any

from scripts.native_linux_images import (
    QEMU_IMG,
    BootInputs,
    Command,
    GuestInputError,
    digest,
    identity,
    image_info,
)
from scripts.run_stats import RunStats, valid_stats

DISK_BYTES = 4 * 1024**3
MIN_FREE_BYTES = 2 * 1024**3

if TYPE_CHECKING:
    from scripts.native_linux_guest import Guest


class ObservationSinkError(GuestInputError):
    stage = "guest-observation-storage"


def require(value: Any, reason: str) -> None:
    if not value:
        raise ObservationSinkError(reason)


@dataclass(frozen=True)
class ObservationDisk:
    enrollment: str
    token: str
    directory: Path
    directory_identity: tuple[int, int]
    file_identity: tuple[int, int]
    image_tool_sha256: str

    @property
    def serial(self) -> str:
        return "fhe-" + uuid.UUID(self.token).hex[:16]

    @property
    def mount(self) -> str:
        return "/run/fhe-" + uuid.UUID(self.token).hex

    def path(self, inputs: BootInputs) -> Path:
        require(inputs.enrollment == self.enrollment, "foreign-observation-enrollment")
        require(
            identity(self.directory, directory=True) == self.directory_identity,
            "observation-directory-replaced",
        )
        require(
            not self.directory.is_relative_to(inputs.directory)
            and not inputs.directory.is_relative_to(self.directory),
            "observation-inside-captured-inputs",
        )
        path = self.directory / "observer.qcow2"
        require(
            identity(path) == self.file_identity and path.stat().st_mode & 0o777 == 0o600,
            "observation-image-replaced",
        )
        require(self.file_identity not in inputs.files.values(), "observation-state-alias")
        require(
            {p.name for p in self.directory.iterdir()} == {path.name},
            "unexpected-observation-input",
        )
        return path

    def verify(self, inputs: BootInputs) -> None:
        self.path(inputs)
        require(digest(QEMU_IMG) == self.image_tool_sha256, "observation-image-tool-changed")

    def configuration(self) -> dict[str, Any]:
        return {
            "token": self.token,
            "serial": self.serial,
            "mount": self.mount,
            "virtual_bytes": DISK_BYTES,
            "minimum_free_bytes": MIN_FREE_BYTES,
        }


@contextmanager
def observation_disk(
    inputs: BootInputs,
    temporary: Path,
    command: Command,
    report: dict[str, Any],
    writer_absent: Callable[[], bool],
) -> Iterator[ObservationDisk]:
    """One source guest owns this disk; cold/restored boot inputs never borrow it."""
    metrics = RunStats()
    report.update(
        status="failed",
        scope="ephemeral-validation-observation-only",
        enrollment=inputs.enrollment,
        captured=False,
        writer_absence_verified=False,
        temporary_resources_removed=False,
    )
    directory: Path | None = None
    owner: ObservationDisk | None = None
    parent_identity: tuple[int, int] | None = None
    primary: BaseException | None = None
    complete = False
    try:
        try:
            valid_enrollment = str(uuid.UUID(inputs.enrollment)) == inputs.enrollment
        except (ValueError, TypeError, AttributeError):
            valid_enrollment = False
        require(valid_enrollment, "invalid-observation-enrollment")
        directory = Path(tempfile.mkdtemp(prefix="fhe-", dir=temporary))
        parent_identity = identity(directory, directory=True)
        report.update(directory=str(directory), directory_identity=parent_identity)
        require(
            not directory.is_relative_to(inputs.directory)
            and not inputs.directory.is_relative_to(directory),
            "observation-inside-captured-inputs",
        )
        path = directory / "observer.qcow2"
        descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        os.close(descriptor)
        owner = ObservationDisk(
            inputs.enrollment,
            str(uuid.uuid4()),
            directory,
            parent_identity,
            identity(path),
            digest(QEMU_IMG),
        )
        report.update(
            configuration=owner.configuration(),
            image={"path": str(path), "identity": owner.file_identity, "virtual_bytes": DISK_BYTES},
        )
        command(
            [
                str(QEMU_IMG),
                "create",
                "-q",
                "-f",
                "qcow2",
                str(owner.path(inputs)),
                str(DISK_BYTES),
            ],
            "guest-observation-create",
            30,
        )
        owner.verify(inputs)
        observed = image_info(command, owner.path(inputs))
        require(
            observed["virtual-size"] == DISK_BYTES
            and not observed.get("snapshots")
            and not observed.get("corrupt", False)
            and observed.get("backing-filename") is None
            and observed.get("full-backing-filename") is None,
            "unexpected-observation-image",
        )
        report.update(
            configuration=owner.configuration(),
            directory=str(directory),
            directory_identity=parent_identity,
            image={
                "path": str(path),
                "identity": owner.file_identity,
                "initial_bytes": path.stat().st_size,
                "virtual_bytes": DISK_BYTES,
                "backing": None,
            },
            image_tool_sha256=owner.image_tool_sha256,
        )
        yield owner
        owner.verify(inputs)
        complete = True
    except BaseException as error:
        primary = error
        report["primary_error_type"] = type(error).__name__
        raise
    finally:
        try:
            if directory is not None:
                require(
                    identity(directory, directory=True) == parent_identity,
                    "observation-directory-replaced",
                )
                if owner is not None:
                    path = owner.path(inputs)
                    report["final_image_bytes"] = path.stat().st_size
                    report["final_allocated_bytes"] = path.stat().st_blocks * 512
                require(writer_absent(), "observation-writer-not-settled")
                report["writer_absence_verified"] = True
                require(shutil.rmtree.avoids_symlink_attacks, "unsafe-observation-cleanup")
                shutil.rmtree(directory)
                report["temporary_resources_removed"] = not directory.exists()
                if complete and report["temporary_resources_removed"]:
                    report["status"] = "passed"
        except BaseException as error:
            report["cleanup_error_type"] = type(error).__name__
            report["status"] = "failed"
            if primary is None:
                raise
        finally:
            report["statistics"] = metrics.finish()
            if not valid_stats(report["statistics"]):
                report["status"] = "failed"
                report["statistics_error"] = True
                if primary is None:
                    raise ObservationSinkError("invalid-observation-statistics")


# This is executed only behind the admitted guest's complete identity guard.
PROGRAM = r"""
import hashlib,json,os,pathlib,stat,subprocess,sys,time,uuid
c=json.loads(sys.argv[1]);spec=c['configuration'];mode=c['mode'];end=time.monotonic()+c['seconds']
result={'status':'failed','mode':mode,'enrollment':c['enrollment'],'boot_id':c['boot_id'],
        'configuration':spec,'observer_pid':os.getpid(),'observer_uid':os.geteuid(),
        'originals':[],'primary_error':None,'cleanup_error':None}
root=pathlib.Path(spec['mount']);created=False;mounted=False;before=None;admitted=None
def require(value):
 if not value:raise ValueError('observation-storage-refused')
def command(argv):
 remaining=end-time.monotonic();require(remaining>0)
 p=subprocess.run(argv,stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.PIPE,
                  env={'PATH':'/usr/sbin:/usr/bin:/sbin:/bin','LANG':'C','LC_ALL':'C'},timeout=remaining)
 row={'arguments':argv,'returncode':p.returncode,'stdout':p.stdout.decode(),'stderr':p.stderr.decode()}
 result['originals'].append(row);require(p.returncode==0)
 return row['stdout']
def directory(path):
 v=path.lstat();require(stat.S_ISDIR(v.st_mode) and v.st_uid==v.st_gid==0 and stat.S_IMODE(v.st_mode)==0o700)
 return {'device':v.st_dev,'inode':v.st_ino,'uid':v.st_uid,'gid':v.st_gid,'mode':stat.S_IMODE(v.st_mode)}
def device():
 path=pathlib.Path('/dev/disk/by-id/virtio-'+spec['serial']).resolve(strict=True);v=path.stat()
 require(stat.S_ISBLK(v.st_mode))
 rows=json.loads(command(['/usr/bin/lsblk','--json','--bytes','--paths','--output','NAME,PATH,TYPE,SIZE,SERIAL,MAJ:MIN,RO,MOUNTPOINTS',str(path)]))['blockdevices']
 require(len(rows)==1);row=rows[0]
 require(row['path']==str(path) and row['type']=='disk' and row['serial']==spec['serial']
         and type(row['size']) is int and row['size']==spec['virtual_bytes']
         and row['ro'] is False and not row.get('children'))
 major,minor=(int(x) for x in row['maj:min'].split(':'));require(os.makedev(major,minor)==v.st_rdev)
 require(v.st_rdev not in {*c['excluded_devices'],os.stat('/').st_dev,os.stat('/run').st_dev})
 return {'path':str(path),'device':v.st_rdev,'major':major,'minor':minor,'serial':row['serial'],'bytes':row['size']},row
identity_bytes=(c['enrollment']+'\n'+spec['token']+'\n').encode()
def snapshot():
 facts,row=device();require(row['mountpoints']==[str(root)])
 values=dict(line.split('=',1) for line in command(['/usr/sbin/blkid','--probe','--output','export',facts['path']]).splitlines())
 require(values.get('DEVNAME')==facts['path'] and values.get('TYPE')=='ext4' and values.get('UUID')==spec['token']
         and not any(k in ('PTTYPE','PTUUID') or k.startswith('PART_ENTRY_') for k in values))
 mounts=json.loads(command(['/usr/bin/findmnt','--json','--mountpoint',str(root),'--output','SOURCE,TARGET,FSTYPE,OPTIONS,MAJ:MIN,UUID']))['filesystems']
 require(len(mounts)==1);mount=mounts[0];options=set(mount['options'].split(','))
 require(mount['source']==facts['path'] and mount['target']==str(root) and mount['fstype']=='ext4'
         and mount['uuid']==spec['token'] and mount['maj:min']==row['maj:min']
         and {'rw','nodev','nosuid','noexec'}<=options)
 metadata=directory(root);require(metadata['device']==facts['device'])
 path=root/'.identity';v=path.lstat();raw=path.read_bytes()
 require(stat.S_ISREG(v.st_mode) and v.st_uid==v.st_gid==0 and v.st_nlink==1
         and stat.S_IMODE(v.st_mode)==0o600 and raw==identity_bytes)
 marker={'device':v.st_dev,'inode':v.st_ino,'uid':v.st_uid,'gid':v.st_gid,'mode':stat.S_IMODE(v.st_mode),
         'links':v.st_nlink,'bytes':len(raw),'sha256':hashlib.sha256(raw).hexdigest()}
 require(marker['device']==facts['device'])
 return {'device':facts,'directory':metadata,'marker':marker,'filesystem':'ext4','uuid':spec['token'],
         'mount_options':sorted(options)}
def unmount(state,original):
 require(snapshot()==state)
 command(['/usr/bin/umount','--',str(root)])
 require(directory(root)==original)
 root.rmdir();require(not root.exists() and not root.is_symlink())
 result['unmounted']=True;result['mountpoint_removed']=True
try:
 require(os.geteuid()==os.getegid()==0 and mode in ('prepare','verify','cleanup'))
 require(pathlib.Path('/etc/fishhat-fixture-enrollment').read_text().strip()==c['enrollment']
         and pathlib.Path('/proc/sys/kernel/random/boot_id').read_text().strip()==c['boot_id'])
 require(str(uuid.UUID(c['enrollment']))==c['enrollment'] and str(uuid.UUID(spec['token']))==spec['token'])
 require(spec['serial']=='fhe-'+uuid.UUID(spec['token']).hex[:16]
         and str(root)=='/run/fhe-'+uuid.UUID(spec['token']).hex
         and spec['virtual_bytes']==4294967296 and spec['minimum_free_bytes']==2147483648)
 if mode=='prepare':
  require(not root.exists() and not root.is_symlink())
  facts,row=device();require(not any(row['mountpoints']))
  require(json.loads(command(['/usr/sbin/wipefs','--no-act','--json','--output','DEVICE,OFFSET,TYPE,UUID',facts['path']]))=={'signatures':[]})
  root.mkdir(mode=0o700);root.chmod(0o700);created=True;before=directory(root)
  command(['/usr/sbin/mkfs.ext4','-q','-U',spec['token'],facts['path']])
  command(['/usr/bin/mount','-t','ext4','-o','nodev,nosuid,noexec',facts['path'],str(root)]);mounted=True
  root.chmod(0o700)
  fd=os.open(root/'.identity',os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
  with os.fdopen(fd,'wb') as output:output.write(identity_bytes);output.flush();os.fsync(output.fileno())
  admitted=snapshot();v=os.statvfs(root);free=v.f_bavail*v.f_frsize
  require(free>=spec['minimum_free_bytes'])
  result.update(state=admitted,mountpoint_before=before,free_bytes=free)
 else:
  admitted=snapshot();require(admitted==c['state'])
  result.update(state=admitted,mountpoint_before=c['mountpoint_before'])
  v=os.statvfs(root);result['free_bytes']=v.f_bavail*v.f_frsize
  if mode=='cleanup':
   require(not (root/'work').exists() and not (root/'work').is_symlink())
   require(set(os.listdir(root))=={'.identity','lost+found'})
   unmount(admitted,c['mountpoint_before'])
 result['status']='passed'
except BaseException as error:
 result['primary_error']={'type':type(error).__name__}
 if mode=='prepare' and created:
  try:
   if mounted:
    if admitted is not None:unmount(admitted,before)
    else:
     actual,row=device();require(actual==facts and row['mountpoints']==[str(root)] and directory(root)['device']==facts['device'])
     values=dict(line.split('=',1) for line in command(['/usr/sbin/blkid','--probe','--output','export',facts['path']]).splitlines())
     require(values.get('TYPE')=='ext4' and values.get('UUID')==spec['token'] and values.get('DEVNAME')==facts['path'])
     command(['/usr/bin/umount','--',str(root)]);require(directory(root)==before);root.rmdir()
     result.update(unmounted=True,mountpoint_removed=not root.exists() and not root.is_symlink())
   else:
    require(directory(root)==before);root.rmdir();result['mountpoint_removed']=True
  except BaseException as cleanup:result['cleanup_error']={'type':type(cleanup).__name__}
json.dump(result,sys.stdout,sort_keys=True);sys.stdout.write('\n');sys.stdout.flush()
"""


def verify_snapshot(
    state: dict[str, Any], configuration: dict[str, Any], excluded: list[int]
) -> None:
    """Check actual enrolled filesystem facts; a path label alone supplies no proof."""
    require(
        set(state) == {"device", "directory", "marker", "filesystem", "uuid", "mount_options"},
        "invalid-observation-state",
    )
    dev = state["device"]
    require(
        set(dev) == {"path", "device", "major", "minor", "serial", "bytes"}
        and isinstance(dev["path"], str)
        and dev["path"].startswith("/dev/vd")
        and all(type(dev[k]) is int and dev[k] >= 0 for k in ("device", "major", "minor", "bytes"))
        and dev["major"] > 0
        and os.makedev(dev["major"], dev["minor"]) == dev["device"]
        and dev["device"] not in excluded
        and dev["serial"] == configuration["serial"]
        and dev["bytes"] == DISK_BYTES,
        "foreign-observation-device",
    )
    for row in (state["directory"], state["marker"]):
        require(
            row["device"] == dev["device"]
            and type(row["inode"]) is int
            and row["inode"] > 0
            and type(row["uid"]) is type(row["gid"]) is int
            and row["uid"] == row["gid"] == 0,
            "foreign-observation-custody",
        )
    require(
        state["directory"]["mode"] == 0o700
        and state["marker"]["mode"] == 0o600
        and state["marker"]["links"] == 1
        and state["filesystem"] == "ext4"
        and state["uuid"] == configuration["token"]
        and isinstance(state["mount_options"], list)
        and state["mount_options"] == sorted(set(state["mount_options"]))
        and {"rw", "nodev", "nosuid", "noexec"} <= set(state["mount_options"])
        and not {"ro", "dev", "suid", "exec"} & set(state["mount_options"]),
        "foreign-observation-filesystem",
    )


def verify_originals(value: dict[str, Any], configuration: dict[str, Any]) -> None:
    import json

    rows = value["originals"]
    require(
        isinstance(rows, list) and rows and all(row["returncode"] == 0 for row in rows),
        "observation-command-failed",
    )
    state = value["state"]
    dev = state["device"]
    for executable in ("/usr/bin/lsblk", "/usr/sbin/blkid", "/usr/bin/findmnt"):
        selected = [row for row in rows if row["arguments"][0] == executable]
        require(bool(selected), "observation-original-missing")
        row = selected[-1]
        require(row["stderr"] == "", "observation-original-error")
        if executable == "/usr/bin/lsblk":
            require(
                row["arguments"]
                == [
                    executable,
                    "--json",
                    "--bytes",
                    "--paths",
                    "--output",
                    "NAME,PATH,TYPE,SIZE,SERIAL,MAJ:MIN,RO,MOUNTPOINTS",
                    dev["path"],
                ],
                "observation-device-command-changed",
            )
            devices = json.loads(row["stdout"])["blockdevices"]
            require(len(devices) == 1, "observation-device-ambiguous")
            device = devices[0]
            require(
                device["path"] == dev["path"]
                and device["type"] == "disk"
                and device["serial"] == dev["serial"]
                and device["size"] == dev["bytes"]
                and device["maj:min"] == str(dev["major"]) + ":" + str(dev["minor"])
                and device["ro"] is False
                and not device.get("children")
                and device["mountpoints"] == [configuration["mount"]],
                "observation-device-original-changed",
            )
        elif executable == "/usr/sbin/blkid":
            require(
                row["arguments"] == [executable, "--probe", "--output", "export", dev["path"]],
                "observation-filesystem-command-changed",
            )
            raw = row["stdout"].splitlines()
            facts = dict(line.split("=", 1) for line in raw)
            require(
                len(facts) == len(raw)
                and facts.get("DEVNAME") == dev["path"]
                and facts.get("TYPE") == "ext4"
                and facts.get("UUID") == configuration["token"]
                and not any(
                    k in ("PTTYPE", "PTUUID") or k.startswith("PART_ENTRY_") for k in facts
                ),
                "observation-filesystem-original-changed",
            )
        else:
            require(
                row["arguments"]
                == [
                    executable,
                    "--json",
                    "--mountpoint",
                    configuration["mount"],
                    "--output",
                    "SOURCE,TARGET,FSTYPE,OPTIONS,MAJ:MIN,UUID",
                ],
                "observation-mount-command-changed",
            )
            mounts = json.loads(row["stdout"])["filesystems"]
            require(len(mounts) == 1, "observation-mount-ambiguous")
            mount = mounts[0]
            require(
                mount["source"] == dev["path"]
                and mount["target"] == configuration["mount"]
                and mount["fstype"] == "ext4"
                and mount["uuid"] == configuration["token"]
                and mount["maj:min"] == str(dev["major"]) + ":" + str(dev["minor"])
                and set(mount["options"].split(",")) == set(state["mount_options"]),
                "observation-mount-original-changed",
            )


@contextmanager
def checkpoint_sink(
    guest: Guest, storage: dict[str, Any], report: dict[str, Any]
) -> Iterator[dict[str, Any]]:
    import hashlib
    import json

    from scripts.validation_timeouts import watchdog

    require(
        guest.observed is not None and guest.observation is not None,
        "checkpoint-observation-storage-missing",
    )
    assert guest.observed is not None and guest.observation is not None
    observed, disk = guest.observed, guest.observation
    disk.verify(guest.inputs)
    configuration = disk.configuration()
    excluded = [storage[name]["directory"]["device"] for name in ("control", "data")]
    report.update(
        status="failed",
        configuration=configuration,
        excluded_devices=excluded,
        authority_or_recovery_storage=False,
        cleanup_confirmed=False,
    )
    state: dict[str, Any] | None = None
    before: dict[str, Any] | None = None
    primary: BaseException | None = None

    def invoke(mode: str) -> dict[str, Any]:
        disk.verify(guest.inputs)
        c = {
            "mode": mode,
            "configuration": configuration,
            "enrollment": guest.enrollment,
            "boot_id": observed["boot_id"],
            "excluded_devices": excluded,
            "seconds": watchdog(180),
            "state": state,
            "mountpoint_before": before,
        }
        raw = guest.guarded(
            ["/usr/bin/python3", "-I", "-S", "-B", "-c", PROGRAM, json.dumps(c, sort_keys=True)],
            guest.enrollment,
            c["boot_id"],
            nominal=180,
        )
        value: dict[str, Any] = json.loads(raw)
        report[mode] = {
            "configuration": c,
            "original_reply": raw,
            "original_reply_sha256": hashlib.sha256(raw.encode()).hexdigest(),
        }
        require(
            value["status"] == "passed"
            and value["primary_error"] is value["cleanup_error"] is None
            and value["mode"] == mode
            and value["configuration"] == configuration
            and value["enrollment"] == guest.enrollment
            and value["boot_id"] == c["boot_id"]
            and type(value["observer_pid"]) is int
            and value["observer_pid"] > 1
            and value["observer_uid"] == 0,
            "observation-storage-observation-failed",
        )
        verify_snapshot(value["state"], configuration, excluded)
        verify_originals(value, configuration)
        marker = (guest.enrollment + "\n" + configuration["token"] + "\n").encode()
        require(
            value["state"]["marker"]["bytes"] == len(marker)
            and value["state"]["marker"]["sha256"] == hashlib.sha256(marker).hexdigest(),
            "observation-enrollment-marker-changed",
        )
        require(
            type(value["free_bytes"]) is int and value["free_bytes"] >= 0,
            "observation-capacity-unobserved",
        )
        if mode == "prepare":
            require(value["free_bytes"] >= MIN_FREE_BYTES, "observation-capacity-unavailable")
        else:
            require(
                value["state"] == state and value["mountpoint_before"] == before,
                "observation-storage-replaced",
            )
        if mode == "cleanup":
            require(
                value["unmounted"] is value["mountpoint_removed"] is True,
                "observation-cleanup-unconfirmed",
            )
        return value

    try:
        value = invoke("prepare")
        state, before = value["state"], value["mountpoint_before"]
        yield {
            "configuration": configuration,
            "state": state,
            "mountpoint_before": before,
            "excluded_devices": excluded,
        }
        invoke("verify")
    except BaseException as error:
        primary = error
        report["primary_error_type"] = type(error).__name__
        raise
    finally:
        if state is not None:
            try:
                invoke("cleanup")
                report["cleanup_confirmed"] = True
            except BaseException as error:
                report["cleanup_error_type"] = type(error).__name__
                if primary is None:
                    raise
        if primary is None and report["cleanup_confirmed"]:
            report["status"] = "passed"
