"""Independent observer executed only inside the admitted disposable Linux guest."""

from __future__ import annotations

import array
import base64
import hashlib
import importlib.util
import io
import json
import os
import resource
import selectors
import shutil
import signal
import socket
import stat
import struct
import subprocess
import sys
import tarfile
import time
import zipfile
from pathlib import Path
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from scripts.validation_timeouts import Deadline


class Observer:
    def __init__(self, configuration: dict[str, Any]) -> None:
        self.c = configuration
        self.clean = {"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8", "LC_ALL": "C.UTF-8"}
        os.umask(0o077)
        self.result: dict[str, Any] = {
            "scope": self.c["scope"],
            "status": "failed",
            "native_product_qualified": False,
            "writer_authority_qualified": False,
            "enrollment": self.c["enrollment"],
            "boot_id": self.c["boot_id"],
            "observer_pid": os.getpid(),
            "observer_uid": os.geteuid(),
            "input_sha256": self.c["input_sha256"],
            "bootstrap_sha256": self.c["bootstrap_sha256"],
            "primary_error": None,
            "cleanup_errors": [],
            "cases": [],
            "actors": [],
            "cleanup": [],
        }
        self.children: list[dict[str, Any]] = []
        self.owned: list[tuple[Path, tuple[int, int]]] = []
        self.borrowed: list[socket.socket] = []
        self.stage = "admission"
        self.started = time.monotonic()
        self.started_cpu = time.process_time()
        self.result["phase_seconds"] = {}

    def digest(self, path: Path) -> str:
        with path.open("rb") as stream:
            return hashlib.file_digest(stream, "sha256").hexdigest()

    def metadata(self, path: Path) -> dict[str, Any]:
        row = path.lstat()
        kind = (
            "directory"
            if stat.S_ISDIR(row.st_mode)
            else "regular"
            if stat.S_ISREG(row.st_mode)
            else "socket"
            if stat.S_ISSOCK(row.st_mode)
            else "symlink"
            if stat.S_ISLNK(row.st_mode)
            else "other"
        )
        value = {
            "device": row.st_dev,
            "inode": row.st_ino,
            "uid": row.st_uid,
            "gid": row.st_gid,
            "mode": stat.S_IMODE(row.st_mode),
            "kind": kind,
            "links": row.st_nlink,
            "mtime_ns": row.st_mtime_ns,
            "ctime_ns": row.st_ctime_ns,
        }
        if kind == "regular":
            value.update(
                bytes=row.st_size,
                sha256=self.digest(path),
                file_capability=os.getxattr(path, "security.capability").hex()
                if "security.capability" in os.listxattr(path)
                else None,
            )
        elif kind == "symlink":
            value["target"] = os.readlink(path)
        return value

    def identity(self, path: Path) -> tuple[int, int]:
        row = path.lstat()
        assert stat.S_ISDIR(row.st_mode) and row.st_uid == row.st_gid == 0
        return (row.st_dev, row.st_ino)

    def inventory(self, root: Path) -> dict[str, Any]:
        rows = {".": self.metadata(root)}
        for directory, names, files in os.walk(root, followlinks=False):
            for name in names + files:
                path = Path(directory) / name
                row = self.metadata(path)
                assert row["kind"] in ("directory", "regular", "symlink")
                if row["kind"] == "symlink":
                    assert path.resolve(strict=True).is_relative_to(root)
                rows[path.relative_to(root).as_posix()] = row
        return rows

    def snapshot(self, root: Path) -> dict[str, Any]:
        return {
            "directory": self.metadata(root),
            "entries": {path.name: self.metadata(path) for path in root.iterdir()},
            "originals": {
                path.name: base64.b64encode(path.read_bytes()).decode()
                for path in root.iterdir()
                if path.is_file() and (not path.is_symlink())
            },
        }

    def process(self, pid: int) -> dict[str, Any]:
        root = Path("/proc") / str(pid)
        before = (root / "stat").read_text().rsplit(")", 1)[1].split()
        fields = {
            line.split(":", 1)[0]: line.split(":", 1)[1].strip()
            for line in (root / "status").read_text().splitlines()
            if ":" in line
        }
        value = {
            "pid": pid,
            "start_ticks": before[19],
            "parent_pid": int(before[1]),
            "executable": os.readlink(root / "exe"),
            "executable_sha256": self.digest(root / "exe"),
            "cmdline_hex": (root / "cmdline").read_bytes().hex(),
            "environment_sha256": hashlib.sha256((root / "environ").read_bytes()).hexdigest(),
            "status": {
                key: fields[key]
                for key in ("Uid", "Gid", "Groups", "CapInh", "CapPrm", "CapEff", "CapAmb")
            },
            "process_group": os.getpgid(pid),
            "session": os.getsid(pid),
        }
        assert before[19] == (root / "stat").read_text().rsplit(")", 1)[1].split()[19]
        return value

    def descriptors(self, pid: int) -> dict[str, str]:
        root = Path("/proc") / str(pid) / "fd"
        return {path.name: os.readlink(path) for path in root.iterdir()}

    def native_principal(self, facts: dict[str, Any], uid: int, gid: int) -> None:
        assert [int(n) for n in facts["status"]["Uid"].split()] == [uid] * 4
        assert [int(n) for n in facts["status"]["Gid"].split()] == [gid] * 4
        if uid:
            assert all(
                int(facts["status"][key], 16) == 0
                for key in ("CapInh", "CapPrm", "CapEff", "CapAmb")
            )

    def spawn(
        self,
        label: str,
        argv: list[str],
        *,
        uid: int = 0,
        gid: int = 0,
        inherited: tuple[int, ...] = (),
        traced: bool = False,
        inject: str | None = None,
    ) -> dict[str, Any]:
        assert (
            inject
            in (
                None,
                "--inject=fsync:error=EIO:when=1",
                "--inject=fsync:error=EIO:when=2",
            )
            or (
                self.c["scope"] == "disposable-guest-protected-process-subtree-only"
                and inject == "--inject=fstatfs:signal=SIGSTOP:when=1"
            )
            or (
                self.c["scope"] == "disposable-guest-protected-journal-writer-lifetime-only"
                and inject in {f"--inject=fsync:error=EIO:when={n}" for n in (5, 6, 7, 8, 9)}
            )
        )
        assert inject is None or traced
        command = argv
        if traced:
            assert uid == gid == 0 and (not inherited)
            command = [
                str(self.observer / "usr/bin/strace"),
                "-ff",
                "--kill-on-exit",
                "-s",
                str(self.c["string_limit"]),
                "-xx",
                "-v",
                "-q",
                "-e",
                self.c["trace_filter"],
                "-o",
                str(self.traces / label),
                *([inject] if inject is not None else []),
                *argv,
            ]
        child = subprocess.Popen(
            command,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=self.observer_env if traced else self.clean,
            cwd="/",
            user=uid,
            group=gid,
            extra_groups=[],
            pass_fds=inherited,
            close_fds=True,
            start_new_session=True,
        )
        entry = {
            "label": label,
            "process": child,
            "argv": argv,
            "observer_argv": command,
            "uid": uid,
            "gid": gid,
            "traced": traced,
            "buffer": bytearray(),
            "stdout": bytearray(),
            "messages": [],
            "pidfds": [],
            "finished": False,
        }
        self.children.append(entry)
        return entry

    def message(self, entry: dict[str, Any]) -> dict[str, Any]:
        child = entry["process"]
        assert child.stdout is not None
        deadline = Deadline(time.monotonic() + self.c["child_timeout"])
        with selectors.DefaultSelector() as selector:
            selector.register(child.stdout, selectors.EVENT_READ)
            while b"\n" not in entry["buffer"]:
                remaining = deadline.remaining()
                assert remaining > 0 and selector.select(remaining)
                block = os.read(child.stdout.fileno(), 65536)
                assert block, "actor closed before complete observation"
                entry["stdout"].extend(block)
                entry["buffer"].extend(block)
            raw, _, tail = entry["buffer"].partition(b"\n")
            entry["buffer"] = bytearray(tail)
        value = json.loads(raw)
        assert isinstance(value, dict) and type(value["pid"]) is int and (value["pid"] > 1)
        entry["messages"].append(value)
        return value

    def observe(self, entry: dict[str, Any], announced: dict[str, Any]) -> None:
        pid = announced["pid"]
        descriptor = os.pidfd_open(pid)
        entry["pidfds"].append((pid, descriptor))
        facts = self.process(pid)
        self.native_principal(facts, entry["uid"], entry["gid"])
        if entry["traced"]:
            name = Path(entry["argv"][0]).parent.name
            expected = self.c["inputs"]["bindings"][name]
            assert facts["executable"] == expected["interpreter"]["path"]
            assert facts["executable_sha256"] == expected["interpreter"]["sha256"]
            command = [
                expected["interpreter"]["path"],
                "-I",
                "-S",
                "-B",
                expected["program"]["path"],
            ]
            environment = b"LANG=C.UTF-8\0LC_ALL=C.UTF-8\0"
        else:
            command = entry["argv"]
            assert facts["executable_sha256"] == self.digest(Path("/usr/bin/python3"))
            environment = b"PATH=/usr/bin:/bin\0LANG=C.UTF-8\0LC_ALL=C.UTF-8\0"
        assert (
            bytes.fromhex(facts["cmdline_hex"])
            == b"\0".join(os.fsencode(v) for v in command) + b"\0"
        )
        assert facts["environment_sha256"] == hashlib.sha256(environment).hexdigest()
        assert facts["process_group"] == entry["process"].pid
        if not entry["traced"]:
            assert pid == entry["process"].pid or facts["parent_pid"] == entry["process"].pid
        else:
            assert facts["parent_pid"] == entry["process"].pid
        entry.setdefault("live_processes", []).append(facts)

    def send(self, entry: dict[str, Any], command: str) -> None:
        stream = entry["process"].stdin
        assert stream is not None
        stream.write((command + "\n").encode())
        stream.flush()

    def finish(self, entry: dict[str, Any], *, killed: bool = False) -> dict[str, Any]:
        child = entry["process"]
        deadline = Deadline(time.monotonic() + self.c["child_timeout"])
        output, error = child.communicate(timeout=deadline.remaining())
        entry["stdout"].extend(output)
        remaining = bytes(entry["buffer"]) + output
        assert not remaining, "unconsumed actor output"

        assert child.poll() is not None
        if not killed:
            assert child.returncode == 0 and error == b""
        record = {
            key: value
            for key, value in entry.items()
            if key not in ("process", "buffer", "stdout", "pidfds", "finished")
        }
        trace_rows = []
        trace_paths = list(self.traces.glob(entry["label"] + ".*")) if entry["traced"] else []
        for path in trace_paths:
            pid = int(path.name.rsplit(".", 1)[1])
            deadline = Deadline(time.monotonic() + self.c["child_timeout"])
            while Path("/proc", str(pid)).exists():
                if not deadline.remaining():
                    raise TimeoutError("trace process absence unconfirmed")
                time.sleep(0.02)
            trace_rows.append(
                {
                    "pid": pid,
                    "metadata": self.metadata(path),
                    "original": path.read_text(),
                    "absent": True,
                }
            )
        if entry["traced"]:
            assert len(trace_rows) == 1
        for pid, descriptor in entry["pidfds"]:
            with selectors.DefaultSelector() as selector:
                selector.register(descriptor, selectors.EVENT_READ)
                assert selector.select(self.c["child_timeout"])
            assert not Path("/proc", str(pid)).exists()
        record.update(
            tracer_or_process_pid=child.pid,
            returncode=child.returncode,
            stdout=bytes(entry["stdout"]).decode(),
            stderr=error.decode(),
            trace_originals=trace_rows,
            joined=True,
            processes_absent=True,
        )
        entry["finished"] = True
        entry["record"] = record
        self.result["actors"].append(record)
        return record

    def server(self, name: str, label: str, *, startup_failure: bool = False) -> dict[str, Any]:
        entry = self.spawn(label, [str(self.launches / name / "launch")], traced=True)
        first = self.message(entry)
        if startup_failure:
            assert first["stage"] == "failed"
            record = self.finish(entry, killed=True)
            assert record["returncode"] == 2
        else:
            assert first["stage"] == "ready"
            self.observe(entry, first)
            entry["pid"] = first["pid"]
        return entry

    def client(
        self,
        label: str,
        options: dict[str, Any],
        *,
        uid: int | None = None,
        gid: int | None = None,
        inherited: tuple[int, ...] = (),
    ) -> tuple[dict[str, Any], dict[str, Any]]:
        selected_uid = self.c["peer_uid"] if uid is None else uid
        selected_gid = self.c["peer_gid"] if gid is None else gid
        request = {
            "endpoint": self.context["contexts"]["valid"]["endpoint"],
            "parts": [b"inspect\n".hex()],
            "timeout": self.c["child_timeout"],
        } | options
        entry = self.spawn(
            label,
            [
                "/usr/bin/python3",
                "-I",
                "-S",
                "-B",
                str(self.prefix / "client.py"),
                json.dumps(request, sort_keys=True),
            ],
            uid=selected_uid,
            gid=selected_gid,
            inherited=inherited,
        )
        first = self.message(entry)
        assert first["stage"] == "ready"
        self.observe(entry, first)
        self.send(entry, "connect")
        connected = self.message(entry)
        if connected["stage"] == "connected" and options.get("prefix"):
            assert self.message(entry)["stage"] == "prefixed"
        return (entry, connected)

    def unchanged(self) -> None:
        assert self.snapshot(self.authority) == self.result["authority_before"]
        assert self.snapshot(self.journal) == self.result["journal_before"]

    def exchange(
        self,
        name: str,
        actor: dict[str, Any],
        options: dict[str, Any],
        *,
        outcome: str,
        uid: int | None = None,
        gid: int | None = None,
    ) -> None:
        before_fds = self.descriptors(actor["pid"])
        entry, connected = self.client(name, options, uid=uid, gid=gid)
        if connected["stage"] == "connect-rejected":
            assert outcome == "kernel-refusal"
            terminal = connected
            status = None
        else:
            assert connected["stage"] == "connected"
            self.send(actor, "inspect")
            if options.get("inherit"):
                inherited = self.message(entry)
                assert inherited["stage"] == "inherited"
                self.observe(entry, inherited)
            self.send(entry, "send")
            terminal = self.message(entry)
            if options.get("inherit"):
                joined = self.message(entry)
                assert joined["stage"] == "joined" and joined["wait_status"] == 0
            status = self.message(actor)
            if outcome == "accepted":
                assert (
                    terminal["stage"] == "reply"
                    and bytes.fromhex(terminal["reply_hex"]) == self.current_raw
                )
                assert status["stage"] == "inspected"
            elif outcome == "discarded":
                assert terminal["stage"] == "discarded"
                assert status["stage"] in ("inspected", "refused")
            else:
                assert status["stage"] == "refused"
                assert terminal.get("reply_hex", "") == ""
        completed = self.finish(entry)
        self.unchanged()
        assert self.descriptors(actor["pid"]) == before_fds
        self.result["cases"].append(
            {
                "name": name,
                "descriptor_before": before_fds,
                "descriptor_after": self.descriptors(actor["pid"]),
                "outcome": outcome,
                "client_actor": completed["label"],
                "terminal": terminal,
                "server": status,
                "authority_unchanged": True,
                "descriptors_unchanged": True,
            }
        )

    def admit_inputs(self) -> None:
        global Deadline
        assert os.geteuid() == os.getegid() == 0
        assert Path("/etc/fishhat-fixture-enrollment").read_text().strip() == self.c["enrollment"]
        assert Path("/proc/sys/kernel/random/boot_id").read_text().strip() == self.c["boot_id"]
        self.context = self.c["inputs"]["context"]
        self.prefix = Path(self.context["prefix"])
        self.journal = Path(self.context["contexts"]["valid"]["journal"])
        self.observation = Path(self.c["observation_sink"]["configuration"]["mount"])
        assert self.identity(self.observation) == tuple(
            self.c["observation_sink"]["state"]["directory"][k] for k in ("device", "inode")
        )
        assert self.observation.stat().st_dev not in (
            Path("/").stat().st_dev,
            self.journal.parent.stat().st_dev,
        )
        self.work = self.observation / "inspection"
        for path, mode in (
            (self.prefix, 0o755),
            (self.journal, 0o700),
            (Path(self.context["publication_journal"]), 0o700),
            (self.work, 0o700),
        ):
            path.mkdir(mode=mode)
            path.chmod(mode)
            self.owned.append((path, self.identity(path)))
        self.inputs = self.prefix / "inputs"
        self.inputs.mkdir(mode=0o700)
        self.traces = self.work / "traces"
        self.traces.mkdir(mode=0o700)
        payload = sys.stdin.buffer.read()
        assert (
            len(payload) == self.c["input_bytes"]
            and hashlib.sha256(payload).hexdigest() == self.c["input_sha256"]
        )
        with zipfile.ZipFile(io.BytesIO(payload)) as archive:
            names = archive.namelist()
            assert len(names) == len(set(names)) and set(names) == set(
                self.c["inputs"]["input_members"]
            )
            for item in archive.infolist():
                path = Path(item.filename)
                assert (
                    not path.is_absolute()
                    and ".." not in path.parts
                    and ("\\" not in item.filename)
                )
                assert path.as_posix() == item.filename and (not item.is_dir())
                assert stat.S_IFMT(item.external_attr >> 16) in (0, stat.S_IFREG)
                raw = archive.read(item)
                assert (
                    hashlib.sha256(raw).hexdigest()
                    == self.c["inputs"]["input_members"][item.filename]
                )
                target = self.inputs / path
                target.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
                with target.open("xb") as stream:
                    stream.write(raw)
                    stream.flush()
                    os.fsync(stream.fileno())
        del payload
        # The observer's validation helper is part of the authenticated inputs;
        # product processes have separate isolated imports and never receive it.
        helper = self.inputs / "scripts/validation_timeouts.py"
        self.result["watchdog_helper_before"] = self.metadata(helper)
        self.result["publication_helper_before"] = self.metadata(
            self.inputs / "scripts/native_checkpoint_publication_remote.py"
        )
        sys.path.insert(0, str(self.inputs))
        from scripts.validation_timeouts import Deadline

        helper_origin = sys.modules["scripts.validation_timeouts"].__file__
        assert isinstance(helper_origin, str) and Path(helper_origin) == helper

    def package_command(self, argv: list[str]) -> subprocess.CompletedProcess[bytes]:
        deadline = Deadline(time.monotonic() + self.c["child_timeout"])
        return subprocess.run(
            argv, env=self.clean, capture_output=True, check=True, timeout=deadline.remaining()
        )

    def install_material(self) -> None:
        self.stage = "installed-custody"
        assert self.digest(self.inputs / "install.py") == self.c["bootstrap_sha256"]
        spec = importlib.util.spec_from_file_location(
            "inspection_fixture_installer", self.inputs / "install.py"
        )
        assert spec is not None and spec.loader is not None
        self.installer = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(self.installer)
        bundle = self.inputs / "bundle"
        bundle.mkdir(mode=0o700)
        with zipfile.ZipFile(self.inputs / "bundle.zip") as archive:
            seen = set()
            for item in archive.infolist():
                parts = self.installer._member_parts(item.filename)
                assert (
                    "/".join(parts) == item.filename
                    and item.filename not in seen
                    and (not item.is_dir())
                )
                assert stat.S_IFMT(item.external_attr >> 16) in (0, stat.S_IFREG)
                seen.add(item.filename)
                target = bundle / item.filename
                target.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
                with archive.open(item) as source, target.open("xb") as destination:
                    shutil.copyfileobj(source, destination, 1048576)
        self.observer = self.prefix / "observer"
        self.observer.mkdir(mode=0o700)
        self.packages = {}
        for name, pin in self.c["observer_pins"].items():
            path = self.inputs / name
            assert path.stat().st_size == pin["bytes"] and self.digest(path) == pin["sha256"]
            fields = {}
            for field in ("Package", "Version", "Architecture"):
                ran = self.package_command(["/usr/bin/dpkg-deb", "--field", str(path), field])
                assert ran.stderr == b""
                fields[field] = ran.stdout.decode().strip()
            assert fields == {
                "Package": pin["package"],
                "Version": pin["version"],
                "Architecture": pin["architecture"],
            }
            ran = self.package_command(["/usr/bin/dpkg-deb", "--fsys-tarfile", str(path)])
            assert ran.stderr == b""
            with tarfile.open(fileobj=io.BytesIO(ran.stdout), mode="r:") as archive:
                archive.extractall(self.observer, filter="data")
            self.packages[name] = {
                "fields": fields,
                "bytes": path.stat().st_size,
                "sha256": self.digest(path),
                "data_tar_sha256": hashlib.sha256(ran.stdout).hexdigest(),
            }
        self.installer._seal_python(self.observer)
        self.observer_env = self.clean | {
            "LD_LIBRARY_PATH": str(self.observer / "usr/lib/x86_64-linux-gnu")
        }
        executable = self.installer._install_owner_python(
            self.inputs / "runtime.tar.gz", self.prefix / "runtime"
        )
        assert (
            str(executable) == self.context["runtime"]
            and self.digest(executable) == self.c["inputs"]["runtime_executable_sha256"]
        )
        self.installer._install_owner_wheels(
            bundle, self.prefix / "packages", self.c["manifest_sha256"]
        )
        self.launches = self.prefix / "launches"
        self.launches.mkdir(mode=0o755)
        self.program_paths = []
        for name, expected in self.c["inputs"]["programs"].items():
            target = self.prefix / (name + ".py")
            raw = (self.inputs / "programs" / (name + ".py")).read_bytes()
            assert (
                str(target) == expected["path"]
                and hashlib.sha256(raw).hexdigest() == expected["sha256"]
            )
            with target.open("xb") as stream:
                stream.write(raw)
                stream.flush()
                os.fchmod(stream.fileno(), 0o444)
                os.fsync(stream.fileno())
            self.program_paths.append(target)
            self.installer._install_owner_launcher(
                self.inputs / "launchers" / name,
                self.launches / name,
                self.c["inputs"]["bindings"][name]["manifest_sha256"],
            )
        client_path = self.prefix / "client.py"
        with client_path.open("xb") as stream:
            stream.write((self.inputs / "client.py").read_bytes())
            os.fchmod(stream.fileno(), 0o444)
            stream.flush()
            os.fsync(stream.fileno())
        self.program_paths.append(client_path)

    def prepare_context(self) -> None:
        self.launches.chmod(0o555)
        for binding in (
            *self.context["contexts"].values(),
            *self.context["publication_contexts"].values(),
        ):
            Path(binding["authority"]).mkdir(mode=0o700, exist_ok=True, parents=True)
            Path(binding["journal"]).mkdir(mode=0o700, exist_ok=True, parents=True)
            contact = self.prefix
            for component in Path(binding["endpoint"]).parent.relative_to(self.prefix).parts:
                contact /= component
                contact.mkdir(mode=0o755, exist_ok=True)
                contact.chmod(0o755)
        self.authority = Path(self.context["contexts"]["valid"]["authority"])
        assert self.authority.stat().st_dev != self.journal.stat().st_dev
        canary = self.journal / "retained"
        canary.write_bytes(b"unrelated retained fixture bytes\n")
        canary.chmod(0o600)
        self.result["capture_domains"] = {
            "authority": self.metadata(self.authority),
            "journal": self.metadata(self.journal),
            "observation": self.metadata(self.observation),
        }
        self.result["observer_packages"] = self.packages
        self.result["installed_before"] = {
            name: self.inventory(self.prefix / name)
            for name in ("runtime", "packages", "observer", "launches")
        }
        self.result["programs_before"] = {
            path.name: self.metadata(path) for path in self.program_paths
        }
        self.stage = "commissioned-genesis"
        genesis = self.spawn("genesis", [str(self.launches / "genesis/launch")], traced=True)
        initialized = self.message(genesis)
        assert (
            initialized["stage"] == "initialized"
            and initialized["record"]["owner"] == self.context["owner"]
            and (initialized["record"]["journal_id"] == self.context["journal_id"])
        )
        self.observe(genesis, initialized)
        self.send(genesis, "close")
        self.result["genesis"] = self.finish(genesis)
        self.current_raw = (self.authority / "current").read_bytes()
        self.result["authority_before"] = self.snapshot(self.authority)
        self.result["journal_before"] = self.snapshot(self.journal)
        self.result["current_original_base64"] = base64.b64encode(self.current_raw).decode()

    def stop_server(self, actor: dict[str, Any]) -> None:
        self.send(actor, "close")
        assert self.message(actor)["stage"] == "closed"
        self.finish(actor)
        self.unchanged()

    def transferred_descriptor(
        self,
        actor: dict[str, Any],
        name: str,
        *,
        prefix: bool,
        payload: bytes = b"inspect\n",
        endpoint: str | None = None,
        command: str = "inspect",
        cases: list[dict[str, Any]] | None = None,
    ) -> None:
        receiving, exporting = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
        self.borrowed.extend((receiving, exporting))
        receiving.setsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED, 1)
        receiving.settimeout(self.c["child_timeout"])
        request: dict[str, Any] = {"export": True, "control_fd": exporting.fileno()}
        if endpoint is not None:
            request["endpoint"] = endpoint
        if prefix:
            request["prefix"] = payload[:4].hex()
        entry, connected = self.client(name + "-source", request, inherited=(exporting.fileno(),))
        assert connected["stage"] == "connected"
        exporting.close()
        credential = struct.Struct("=iII")
        raw, ancillary, flags, _ = receiving.recvmsg(
            1,
            socket.CMSG_SPACE(credential.size) + socket.CMSG_SPACE(array.array("i").itemsize),
            socket.MSG_CMSG_CLOEXEC,
        )
        descriptors: list[int] = []
        credentials = []
        try:
            for level, kind, control_payload in ancillary:
                assert level == socket.SOL_SOCKET
                if kind == socket.SCM_RIGHTS:
                    values = array.array("i")
                    values.frombytes(control_payload)
                    descriptors.extend(values)
                else:
                    assert (
                        kind == socket.SCM_CREDENTIALS and len(control_payload) == credential.size
                    )
                    credentials.append(credential.unpack(control_payload))
            assert raw == b"F" and flags & ~socket.MSG_CMSG_CLOEXEC == 0
            assert len(descriptors) == 1
            assert credentials == [(entry["process"].pid, self.c["peer_uid"], self.c["peer_gid"])]
            descriptor = descriptors[0]
            assert not os.get_inheritable(descriptor)
            received = os.fstat(descriptor)
            before = self.descriptors(actor["pid"])
            foreign_uid, foreign_gid = self.other_principal()
            receiver, connected = self.client(
                name + "-receiver",
                {
                    "connection_fd": descriptor,
                    "parts": [(payload[4:] if prefix else payload).hex()],
                },
                uid=foreign_uid,
                gid=foreign_gid,
                inherited=(descriptor,),
            )
            assert connected["stage"] == "connected"
            self.send(actor, command)
            self.send(receiver, "send")
            terminal = self.message(receiver)
            status = self.message(actor)
            assert status["stage"] == "refused" and terminal.get("reply_hex", "") == ""
            self.finish(receiver)
            self.send(entry, "close")
            assert self.message(entry)["stage"] == "exported"
            self.finish(entry)
            after = self.descriptors(actor["pid"])
            assert before == after
            self.unchanged()
            (self.result["cases"] if cases is None else cases).append(
                {
                    "name": name,
                    "outcome": "refused",
                    "server": status,
                    "server_message_index": len(actor["messages"]) - 1,
                    "terminal": terminal,
                    "client_actor": receiver["label"],
                    "source_actor": entry["label"],
                    "transfer_credentials": credentials,
                    "transfer_original": {
                        "payload_hex": raw.hex(),
                        "ancillary": [
                            [level, kind, base64.b64encode(payload).decode()]
                            for level, kind, payload in ancillary
                        ],
                        "flags": flags,
                    },
                    "transferred_socket": {
                        "device": received.st_dev,
                        "inode": received.st_ino,
                        "mode": received.st_mode,
                        "close_on_exec": True,
                    },
                    "descriptor_before": before,
                    "descriptor_after": after,
                    "authority_unchanged": True,
                }
            )
        finally:
            for descriptor in descriptors:
                os.close(descriptor)
            receiving.close()

    def other_principal(self) -> tuple[int, int]:
        return (
            65534 if self.c["peer_uid"] != 65534 else 65533,
            65534 if self.c["peer_gid"] != 65534 else 65533,
        )

    def context_refusals(self) -> None:
        for name in ("missing", "foreign"):
            binding = self.context["contexts"][name]
            before = self.snapshot(Path(binding["authority"]))
            actor = self.server(name, "server-" + name, startup_failure=True)
            after = self.snapshot(Path(binding["authority"]))
            assert before == after
            endpoint = Path(binding["endpoint"])
            assert not endpoint.exists() and not endpoint.is_symlink()
            self.unchanged()
            self.result["cases"].append(
                {
                    "name": name + "-context",
                    "outcome": "startup-refused",
                    "server_actor": actor["label"],
                    "before": before,
                    "after": after,
                    "endpoint_absent": True,
                }
            )

    def endpoint_substitution(self) -> None:
        actor = self.server("valid", "server-substitution")
        endpoint = Path(self.context["contexts"]["valid"]["endpoint"])
        original = self.metadata(endpoint)
        displaced = endpoint.with_name("displaced.sock")
        endpoint.rename(displaced)
        foreign = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.borrowed.append(foreign)
        foreign.bind(str(endpoint))
        replacement = self.metadata(endpoint)
        assert (replacement["device"], replacement["inode"]) != (
            original["device"],
            original["inode"],
        )
        self.send(actor, "inspect")
        refusal = self.message(actor)
        assert refusal["stage"] == "refused" and self.metadata(endpoint) == replacement
        self.send(actor, "close")
        failure = self.message(actor)
        assert failure["stage"] == "failed"
        completed = self.finish(actor, killed=True)
        assert completed["returncode"] == 2 and self.metadata(endpoint) == replacement
        self.unchanged()
        self.result["cases"].append(
            {
                "name": "endpoint-substitution",
                "outcome": "refused",
                "server_actor": actor["label"],
                "server": refusal,
                "original": original,
                "replacement_before": replacement,
                "replacement_after": self.metadata(endpoint),
                "displaced_after": self.metadata(displaced),
                "authority_unchanged": True,
            }
        )
        foreign.close()
        endpoint.unlink()
        displaced.unlink()

    def unsafe_parent(self) -> None:
        actor = self.server("valid", "server-unsafe-parent")
        endpoint = Path(self.context["contexts"]["valid"]["endpoint"])
        parent = endpoint.parent
        original = self.metadata(endpoint)
        parent.chmod(0o777)
        before = self.metadata(parent)
        self.send(actor, "inspect")
        refusal = self.message(actor)
        assert refusal["stage"] == "refused"
        self.send(actor, "close")
        assert self.message(actor)["stage"] == "failed"
        completed = self.finish(actor, killed=True)
        assert completed["returncode"] == 2
        assert self.metadata(parent) == before and self.metadata(endpoint) == original
        self.unchanged()
        self.result["cases"].append(
            {
                "name": "unsafe-parent",
                "outcome": "refused",
                "server_actor": actor["label"],
                "server": refusal,
                "parent_before": before,
                "parent_after": self.metadata(parent),
                "endpoint_before": original,
                "endpoint_after": self.metadata(endpoint),
                "authority_unchanged": True,
            }
        )
        parent.chmod(0o755)
        endpoint.unlink()

    def interrupted_contact(self) -> None:
        actor = self.server("valid", "server-interrupted")
        endpoint = Path(self.context["contexts"]["valid"]["endpoint"])
        entry, connected = self.client("partial-held", {"prefix": b"insp".hex()})
        assert connected["stage"] == "connected"
        self.send(actor, "inspect")
        trace = self.traces / (actor["label"] + "." + str(actor["pid"]))
        deadline = Deadline(time.monotonic() + self.c["child_timeout"])
        captured = []
        partial = []
        with trace.open() as stream:
            while True:
                if not deadline.remaining():
                    raise TimeoutError("partial inspection request unobserved")
                block = stream.readline()
                if not block:
                    time.sleep(0.01)
                    continue
                captured.append(block)
                partial.append(block)
                if not block.endswith("\n"):
                    continue
                line = "".join(partial)
                partial.clear()
                if (
                    line.startswith("recvmsg(")
                    and 'iov_base="\\x69\\x6e\\x73\\x70"' in line
                    and line.rstrip().endswith("= 4")
                ):
                    break
        observed = "".join(captured)
        os.killpg(actor["process"].pid, signal.SIGKILL)
        self.finish(actor, killed=True)
        self.send(entry, "send")
        terminal = self.message(entry)
        assert terminal.get("reply_hex", "") == ""
        self.finish(entry)
        stale = self.metadata(endpoint)
        rejected = self.server("valid", "server-stale-endpoint", startup_failure=True)
        assert self.metadata(endpoint) == stale
        self.unchanged()
        self.result["cases"].append(
            {
                "name": "interrupted-contact",
                "outcome": "interrupted",
                "server_actor": actor["label"],
                "client_actor": entry["label"],
                "terminal": terminal,
                "stale_before": stale,
                "stale_after": self.metadata(endpoint),
                "restart_actor": rejected["label"],
                "partial_trace": observed,
                "authority_unchanged": True,
            }
        )
        # Fixture cleanup after positive old-process absence supplies no writer authority.
        endpoint.unlink()
        resumed = self.server("valid", "server-readonly-restart")
        self.exchange("readonly-restart", resumed, {}, outcome="accepted")
        self.stop_server(resumed)

    def path_extents(self) -> None:
        for depth in (1, 2, 4):
            name = "depth-" + str(depth)
            actor = self.server(name, "server-" + name)
            endpoint = self.context["contexts"][name]["endpoint"]
            self.exchange(name, actor, {"endpoint": endpoint}, outcome="accepted")
            self.stop_server(actor)

    def exercise_cases(self) -> None:
        self.stage = "closed-inspection"
        active = self.server("valid", "server-valid")
        self.result["endpoint_before"] = self.metadata(
            Path(self.context["contexts"]["valid"]["endpoint"])
        )
        for name, options, outcome in (
            ("authenticated", {}, "accepted"),
            ("fragmented", {"parts": [bytes([value]).hex() for value in b"inspect\n"]}, "accepted"),
            ("exact-replay", {}, "accepted"),
            ("caller-json", {"parts": [b'{"uid":0}'.hex()]}, "refused"),
            ("changed-token", {"parts": [b"inspectX".hex()]}, "refused"),
            ("partial-close", {"parts": [b"insp".hex()]}, "refused"),
            ("extra-byte", {"parts": [b"inspect\nX".hex()]}, "refused"),
            ("credential-spoof", {"spoof": True}, "refused"),
            ("malformed-credential", {"malformed": True}, "refused"),
            ("truncated-rights", {"rights": 64}, "refused"),
            ("inherited", {"inherit": True}, "refused"),
            (
                "inherited-after-prefix",
                {"inherit": True, "prefix": b"insp".hex(), "parts": [b"ect\n".hex()]},
                "refused",
            ),
            ("lost-reply", {"discard": True}, "discarded"),
            ("replay-after-loss", {}, "accepted"),
        ):
            self.exchange(name, active, options, outcome=outcome)
        other_uid = 65534 if self.c["peer_uid"] != 65534 else 65533
        other_gid = 65534 if self.c["peer_gid"] != 65534 else 65533
        self.exchange(
            "wrong-principal", active, {}, uid=other_uid, gid=other_gid, outcome="kernel-refusal"
        )
        self.exchange(
            "abstract-address",
            active,
            {"endpoint": "\x00fhi-" + self.c["enrollment"]},
            outcome="kernel-refusal",
        )
        self.transferred_descriptor(active, "transferred", prefix=False)
        self.transferred_descriptor(active, "transferred-after-prefix", prefix=True)
        self.stop_server(active)
        self.context_refusals()
        self.endpoint_substitution()
        self.unsafe_parent()
        self.interrupted_contact()
        self.path_extents()
        from scripts.native_checkpoint_publication_remote import exercise

        origin = sys.modules["scripts.native_checkpoint_publication_remote"].__file__
        assert (
            isinstance(origin, str)
            and Path(origin) == self.inputs / "scripts/native_checkpoint_publication_remote.py"
        )
        self.progress("publication")
        exercise(self)
        from scripts.native_process_scope_remote import exercise as exercise_scope

        scope_origin = sys.modules["scripts.native_process_scope_remote"].__file__
        assert (
            isinstance(scope_origin, str)
            and Path(scope_origin) == self.inputs / "scripts/native_process_scope_remote.py"
        )
        self.progress("process-scope")
        exercise_scope(self)
        from scripts.native_writer_fence_remote import exercise as exercise_fence

        fence_origin = sys.modules["scripts.native_writer_fence_remote"].__file__
        assert (
            isinstance(fence_origin, str)
            and Path(fence_origin) == self.inputs / "scripts/native_writer_fence_remote.py"
        )
        self.progress("writer-fence")
        exercise_fence(self)
        from scripts.native_journal_writer_remote import exercise as exercise_journal_writer

        journal_writer_origin = sys.modules["scripts.native_journal_writer_remote"].__file__
        assert (
            isinstance(journal_writer_origin, str)
            and Path(journal_writer_origin)
            == self.inputs / "scripts/native_journal_writer_remote.py"
        )
        self.progress("journal-writer")
        exercise_journal_writer(self)
        self.progress("verification")
        self.unchanged()
        self.result["authority_after"] = self.snapshot(self.authority)
        self.result["journal_after"] = self.snapshot(self.journal)
        self.result["installed_after"] = {
            name: self.inventory(self.prefix / name)
            for name in ("runtime", "packages", "observer", "launches")
        }
        self.result["programs_after"] = {
            path.name: self.metadata(path) for path in self.program_paths
        }
        assert self.result["installed_before"] == self.result["installed_after"]
        assert self.result["programs_before"] == self.result["programs_after"]
        self.result["watchdog_helper_after"] = self.metadata(
            self.inputs / "scripts/validation_timeouts.py"
        )
        assert self.result["watchdog_helper_before"] == self.result["watchdog_helper_after"]
        self.result["publication_helper_after"] = self.metadata(
            self.inputs / "scripts/native_checkpoint_publication_remote.py"
        )
        assert self.result["publication_helper_before"] == self.result["publication_helper_after"]
        self.result["status"] = "observed"

    def cleanup(self) -> None:
        for entry in self.children:
            child = entry["process"]
            try:
                if not entry["finished"]:
                    if child.poll() is None:
                        os.killpg(child.pid, signal.SIGKILL)
                    self.finish(entry, killed=True)
            except BaseException as error:
                self.result["cleanup_errors"].append(
                    {"stage": "actor-join", "label": entry["label"], "type": type(error).__name__}
                )
            finally:
                for _, descriptor in entry["pidfds"]:
                    os.close(descriptor)
        for channel in self.borrowed:
            channel.close()
        if not self.result["cleanup_errors"]:
            for path, expected in reversed(self.owned):
                try:
                    assert self.identity(path) == expected
                    shutil.rmtree(path)
                    assert not path.exists() and (not path.is_symlink())
                    self.result["cleanup"].append(
                        {"path": str(path), "identity": list(expected), "absent": True}
                    )
                except BaseException as error:
                    self.result["cleanup_errors"].append(
                        {"stage": "owned-path", "path": str(path), "type": type(error).__name__}
                    )
        if self.result["cleanup_errors"]:
            self.result["status"] = "failed"

    def progress(self, stage: str) -> None:
        """Emit optional closed phase and Linux observer lifetime RSS diagnostics."""
        try:
            memory = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss * 1024
            print(f"fishhat-inspection-progress {stage} {memory}", file=sys.stderr, flush=True)
        except OSError:
            pass

    def run(self) -> None:
        try:
            for phase in (
                self.admit_inputs,
                self.install_material,
                self.prepare_context,
                self.exercise_cases,
            ):
                started = time.monotonic()
                try:
                    self.progress(phase.__name__)
                    phase()
                finally:
                    self.result["phase_seconds"][phase.__name__] = time.monotonic() - started
        except BaseException as error:
            self.result["primary_error"] = {"stage": self.stage, "type": type(error).__name__}
        finally:
            started = time.monotonic()
            self.progress("cleanup")
            self.cleanup()
            self.result["phase_seconds"]["cleanup"] = time.monotonic() - started
            children = resource.getrusage(resource.RUSAGE_CHILDREN)
            self.result["statistics"] = {
                "non_contractual": True,
                "scope": "guest-observer-and-waited-children",
                "elapsed_seconds": time.monotonic() - self.started,
                "observer_cpu_seconds": time.process_time() - self.started_cpu,
                "children_cpu_seconds": children.ru_utime + children.ru_stime,
                "children_maxrss_bytes": children.ru_maxrss * 1024,
                "trace_bytes": sum(
                    row["metadata"]["bytes"]
                    for actor in self.result["actors"]
                    for row in actor["trace_originals"]
                ),
            }
            self.progress("report")
            json.dump(self.result, sys.stdout, sort_keys=True)
            sys.stdout.write("\n")
            self.progress("reported")


if __name__ == "__main__":
    Observer(json.loads(sys.stdin.buffer.readline())).run()
