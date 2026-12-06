"""Synthetic original-evidence controls; no fixture, compiler or native program runs."""

import array
import ast
import base64
import copy
import hashlib
import io
import json
import os
import socket
import struct
from contextlib import nullcontext
from functools import partial
from pathlib import Path
from types import SimpleNamespace

import pytest

from scripts import native_checkpoint_inspection_observation as reader
from scripts import native_checkpoint_inspection_remote as remote
from scripts import native_linux_owner_checkpoint_inspection as native
from scripts.native_linux_guest import Guest, GuestBootError
from scripts.run_stats import valid_stats
from tests.test_native_owner_checkpoint import metadata, quoted

CHECK_PURPOSE = {
    "purpose": "validation-tooling",
    "authority": [
        "scripts/native_checkpoint_inspection_observation.py",
        "scripts/native_checkpoint_inspection_remote.py",
        "scripts/native_linux_owner_checkpoint_inspection.py",
    ],
    "scope": "invented syscall, credential, process and file originals plus mocked admission, shared installed inspection/publication/fence inputs, descriptor-transfer operands, complete streamed controls and reply serialization, closed phase/RSS diagnostics and positive cleanup handoffs",
    "relationship": "no-product-claim",
    "reason": "Original-evidence corruption and orchestration controls execute only offline readers with controlled guest/tool responses; they cannot qualify native identity, permissions, recovery or performance.",
    "claims": [],
}


def credential_trace(payload=b"inspect\n", *, pid=123, uid=45001, eof=True):
    rows = [
        "getsockopt(8, SOL_SOCKET, SO_PEERCRED, {pid=123, uid=45001, gid=45001}, [12]) = 0",
        f"recvmsg(8, {{msg_iov=[{{iov_base={quoted(payload)}, iov_len=9}}], msg_control=[{{cmsg_level=SOL_SOCKET, cmsg_type=SCM_CREDENTIALS, cmsg_data={{pid={pid}, uid={uid}, gid=45001}}}}], msg_flags=0}}, MSG_CMSG_CLOEXEC) = {len(payload)}",
    ]
    if eof:
        rows.append(
            'recvmsg(8, {msg_iov=[{iov_base="", iov_len=1}], msg_control=[{cmsg_type=SCM_CREDENTIALS, cmsg_data={pid=0, uid=0, gid=0}}], msg_flags=0}, MSG_CMSG_CLOEXEC) = 0'
        )
    return rows


@pytest.mark.parametrize(
    "change", ["none", "peer", "sender", "payload", "missing-eof", "after-eof", "truncated"]
)
def test_reader_requires_complete_payload_credentials_and_connection_origin(change):
    rows = credential_trace()
    if change == "peer":
        rows[0] = rows[0].replace("pid=123", "pid=124")
    elif change == "sender":
        rows = credential_trace(uid=45002)
    elif change == "payload":
        rows = credential_trace(payload=b"inspectX")
    elif change == "missing-eof":
        rows.pop()
    elif change == "after-eof":
        rows.append(rows[1])
    elif change == "truncated":
        rows[1] = rows[1].replace("msg_flags=0", "msg_flags=MSG_CTRUNC")
    complete = "setsockopt(5, SOL_SOCKET, SO_PASSCRED, [1], 4) = 0\n" + "\n".join(rows)
    if change == "none":
        reader.request_messages(rows, complete, (123, 45001, 45001))
    else:
        with pytest.raises(GuestBootError):
            reader.request_messages(rows, complete, (123, 45001, 45001))


@pytest.mark.parametrize("width", [1, 7, 4096])
def test_trace_frames_preserve_complete_split_output_and_order(width):
    messages = [{"stage": "ready", "pid": 123}, {"stage": "refused", "pid": 123}]
    raw = "".join(json.dumps(row) + "\n" for row in messages)
    encoded = raw.encode()
    events = [
        {"kind": "reply", "data": encoded[offset : offset + width], "index": index}
        for index, offset in enumerate(range(0, len(encoded), width))
    ]
    frames = reader.frames(raw, events)
    assert [row for row, _, _ in frames] == messages
    assert all(begin <= end for _, begin, end in frames)
    with pytest.raises(GuestBootError, match="extent"):
        reader.frames(raw + "unobserved", events)


@pytest.mark.parametrize("change", ["none", "bytes", "omitted", "alias", "mode"])
def test_snapshot_checks_original_bytes_extent_custody_and_aliases(change):
    raw = b"retained bytes\n"
    value = {
        "directory": metadata(kind="directory", mode=0o700, inode=1),
        "entries": {"retained": metadata(raw, inode=2)},
        "originals": {"retained": base64.b64encode(raw).decode()},
    }
    if change == "bytes":
        value["originals"]["retained"] = base64.b64encode(b"different").decode()
    elif change == "omitted":
        value["originals"].clear()
    elif change == "alias":
        value["entries"]["alias"] = copy.deepcopy(value["entries"]["retained"])
        value["originals"]["alias"] = value["originals"]["retained"]
    elif change == "mode":
        value["entries"]["retained"]["mode"] = 0o666
    if change == "none":
        reader.snapshot(value)
    else:
        with pytest.raises(GuestBootError):
            reader.snapshot(value)


def guest():
    return SimpleNamespace(
        enrollment="09f38a1c-2c2b-4753-8107-3b39b08aeb54",
        accounts=("admin", "peer"),
        command=lambda *_: pytest.fail("native command execution"),
        observed={
            "boot_id": "3535e5f7-240b-402b-b6cf-650944061b98",
            "accounts": {"peer": {"uid": 45001, "gid": 45001}},
        },
    )


@pytest.mark.parametrize("failure", ["guest", "storage", "storage-extent", "checkpoint"])
def test_missing_prerequisite_refuses_before_any_native_tool(tmp_path, failure):
    subject = guest()
    storage = {
        "status": "passed",
        "permissions_verified": True,
        "filesystems": {"root": {}, "control": {}, "data": {}},
    }
    checkpoint = {"status": "passed"}
    if failure == "guest":
        subject.observed = None
    elif failure == "storage":
        storage["status"] = "failed"
    elif failure == "storage-extent":
        storage["filesystems"].pop("control")
    else:
        checkpoint["status"] = "failed"
    with pytest.raises(GuestBootError):
        native.qualify_inspection(
            subject,
            tmp_path,
            lambda _: pytest.fail("progress"),
            {},
            storage,
            checkpoint,
            observation_sink={},
            root_command=lambda *_: pytest.fail("native root action"),
        )


@pytest.mark.parametrize(
    "failure",
    [
        "none",
        "oversized-control",
        "input-mode",
        "input-symlink",
        "input-alias",
        "malformed-original",
        "cleanup",
        "independent-reader",
    ],
)
def test_qualification_requires_independent_originals_and_distinct_cleanup(
    tmp_path, monkeypatch, failure
):
    subject = guest()
    selected = native.fixture_context(subject)
    inputs = {
        "context": selected,
        "source": "a" * 40,
        "input_members": {},
        "programs": {},
        "bindings": {},
        "runtime_executable_sha256": "1" * 64,
        "input_sha256": "2" * 64,
        "input_bytes": 3,
        "bootstrap_sha256": "3" * 64,
        "manifest_sha256": "4" * 64,
        "not_sent_to_guest": "full independent inventory",
    }
    path = tmp_path / "inert.zip"
    path.write_bytes(b"zip")
    path.chmod(0o600)
    if failure == "oversized-control":
        inputs["input_members"] = {"complete-control": "x\n" * 131072}
    elif failure == "input-mode":
        path.chmod(0o644)
    elif failure == "input-symlink":
        original = path.with_name("original.zip")
        path.rename(original)
        path.symlink_to(original)
    elif failure == "input-alias":
        os.link(path, path.with_name("aliased.zip"))
    sink = {"configuration": {"mount": "/run/fixture-observation"}}
    calls, checks = [], []
    observation = {
        "actors": [],
        "observer_pid": 123,
        "process_scope": {"actors": []},
        "writer_fence": {"actors": []},
        "journal_writer": {"actors": []},
    }

    def guarded(argv, enrollment, boot, **kwargs):
        assert enrollment == subject.enrollment and boot == subject.observed["boot_id"]
        calls.append(argv)
        if argv[5] == native.CLIENT_ID:
            return json.dumps({"uid": 0, "pid": 121, "sha256": "c" * 64})
        if len(calls) == 2:
            assert len(argv) == 6
            control, payload = kwargs["input_path"].read_bytes().split(b"\n", 1)
            configuration = json.loads(control)
            assert "not_sent_to_guest" not in configuration["inputs"]
            assert kwargs["input_path"] != path and payload == path.read_bytes()
            assert kwargs["input_path"].stat().st_mode & 0o777 == 0o600
            assert ast.parse(argv[5])
            command = Guest.remote(subject, {}, argv)
            assert len(command.encode()) < 131072
            if failure == "oversized-control":
                assert len(control) > 131072
                assert configuration["inputs"]["input_members"] == inputs["input_members"]
            return "invalid json" if failure == "malformed-original" else json.dumps(observation)
        cleanup = json.loads(argv[6])
        return json.dumps(
            {
                "pid": 124,
                "uid": 0,
                "enrollment": enrollment,
                "boot_id": boot,
                "paths": [
                    {"path": name, "absent": failure != "cleanup"} for name in cleanup["paths"]
                ],
                "processes": [],
            }
        )

    def verify(value, configuration):
        assert value == observation and configuration["inputs"] == inputs
        checks.append("independent-reader")
        if failure == "independent-reader":
            raise GuestBootError("controlled reader refusal")

    subject.guarded = guarded
    monkeypatch.setattr(native.owner_launcher, "provision_tools", lambda *_: {"controlled": True})
    monkeypatch.setattr(native, "_prepare_inputs", lambda *_: (path, inputs))
    monkeypatch.setattr(reader, "verify_observation", verify)
    report = {}
    storage = {
        "status": "passed",
        "permissions_verified": True,
        "filesystems": {"root": {}, "control": {}, "data": {}},
    }
    invoke = partial(
        native.qualify_inspection,
        subject,
        tmp_path,
        lambda _: nullcontext(),
        report,
        storage,
        {"status": "passed"},
        observation_sink=sink,
        root_command=lambda *_: pytest.fail("root execution"),
    )
    if failure in {"none", "oversized-control"}:
        invoke()
        assert report["status"] == "passed" and checks == ["independent-reader"]
    else:
        with pytest.raises(GuestBootError):
            invoke()
        assert report["status"] == "failed"
    if failure in {"input-mode", "input-symlink", "input-alias"}:
        assert len(calls) == 1 and checks == []
    assert valid_stats(report["qualification_statistics"])
    assert report["native_product_qualified"] is report["writer_authority_qualified"] is False
    assert (
        report["observer_program_original"]["sha256"]
        == hashlib.sha256(
            base64.b64decode(report["observer_program_original"]["base64"])
        ).hexdigest()
    )


def test_observer_control_reader_leaves_every_archive_byte_for_verification():
    configuration = {"control": "line\nwith\x00binary" * 16384}
    payload = b"PK\x03\x04\n\x00unchanged archive bytes\n"
    stream = io.BytesIO(json.dumps(configuration).encode() + b"\n" + payload)
    observed = []

    class InertObserver:
        def __init__(self, value):
            observed.append(value)

        def run(self):
            observed.append("run")

    tree = ast.parse(Path("scripts/native_checkpoint_inspection_remote.py").read_bytes())
    entry = tree.body[-1]
    assert isinstance(entry, ast.If)
    exec(
        compile(ast.Module(body=entry.body, type_ignores=[]), "<observer-control-entry>", "exec"),
        {
            "Observer": InertObserver,
            "json": json,
            "sys": SimpleNamespace(stdin=SimpleNamespace(buffer=stream)),
        },
    )
    assert observed == [configuration, "run"]
    assert stream.read() == payload


def test_remote_source_is_inert_on_import_and_keeps_native_claims_closed():
    tree = ast.parse(Path("scripts/native_checkpoint_inspection_remote.py").read_bytes())
    assert all(
        isinstance(row, (ast.Expr, ast.Import, ast.ImportFrom, ast.ClassDef, ast.If))
        for row in tree.body
    )
    assert isinstance(tree.body[-1], ast.If)
    assert ast.unparse(tree.body[-1].test) == "__name__ == '__main__'"
    assert reader.SCOPE == native.SCOPE
    assert len(reader.CASES) == 27 and reader.ACCEPTED.isdisjoint(reader.REFUSED)


def test_input_pack_retains_complete_fixed_context_program_and_launcher_originals(
    tmp_path, monkeypatch
):
    import zipfile

    subject = guest()
    payloads = {"runtime.tar.gz": b"inert-runtime", "bundle.zip": b"inert-candidate"}
    prepared = {
        "candidate_source": "a" * 40,
        "candidate_provenance": {"controlled": True},
        "candidate_sha256": hashlib.sha256(payloads["bundle.zip"]).hexdigest(),
        "candidate_bytes": len(payloads["bundle.zip"]),
        "manifest_sha256": "b" * 64,
        "runtime_executable_sha256": "c" * 64,
        "input_members": {"runtime.tar.gz": hashlib.sha256(payloads["runtime.tar.gz"]).hexdigest()},
        "expected_payloads": {".": {"kind": "directory"}},
    }
    calls = []

    def wheels(subject, directory):
        (directory / "runtime.tar.gz").write_bytes(payloads["runtime.tar.gz"])
        path = directory / "original.zip"
        with zipfile.ZipFile(path, "w") as archive:
            for name, raw in payloads.items():
                archive.writestr(name, raw)
        return path, prepared

    def build(command, directory, *, interpreter, program, tools, **principal):
        assert command is subject.command and tools == {"controlled": True}
        directory.mkdir()
        if directory.name in {"build-scope-entry", "build-journal-writer-peer-entry"}:
            assert principal == {"uid": 45001, "gid": 45001}
        else:
            assert principal == {}
        manifest = {
            "interpreter": interpreter,
            "program": program,
            "files": {"launch": {"sha256": hashlib.sha256(b"inert launch").hexdigest()}},
        }
        for name in native.LAUNCHER_FILES:
            raw = (
                json.dumps(manifest).encode()
                if name == "launcher.json"
                else ("inert " + name).encode()
            )
            (directory / name).write_bytes(raw)
        calls.append(program["path"])
        return {
            "manifest": manifest,
            "manifest_sha256": hashlib.sha256(
                (directory / "launcher.json").read_bytes()
            ).hexdigest(),
        }

    subject.command = lambda *_: pytest.fail("native compilation or command execution")
    monkeypatch.setattr(native.wheels, "_prepare_inputs", wheels)
    monkeypatch.setattr(
        native.entrypoint,
        "_observer_payloads",
        lambda *_: ({"observer.deb": b"inert-observer"}, {".": {"kind": "directory"}}),
    )
    monkeypatch.setattr(
        native.entrypoint, "_runtime_payloads", lambda _: {"runtime": {"kind": "directory"}}
    )
    monkeypatch.setattr(native.owner_launcher, "build", build)
    monkeypatch.setattr(native.scope_launcher, "build", build)
    path, inputs = native._prepare_inputs(subject, tmp_path, {"controlled": True})
    with zipfile.ZipFile(path) as archive:
        names = archive.namelist()
        assert len(names) == len(set(names)) and set(names) == set(inputs["input_members"])
        for name in names:
            raw = archive.read(name)
            assert hashlib.sha256(raw).hexdigest() == inputs["input_members"][name]
        for name, raw in payloads.items():
            assert archive.read(name) == raw
        assert archive.read("scripts/__init__.py") == b""
        assert (
            archive.read("scripts/validation_timeouts.py")
            == Path("scripts/validation_timeouts.py").read_bytes()
        )
        context = json.loads(archive.read("context.json"))
        assert context == inputs["context"]
        expected_context = native.fixture_context(subject)
        digest = hashlib.sha256(b"inert launch").hexdigest()
        for installed_writer in expected_context["journal_writer_contexts"].values():
            installed_writer["scope_launcher_sha256"] = digest
        expected_context["journal_writer_scope"] = {
            "root": expected_context["journal_writer_scope_root"],
            "boot_id": expected_context["boot_id"],
            "launcher": expected_context["prefix"] + "/launches/journal-writer-peer-entry/launch",
            "launcher_sha256": digest,
            "contact_seconds": 15.0,
            "uid": 45001,
            "gid": 45001,
        }
        assert {
            key: value for key, value in context.items() if key != "process_scope"
        } == expected_context
        assert (
            context["process_scope"]["launcher_sha256"]
            == hashlib.sha256(b"inert launch").hexdigest()
        )
        expected_programs = set(context["contexts"]) | {"genesis", "scope-entry", "scope-custodian"}
        for name in context["publication_contexts"]:
            expected_programs.add("publication-" + name)
            if name != "foreign":
                expected_programs.update(
                    ("publication-genesis-" + name, "publication-inspection-" + name)
                )
        for name in context["writer_fence_contexts"]:
            expected_programs.add("writer-fence-" + name)
            if name != "foreign":
                expected_programs.add("writer-fence-genesis-" + name)
        expected_programs.update(
            {
                "journal-writer-peer-entry",
                "journal-writer-fixture-seed",
                "journal-writer-anchor-valid",
            }
        )
        expected_programs.update(
            "journal-writer-" + name for name in context["journal_writer_contexts"]
        )
        assert set(inputs["programs"]) == expected_programs
        assert len(calls) == len(inputs["programs"]) == 55
        writer_helper = "scripts/native_journal_writer_remote.py"
        assert archive.read(writer_helper) == Path(writer_helper).read_bytes()
        fence_helper = "scripts/native_writer_fence_remote.py"
        assert archive.read(fence_helper) == Path(fence_helper).read_bytes()
        helper = "scripts/native_checkpoint_publication_remote.py"
        assert archive.read(helper) == Path(helper).read_bytes()
        assert context["publication_journal"] != context["contexts"]["valid"]["journal"]
        assert all(
            Path(binding["journal"]).parent == Path(context["publication_journal"])
            for binding in context["publication_contexts"].values()
        )
        for name, row in inputs["programs"].items():
            assert reader.original(row) == archive.read("programs/" + name + ".py")
            for role, original in inputs["builds"][name]["files_original"].items():
                assert reader.original(original) == archive.read("launchers/" + name + "/" + role)
    assert hashlib.sha256(path.read_bytes()).hexdigest() == inputs["input_sha256"]
    assert path.stat().st_size == inputs["input_bytes"]


@pytest.mark.parametrize(
    "change", ["none", "payload", "duplicate", "foreign", "rights-extent", "not-socket"]
)
def test_descriptor_transfer_reader_uses_complete_kernel_originals_without_opening_fds(change):
    import socket
    import stat
    import struct

    credential = struct.pack("=iII", 123, 45001, 45001)
    rights = struct.pack("=i", 9)
    control = {
        "payload_hex": b"F".hex(),
        "flags": socket.MSG_CMSG_CLOEXEC,
        "ancillary": [
            [socket.SOL_SOCKET, socket.SCM_CREDENTIALS, base64.b64encode(credential).decode()],
            [socket.SOL_SOCKET, socket.SCM_RIGHTS, base64.b64encode(rights).decode()],
        ],
    }
    row = {
        "transfer_original": control,
        "transfer_credentials": [[123, 45001, 45001]],
        "transferred_socket": {"mode": stat.S_IFSOCK | 0o777},
    }
    if change == "payload":
        control["payload_hex"] = b"different".hex()
    elif change == "duplicate":
        control["ancillary"].append(control["ancillary"][0])
    elif change == "foreign":
        control["ancillary"][0][2] = base64.b64encode(
            struct.pack("=iII", 123, 45002, 45001)
        ).decode()
    elif change == "rights-extent":
        control["ancillary"][1][2] = base64.b64encode(rights + rights).decode()
    elif change == "not-socket":
        row["transferred_socket"]["mode"] = stat.S_IFREG | 0o600
    if change == "none":
        reader.transfer_original(
            row, {"tracer_or_process_pid": 123}, {"peer_uid": 45001, "peer_gid": 45001}
        )
    else:
        with pytest.raises(GuestBootError):
            reader.transfer_original(
                row, {"tracer_or_process_pid": 123}, {"peer_uid": 45001, "peer_gid": 45001}
            )


@pytest.mark.parametrize(
    "change",
    ["none", "unrelated-file-read", "pending-receive", "sender", "payload", "completed-request"],
)
def test_interruption_snapshot_requires_actual_complete_partial_receive(change):
    rows = credential_trace(payload=b"insp", eof=False)
    if change == "unrelated-file-read":
        rows[1] = f"read(4, {quoted(b'insp')}, 4) = 4"
    elif change == "pending-receive":
        rows[1] = "recvmsg(8, "
    elif change == "sender":
        rows = credential_trace(payload=b"insp", uid=45002, eof=False)
    elif change == "payload":
        rows = credential_trace(payload=b"other", eof=False)
    elif change == "completed-request":
        rows = credential_trace()
    raw = "\n".join(rows) + "\n"
    if change == "none":
        reader.partial_request(raw, (123, 45001, 45001))
    else:
        with pytest.raises(GuestBootError):
            reader.partial_request(raw, (123, 45001, 45001))


@pytest.mark.parametrize(
    "payload, command",
    [
        pytest.param(b"inspect\n", "inspect", id="inspection"),
        pytest.param(
            b"publish " + b"-" * 64 + b" " + b"1" * 64 + b"\n", "publish", id="publication"
        ),
    ],
)
@pytest.mark.parametrize("prefix", [False, True], ids=["complete", "after-prefix"])
def test_descriptor_transfer_preserves_request_bytes_and_closes_received_resources(
    monkeypatch, payload, command, prefix
):
    requests, sent, finished, closed = [], [], [], []
    source = {"label": "transfer-source", "process": SimpleNamespace(pid=123)}
    receiver = {"label": "transfer-receiver"}
    server = {"pid": 456, "messages": []}
    cases = []
    ancillary = [
        (socket.SOL_SOCKET, socket.SCM_CREDENTIALS, struct.pack("=iII", 123, 45001, 45001)),
        (socket.SOL_SOCKET, socket.SCM_RIGHTS, array.array("i", [17]).tobytes()),
    ]

    class ControlSocket:
        def __init__(self, descriptor):
            self.descriptor = descriptor
            self.closed = False

        def fileno(self):
            return self.descriptor

        def setsockopt(self, *_):
            pass

        def settimeout(self, *_):
            pass

        def recvmsg(self, *_):
            return b"F", ancillary, 0, None

        def close(self):
            self.closed = True

    receiving, exporting = ControlSocket(19), ControlSocket(18)
    monkeypatch.setattr(
        remote,
        "socket",
        SimpleNamespace(
            **{
                name: getattr(socket, name)
                for name in (
                    "AF_UNIX",
                    "SOCK_SEQPACKET",
                    "SOL_SOCKET",
                    "SO_PASSCRED",
                    "SCM_CREDENTIALS",
                    "SCM_RIGHTS",
                    "MSG_CMSG_CLOEXEC",
                    "CMSG_SPACE",
                )
            },
            socketpair=lambda *_: (receiving, exporting),
        ),
    )
    monkeypatch.setattr(
        remote,
        "os",
        SimpleNamespace(
            get_inheritable=lambda _: False,
            fstat=lambda _: SimpleNamespace(st_dev=1, st_ino=2, st_mode=0o140660),
            close=closed.append,
        ),
    )

    def client(name, request, **options):
        requests.append((name, request, options))
        actor = source if name.endswith("-source") else receiver
        return actor, {"stage": "connected"}

    def message(actor):
        if actor is server:
            refused = {"stage": "refused"}
            server["messages"].append(refused)
            return refused
        return {"stage": "exported"} if actor is source else {"reply_hex": ""}

    observer = SimpleNamespace(
        c={"child_timeout": 1, "peer_uid": 45001, "peer_gid": 45001},
        borrowed=[],
        result={"cases": []},
        client=client,
        descriptors=lambda _: {},
        other_principal=lambda: (45002, 45002),
        send=lambda actor, value: sent.append((actor, value)),
        message=message,
        finish=finished.append,
        unchanged=lambda: None,
    )
    remote.Observer.transferred_descriptor(
        observer,
        server,
        "transfer",
        prefix=prefix,
        payload=payload,
        endpoint="/fixed/checkpoint.sock",
        command=command,
        cases=cases if command == "publish" else None,
    )
    source_request, source_options = requests[0][1:]
    receiver_request, receiver_options = requests[1][1:]
    assert source_request == {
        "export": True,
        "control_fd": 18,
        "endpoint": "/fixed/checkpoint.sock",
        **({"prefix": payload[:4].hex()} if prefix else {}),
    }
    assert source_options == {"inherited": (18,)}
    assert receiver_request == {
        "connection_fd": 17,
        "parts": [(payload[4:] if prefix else payload).hex()],
    }
    assert receiver_options == {"uid": 45002, "gid": 45002, "inherited": (17,)}
    assert sent == [(server, command), (receiver, "send"), (source, "close")]
    assert finished == [receiver, source]
    assert closed == [17] and receiving.closed and exporting.closed
    recorded = cases if command == "publish" else observer.result["cases"]
    assert len(recorded) == 1 and recorded[0]["outcome"] == "refused"


@pytest.mark.parametrize("failure", ["none", "phase", "diagnostic"])
def test_observer_streams_complete_reply_and_preserves_cleanup_on_failure(monkeypatch, failure):
    phases = []
    fragments = []
    diagnostics = io.StringIO()

    class Output:
        def write(self, value):
            fragments.append(value)
            return len(value)

    class ClosedDiagnostic:
        def write(self, value):
            raise BrokenPipeError("fixture-private-value")

        def flush(self):
            raise BrokenPipeError("fixture-private-value")

    def admit_inputs():
        phases.append("admission")

    def install_material():
        phases.append("install")

    def prepare_context():
        phases.append("context")

    def exercise_cases():
        phases.append("cases")
        if failure == "phase":
            raise ValueError("fixture-private-value")

    def cleanup():
        phases.append("cleanup")

    payload = {"z": ['complete\n"é\x00' * 20000], "a": {"unchanged": True}}
    observer = SimpleNamespace(
        admit_inputs=admit_inputs,
        install_material=install_material,
        prepare_context=prepare_context,
        exercise_cases=exercise_cases,
        cleanup=cleanup,
        result={"phase_seconds": {}, "actors": [], "payload": payload},
        started=remote.time.monotonic(),
        started_cpu=remote.time.process_time(),
        stage="exercise_cases",
    )
    observer.progress = partial(remote.Observer.progress, observer)
    monkeypatch.setattr(
        remote,
        "sys",
        SimpleNamespace(
            stdout=Output(), stderr=ClosedDiagnostic() if failure == "diagnostic" else diagnostics
        ),
    )
    monkeypatch.setattr(
        remote,
        "json",
        SimpleNamespace(
            dump=json.dump, dumps=lambda *_a, **_k: pytest.fail("whole reply encoded twice")
        ),
    )
    remote.Observer.run(observer)
    encoded = "".join(fragments)
    assert encoded == json.dumps(observer.result, sort_keys=True) + "\n"
    assert json.loads(encoded)["payload"] == payload and len(fragments) > 10
    assert phases == ["admission", "install", "context", "cases", "cleanup"]
    assert "fixture-private-value" not in encoded + diagnostics.getvalue()
    if failure == "phase":
        assert observer.result["primary_error"] == {"stage": "exercise_cases", "type": "ValueError"}
    else:
        assert "primary_error" not in observer.result
    rows = [line.split() for line in diagnostics.getvalue().splitlines()]
    if failure == "diagnostic":
        assert rows == []
    else:
        assert [row[1] for row in rows] == [
            "admit_inputs",
            "install_material",
            "prepare_context",
            "exercise_cases",
            "cleanup",
            "report",
            "reported",
        ]
        assert all(row[0] == "fishhat-inspection-progress" and int(row[2]) > 0 for row in rows)
