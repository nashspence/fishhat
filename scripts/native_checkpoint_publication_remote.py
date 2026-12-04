"""Inert observer extension for the admitted installed publication experiment."""

from __future__ import annotations

import hashlib
import json
import socket
from pathlib import Path
from typing import Any


def request(expected: str | None, current: str) -> bytes:
    return (
        b"publish "
        + (b"-" * 64 if expected is None else expected.encode())
        + b" "
        + current.encode()
        + b"\n"
    )


class Publication:
    def __init__(self, observer: Any) -> None:
        self.o = observer
        self.contexts = observer.context["publication_contexts"]
        self.value: dict[str, Any] = {
            "scope": "disposable-guest-commissioned-checkpoint-publication-only",
            "native_product_qualified": False,
            "writer_authority_qualified": False,
            "cases": [],
            "contexts": {},
        }
        observer.result["publication"] = self.value

    def state(self, name: str = "valid") -> dict[str, Any]:
        value: dict[str, Any] = self.o.snapshot(Path(self.contexts[name]["authority"]))
        return value

    def head(self, name: str = "valid") -> str | None:
        value = json.loads(Path(self.contexts[name]["authority"], "current").read_bytes())[
            "current"
        ]
        assert value is None or isinstance(value, str)
        return value

    def remember(self, row: dict[str, Any], before: dict[str, Any], name: str = "valid") -> None:
        self.o.unchanged()
        after = self.state(name)
        assert (
            self.o.snapshot(Path(self.contexts[name]["journal"]))
            == self.value["contexts"][name]["journal_before"]
        )
        self.value["cases"].append(row | {"context": name, "before": before, "after": after})

    def start(
        self, name: str, label: str, *, readonly: bool = False, inject: int = 0
    ) -> dict[str, Any]:
        program = ("publication-inspection-" if readonly else "publication-") + name
        actor: dict[str, Any] = self.o.spawn(
            label,
            [str(self.o.launches / program / "launch")],
            traced=True,
            inject=f"--inject=fsync:error=EIO:when={inject}" if inject else None,
        )
        ready = self.o.message(actor)
        assert ready["stage"] == "ready"
        self.o.observe(actor, ready)
        actor["pid"] = ready["pid"]
        return actor

    def exchange(
        self,
        label: str,
        actor: dict[str, Any],
        payload: bytes,
        *,
        name: str = "valid",
        outcome: str = "accepted",
        command: str = "publish",
        options: dict[str, Any] | None = None,
        uid: int | None = None,
        gid: int | None = None,
    ) -> dict[str, Any]:
        before = self.state(name)
        fds = self.o.descriptors(actor["pid"])
        entry, connected = self.o.client(
            label,
            {"endpoint": self.contexts[name]["endpoint"], "parts": [payload.hex()]}
            | (options or {}),
            uid=uid,
            gid=gid,
        )
        status = None
        server_index = None
        if connected["stage"] == "connect-rejected":
            assert outcome == "kernel-refusal"
            terminal = connected
        else:
            assert connected["stage"] == "connected"
            self.o.send(actor, command)
            if (options or {}).get("inherit"):
                inherited = self.o.message(entry)
                assert inherited["stage"] == "inherited"
                self.o.observe(entry, inherited)
            self.o.send(entry, "send")
            terminal = self.o.message(entry)
            if (options or {}).get("inherit"):
                joined = self.o.message(entry)
                assert joined["stage"] == "joined" and joined["wait_status"] == 0
            status = self.o.message(actor)
            server_index = len(actor["messages"]) - 1
            if outcome == "accepted":
                expected = Path(self.contexts[name]["authority"], "current").read_bytes()
                assert status["stage"] == ("inspected" if command == "inspect" else "published")
                assert (
                    terminal["stage"] == "reply"
                    and bytes.fromhex(terminal["reply_hex"]) == expected
                )
            elif outcome == "discarded":
                assert terminal["stage"] == "discarded" and status["stage"] in (
                    "published",
                    "refused",
                )
            else:
                assert status["stage"] == "refused" and terminal.get("reply_hex", "") == ""
        self.o.finish(entry)
        after_fds = self.o.descriptors(actor["pid"])
        assert fds == after_fds
        row = {
            "name": label,
            "outcome": outcome,
            "command": command,
            "server_actor": actor["label"],
            "client_actor": entry["label"],
            "server": status,
            "server_message_index": server_index,
            "terminal": terminal,
            "descriptor_before": fds,
            "descriptor_after": after_fds,
        }
        self.remember(row, before, name)
        if outcome in ("refused", "kernel-refusal") and not (options or {}).get("storage_fault"):
            assert self.state(name) == before
        return status or {}

    def fenced(self, actor: dict[str, Any], label: str, name: str = "valid") -> None:
        before = self.state(name)
        self.o.send(actor, "publish")
        refusal = self.o.message(actor)
        assert refusal["stage"] == "refused" and refusal["fenced"] is True
        self.remember(
            {
                "name": label,
                "outcome": "fenced",
                "server_actor": actor["label"],
                "server": refusal,
                "server_message_index": len(actor["messages"]) - 1,
            },
            before,
            name,
        )
        assert self.state(name) == before

    def transfer(self, actor: dict[str, Any], *, prefix: bool) -> None:
        label = "publication-transferred" + ("-after-prefix" if prefix else "")
        before = self.state()
        rows: list[dict[str, Any]] = []
        self.o.transferred_descriptor(
            actor,
            label,
            prefix=prefix,
            payload=request(self.head(), "7" * 64),
            endpoint=self.contexts["valid"]["endpoint"],
            command="publish",
            cases=rows,
        )
        assert len(rows) == 1 and self.state() == before
        self.remember(rows[0] | {"server_actor": actor["label"], "command": "publish"}, before)

    def prepare(self) -> None:
        for name, binding in self.contexts.items():
            if name == "foreign":
                continue
            journal = Path(binding["journal"])
            canary = journal / "retained"
            canary.write_bytes(b"publication fixture retained journal bytes\n")
            canary.chmod(0o600)
            program = "publication-genesis-" + name
            actor = self.o.spawn(program, [str(self.o.launches / program / "launch")], traced=True)
            initialized = self.o.message(actor)
            assert (
                initialized["stage"] == "initialized" and initialized["record"]["current"] is None
            )
            self.o.observe(actor, initialized)
            self.o.send(actor, "close")
            self.o.finish(actor)
            self.value["contexts"][name] = {
                "genesis_actor": actor["label"],
                "authority_before": self.state(name),
                "journal_before": self.o.snapshot(journal),
                "capture_domains": {
                    "authority": self.o.metadata(Path(binding["authority"])),
                    "journal": self.o.metadata(journal),
                    "observation": self.o.metadata(self.o.observation),
                },
            }

    def contact_cases(self) -> None:
        actor = self.start("valid", "publication-server-valid")
        self.value["endpoint_before"] = self.o.metadata(Path(self.contexts["valid"]["endpoint"]))
        self.exchange("publication-authenticated", actor, request(None, "1" * 64))
        payload = request("1" * 64, "2" * 64)
        self.exchange(
            "publication-fragmented",
            actor,
            payload,
            options={"parts": [bytes([value]).hex() for value in payload]},
        )
        self.exchange("publication-noop", actor, request("2" * 64, "2" * 64))
        payload = request("2" * 64, "3" * 64)
        for name, raw, options in (
            ("caller-json", b'{"uid":0}', {}),
            ("wrong-action", b"inspect\n", {}),
            ("partial-close", payload[:20], {}),
            ("extra-byte", payload + b"X", {}),
            ("mixed-head", b"publish " + b"-" * 63 + b"a " + b"3" * 64 + b"\n", {}),
            ("credential-spoof", payload, {"spoof": True}),
            ("malformed-credential", payload, {"malformed": True}),
            ("truncated-rights", payload, {"rights": 64}),
            ("inherited", payload, {"inherit": True}),
            (
                "inherited-after-prefix",
                payload,
                {"inherit": True, "prefix": payload[:4].hex(), "parts": [payload[4:].hex()]},
            ),
        ):
            status = self.exchange(
                "publication-" + name, actor, raw, outcome="refused", options=options
            )
            assert status["fenced"] is False
        other_uid, other_gid = self.o.other_principal()
        self.exchange(
            "publication-wrong-principal",
            actor,
            payload,
            outcome="kernel-refusal",
            uid=other_uid,
            gid=other_gid,
        )
        self.transfer(actor, prefix=False)
        self.transfer(actor, prefix=True)
        self.exchange("publication-conflict", actor, request(None, "3" * 64), outcome="refused")
        self.fenced(actor, "publication-conflict-fenced")
        self.o.stop_server(actor)
        actor = self.start("valid", "publication-server-loss")
        self.exchange(
            "publication-lost-reply", actor, payload, outcome="discarded", options={"discard": True}
        )
        # A discard may race a successful send; the caller has no acknowledged
        # outcome. Preserve the actual send result rather than inventing a fence.
        assert self.head() == "3" * 64
        self.o.stop_server(actor)
        readonly = self.start("valid", "publication-independent-reader", readonly=True)
        self.exchange("publication-inspect-after-loss", readonly, b"inspect\n", command="inspect")
        self.exchange(
            "publication-readonly-action",
            readonly,
            request("3" * 64, "4" * 64),
            command="inspect",
            outcome="refused",
        )
        self.o.stop_server(readonly)
        before = self.state()
        foreign = self.o.server(
            "publication-foreign", "publication-server-foreign", startup_failure=True
        )
        self.remember(
            {
                "name": "publication-foreign-context",
                "outcome": "startup-refused",
                "server_actor": foreign["label"],
            },
            before,
        )
        assert self.state() == before

    def extent_cases(self) -> None:
        for depth in (1, 2, 4):
            name = "depth-" + str(depth)
            actor = self.start(name, f"publication-depth-{depth}-server")
            for count in (1, 2, 4):
                label = f"publication-depth-{depth}-count-{count}"
                for index in range(count):
                    head = hashlib.sha256(f"{depth}:{count}:{index}".encode()).hexdigest()
                    self.exchange(
                        f"{label}-item-{index}", actor, request(self.head(name), head), name=name
                    )
            self.o.stop_server(actor)

    def replaced_endpoint(self) -> None:
        actor = self.start("valid", "publication-server-replacement")
        endpoint = Path(self.contexts["valid"]["endpoint"])
        before = self.state()
        original = self.o.metadata(endpoint)
        displaced = endpoint.with_name("displaced.sock")
        endpoint.rename(displaced)
        foreign = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.o.borrowed.append(foreign)
        foreign.bind(str(endpoint))
        replacement = self.o.metadata(endpoint)
        self.o.send(actor, "publish")
        refusal = self.o.message(actor)
        server_index = len(actor["messages"]) - 1
        assert refusal["stage"] == "refused" and refusal["fenced"] is False
        self.o.send(actor, "close")
        assert self.o.message(actor)["stage"] == "failed"
        assert self.o.finish(actor, killed=True)["returncode"] == 2
        assert self.o.metadata(endpoint) == replacement
        self.remember(
            {
                "name": "publication-endpoint-substitution",
                "server_message_index": server_index,
                "outcome": "endpoint-refused",
                "server_actor": actor["label"],
                "server": refusal,
                "original": original,
                "replacement_before": replacement,
                "replacement_after": self.o.metadata(endpoint),
                "displaced_after": self.o.metadata(displaced),
            },
            before,
        )
        assert self.state() == before
        foreign.close()
        endpoint.unlink()
        displaced.unlink()

    def fault_cases(self) -> None:
        for number, name in ((1, "valid"), (2, "depth-4")):
            actor = self.start(name, f"publication-server-fsync-{number}", inject=number)
            old = self.head(name)
            head = hashlib.sha256(f"fault-{number}".encode()).hexdigest()
            status = self.exchange(
                f"publication-fsync-{number}",
                actor,
                request(old, head),
                name=name,
                outcome="refused",
                options={"storage_fault": True},
            )
            assert status["fenced"] is True
            self.fenced(actor, f"publication-fsync-{number}-fenced", name)
            self.o.stop_server(actor)
            assert self.head(name) == (old if number == 1 else head)
            pending = Path(self.contexts[name]["authority"], ".pending")
            assert pending.exists() is (number == 1)
            if number == 1:
                before = self.state(name)
                reader = self.o.server(
                    "publication-inspection-" + name,
                    "publication-pending-reader",
                    startup_failure=True,
                )
                self.remember(
                    {
                        "name": "publication-pending-refuses-open",
                        "outcome": "startup-refused",
                        "server_actor": reader["label"],
                    },
                    before,
                    name,
                )
                assert self.state(name) == before
            else:
                reader = self.start(name, "publication-uncertain-reader", readonly=True)
                self.exchange(
                    "publication-inspect-after-uncertainty",
                    reader,
                    b"inspect\n",
                    name=name,
                    command="inspect",
                )
                self.o.stop_server(reader)

    def run(self) -> None:
        self.o.stage = "authenticated-publication"
        self.prepare()
        self.contact_cases()
        self.extent_cases()
        self.replaced_endpoint()
        self.fault_cases()
        for name, row in self.value["contexts"].items():
            row["authority_after"] = self.state(name)
            row["journal_after"] = self.o.snapshot(Path(self.contexts[name]["journal"]))
            assert row["journal_before"] == row["journal_after"]
        self.value["status"] = "observed"


def exercise(observer: Any) -> None:
    Publication(observer).run()
