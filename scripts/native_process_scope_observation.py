"""Read original process-subtree evidence without executing native payloads."""

from __future__ import annotations

import hashlib
import json
import math
import os
import re
import uuid
from pathlib import Path
from typing import Any

from scripts import native_checkpoint_observation as checkpoint
from scripts import native_linux_owner_entrypoint as entrypoint
from scripts.native_linux_guest import GuestBootError
from scripts.native_process_scope_programs import CASES, selected
from scripts.native_process_scope_remote import CANARY, PREJOIN_STOP, SCOPE, TRACE_FILTER


def require(value: bool, reason: str) -> None:
    if not value:
        raise GuestBootError("owner-process-scope-" + reason)


def lines(raw: str) -> list[str]:
    """Rejoin per-process unfinished calls, preserving their original position."""
    rows: list[str] = []
    pending: tuple[str, int] | None = None
    for line in raw.splitlines():
        if line.startswith("<... ") and " resumed>" in line:
            name, _, tail = line[5:].partition(" resumed>")
            require(pending is not None and pending[0].startswith(name + "("), "orphan-resumption")
            assert pending is not None
            prefix, index = pending
            rows[index] = prefix + tail
            pending = None
        elif line.endswith(" <unfinished ...>"):
            require(pending is None, "overlapping-operations")
            pending = (line.removesuffix(" <unfinished ...>"), len(rows))
            rows.append(line)
        else:
            rows.append(line)
    require(
        pending is None or raw.rstrip().endswith("+++ killed by SIGKILL +++"), "unfinished-original"
    )
    return rows


def output(raw: str, descriptor: int = 1) -> bytes:
    complete = bytearray()
    for line in lines(raw):
        if not line.startswith(f"write({descriptor},"):
            continue
        match = re.fullmatch(
            rf'write\({descriptor}, ("(?:\\x[0-9a-f]{{2}})*"), ([0-9]+)\)\s+=\s+([0-9]+)', line
        )
        require(match is not None, "stdout-original-truncated")
        assert match is not None
        payload = checkpoint._bytes(match[1])
        require(len(payload) == int(match[2]) == int(match[3]), "stdout-original-extent")
        complete.extend(payload)
    return bytes(complete)


def executions(raw: str) -> list[tuple[bytes, list[bytes], dict[bytes, bytes]]]:
    return [entrypoint._execution(line) for line in lines(raw) if line.startswith("execve(")]


def created(raw: str) -> set[int]:
    result = set()
    for line in lines(raw):
        match = re.fullmatch(r"(?:clone3?|vfork|fork)\(.*\)\s+=\s+([0-9]+)", line)
        if match:
            result.add(int(match[1]))
    return result


def state(row: dict[str, Any], path: str, *, populated: int, frozen: int | None = None) -> None:
    require(row["path"] == path, "foreign-group-path")
    entrypoint._file_metadata(row["metadata"], {"kind": "directory", "mode": 0o700})
    event_rows = row["events_original"].splitlines()
    require(len(event_rows) == 2, "kernel-state-extent")
    events = dict(line.split(" ") for line in event_rows)
    require(
        set(events) == {"populated", "frozen"} and set(events.values()) <= {"0", "1"},
        "kernel-state-extent",
    )
    require(
        row["events"] == {key: int(value) for key, value in events.items()},
        "kernel-state-relabelled",
    )
    require(
        row["events"]["populated"] == populated
        and (frozen is None or row["events"]["frozen"] == frozen),
        "kernel-state",
    )
    members = [int(pid) for pid in row["members_original"].splitlines()]
    require(
        len(members) == len(set(members))
        and all(pid > 1 for pid in members)
        and members == row["members"],
        "kernel-member-extent",
    )
    require(bool(members) if populated else not members, "kernel-member-state")


def process(facts: dict[str, Any], c: dict[str, Any], path: str) -> None:
    binding = c["inputs"]["context"]["process_scope"]
    installed = c["inputs"]["bindings"]["scope-entry"]
    require(
        type(facts["pid"]) is int and facts["pid"] > 1 and int(facts["start_ticks"]) > 0,
        "live-identity",
    )
    for key, name in (("Uid", "uid"), ("Gid", "gid")):
        require(
            [int(value) for value in facts["status"][key].split()] == [binding[name]] * 4,
            "live-principal",
        )
    require(facts["status"]["Groups"] == "" and facts["no_new_privs"] == "1", "live-privileges")
    require(
        all(int(facts["status"][key], 16) == 0 for key in ("CapInh", "CapPrm", "CapEff", "CapAmb")),
        "live-capabilities",
    )
    require(
        facts["executable"] == installed["interpreter"]["path"]
        and facts["executable_sha256"] == installed["interpreter"]["sha256"],
        "live-runtime",
    )
    case = Path(path).name
    argv = [installed["interpreter"]["path"], "-I", "-S", "-B", installed["program"]["path"], case]
    require(
        bytes.fromhex(facts["cmdline_hex"]) == b"\0".join(os.fsencode(v) for v in argv) + b"\0",
        "live-command",
    )
    require(
        facts["environment_sha256"]
        == hashlib.sha256(b"LANG=C.UTF-8\0LC_ALL=C.UTF-8\0").hexdigest(),
        "live-environment",
    )
    require(
        facts["cgroup_original"] == "0::/" + str(Path(path).relative_to("/sys/fs/cgroup")) + "\n",
        "live-membership",
    )
    require(
        set(facts["descriptors"]) == {"0", "1", "2"}
        and all(value.startswith("pipe:[") for value in facts["descriptors"].values()),
        "live-authority-descriptors",
    )


def stopped_process(
    row: dict[str, Any], facts: dict[str, Any], raw: str, *, tracer_pid: int, resumed: bool
) -> None:
    require(
        row["pid"] == facts["pid"] and row["start_ticks"] == facts["start_ticks"],
        "stopped-process-identity",
    )
    require(
        row["state_original"].split()
        in (["State:", "T", "(stopped)"], ["State:", "t", "(tracing", "stop)"]),
        "stopped-process-state",
    )
    require(
        type(tracer_pid) is int
        and tracer_pid > 1
        and row["tracer_pid_original"].split() == ["TracerPid:", str(tracer_pid)],
        "stopped-process-tracer",
    )
    require(
        row["trace_tail_original"] == "--- stopped by SIGSTOP ---\n",
        "stopped-process-current-tail",
    )
    control = lines(raw)
    stop = [i for i, line in enumerate(control) if line == "--- stopped by SIGSTOP ---"]
    resume = [i for i, line in enumerate(control) if line.startswith("--- SIGCONT ")]
    require(len(stop) == 1, "stopped-process-original")
    require(
        (len(resume) == 1 and stop[0] < resume[0]) if resumed else not resume,
        "stopped-process-resumption",
    )


def controlled_entry(
    raw: str,
    c: dict[str, Any],
    case: str | None,
    *,
    prejoin: bool = False,
    binding_name: str = "scope-entry",
    context_name: str = "process_scope",
) -> None:
    calls = lines(raw)
    starts = executions(raw)
    require(len(starts) == (1 if prejoin else 2), "entry-execution-extent")
    path, argv, env = starts[0]
    require(
        re.fullmatch(rb"/proc/self/fd/[0-9]+", path) is not None
        and len(argv) == (2 if case is None else 3)
        and argv[0] == path
        and argv[1].isdigit()
        and int(argv[1]) >= 3
        and (case is None or argv[2] == case.encode()),
        "entry-installed-arguments",
    )
    clean = {b"LANG": b"C.UTF-8", b"LC_ALL": b"C.UTF-8"}
    require(env == clean, "entry-environment")
    # Popen's trusted child setup may precede its first exec. Inspect the
    # fixed entry's startup after that first successful exec.
    procs = '"' + "".join(f"\\x{byte:02x}" for byte in b"cgroup.procs") + '"'
    if prejoin:
        require(
            "--- stopped by SIGSTOP ---" in calls
            and not any(line.startswith("openat(") and procs in line for line in calls)
            and not any(line.startswith("--- SIGCONT ") for line in calls),
            "prejoin-not-interrupted",
        )
        require(raw.rstrip().endswith("+++ killed by SIGKILL +++"), "prejoin-not-killed")
        return
    installed = c["inputs"]["bindings"][binding_name]
    executable, args, environment = starts[1]
    expected = [
        installed["interpreter"]["path"],
        "-I",
        "-S",
        "-B",
        installed["program"]["path"],
        *([] if case is None else [case]),
    ]
    require(
        executable == os.fsencode(expected[0])
        and args == [os.fsencode(v) for v in expected]
        and environment == clean,
        "entry-fixed-application",
    )
    entry_start = next(i for i, line in enumerate(calls) if line.startswith("execve("))
    end = next(
        i
        for i, line in enumerate(calls[entry_start + 1 :], entry_start + 1)
        if line.startswith("execve(")
    )
    begin = next(i for i, line in enumerate(calls) if line.startswith("execve("))
    startup = calls[begin + 1 : end]
    required = [
        r"getresuid\(\[0\], \[0\], \[0\]\)\s+=\s+0",
        r"getresgid\(\[0\], \[0\], \[0\]\)\s+=\s+0",
        rf"fstatfs\({int(argv[1])}, .*CGROUP2_SUPER_MAGIC.*\)\s+=\s+0",
        rf"openat\({int(argv[1])}, {re.escape(procs)}, O_WRONLY\|O_NOFOLLOW\|O_CLOEXEC\)\s+=\s+([0-9]+)",
    ]
    require(
        len(startup) >= 4
        and all(
            re.fullmatch(pattern, line) for pattern, line in zip(required, startup[:4], strict=True)
        ),
        "entry-before-membership",
    )
    membership = re.fullmatch(required[-1], startup[3])
    assert membership is not None
    descriptor = int(membership[1])
    binding = c["inputs"]["context"][context_name]
    patterns = [
        rf'write\({descriptor}, "\\x30\\x0a", 2\)\s+=\s+2',
        rf"close\({descriptor}\)\s+=\s+0",
        r"close_range\(3, 4294967295, 0\)\s+=\s+0",
        r"prctl\(PR_SET_KEEPCAPS, 0\)\s+=\s+0",
        r"prctl\(PR_CAP_AMBIENT, PR_CAP_AMBIENT_CLEAR_ALL, 0, 0, 0\)\s+=\s+0",
        r"setgroups\(0, NULL\)\s+=\s+0",
        rf"setresgid\({binding['gid']}, {binding['gid']}, {binding['gid']}\)\s+=\s+0",
        rf"setresuid\({binding['uid']}, {binding['uid']}, {binding['uid']}\)\s+=\s+0",
        r"capset\(.*_LINUX_CAPABILITY_VERSION_3.*effective=0.*permitted=0.*inheritable=0.*\)\s+=\s+0",
        r"prctl\(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0\)\s+=\s+0",
        r"umask\(077\)\s+=\s+[0-7]+",
    ]
    require(
        len(startup[4:]) == len(patterns)
        and all(
            re.fullmatch(pattern, line) for pattern, line in zip(patterns, startup[4:], strict=True)
        ),
        "entry-order-or-privileges",
    )


def actors(value: dict[str, Any], c: dict[str, Any]) -> dict[str, Any]:
    indexed = {}
    for original in value["actors"]:
        row = dict(original)
        label = row["label"]
        require(label not in indexed, "actor-reused")
        indexed[label] = row
        require(
            row["joined"] is row["processes_absent"] is True and row["stderr"] == "",
            "actor-terminal",
        )
        require(
            [json.loads(line) for line in row["stdout"].splitlines()] == row["messages"],
            "actor-output-extent",
        )
        traces = {}
        for trace in row["trace_originals"]:
            raw = trace["original"]
            require(trace["pid"] not in traces and trace["absent"] is True, "trace-identity")
            entrypoint._file_metadata(
                trace["metadata"],
                {
                    "kind": "regular",
                    "mode": 0o600,
                    "bytes": len(raw.encode()),
                    "sha256": hashlib.sha256(raw.encode()).hexdigest(),
                },
            )
            require(
                raw.rstrip().endswith(
                    (
                        "+++ exited with 0 +++",
                        "+++ exited with 126 +++",
                        "+++ killed by SIGKILL +++",
                    )
                ),
                "trace-not-complete",
            )
            traces[trace["pid"]] = raw
        if not row["traced"]:
            require(
                label == "unrelated-canary" and row["returncode"] == 0 and not traces,
                "untraced-actor",
            )
            require(
                row["argv"]
                == [
                    "/usr/bin/python3",
                    "-I",
                    "-S",
                    "-B",
                    "-c",
                    CANARY,
                    str(math.ceil(c["observation_timeout"])),
                ],
                "canary-command",
            )
            continue
        root_pid = row["messages"][0]["pid"]
        from scripts.native_checkpoint_inspection_observation import process_origin

        require(len(row["live_processes"]) == 1, "root-live-process-extent")
        process_origin(row["live_processes"][0], row, c)
        require(root_pid == row["live_processes"][0]["pid"], "root-live-identity")
        require(root_pid in traces and row["uid"] == row["gid"] == 0, "root-actor")
        require(output(traces[root_pid]) == row["stdout"].encode(), "root-output-original")
        prefix = c["inputs"]["context"]["prefix"]
        require(
            row["argv"] == [prefix + "/launches/scope-custodian/launch"], "root-installed-selection"
        )
        expected = [
            prefix + "/observer/usr/bin/strace",
            "-ff",
            "--kill-on-exit",
            "-s",
            str(c["string_limit"]),
            "-xx",
            "-v",
            "-q",
            "-e",
            TRACE_FILTER,
            "-o",
            c["observation_sink"]["configuration"]["mount"] + "/inspection/scope-traces/" + label,
            *([PREJOIN_STOP] if label == "prejoin" else []),
            *row["argv"],
        ]
        require(row["observer_argv"] == expected, "observer-selection")
        starts = executions(traces[root_pid])
        binding = c["inputs"]["bindings"]["scope-custodian"]
        require(
            len(starts) == 2
            and starts[0][0] == os.fsencode(row["argv"][0])
            and starts[0][1] == [starts[0][0]],
            "root-static-execution",
        )
        require(
            starts[1]
            == (
                os.fsencode(binding["interpreter"]["path"]),
                [
                    os.fsencode(v)
                    for v in [
                        binding["interpreter"]["path"],
                        "-I",
                        "-S",
                        "-B",
                        binding["program"]["path"],
                    ]
                ],
                {b"LANG": b"C.UTF-8", b"LC_ALL": b"C.UTF-8"},
            ),
            "root-fixed-program",
        )
        row["decoded_originals"] = traces
    return indexed


def launch(
    row: dict[str, Any], actor: dict[str, Any], c: dict[str, Any]
) -> tuple[set[int], dict[int, str]]:
    case = row["name"]
    path = c["inputs"]["context"]["process_scope"]["root"] + "/" + case
    evidence = row["launch"]
    facts = evidence["facts"]
    message = evidence["message"]
    require(message in actor["messages"] and message["stage"] == "launched", "launch-not-original")
    state(evidence["state"], path, populated=1, frozen=0)
    require(
        len(facts) == 2 * CASES[case] and len(message["children"]) == CASES[case], "launch-extent"
    )
    pids = {v["pid"] for v in facts}
    require(
        len(pids) == len(facts) and pids == set(evidence["state"]["members"]),
        "complete-process-extent",
    )
    raw = actor["decoded_originals"]
    root_pid = actor["messages"][0]["pid"]
    attempted = {row["untrusted_entry"]["attempt_pid"]} if case == "boundary-denied" else set()
    require(
        set(raw) == pids | {root_pid} | attempted
        and created(raw[root_pid]) == set(message["children"]) | attempted,
        "trace-process-extent",
    )
    claims = {v["pid"]: v for v in message["workloads"]}
    require(
        set(claims) == pids and len(claims) == len(message["workloads"]) == len(facts),
        "workload-claims-extent",
    )
    leader_ids = set(message["children"])
    require(len(leader_ids) == CASES[case], "direct-launch-extent")
    by_parent: dict[int, set[int]] = {}
    for item in facts:
        by_parent.setdefault(item["parent_pid"], set()).add(item["pid"])
    for item in facts:
        process(item, c, path)
        pid = item["pid"]
        require(
            output(raw[pid])
            == (json.dumps(claims[pid], sort_keys=True) + "\n").encode()
            + (json.dumps({"pid": pid, "stage": "pulse"}, sort_keys=True) + "\n").encode()
            * int(
                (row.get("surviving_work") or row.get("resumed_work") or {})
                .get("pulse", {})
                .get("workload", {})
                .get("pid")
                == pid
            ),
            "workload-output-original",
        )
        if pid in leader_ids:
            require(
                claims[pid]["role"] == "leader"
                and item["parent_pid"] == root_pid
                and item["session"] == pid,
                "leader-origin",
            )
            controlled_entry(raw[pid], c, case)
            descendants = by_parent.get(pid, set())
            require(len(descendants) == 1 and created(raw[pid]) == descendants, "fork-origin")
        else:
            require(
                claims[pid]["role"] == "descendant"
                and item["parent_pid"] in leader_ids
                and item["session"] == pid
                and executions(raw[pid]) == []
                and not created(raw[pid]),
                "detached-descendant-origin",
            )
            require(
                re.search(rf"setsid\(\)\s+=\s+{pid}(?:\n|$)", raw[pid]) is not None,
                "detach-original",
            )
    return pids, raw


def child_retirement(control: list[str], children: list[int], kill_index: int) -> None:
    """Index each original once, then require every retained child before group kill."""
    handles: dict[int, tuple[int, int]] = {}
    signals: dict[int, int] = {}
    waits: dict[int, int] = {}
    for index, line in enumerate(control):
        handle = re.fullmatch(r"pidfd_open\(([0-9]+), 0\)\s+=\s+([0-9]+)", line)
        if handle:
            pid = int(handle[1])
            require(pid not in handles, "direct-child-handle-reused")
            handles[pid] = index, int(handle[2])
        stopped = re.fullmatch(
            r"pidfd_send_signal\(([0-9]+), SIGKILL, NULL, 0\)\s+=\s+(?:0|-1 ESRCH \(No such process\))",
            line,
        )
        if stopped:
            signals[int(stopped[1])] = index
        waited = re.fullmatch(r"wait4\(([0-9]+), .*\)\s+=\s+([0-9]+)", line)
        if waited and waited[1] == waited[2]:
            waits[int(waited[1])] = index
    require(
        set(handles) == set(children) and len(children) == len(handles),
        "direct-child-handle-extent",
    )
    for pid in children:
        begin, descriptor = handles[pid]
        require(
            begin < signals.get(descriptor, -1) < waits.get(pid, -1) < kill_index,
            "direct-child-before-subtree",
        )


def retirement(row: dict[str, Any], actor: dict[str, Any], c: dict[str, Any]) -> None:
    result = row["retirement"]
    case = row["name"]
    path = c["inputs"]["context"]["process_scope"]["root"] + "/" + case
    state(result["empty"], path, populated=0)
    for key, expected in (("excluded", "excluded"), ("fenced", "refused"), ("closed", "closed")):
        require(
            result[key] in actor["messages"] and result[key]["stage"] == expected,
            "retirement-not-original",
        )
    root_pid = actor["messages"][0]["pid"]
    raw = actor["decoded_originals"][root_pid]
    decoded = checkpoint.trace_events("\n".join(lines(raw)), path)
    kills = [
        event
        for event in decoded["events"]
        if event["kind"] == "write" and event["path"] == path + "/cgroup.kill"
    ]
    require(len(kills) == 1 and kills[0]["data"] == b"1\n", "subtree-kill-original")
    control = lines(raw)
    children = (
        row["launch"]["children"] if case == "prejoin" else row["launch"]["message"]["children"]
    )
    child_retirement(control, children, kills[0]["index"])
    frames = [event for event in decoded["events"] if event["kind"] == "reply"]
    require(
        b"".join(event["data"] for event in frames) == actor["stdout"].encode(),
        "retirement-output-original",
    )
    require(result["excluded"]["metrics"]["group_kill_requests"] == 1, "subtree-kill-count")
    require(
        result["excluded"]["metrics"]["child_handle_visits"] == CASES[case], "complete-handle-work"
    )
    terminals = result["closed"]["child_terminals"]
    expected_children = (
        row["launch"]["children"] if case == "prejoin" else row["launch"]["message"]["children"]
    )
    require(
        len(terminals) == len(expected_children)
        and {v["pid"] for v in terminals} == set(expected_children)
        and all(
            v["returncode"] == -9 and v["stdout_tail_hex"] == v["stderr_hex"] == ""
            for v in terminals
        ),
        "child-terminal-extent",
    )


def quote(raw: bytes) -> str:
    return '"' + "".join(f"\\x{value:02x}" for value in raw) + '"'


def boundary_refusals(row: dict[str, Any], actor: dict[str, Any], c: dict[str, Any]) -> None:
    root = c["inputs"]["context"]["process_scope"]["root"]
    path = root + "/boundary-denied"
    expected = [
        path + "/cgroup.procs",
        root + "/cgroup.procs",
        str(Path(root).parent / "cgroup.procs"),
        path + "/cgroup.kill",
        path + "/cgroup.freeze",
        path + "/delegated",
    ]
    traces = actor["decoded_originals"]
    for claim in row["launch"]["message"]["workloads"]:
        require(
            [v["path"] for v in claim["denied"]] == expected
            and all(v["errno"] in (1, 13) for v in claim["denied"]),
            "boundary-refusal-extent",
        )
        raw = traces[claim["pid"]]
        for name in expected:
            require(
                any(
                    quote(os.fsencode(name)) in line
                    and re.search(r"= -1 (?:EACCES|EPERM) \(", line)
                    for line in lines(raw)
                ),
                "boundary-refusal-original",
            )
    attempt = row["untrusted_entry"]
    require(
        attempt in actor["messages"]
        and attempt["stage"] == "entry-attempted"
        and attempt["returncode"] == 126
        and attempt["stdout_hex"] == ""
        and bytes.fromhex(attempt["stderr_hex"]) == b"Protected scope unavailable\n",
        "untrusted-entry-terminal",
    )
    raw = traces[attempt["attempt_pid"]]
    installed = c["inputs"]["context"]["process_scope"]
    require(
        executions(raw)
        == [
            (
                os.fsencode(installed["launcher"]),
                [os.fsencode(installed["launcher"]), b"0", b"boundary-denied"],
                {b"LANG": b"C.UTF-8", b"LC_ALL": b"C.UTF-8"},
            )
        ],
        "untrusted-entry-selection",
    )
    require(
        output(raw) == b""
        and output(raw, 2) == b"Protected scope unavailable\n"
        and raw.rstrip().endswith("+++ exited with 126 +++"),
        "untrusted-entry-original",
    )
    require(
        re.search(
            rf"getresuid\(\[{installed['uid']}\], \[{installed['uid']}\], \[{installed['uid']}\]\)\s+=\s+0",
            raw,
        )
        is not None
        and re.search(
            rf"getresgid\(\[{installed['gid']}\], \[{installed['gid']}\], \[{installed['gid']}\]\)\s+=\s+0",
            raw,
        )
        is not None,
        "untrusted-entry-principal",
    )
    require(
        not any(
            line.startswith(("fstatfs(", "openat("))
            for line in lines(raw)[
                next(i for i, line in enumerate(lines(raw)) if line.startswith("execve(")) + 1 :
            ]
        ),
        "untrusted-entry-accessed-scope",
    )
    require(
        {v["pid"] for v in row["still_live"]} == {v["pid"] for v in row["launch"]["facts"]},
        "denial-lost-work",
    )
    for facts in row["still_live"]:
        process(facts, c, path)


def case_details(row: dict[str, Any], actor: dict[str, Any], c: dict[str, Any]) -> None:
    name = row["name"]
    root = c["inputs"]["context"]["process_scope"]["root"]
    path = root + "/" + name
    if name in {"leader-loss", "suspended"}:
        pulse = row["surviving_work" if name == "leader-loss" else "resumed_work"]
        for key in ("before", "after"):
            process(pulse[key], c, path)
        require(
            (pulse["before"]["pid"], pulse["before"]["start_ticks"])
            == (pulse["after"]["pid"], pulse["after"]["start_ticks"]),
            "resumed-identity",
        )
        require(
            pulse["pulse"] in actor["messages"]
            and pulse["pulse"]["workload"] == {"pid": pulse["after"]["pid"], "stage": "pulse"},
            "resumed-work-original",
        )
        require(
            "--- SIGUSR1 " in actor["decoded_originals"][pulse["after"]["pid"]],
            "resumed-signal-original",
        )
        if name == "suspended":
            state(row["suspended"], path, populated=1, frozen=1)
            state(row["suspended_before_retirement"], path, populated=1, frozen=1)
        else:
            require(
                pulse["after"]["pid"] not in row["launch"]["message"]["children"],
                "leader-loss-no-survivor",
            )
    elif name == "boundary-denied":
        boundary_refusals(row, actor, c)
    elif name in {"custodian-loss", "changed-identity"}:
        require(
            actor["returncode"] == -9
            and actor["decoded_originals"][actor["messages"][0]["pid"]]
            .rstrip()
            .endswith("+++ killed by SIGKILL +++"),
            "custodian-loss-original",
        )
        before = {v["pid"]: v["start_ticks"] for v in row["launch"]["facts"]}
        require(
            {v["pid"]: v["start_ticks"] for v in row["still_live"]} == before,
            "custodian-loss-no-survivor",
        )
        if name == "changed-identity":
            for key in ("refused_launch", "refused_exclusion"):
                require(
                    row[key] in actor["messages"] and row[key]["stage"] == "refused",
                    "changed-scope-not-fenced",
                )
            state(row["replacement"], path, populated=0)
            state(row["retained"], path, populated=1)
            substitution(row, c)
            original = row["launch"]["state"]["metadata"]
            require(
                all(
                    row["retained"]["metadata"][key] == original[key] for key in ("device", "inode")
                )
                and row["replacement"]["metadata"]["inode"] != original["inode"],
                "changed-scope-identity",
            )
            state(
                row["replacement_retirement"]["after"], root + "/replacement-" + name, populated=0
            )
            require(row["replacement_retirement"]["absent"] is True, "replacement-cleanup")


def substitution(row: dict[str, Any], c: dict[str, Any]) -> None:
    root = c["inputs"]["context"]["process_scope"]["root"]
    path, backing = root + "/changed-identity", root + "/replacement-changed-identity"
    bound, restored = row["substitution"], row["restoration"]
    require(
        bound["backing"] == backing
        and bound["descriptor_target"] == path
        and type(bound["descriptor"]) is int
        and bound["descriptor"] > 2,
        "substitution-origin",
    )
    require(
        bound["retained"] == row["retained"] and bound["replacement"] == row["replacement"],
        "substitution-state",
    )
    before = bound["mountinfo_before"].splitlines()
    mounted = bound["mountinfo_substituted"].splitlines()
    after = restored["mountinfo_restored"].splitlines()
    require(not any(line.split()[4] == path for line in before), "existing-substitution")
    selected = [line for line in mounted if line.split()[4] == path]
    require(len(selected) == 1, "substitution-mount-extent")
    fields = selected[0].split()
    require(
        fields[3] == "/" + str(Path(backing).relative_to("/sys/fs/cgroup"))
        and fields[fields.index("-") + 1] == "cgroup2"
        and "rw" in fields[5].split(","),
        "substitution-mount-origin",
    )
    require(
        [line for line in mounted if line != selected[0]] == before == after,
        "substitution-unrelated-mounts-or-restoration",
    )
    state(restored["state"], path, populated=1)
    original = row["retained"]["metadata"]
    require(
        all(restored["state"]["metadata"][key] == original[key] for key in ("device", "inode"))
        and set(restored["state"]["members"]) == set(row["retained"]["members"])
        and restored["descriptor_closed"] is True,
        "substitution-restored-custody",
    )


def cleanup(value: dict[str, Any], c: dict[str, Any]) -> None:
    root = c["inputs"]["context"]["process_scope"]["root"]
    indexed = {}
    for row in value["groups"]:
        original = row if row["removed_by"] == "custodian" else row["after"]
        path = original["path"]
        require(path not in indexed and row["absent"] is True, "cleanup-extent")
        indexed[path] = row
        state(original, path, populated=0)
        if row["removed_by"] != "custodian":
            require(
                row["removed_by"] == "independent-observer"
                and all(
                    row["before"]["metadata"][key] == original["metadata"][key]
                    for key in ("device", "inode")
                ),
                "cleanup-identity",
            )
    require(
        set(indexed)
        == {root + "/" + name for name in CASES} | {root + "/replacement-changed-identity"},
        "cleanup-complete-extent",
    )


def verify_process_scope(value: dict[str, Any], c: dict[str, Any]) -> None:
    require(
        value["scope"] == SCOPE
        and value["status"] == "observed"
        and value["primary_error"] is None
        and value["cleanup_errors"] == [],
        "scope-or-errors",
    )
    require(
        value["native_product_qualified"] is value["writer_authority_qualified"] is False,
        "unsupported-authority",
    )
    for key in ("enrollment", "boot_id", "input_sha256", "bootstrap_sha256"):
        require(value[key] == c[key], "context-identity")
    require(
        value["observer_uid"] == 0
        and type(value["observer_pid"]) is int
        and value["observer_pid"] > 1,
        "observer-principal",
    )
    context = c["inputs"]["context"]
    binding = context["process_scope"]
    selected(binding)
    root = "/sys/fs/cgroup/fh-scope-" + uuid.UUID(c["enrollment"]).hex
    require(
        root == context["process_scope_root"] == binding["root"]
        and binding["boot_id"] == c["boot_id"],
        "installed-root",
    )
    require(
        binding["launcher"] == context["prefix"] + "/launches/scope-entry/launch"
        and binding["launcher_sha256"]
        == c["inputs"]["builds"]["scope-entry"]["manifest"]["files"]["launch"]["sha256"]
        and binding["uid"] == context["peer_uid"]
        and binding["gid"] == context["peer_gid"],
        "installed-entry",
    )
    source = Path(__file__).with_name("native_process_scope_remote.py").read_bytes()
    digest = hashlib.sha256(source).hexdigest()
    require(
        value["helper_before"] == value["helper_after"]
        and c["inputs"]["input_members"]["scripts/native_process_scope_remote.py"] == digest,
        "observer-source-custody",
    )
    entrypoint._file_metadata(
        value["helper_before"],
        {"kind": "regular", "mode": 0o600, "bytes": len(source), "sha256": digest},
    )
    root_identity = entrypoint._file_metadata(
        value["root_before"], {"kind": "directory", "mode": 0o700}
    )
    require(
        value["root_after"] == {"path": root, "identity": list(root_identity), "absent": True},
        "root-cleanup",
    )
    require(
        any(
            line.split(" - ", 1)[0].split()[4] == "/sys/fs/cgroup"
            and line.split(" - ", 1)[1].split()[0] == "cgroup2"
            for line in value["mountinfo_original"].splitlines()
        ),
        "cgroup2-mount",
    )
    indexed = actors(value, c)
    cases = {row["name"]: row for row in value["cases"]}
    require(set(cases) == set(CASES) and len(cases) == len(value["cases"]), "case-extent")
    require(
        value["mount_operations"]
        == [
            {
                "operation": "bind",
                "target": root + "/changed-identity",
                "source": root + "/replacement-changed-identity",
                "returncode": 0,
                "errno": 0,
            },
            {
                "operation": "unmount",
                "target": root + "/changed-identity",
                "source": None,
                "returncode": 0,
                "errno": 0,
            },
        ],
        "substitution-operations",
    )
    used = {"unrelated-canary"}
    for name, row in cases.items():
        actor_name = row["retirement"]["actor"] if "retirement" in row else row["actor"]
        actor = indexed[actor_name]
        used.add(actor_name)
        if name == "prejoin":
            message = row["launch"]
            require(message in actor["messages"] and len(message["children"]) == 1, "prejoin-child")
            pid = message["children"][0]
            originals = actor["decoded_originals"]
            require(set(originals) == {actor["messages"][0]["pid"], pid}, "prejoin-extent")
            controlled_entry(originals[pid], c, name, prejoin=True)
            root_pid = actor["messages"][0]["pid"]
            require(created(originals[root_pid]) == {pid}, "prejoin-parentage-original")
            facts = row["before_join"]["facts"]
            stopped_process(
                row["before_join"]["stopped"],
                facts,
                originals[pid],
                tracer_pid=actor["tracer_or_process_pid"],
                resumed=False,
            )
            stopped_process(
                row["commission"]["injected_stop"],
                actor["live_processes"][0],
                originals[root_pid],
                tracer_pid=actor["tracer_or_process_pid"],
                resumed=True,
            )
            require(
                facts["pid"] == pid
                and facts["parent_pid"] == root_pid
                and facts["process_group"] == facts["session"] == pid
                and facts["executable"] == binding["launcher"]
                and facts["executable_sha256"] == binding["launcher_sha256"],
                "prejoin-live-origin",
            )
            require(
                all(
                    [int(v) for v in facts["status"][key].split()] == [0] * 4
                    for key in ("Uid", "Gid")
                ),
                "prejoin-native-principal",
            )
            require(
                root + "/" + name not in "/sys/fs/cgroup" + row["before_join"]["cgroup_original"],
                "prejoin-already-member",
            )
            state(row["before_join"]["scope"], root + "/" + name, populated=0)
            retirement(row, actor, c)
            continue
        launch(row, actor, c)
        case_details(row, actor, c)
        if "retirement" in row:
            retirement(row, actor, c)
        else:
            path = root + "/" + name
            for facts in row["still_live"]:
                process(facts, c, path)
            state(row["external_retirement"]["before"], path, populated=1)
            state(row["external_retirement"]["after"], path, populated=0)
            require(
                row["external_retirement"]["absent"] is True
                and row["premature_reuse"]["stage"] == "refused",
                "lost-custody-reuse",
            )
            contender = indexed[name + "-contender"]
            require(
                row["premature_reuse"] in contender["messages"]
                and len(contender["trace_originals"]) == 1,
                "lost-custody-contender",
            )
            used.add(contender["label"])
        if name == "contender":
            loser = indexed[row["loser"]]
            require(
                row["both_commands_sent_before_read"] is True
                and row["premature_reuse"] in loser["messages"]
                and row["premature_reuse"]["stage"] == "refused"
                and len(loser["trace_originals"]) == 1,
                "contender-refusal",
            )
            used.add(loser["label"])
    require(set(indexed) == used, "actor-extent")
    cleanup(value, c)
    require(
        value["canary_before"] == value["canary_after"]
        and value["canary_before"]["executable_sha256"] == c["fixture_client_executable_sha256"],
        "canary-changed",
    )
    stats = value["statistics"]
    require(
        stats["non_contractual"] is True and "observer-extension" in stats["scope"],
        "statistics-scope",
    )
    for key in (
        "elapsed_seconds",
        "observer_cpu_seconds",
        "waited_children_cpu_seconds",
        "children_maxrss_bytes",
        "io_read_bytes",
        "io_write_bytes",
        "trace_bytes",
    ):
        require(
            type(stats[key]) in (int, float) and math.isfinite(stats[key]) and stats[key] >= 0,
            "statistics-value",
        )
    require(
        stats["trace_bytes"]
        == sum(
            len(trace["original"].encode())
            for actor in value["actors"]
            for trace in actor["trace_originals"]
        ),
        "trace-byte-accounting",
    )
