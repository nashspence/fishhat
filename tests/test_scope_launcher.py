"""Closed fixed-source scope-entry build data; compiled code never runs here."""

import hashlib
import json

import pytest
from pycparser import c_ast

from scripts import owner_launcher, scope_launcher
from tests.test_owner_launcher import elf
from tests.test_owner_launcher_growth import nodes, parsed

CHECK_PURPOSE = {
    "purpose": "validation-tooling",
    "authority": [
        "scripts/scope_launcher.py",
        "scripts/owner_launcher.py",
        "fishhat/owner-support/native/scope-entry.c",
    ],
    "scope": "fixed administrative scope-entry source, installation principal validation, exact compiler/manifest closure, parsed linear source walks and partial/existing-input refusal with compiler execution replaced",
    "relationship": "no-product-claim",
    "reason": "Synthetic ELF bytes are not executed; actual kernel membership, credential drop, descriptor closure and native process exclusion need enrolled-guest originals.",
    "claims": [],
}


@pytest.mark.parametrize(
    "uid,gid",
    [(0, 1000), (1000, 0), (-1, 1000), (2**32 - 1, 1000), (True, 1000), ("1000", 1000)],
    ids=["root-uid", "root-gid", "negative-uid", "sentinel-uid", "boolean-uid", "text-uid"],
)
def test_invalid_installation_principal_refused_before_build_or_file_creation(tmp_path, uid, gid):
    def command(*args):
        raise AssertionError("unapproved compiler call")

    target = {"path": "/protected/target", "sha256": "1" * 64}
    with pytest.raises(ValueError, match="principal"):
        scope_launcher.build(
            command,
            tmp_path / "new",
            interpreter=target,
            program=target,
            tools={},
            uid=uid,
            gid=gid,
        )
    assert not (tmp_path / "new").exists()


def test_scope_entry_reuses_pinned_build_without_changing_normal_launcher(tmp_path):
    calls = []

    def command(argv, name, nominal):
        assert name == "owner-launcher-build" and nominal == 120
        calls.append(argv)
        (tmp_path / "new/launch").write_bytes(elf())

    target = {"path": "/protected/target", "sha256": "1" * 64}
    result = scope_launcher.build(
        command,
        tmp_path / "new",
        interpreter=target,
        program=target,
        tools={"actual-tool-custody": "controlled"},
        uid=45001,
        gid=45002,
    )
    manifest = result["manifest"]
    assert manifest["build"]["argv"] == calls[0]
    assert calls[0][1 : 1 + len(owner_launcher.FLAGS)] == list(owner_launcher.FLAGS)
    assert "-DSCOPE_UID=45001U" in calls[0] and "-DSCOPE_GID=45002U" in calls[0]
    assert (tmp_path / "new/launch.c").read_bytes() == scope_launcher.SOURCE.read_bytes()
    assert (tmp_path / "new/targets.h").read_bytes() == owner_launcher.target_header(
        target["path"], target["path"]
    )
    raw = (tmp_path / "new/launcher.json").read_bytes()
    assert (
        hashlib.sha256(raw).hexdigest() == result["manifest_sha256"] and json.loads(raw) == manifest
    )
    assert manifest["build"]["output_executed"] is False
    with pytest.raises(FileExistsError):
        scope_launcher.build(
            command,
            tmp_path / "new",
            interpreter=target,
            program=target,
            tools={},
            uid=45001,
            gid=45002,
        )
    assert len(calls) == 1


def test_complete_scope_entry_source_has_acyclic_calls_and_single_pass_input_walks():
    tree = parsed(scope_launcher.SOURCE.read_text())
    functions = {n.decl.name: n for n in tree.ext if isinstance(n, c_ast.FuncDef)}
    assert set(functions) == {"kernel", "refuse", "descriptor", "protected_launch"}
    allowed = {
        "kernel": set(),
        "refuse": {"kernel", "__builtin_unreachable"},
        "descriptor": {"refuse"},
        "protected_launch": {"kernel", "refuse", "descriptor"},
    }
    for name, function in functions.items():
        assert not nodes(function, (c_ast.Goto, c_ast.Label))
        assert all(
            isinstance(call.name, c_ast.ID) and call.name.name in allowed[name]
            for call in nodes(function, c_ast.FuncCall)
        )
        for loop in nodes(function, (c_ast.For, c_ast.While, c_ast.DoWhile)):
            assert not nodes(
                loop.stmt,
                (c_ast.For, c_ast.While, c_ast.DoWhile, c_ast.Goto, c_ast.Break, c_ast.Continue),
            )
            assert all(call.name.name == "refuse" for call in nodes(loop.stmt, c_ast.FuncCall))
    (descriptor_loop,) = nodes(functions["descriptor"], c_ast.While)
    assert isinstance(descriptor_loop.cond, c_ast.UnaryOp) and descriptor_loop.cond.op == "*"
    assert descriptor_loop.cond.expr.name == "text"
    cursor = descriptor_loop.stmt.block_items[-1]
    assert isinstance(cursor, c_ast.UnaryOp) and cursor.op == "p++" and cursor.expr.name == "text"
    assert len(nodes(functions["protected_launch"], c_ast.While)) == 2
    (forwarded,) = nodes(functions["protected_launch"], c_ast.For)
    (variable,) = forwarded.init.decls
    assert variable.name == "index" and variable.init.value == "2"
    assert (
        forwarded.cond.op == "<"
        and forwarded.cond.left.name == "index"
        and forwarded.cond.right.name == "argc"
    )
    assert forwarded.next.op == "p++" and forwarded.next.expr.name == "index"
