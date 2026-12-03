"""Inspect inert native-fixture material without running its programs."""

import ast
from dataclasses import asdict, fields
from pathlib import Path

import pytest
from fishhat_owner.checkpoint_inspection import _InstalledBinding

from scripts import native_checkpoint_inspection_programs as material
from tests.test_checkpoint_inspection import BINDING

CHECK_PURPOSE = {
    "purpose": "validation-tooling",
    "authority": ["scripts/native_checkpoint_inspection_programs.py"],
    "scope": "fixed installation-selected inspection material, separate genesis and closed observer control without executing candidate or native actors",
    "relationship": "no-product-claim",
    "reason": "Generated program AST and literal bindings are inspected only; native permissions, connection provenance and cleanup require the independent admitted-guest experiment.",
    "claims": [],
}


def binding():
    return {
        name: str(value) if isinstance(value, Path) else value
        for name, value in asdict(BINDING).items()
    }


def test_native_material_keeps_the_complete_installation_selected_context():
    selected = binding()
    before = dict(selected)
    raw = material.server_program(Path("/opt/inspection-fixture/packages/lib"), selected)
    tree = ast.parse(raw)
    constructors = [
        node
        for node in ast.walk(tree)
        if isinstance(node, ast.Call)
        and isinstance(node.func, ast.Name)
        and node.func.id == "_InstalledBinding"
    ]
    assert len(constructors) == 1
    supplied = {}
    for keyword in constructors[0].keywords:
        value = keyword.value
        if isinstance(value, ast.Call):
            assert isinstance(value.func, ast.Name) and value.func.id == "Path"
            assert len(value.args) == 1 and value.keywords == []
            value = value.args[0]
        supplied[keyword.arg] = ast.literal_eval(value)
    assert supplied == selected == before
    assert set(material.BINDING_FIELDS) == {field.name for field in fields(_InstalledBinding)}
    assert raw.isascii()


def test_genesis_and_server_material_do_not_share_an_initialization_path():
    selected = binding()
    library = Path("/opt/inspection-fixture/packages/lib")
    server = ast.parse(material.server_program(library, selected))
    genesis = ast.parse(material.initialization_program(library, selected))

    def attributes(tree):
        return {
            node.func.attr
            for node in ast.walk(tree)
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
        }

    assert "initialize" in attributes(genesis)
    assert not {"initialize", "compare_and_swap", "loads"} & attributes(server)
    assert "inspect_once" in attributes(server)
    ast.parse(material.CLIENT)


@pytest.mark.parametrize(
    "library",
    ["relative", "/opt/../unselected", "/opt/bad\0path"],
    ids=["relative", "parent-component", "nul-byte"],
)
def test_unsafe_import_roots_cannot_be_rendered(library):
    with pytest.raises(ValueError, match="closed installed"):
        material.server_program(Path(library), binding())


@pytest.mark.parametrize("change", ["missing", "extra", "boolean-uid", "relative-path", "nan"])
def test_foreign_or_unsafe_binding_cannot_be_rendered(change):
    selected = binding()
    if change == "missing":
        selected.pop("uid")
    elif change == "extra":
        selected["request_selected"] = True
    elif change == "boolean-uid":
        selected["uid"] = True
    elif change == "relative-path":
        selected["authority"] = "../selected"
    else:
        selected["contact_timeout_seconds"] = float("nan")
    with pytest.raises(ValueError):
        material.server_program(Path("/opt/inspection-fixture/packages/lib"), selected)


def test_identity_text_is_quoted_data_without_becoming_fixture_code():
    selected = binding()
    selected["owner_id"] = "'; raise RuntimeError('unselected code'); #\n"
    tree = ast.parse(
        material.server_program(Path("/opt/inspection-fixture/packages/lib"), selected)
    )
    calls = [
        node
        for node in ast.walk(tree)
        if isinstance(node, ast.Call)
        and isinstance(node.func, ast.Name)
        and node.func.id == "_InstalledBinding"
    ]
    assert len(calls) == 1
    assert (
        next(ast.literal_eval(k.value) for k in calls[0].keywords if k.arg == "owner_id")
        == selected["owner_id"]
    )
    assert not any(
        isinstance(node, ast.Call)
        and isinstance(node.func, ast.Name)
        and node.func.id == "RuntimeError"
        for node in ast.walk(tree)
    )
