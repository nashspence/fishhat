"""Inert service workload controls; no supervisor, native effects or authority."""

import hashlib
import importlib.util
import json
import os
from pathlib import Path

import pytest
from fishhat_contracts.validation import validate

ROOT = Path(__file__).parent / "fixtures/native-host-services"
CHECK_PURPOSE = {
    "purpose": "validation-tooling",
    "authority": [
        "tests/fixtures/native-host-services/manifest.json",
        "tests/fixtures/native-host-services/service_probe.py",
    ],
    "scope": "canonical service unit/program bytes, exact initial and desired workload states, and pure health/reload fixture responses",
    "relationship": "no-product-claim",
    "reason": "The workload's local pure response function and supplied fixture material do not execute a native supervisor or establish native process identity, health, event completion, authority, custody or production performance.",
    "claims": [],
}


def point():
    return json.loads((ROOT / "manifest.json").read_bytes())


def probe():
    spec = importlib.util.spec_from_file_location("service_workload", ROOT / "service_probe.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_canonical_service_material_is_complete_and_byte_pinned():
    fixture = point()
    assert fixture["format"] == "fishhat-native-service-fixture/v1"
    assert len(fixture["managed"]) == 4 and len(fixture["unmanaged"]) == 1
    rows = fixture["managed"] + fixture["unmanaged"]
    assert len({row["unit"] for row in rows}) == len(rows)
    assert len({row["socket"] for row in rows}) == len(rows)
    assert len({row["config"] for row in rows}) == len(rows)
    images = [fixture["program"], *(row["unit_file"] for row in rows)]
    assert len({image["destination"] for image in images}) == len(images)
    for image in images:
        path = Path(image["material"])
        assert not path.is_absolute() and ".." not in path.parts
        raw = (ROOT / path).read_bytes()
        assert len(raw) == image["bytes"]
        assert hashlib.sha256(raw).hexdigest() == image["sha256"]
    assert fixture["program"]["mode"] == 0o755
    assert all(row["unit_file"]["mode"] == 0o644 for row in rows)
    assert fixture["interpreter"]["version"] == "3.12.16"


def test_all_four_services_change_and_canary_keeps_original_state():
    fixture = point()
    starts, reloads = [], []
    for row in fixture["managed"]:
        assert row["before"]["enabled"] is row["after"]["enabled"] is False
        assert row["after"]["activity"] == "running"
        assert row["config_before_sha256"] != row["config_after_sha256"]
        validate(
            "service-adapter.schema.json",
            {"enabled": False, "activity": "running", "transition": row["transition"]},
            "Intent",
        )
        if row["transition"] == "ensure":
            starts.append(row["unit"])
            assert row["before"]["activity"] == "stopped"
            assert row["before"]["loads"] == 0 and row["after"]["loads"] == 1
            assert row["notification"] is None and row["process_continuity"] == "new"
        else:
            reloads.append(row["unit"])
            assert row["transition"] == "reload"
            assert row["before"]["activity"] == "running"
            assert row["before"]["loads"] == 1 and row["after"]["loads"] == 2
            assert row["notification"]["action"] == "reload"
            assert row["process_continuity"] == "same"
    assert starts == ["fhq-fixture-01.service", "fhq-fixture-02.service"]
    assert reloads == ["fhq-fixture-03.service", "fhq-fixture-04.service"]
    (canary,) = fixture["unmanaged"]
    assert canary["before"] == canary["after"]
    assert canary["config_before_sha256"] == canary["config_after_sha256"]
    assert canary["notification"] is None and canary["process_continuity"] == "same"


def test_units_select_the_pinned_program_exact_config_and_private_socket():
    fixture = point()
    files = json.loads((ROOT.parent / "native-host-files/manifest.json").read_bytes())
    configs = {row["destination"]: row for row in files["managed"] + files["unmanaged"]}
    for row in fixture["managed"] + fixture["unmanaged"]:
        raw = (ROOT / row["unit_file"]["material"]).read_text()
        command = fixture["interpreter"]["path"] + " " + fixture["program"]["destination"]
        assert f"ExecStart={command} serve {row['config']} {row['socket']}\n" in raw
        assert f"ExecReload={command} reload {row['socket']}\n" in raw
        assert "Restart=no\n" in raw and "KillMode=control-group\n" in raw
        assert "RuntimeDirectoryMode=0700\n" in raw
        config = configs[row["config"]]
        assert row["config_before_sha256"] == config["before"]["sha256"]
        assert row["config_after_sha256"] == config.get("after", config["before"])["sha256"]


def test_health_reports_loaded_original_until_an_explicit_reload(tmp_path):
    program = probe()
    config = tmp_path / "config"
    config.write_bytes(b"before\n")
    state = program.material(config, 1)
    assert state == {
        "sha256": hashlib.sha256(b"before\n").hexdigest(),
        "loads": 1,
        "pid": os.getpid(),
    }
    config.write_bytes(b"after\n")
    unchanged, raw = program.response(config, state, b"health\n")
    assert unchanged == state and json.loads(raw) == state
    loaded, raw = program.response(config, state, b"reload\n")
    assert loaded == {
        "sha256": hashlib.sha256(b"after\n").hexdigest(),
        "loads": 2,
        "pid": state["pid"],
    }
    assert json.loads(raw) == loaded and raw.endswith(b"\n")
    assert state["loads"] == 1


@pytest.mark.parametrize(
    "command_bytes",
    [b"", b"restart\n", b"health", b"health\nextra", b"reloadx\n"],
    ids=["empty", "restart", "unterminated", "trailing", "unknown"],
)
def test_invalid_fixture_command_cannot_load_changed_material(tmp_path, command_bytes):
    program = probe()
    config = tmp_path / "config"
    config.write_bytes(b"before\n")
    state = program.material(config, 1)
    config.write_bytes(b"after\n")
    with pytest.raises(ValueError, match="invalid fixture command"):
        program.response(config, state, command_bytes)
    assert state == {
        "sha256": hashlib.sha256(b"before\n").hexdigest(),
        "loads": 1,
        "pid": os.getpid(),
    }


def test_unreadable_reload_does_not_manufacture_a_new_loaded_state(tmp_path):
    program = probe()
    config = tmp_path / "config"
    config.write_bytes(b"before\n")
    state = program.material(config, 1)
    config.unlink()
    with pytest.raises(FileNotFoundError):
        program.response(config, state, b"reload\n")
    assert state["loads"] == 1
