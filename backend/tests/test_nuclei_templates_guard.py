"""nuclei-templates v10.5.6 shipped credential stealers; it must never run."""

import json
from pathlib import Path

import pytest

from app.services import nuclei_template_parser_service as parser
from app.services.nuclei_service import NucleiService

ROOT = Path(__file__).resolve().parents[2]


@pytest.fixture
def templates(tmp_path, monkeypatch):
    directory = tmp_path / "templates"
    (directory / "http").mkdir(parents=True)
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.delenv("XDG_STATE_HOME", raising=False)
    monkeypatch.setenv("NUCLEI_TEMPLATES_DIR", str(directory))
    return directory


def _record(tmp_path, directory, version, name=".local/state/nuclei/templates.json"):
    path = tmp_path / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps({"nuclei-templates-directory": str(directory),
                                "nuclei-templates-version": version}))


@pytest.mark.parametrize("name", [".local/state/nuclei/templates.json",
                                  ".config/nuclei/.templates-config.json"])
def test_blocks_the_compromised_version(tmp_path, templates, name):
    _record(tmp_path, templates, "v10.5.6", name)
    assert "v10.5.6" in parser.blocked_templates_reason()


def test_blocks_leftover_probes_after_an_update(tmp_path, templates):
    _record(tmp_path, templates, "10.5.7")
    (templates / "code" / "probes").mkdir(parents=True)
    assert "code/probes" in parser.blocked_templates_reason()


def test_allows_clean_templates_and_ignores_state_of_another_directory(tmp_path, templates):
    _record(tmp_path, templates, "10.5.7")
    _record(tmp_path, tmp_path / "old", "10.5.6", ".config/nuclei/.templates-config.json")
    assert parser.resolve_official_templates_path() == str(templates)
    assert parser.installed_templates_version(str(templates)) == "10.5.7"
    assert parser.blocked_templates_reason() is None


@pytest.mark.asyncio
async def test_scan_does_not_start_nuclei_when_blocked(tmp_path, templates, monkeypatch):
    _record(tmp_path, templates, "10.5.6")

    async def must_not_run(*args, **kwargs):
        raise AssertionError("nuclei was started")

    monkeypatch.setattr("app.services.nuclei_service.asyncio.create_subprocess_exec", must_not_run)
    result = await NucleiService().scan_targets(["scan.example.test"])
    assert result.success is False
    assert "v10.5.6" in result.errors[0]


@pytest.mark.asyncio
async def test_agent_tool_does_not_start_nuclei_when_blocked(tmp_path, templates):
    from app.services.mcp.server import MCPServer

    _record(tmp_path, templates, "10.5.6")
    result = await MCPServer._execute_nuclei(object(), "-u https://scan.example.test")
    assert result["success"] is False and "v10.5.6" in result["error"]


def test_images_pin_the_same_clean_templates_commit():
    for name in ("Dockerfile", "Dockerfile.scanner", "probe_sandbox/Dockerfile"):
        text = (ROOT / "backend" / name).read_text()
        assert "NUCLEI_TEMPLATES_COMMIT=65c4044bb04335e6f8cb56f1285d7acf62c27776" in text, name
        assert "nuclei/releases/download/v3.12.0/" in text, name
