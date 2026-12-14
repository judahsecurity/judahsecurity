"""d4 (P42): ghidra_analyze returns at once; ghidra_job_status polls one job;
ghidra_jobs lists the organization's jobs only."""

import asyncio
import importlib.util
import json
import sys
from pathlib import Path

from app.services.agent import ghidra_tools, workspace

_spec = importlib.util.spec_from_file_location(
    "ghidra_integration_d4", Path(__file__).with_name("test_ghidra_integration.py"))
_helpers = importlib.util.module_from_spec(_spec)
sys.modules["ghidra_integration_d4"] = _helpers
_spec.loader.exec_module(_helpers)
server = _helpers.server
session_ctx = _helpers.session_ctx
FakeGhidra = _helpers.FakeGhidra


def _run(coro):
    return json.loads(asyncio.run(coro))


def test_analyze_returns_immediately_then_poll(server, session_ctx):
    workspace.save(7, "sess-1", "sample.bin", b"\x7fELF fake")
    out = _run(ghidra_tools.ghidra_analyze(path="sample.bin"))
    assert out["job_id"] == "job-1" and out["status"] == "queued"
    assert "ghidra_job_status" in out["next"]
    assert FakeGhidra.jobs_polled == 0  # did not wait
    first = _run(ghidra_tools.ghidra_job_status("job-1"))
    assert first["status"] == "running" and "ghidra_job_status" in first["next"]
    done = _run(ghidra_tools.ghidra_job_status("job-1"))
    assert done["status"] == "done" and "ghidra_attack_surface" in done["next"]
    listed = _run(ghidra_tools.ghidra_jobs(refresh=False))
    assert listed["count"] == 1
    job = listed["jobs"][0]
    assert job["job_id"] == "job-1" and job["status"] == "done" and job["file"] == "sample.bin"


def test_jobs_are_organization_scoped(server, session_ctx):
    from app.services.agent.tools import current_organization_id

    ghidra_tools._claim_sync(7, "sess-1", "job-1", "a.bin", "queued")
    ghidra_tools._claim_sync(8, "other", "job-9", "b.bin", "queued")
    listed = _run(ghidra_tools.ghidra_jobs())
    assert [j["job_id"] for j in listed["jobs"]] == ["job-1"]
    assert listed["jobs"][0]["status"] == "running"  # refreshed from the sidecar
    assert "error" in _run(ghidra_tools.ghidra_job_status("job-9"))
    token = current_organization_id.set(8)
    try:
        assert [j["job_id"] for j in _run(ghidra_tools.ghidra_jobs(refresh=False))["jobs"]] == ["job-9"]
        assert "error" in _run(ghidra_tools.ghidra_job_status("job-1"))
    finally:
        current_organization_id.reset(token)


def test_session_only_filter(server, session_ctx):
    ghidra_tools._claim_sync(7, "sess-1", "job-1", "a.bin", "done")
    ghidra_tools._claim_sync(7, "sess-2", "job-2", "b.bin", "done")
    assert _run(ghidra_tools.ghidra_jobs(refresh=False))["count"] == 2
    only = _run(ghidra_tools.ghidra_jobs(session_only=True, refresh=False))
    assert [j["job_id"] for j in only["jobs"]] == ["job-1"]


def test_new_tools_are_registered():
    assert {"ghidra_job_status", "ghidra_jobs"} <= set(ghidra_tools.TOOL_NAMES)
    from app.services.agent.prompts import get_phase_tools
    from app.core.config import settings

    old = settings.GHIDRA_URL
    settings.GHIDRA_URL = "http://ghidra:9090"
    try:
        assert {"ghidra_job_status", "ghidra_jobs"} <= set(ghidra_tools.tool_map())
        assert "ghidra_job_status" in get_phase_tools("informational")
    finally:
        settings.GHIDRA_URL = old
