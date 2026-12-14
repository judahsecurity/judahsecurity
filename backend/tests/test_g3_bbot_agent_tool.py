"""G3: import_bbot_output agent tool (workspace-only, P13b scope rules, confirm-gated)."""

import asyncio
import json

import pytest

from app.core.config import settings
from app.models.asset import Asset
from app.models.project_settings import default_agent_config
from app.services.agent import confirmation_service as confirmation
from app.services.agent import engine_memory_tools, session_workspace
from tests.test_bbot_ingest import FIXTURE, maker  # noqa: F401  (fixture)


@pytest.fixture
def ws(monkeypatch, tmp_path, maker):  # noqa: F811
    import app.db.database as database
    import app.services.platform_audit as platform_audit

    monkeypatch.setattr(settings, "AGENT_WORKSPACE_DIR", str(tmp_path / "ws"))
    monkeypatch.setattr(database, "SessionLocal", maker)
    audits = []
    monkeypatch.setattr(platform_audit, "record", lambda action, **kw: audits.append((action, kw)))
    return audits


class _Tools(engine_memory_tools.EngineMemoryTools):
    def __init__(self, org, sid):
        self._ctx = (org, sid)

    def _memory_context(self):
        return self._ctx


def _run(tools, **kw):
    return json.loads(asyncio.run(tools.import_bbot_output(**kw)))


def test_imports_from_workspace_with_p13b_scope(ws, maker):  # noqa: F811
    session_workspace.write_file(1, "sess-1", "artifacts/bbot/output.json", FIXTURE.read_bytes())
    tools = _Tools(1, "sess-1")
    dry = _run(tools, workspace_file="artifacts/bbot/output.json", dry_run=True)
    assert dry["ok"] and dry["dry_run"] is True and dry["out_of_scope_count"] == 4
    with maker() as db:
        assert db.query(Asset).filter(Asset.value == "www.acme.test").first() is None
    out = _run(tools, workspace_file="artifacts/bbot/output.json")
    assert out["ok"] and out["imported"] > 0 and out["out_of_scope_count"] == 4
    hosts = {row["host"] for row in out["out_of_scope_sample"]}
    assert "evil.other.test" in hosts and "cdn.thirdparty.test" in hosts
    with maker() as db:
        values = {a.value for a in db.query(Asset).filter(Asset.organization_id == 1)}
        assert "www.acme.test" in values and "evil.other.test" not in values
    actions = [a for a in ws if a[0] == "asset.import_bbot"]
    assert len(actions) == 2 and actions[-1][1]["detail"]["source"] == "agent_tool"
    assert actions[-1][1]["actor"] == "agent:session:sess-1"


def test_reads_only_from_the_session_workspace(ws, tmp_path):
    outside = tmp_path / "outside.json"
    outside.write_bytes(FIXTURE.read_bytes())
    session_workspace.write_file(1, "sess-other", "artifacts/output.json", FIXTURE.read_bytes())
    tools = _Tools(1, "sess-1")
    for bad in (str(outside), "../sess-other/artifacts/output.json", "artifacts/../../x", "/etc/passwd"):
        res = _run(tools, path=bad)
        assert res["ok"] is False, bad
    assert _run(tools, workspace_file="artifacts/output.json")["ok"] is False  # other session's file
    assert _run(_Tools(None, ""), workspace_file="x")["ok"] is False
    assert _run(tools)["ok"] is False
    assert not [a for a in ws if a[0] == "asset.import_bbot"]


def test_tool_registered_and_confirmation_gated(monkeypatch):
    from app.services.agent.engine_memory_tools import ENGINE_MEMORY_TOOLS
    from app.services.agent.prompts import TOOL_PHASE_MAP

    assert "import_bbot_output" in ENGINE_MEMORY_TOOLS and "import_bbot_output" in TOOL_PHASE_MAP
    assert "import_bbot_output" not in confirmation.READONLY_TOOLS
    store = confirmation.ConfirmationStore()
    monkeypatch.setattr(confirmation, "get_store", lambda: store)
    monkeypatch.setattr(confirmation, "_roe_requires_confirmation", lambda _org: False)
    # d1: unreadable session controls (no test DB) now ask a person; this
    # test is not about them, so stub "no session controls".
    monkeypatch.setattr("app.services.agent.interception_store.session_controls",
                        lambda _s: asyncio.sleep(0, result={"turbo": False, "rules": []}))
    for policy in (default_agent_config(), {**default_agent_config(), "tool_confirmation_policy": {}}):
        monkeypatch.setattr(confirmation, "_load_policy", lambda _org, p=policy: p)
        result = asyncio.run(confirmation.gate("import_bbot_output", {"workspace_file": "a.json"}, 7, "s"))
        assert result["decision"] == "confirm"
    explicit = {**default_agent_config(), "tool_confirmation_policy": {"import_bbot_output": "auto"}}
    monkeypatch.setattr(confirmation, "_load_policy", lambda _org: explicit)
    assert asyncio.run(confirmation.gate("import_bbot_output", {}, 7, "s"))["decision"] == "auto"
