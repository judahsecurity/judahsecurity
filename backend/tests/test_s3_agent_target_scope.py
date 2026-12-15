"""s3: the agent stays inside its organization's approved scope.

A run's scope keeps only hosts the organization's scope covers; target-taking
tools are refused outside the run scope; sandbox jobs cannot widen it with
``allowed_hosts``; and a run cannot be launched, scheduled or retargeted at an
out-of-scope seed.
"""

import asyncio
import inspect

import pytest
from fastapi import HTTPException

from _tenancy_harness import make_session
from app.core.config import settings
from app.models.asset import Asset, AssetType
from app.models.organization import Organization
from app.services import platform_audit, target_scope
from app.services.agent import assessment_scope, tool_target_scope
from app.services.agent.tools import ASMToolsManager, current_organization_id

ORG_A, ORG_B = 1, 2
SEED = "https://app.org-a.test"
IN_SCOPE = "https://app.org-a.test/login"
OUT = "https://unrelated.test/"
METADATA = "http://169.254.169.254/latest/meta-data/"
OTHER_ORG = "https://portal.org-b.test/"


@pytest.fixture()
def world(monkeypatch):
    _engine, factory = make_session()
    with factory() as db:
        db.add_all([Organization(id=ORG_A, name="A", is_active=True),
                    Organization(id=ORG_B, name="B", is_active=True)])
        db.flush()
        db.add_all([
            Asset(name="org-a.test", value="org-a.test", asset_type=AssetType.DOMAIN,
                  organization_id=ORG_A, in_scope=True),
            Asset(name="203.0.113.0/28", value="203.0.113.0/28", asset_type=AssetType.IP_RANGE,
                  organization_id=ORG_A, in_scope=True),
            Asset(name="org-b.test", value="org-b.test", asset_type=AssetType.DOMAIN,
                  organization_id=ORG_B, in_scope=True),
        ])
        db.commit()
    monkeypatch.setattr(settings, "AGENT_RUN_ORG_SCOPE", True)
    monkeypatch.setattr(target_scope, "_session_factory", factory)
    target_scope.invalidate()
    audits = []
    monkeypatch.setattr(platform_audit, "record", lambda action, **kw: audits.append((action, kw)))
    token = current_organization_id.set(ORG_A)
    yield type("W", (), {"factory": factory, "audits": audits})
    current_organization_id.reset(token)
    target_scope.invalidate()


def _manager(*scope):
    m = ASMToolsManager.__new__(ASMToolsManager)
    m._engagement_brain = None
    m._assessment_scope = set()
    m._fallback_target = ""
    if scope:
        assessment_scope.register_scope(m, *scope)
    return m


# ---------------------------------------------------------------------------
# run scope is a subset of the organization's scope
# ---------------------------------------------------------------------------

def test_run_scope_drops_hosts_outside_the_org(world):
    m = _manager(SEED, OUT, OTHER_ORG, METADATA)
    assert assessment_scope.allowed_hosts(m) == {"app.org-a.test"}
    assert assessment_scope.assert_url_in_scope(m, IN_SCOPE) == "app.org-a.test"
    for url in (OUT, OTHER_ORG, METADATA):
        with pytest.raises(ValueError, match="Out-of-scope"):
            assessment_scope.assert_url_in_scope(m, url)


def test_seed_outside_org_gives_no_scope(world):
    m = _manager()
    m._fallback_target = OTHER_ORG  # e.g. a seed taken from the model's own thought
    assert assessment_scope.allowed_hosts(m) == set()
    with pytest.raises(ValueError, match="organization's approved scope"):
        assessment_scope.assert_url_in_scope(m, OTHER_ORG)


def test_approved_scope_request_is_the_explicit_exception(world, monkeypatch):
    from app.services.agent import scope_requests

    monkeypatch.setattr(scope_requests, "prune_revoked", lambda manager: [])
    m = _manager(SEED)
    assessment_scope.register_scope(m, "partner-sso.test")
    assert "partner-sso.test" not in assessment_scope.allowed_hosts(m)
    scope_requests.note_grant(m, "partner-sso.test", 7)
    assert "partner-sso.test" in assessment_scope.allowed_hosts(m)


def test_off_switch_and_no_org_context(world, monkeypatch):
    current_organization_id.set(None)
    m = _manager(SEED, OUT)  # the scope is held per session context
    assert "unrelated.test" in assessment_scope.allowed_hosts(m)
    current_organization_id.set(ORG_A)
    m = _manager(SEED, OUT)
    assert "unrelated.test" not in assessment_scope.allowed_hosts(m)
    monkeypatch.setattr(settings, "AGENT_RUN_ORG_SCOPE", False)
    assert "unrelated.test" in assessment_scope.allowed_hosts(m)


def test_cold_cache_never_blocks_the_event_loop(world):
    target_scope.invalidate()

    async def on_loop():
        first = target_scope.agent_check(ORG_A, IN_SCOPE)
        for _ in range(100):
            await asyncio.sleep(0.02)
            if target_scope.agent_check(ORG_A, IN_SCOPE)[0]:
                break
        return first, target_scope.agent_check(ORG_A, IN_SCOPE)

    first, later = asyncio.run(on_loop())
    assert first[0] is False and "loading" in first[1]
    assert later[0] is True


# ---------------------------------------------------------------------------
# every target-taking tool
# ---------------------------------------------------------------------------

def _args_for(tool, url):
    keys = tool_target_scope.KWARG_TOOLS[tool]
    key = keys[0]
    return {key: [url] if key in ("urls", "targets") else url}


@pytest.mark.parametrize("tool", sorted(tool_target_scope.KWARG_TOOLS))
def test_kwarg_tools_held_to_scope(world, tool):
    m = _manager(SEED)
    assert tool_target_scope.refusal(m, tool, _args_for(tool, IN_SCOPE)) is None
    for url, host in ((OUT, "unrelated.test"), (METADATA, "169.254.169.254"),
                      (OTHER_ORG, "portal.org-b.test")):
        result = tool_target_scope.refusal(m, tool, _args_for(tool, url))
        assert result and result["error"] == "assessment_scope_denied", (tool, url)
        assert host in result["output"]


CLI_CASES = [
    ("execute_nuclei", "-u {u} -severity high", "-u {u}"),
    ("execute_httpx", "-u {u} -json", None),
    ("execute_katana", "-u {u} -d 2", None),
    ("execute_ffuf", "-u {u}/FUZZ -w /wl.txt", None),
    ("execute_sqlmap", "-u {u}?id=1 --batch", None),
    ("execute_dalfox", "url {u}", None),
    ("execute_nmap", "-sV -p 443 {h}", None),
    ("execute_naabu", "-host {h}", None),
    ("execute_subfinder", "-d {h}", None),
    ("execute_curl", "-s {u}", None),
    ("execute_whatweb", "{u}", None),
    ("execute_testssl", "{h}", None),
    ("execute_wpscan", "--url {u}", None),
    ("execute_browser", '{{"actions": [{{"action": "navigate", "url": "{u}"}}]}}', None),
    ("execute_deep_crawl", '{{"url": "{u}"}}', None),
    ("execute_interceptor", '{{"target": "{u}"}}', None),
]


@pytest.mark.parametrize("tool,template,_unused", CLI_CASES)
def test_cli_tools_held_to_scope(world, tool, template, _unused):
    from urllib.parse import urlsplit

    m = _manager(SEED)

    def args(url):
        return {"args": template.format(u=url.rstrip("/"), h=urlsplit(url).hostname)}

    assert tool_target_scope.refusal(m, tool, args(IN_SCOPE)) is None, tool
    for url in (OUT, METADATA, OTHER_ORG):
        result = tool_target_scope.refusal(m, tool, args(url))
        assert result and result["error"] == "assessment_scope_denied", (tool, url)


def test_cli_recon_of_parent_domain_and_org_ip(world):
    m = _manager(SEED)
    assert tool_target_scope.refusal(m, "execute_subfinder", {"args": "-d org-a.test"}) is None
    assert tool_target_scope.refusal(m, "execute_nmap", {"args": "-p 22 203.0.113.5"}) is None
    assert tool_target_scope.refusal(m, "execute_nmap", {"args": "-p 22 203.0.113.99"})
    # header values are not destinations
    assert tool_target_scope.refusal(
        m, "execute_curl", {"args": f"-H 'X-Forwarded-For: 127.0.0.1' {IN_SCOPE}"}) is None


def test_execute_impl_refuses_before_anything_runs(world):
    m = _manager(SEED)
    m._scoped_policy_applied = False
    m._credential_testing_allowed = False
    m._oob_callbacks_allowed = False
    result = asyncio.run(m._execute_impl("execute_llm_red_team", {"target_url": METADATA}))
    assert result["error"] == "assessment_scope_denied"
    result = asyncio.run(m._execute_impl("create_scan", {"targets": ["portal.org-b.test"]}))
    assert result["error"] == "assessment_scope_denied"


def test_sandbox_allowed_hosts_cannot_widen_the_scope(world):
    m = _manager(SEED)
    m._capability_map = {}
    hosts = m._probe_scope_hosts("unrelated.test, 169.254.169.254, portal.org-b.test, api.org-a.test")
    assert "unrelated.test" not in hosts and "portal.org-b.test" not in hosts
    assert "169.254.169.254" not in hosts
    assert "api.org-a.test" in hosts


# ---------------------------------------------------------------------------
# launch paths
# ---------------------------------------------------------------------------

def _launch(world, **kw):
    from app.api.routes.agent import AgentQueryRequest, _launch_gate_and_template

    with world.factory() as db:
        return _launch_gate_and_template(db, ORG_A, "s3-new-session", AgentQueryRequest(**kw))


def test_launch_refuses_seed_outside_org(world, monkeypatch):
    monkeypatch.setattr(settings, "AGENT_OBJECTIVE_GATE", False)
    _launch(world, question="Assess it", target=IN_SCOPE, mode="agent")
    _launch(world, question=f"Assess {IN_SCOPE} for auth bugs", mode="agent")
    for target, host in ((OUT, "unrelated.test"), (METADATA, "169.254.169.254"),
                         (OTHER_ORG, "portal.org-b.test")):
        with pytest.raises(HTTPException) as exc:
            _launch(world, question="Assess it", target=target, mode="agent")
        assert exc.value.status_code == 403 and host in exc.value.detail
        with pytest.raises(HTTPException):
            _launch(world, question=f"Assess {target} please", mode="agent")
    assert sum(1 for a in world.audits if a[0] == "agent.run.target_refused") == 6
    # an assist chat that only mentions a host is not refused at launch; the
    # run scope still drops the host (see the tests above)
    _launch(world, question=f"What is {OUT}?", mode="assist")


def test_every_launch_path_goes_through_the_launch_gate():
    """Triggers, templates, orchestrator chat, custom assistants (via chat) and
    the MCP platform server start runs through ``query_agent``, whose launch
    gate is ``_launch_gate_and_template``; the WebSocket uses it as well."""
    from app.api.routes import agent
    from app.services import mcp_platform_server
    from app.services.agent import orchestrator_chat, run_templates, run_triggers

    assert "_launch_gate_and_template" in inspect.getsource(agent.query_agent)
    assert "_launch_gate_and_template" in inspect.getsource(agent._ws_launch_request)
    for module in (run_triggers, run_templates, orchestrator_chat, mcp_platform_server):
        assert "query_agent" in inspect.getsource(module), module.__name__


def test_retarget_and_scheduled_runs_use_the_shared_check(world, monkeypatch):
    from app.services.agent import run_retarget, scheduled_hunt

    with world.factory() as db:
        assert run_retarget.check_scope(db, ORG_A, "app.org-a.test") is None
        for host in ("unrelated.test", "169.254.169.254", "portal.org-b.test"):
            assert "outside this organization's approved scope" in run_retarget.check_scope(
                db, ORG_A, host)
    monkeypatch.setattr("app.db.database.SessionLocal", world.factory)
    assert scheduled_hunt._scope_refusal(ORG_A, IN_SCOPE) == ""
    for target in (OUT, METADATA, OTHER_ORG):
        assert "outside this organization's approved scope" in scheduled_hunt._scope_refusal(
            ORG_A, target)
