"""Runtime of agent-planned workflows: manual steps in the executor, the Jira
tickets step, and plan cards in chat history. Jira is always faked here."""

import asyncio
import json

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

import app.models  # noqa: F401  (registers every table on Base.metadata)
from app.db.database import Base
from app.models.asset import Asset, AssetType
from app.models.jira_integration import JiraIntegration, JiraTicket
from app.models.organization import Organization
from app.models.vulnerability import Severity, Vulnerability
from app.models.workflow import (
    Workflow,
    WorkflowArtifact,
    WorkflowNodeRun,
    WorkflowNodeRunStatus,
    WorkflowRun,
    WorkflowRunStatus,
    WorkflowVersion,
)
from app.services.workflow import artifacts
from app.services.workflow.jira_tickets import run_jira_tickets
from app.services.workflow.plan import normalize_plan, upsert_plan_message


@pytest.fixture
def db(tmp_path, monkeypatch):
    monkeypatch.setattr(artifacts, "WORKFLOW_OUTPUT_ROOT", str(tmp_path))
    engine = create_engine("sqlite://")
    Base.metadata.create_all(
        engine,
        tables=[
            Organization.__table__, Asset.__table__, Vulnerability.__table__,
            JiraIntegration.__table__, JiraTicket.__table__,
            Workflow.__table__, WorkflowVersion.__table__, WorkflowRun.__table__,
            WorkflowNodeRun.__table__, WorkflowArtifact.__table__,
        ],
    )
    session = sessionmaker(bind=engine)()
    yield session
    session.close()


def _org(db, name="Acme"):
    org = Organization(name=name)
    db.add(org)
    db.commit()
    return org


def _vuln(db, org, severity, title="Exposed admin panel"):
    host = f"{title.split()[0].lower()}-{severity.value}.example.com"
    asset = Asset(organization_id=org.id, name=host, value=host, asset_type=AssetType.SUBDOMAIN)
    db.add(asset)
    db.commit()
    v = Vulnerability(title=title, severity=severity, asset_id=asset.id, template_id="t")
    db.add(v)
    db.commit()
    return v


def _integration(db, org):
    integ = JiraIntegration(
        organization_id=org.id, hostname="acme.atlassian.net", email="bot@example.com",
        api_token="x", default_project_key="SEC", default_issue_type="Bug", is_active=True,
    )
    db.add(integ)
    db.commit()
    return integ


def _findings(tmp_path, vulns):
    path = tmp_path / "findings.json"
    path.write_text(json.dumps([{"id": v.id, "title": v.title} for v in vulns]))
    return {"findings": str(path)}


def _run(db, org, tmp_path, inputs, params, create=None):
    return asyncio.run(
        run_jira_tickets(
            db, run_id=7, organization_id=org.id, node_id="s4", ndir=artifacts.node_dir(org.id, 7, "s4"),
            params=params, resolved_inputs=inputs, create_ticket=create,
        )
    )


def _payload(outs):
    return json.loads(open(outs["tickets"]["path"]).read())


# ── Jira tickets step ───────────────────────────────────────────────────────

def test_dry_run_is_default_and_never_calls_jira(db, tmp_path):
    org = _org(db)
    _integration(db, org)
    crit = _vuln(db, org, Severity.CRITICAL)
    low = _vuln(db, org, Severity.LOW, "Banner leak")

    async def must_not_call(**_):
        raise AssertionError("dry run contacted Jira")

    outs, logs = _run(db, org, tmp_path, _findings(tmp_path, [crit, low]), {}, must_not_call)
    payload = _payload(outs)
    assert payload["dry_run"] is True
    assert [t["vulnerability_id"] for t in payload["tickets"]] == [crit.id]
    t = payload["tickets"][0]
    assert t["status"] == "would_create"
    assert t["project_key"] == "SEC"
    assert t["summary"].startswith("[ASM] [CRITICAL]")
    assert f"asm-asset-{crit.asset_id}" in t["labels"]
    assert payload["skipped"]["below_severity"] == 1
    assert db.query(JiraTicket).count() == 0


def test_live_run_opens_records_and_skips_already_ticketed(db, tmp_path):
    org = _org(db)
    integ = _integration(db, org)
    a = _vuln(db, org, Severity.HIGH, "Alpha")
    b = _vuln(db, org, Severity.CRITICAL, "Bravo")
    db.add(JiraTicket(integration_id=integ.id, vulnerability_id=b.id, jira_issue_key="SEC-1",
                      jira_issue_url="u", jira_project_key="SEC"))
    db.commit()
    calls = []

    async def fake_create(**kw):
        calls.append(kw)
        return {"key": "SEC-2", "url": "https://acme.atlassian.net/browse/SEC-2", "id": "2"}

    outs, _ = _run(db, org, tmp_path, _findings(tmp_path, [a, b]), {"dry_run": "false"}, fake_create)
    payload = _payload(outs)
    assert [t["status"] for t in payload["tickets"]] == ["created"]
    assert payload["skipped"]["already_ticketed"] == 1
    assert len(calls) == 1 and calls[0]["project_key"] == "SEC"
    assert db.query(JiraTicket).filter(JiraTicket.vulnerability_id == a.id).one().jira_issue_key == "SEC-2"


def test_ignores_other_orgs_findings_and_caps_tickets(db, tmp_path):
    org, other = _org(db), _org(db, "Other")
    _integration(db, org)
    mine = [_vuln(db, org, Severity.CRITICAL, f"Mine{i}") for i in range(3)]
    theirs = _vuln(db, other, Severity.CRITICAL, "Theirs")
    outs, _ = _run(db, org, tmp_path, _findings(tmp_path, mine + [theirs]), {"max_tickets": "2"})
    payload = _payload(outs)
    assert [t["vulnerability_id"] for t in payload["tickets"]] == [mine[0].id, mine[1].id]
    assert payload["skipped"] == {"not_found": 1, "below_severity": 0, "already_ticketed": 0, "over_limit": 1}


def test_requires_an_active_integration(db, tmp_path):
    org = _org(db)
    with pytest.raises(RuntimeError, match="No active Jira integration"):
        _run(db, org, tmp_path, {"findings": "[]"}, {})


def test_every_ticket_failing_fails_the_step(db, tmp_path):
    org = _org(db)
    _integration(db, org)
    v = _vuln(db, org, Severity.CRITICAL)

    async def broken(**_):
        raise ValueError("Jira API error 401")

    with pytest.raises(RuntimeError, match="401"):
        _run(db, org, tmp_path, _findings(tmp_path, [v]), {"dry_run": False}, broken)


# ── Executor: manual steps ──────────────────────────────────────────────────

def test_manual_step_is_recorded_and_passes_data_through(db):
    from app.services.workflow.executor import WorkflowExecutor

    org = _org(db)
    graph = {
        "nodes": [
            {"id": "in_domain", "type": "primitive",
             "data": {"port": {"name": "domain", "type": "STRING"}, "value_key": "domain"}},
            {"id": "s1", "type": "manual",
             "data": {"label": "Approve scope", "tools": ["Slack"], "description": "Owner signs off.",
                      "inputPorts": [{"name": "domain"}], "outputPorts": [{"name": "approved"}]}},
            {"id": "out", "type": "sink", "data": {"port": {"name": "approved", "type": "STRING"}}},
        ],
        "edges": [
            {"id": "e1", "source": "in_domain", "sourceHandle": "domain", "target": "s1", "targetHandle": "domain"},
            {"id": "e2", "source": "s1", "sourceHandle": "approved", "target": "out", "targetHandle": "approved"},
        ],
    }
    wf = Workflow(organization_id=org.id, name="wf")
    db.add(wf)
    db.commit()
    ver = WorkflowVersion(workflow_id=wf.id, version=1, graph=graph)
    db.add(ver)
    db.commit()
    run = WorkflowRun(workflow_id=wf.id, version_id=ver.id, organization_id=org.id, inputs={"domain": "example.com"})
    db.add(run)
    db.commit()

    asyncio.run(WorkflowExecutor(db, worker=None).execute(run.id))

    db.refresh(run)
    assert run.status == WorkflowRunStatus.COMPLETED, run.error_message
    nodes = {nr.node_id: nr for nr in db.query(WorkflowNodeRun).filter(WorkflowNodeRun.run_id == run.id)}
    assert nodes["s1"].status == WorkflowNodeRunStatus.SKIPPED
    assert "Manual step" in nodes["s1"].logs and "Slack" in nodes["s1"].logs
    assert nodes["out"].status == WorkflowNodeRunStatus.COMPLETED
    sink_file = nodes["out"].outputs["approved"]["path"]
    assert open(sink_file).read().strip().endswith("example.com")


# ── Plans: dry run and chat history ─────────────────────────────────────────

def test_agent_plans_cannot_switch_off_dry_run():
    plan = normalize_plan({"steps": [{"tool_id": "jira_tickets", "params": {"dry_run": False, "max_tickets": 5}}]})
    assert plan["steps"][0]["params"] == {"dry_run": True, "max_tickets": 5}


def test_plan_message_is_added_once_then_updated():
    plan = normalize_plan({"title": "T", "steps": [{"tool_id": "http_probe"}]})
    msgs = upsert_plan_message([], plan_id="p1", goal="probe hosts", plan=plan, warnings=[], organization_id=1)
    assert [m["role"] for m in msgs] == ["user", "agent"]
    assert msgs[0]["content"] == "Plan a workflow: probe hosts"
    assert msgs[1]["content"] == "Workflow plan: T (1 steps)"
    again = upsert_plan_message(msgs, plan_id="p1", goal="probe hosts", plan=plan, warnings=[],
                                organization_id=1, saved_workflow_id=42)
    assert len(again) == 2
    assert again[1]["workflow_plan"]["saved_workflow_id"] == 42
    assert msgs[1]["workflow_plan"]["saved_workflow_id"] is None  # input not mutated
