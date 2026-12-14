"""G3: run templates in scheduled agent runs and the WS launch path."""

import asyncio
from types import SimpleNamespace

import pytest
from fastapi import HTTPException

from app.models.agent_run_objects import AgentRunTemplate
from app.models.user import User
from tests import test_run_objects as _run_objects

_client = _run_objects._client
env = _run_objects.env  # shared fixture

TEMPLATE = {"name": "IDOR sweep", "objective_template": "Find IDOR on {target}",
            "targets": ["app.example.com"], "mode": "agent", "assessment_mode": "deep",
            "playbook_id": "tester_process",
            "assessment_policy": {"oob_callbacks_allowed": True},
            "interception_rules": [{"tool": "execute_nuclei", "action": "deny"}],
            "flags": {"price_limit_usd": 5}}


def _template(env, monkeypatch):
    client = _client(env, monkeypatch)
    resp = client.post("/agent/run-templates", json=TEMPLATE)
    assert resp.status_code == 201, resp.text
    with env.factory() as db:
        return db.get(AgentRunTemplate, resp.json()["id"])


def test_ws_launch_applies_full_template(env, monkeypatch):
    from app.api.routes.agent import _ws_launch_request

    tpl = _template(env, monkeypatch)
    with env.factory() as db:
        data, target, mode, playbook, request, template = _ws_launch_request(
            db, 7, "sess-ws", {"type": "query", "template_id": tpl.id}, "Find IDOR on app.example.com")
    assert template is not None and template.id == tpl.id
    assert target == "app.example.com" and mode == "agent" and playbook == "tester_process"
    assert data["assessment_mode"] == "deep" and data["price_limit_usd"] == 5
    assert data["assessment_policy"]["oob_callbacks_allowed"] is True
    # What the operator sent wins over the template.
    with env.factory() as db:
        data2, target2, mode2, _p, _r, _t = _ws_launch_request(
            db, 7, "sess-ws2", {"template_id": tpl.id, "target": "staging.example.com", "mode": "assist",
                                "assessment_mode": "standard", "price_limit_usd": 1}, "Look at staging")
    assert target2 == "staging.example.com" and mode2 == "assist"
    assert data2["assessment_mode"] == "standard" and data2["price_limit_usd"] == 1
    # No template: unchanged behaviour, mode defaults to assist.
    with env.factory() as db:
        data3, _t3, mode3, _p3, _r3, tmpl3 = _ws_launch_request(db, 7, "sess-ws3", {}, "hello")
    assert tmpl3 is None and mode3 == "assist" and "assessment_mode" not in data3
    with env.factory() as db, pytest.raises(HTTPException) as exc:
        _ws_launch_request(db, 7, "sess-ws4", {"template_id": 999}, "x")
    assert exc.value.status_code == 404


def _schedule(template_id, **cfg):
    return SimpleNamespace(id=5, name="weekly idor", organization_id=7,
                           config={"run_template_id": template_id, **cfg})


def test_scheduled_launch_goes_through_template_path(env, monkeypatch):
    from app.api.routes.agent import _launch_gate_and_template
    from app.services.agent import run_templates

    tpl = _template(env, monkeypatch)
    launched = []

    async def fake_start(request, user, db):
        # The launch path applies the template server-side, as for interactive runs.
        merged, template = _launch_gate_and_template(db, 7, "sess-sched", request)
        launched.append((request, merged, template))
        return SimpleNamespace(session_id=f"s{len(launched)}")

    with env.factory() as db:
        op = db.get(User, 1)
        out = asyncio.run(run_templates.launch_scheduled_runs(
            db, _schedule(tpl.id, max_targets=2),
            ["app.example.com", "10.0.0.0/24", "staging.example.com", "x.example.com"], op,
            start_run=fake_start))
    assert [s["target"] for s in out["started"]] == ["https://app.example.com", "https://staging.example.com"]
    request, merged, template = launched[0]
    assert request.template_id == tpl.id and template.id == tpl.id
    assert request.question.startswith("Find IDOR on https://app.example.com")
    assert "Started by schedule: weekly idor" in request.question
    assert merged.assessment_mode == "deep" and merged.price_limit_usd == 5
    assert merged.assessment_policy.oob_callbacks_allowed is True and merged.playbook_id == "tester_process"
    assert sum(1 for a in env.audits if a[0] == "agent.schedule.launch") == 2


def test_scheduled_launch_refusals(env, monkeypatch):
    from app.services.agent import run_templates

    tpl = _template(env, monkeypatch)

    async def refuse(request, user, db):
        raise HTTPException(status_code=422, detail={"message": "objective ambiguous"})

    with env.factory() as db:
        admin, viewer = db.get(User, 1), db.get(User, 2)
        missing = asyncio.run(run_templates.launch_scheduled_runs(db, _schedule(999), ["app.example.com"], admin,
                                                                  start_run=refuse))
        assert missing["started"] == [] and "not found" in missing["summary"]
        weak = asyncio.run(run_templates.launch_scheduled_runs(db, _schedule(tpl.id), ["app.example.com"], viewer,
                                                               start_run=refuse))
        assert weak["started"] == [] and "analyst" in weak["summary"]
        refused = asyncio.run(run_templates.launch_scheduled_runs(db, _schedule(tpl.id), [], admin,
                                                                  start_run=refuse))
        # No schedule targets: the template's own targets are used.
        assert refused["refused"][0]["target"] == "https://app.example.com"
        assert "objective ambiguous" in refused["summary"]


def test_agent_run_schedule_config_validation(env, monkeypatch):
    from app.api.routes.scan_schedules import validate_agent_run_config
    from app.services.scan_registry import resolve_scan_type

    tpl = _template(env, monkeypatch)
    with env.factory() as db:
        validate_agent_run_config(db, 7, "agent_run", {"run_template_id": tpl.id, "max_targets": 2})
        validate_agent_run_config(db, 7, "nuclei", {})  # other types untouched
        for bad in ({}, {"run_template_id": 999}, {"run_template_id": tpl.id, "max_targets": 50}):
            with pytest.raises(HTTPException):
                validate_agent_run_config(db, 7, "agent_run", bad)
        with pytest.raises(HTTPException):  # another org's template
            validate_agent_run_config(db, 8, "agent_run", {"run_template_id": tpl.id})
    with pytest.raises(ValueError):
        resolve_scan_type("agent_run")
