"""n1: upload-to-execution canary (audit G8), opt-in per run."""

import asyncio
import functools
import json
import re
import time

import httpx
import pytest

from app.services.agent import upload_exec
from app.services.agent.engagement_brain import engagement_brain_from_dict
from app.services.agent.evidence_store import evidence_store
from app.services.agent.independent_verify import run_independent_verifiers, submit_candidate
from app.services.agent.prompts import is_tool_allowed_in_phase
from app.services.agent.tools import ASMToolsManager
from app.services.agent.upload_exec import (
    LANGUAGES, canary_is_safe, expected_output, new_canary, pair_valid, parse_canary,
    receipt_valid, render_canary,
)

ORIGIN = "https://shop.example.test"
UPLOAD = ORIGIN + "/account/avatar"


# -- a fake app: stores uploads, "runs" .php files, serves the rest as text ---

class FakeApp:
    def __init__(self, *, executes=True, delete_route=True, echo_url=True, run_txt=False):
        self.files = {}
        self.requests = []
        self.executes = executes
        self.delete_route = delete_route
        self.echo_url = echo_url
        self.run_txt = run_txt

    @staticmethod
    def _run_php(source: str) -> str:
        # An independent toy interpreter for exactly one PHP echo statement.
        match = re.search(r'echo "([^"]+)" \. \((\d+) \* (\d+)\);', source)
        return f"<html>{match.group(1)}{int(match.group(2)) * int(match.group(3))}</html>" if match else ""

    def handler(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(f"{request.method} {request.url.path}")
        path = request.url.path
        if request.method == "POST" and path == "/account/avatar":
            body = request.content.decode("latin-1")
            match = re.search(r'filename="([^"]+)"\r\nContent-Type: [^\r]+\r\n\r\n(.*?)\r\n--',
                              body, re.S)
            name, content = match.group(1), match.group(2)
            self.files[name] = content
            payload = {"ok": True}
            if self.echo_url:
                payload["url"] = f"/uploads/{name}"
            return httpx.Response(200, json=payload)
        if request.method == "GET" and path.startswith("/uploads/"):
            name = path.rsplit("/", 1)[1]
            if name not in self.files:
                return httpx.Response(404, text="not found")
            content = self.files[name]
            if self.executes and (name.endswith(".php") or (self.run_txt and name.endswith(".txt"))):
                return httpx.Response(200, text=self._run_php(content))
            return httpx.Response(200, text=content, headers={"content-type": "text/plain"})
        if request.method == "DELETE" and path.startswith("/api/files/") and self.delete_route:
            self.files.pop(path.rsplit("/", 1)[1], None)
            return httpx.Response(204)
        return httpx.Response(404)


def _patch_transport(monkeypatch, app: FakeApp):
    original = upload_exec.probe_upload_exec
    transport = httpx.MockTransport(app.handler)
    monkeypatch.setattr(upload_exec, "probe_upload_exec", functools.partial(
        original, client_options={"transport": transport}))


def _manager(*, allowed=True, writes=True):
    manager = ASMToolsManager()
    manager._fallback_target = ORIGIN
    manager.set_scoped_assessment_policy({"allow_writes": writes} if writes else {})
    manager._upload_exec_allowed = allowed
    return manager


# -- off by default -----------------------------------------------------------

def test_off_by_default():
    from app.api.routes.agent import AgentAssessmentPolicy
    from app.core.config import settings
    from app.services.agent.run_permissions import upload_exec_allowed

    assert AgentAssessmentPolicy().upload_exec_allowed is False
    assert upload_exec_allowed(None) is False
    assert upload_exec_allowed({}) is False
    assert upload_exec_allowed({"upload_exec_allowed": "yes"}) is False
    assert upload_exec_allowed(AgentAssessmentPolicy().model_dump()) is False
    assert upload_exec_allowed({"upload_exec_allowed": True}) is True
    assert ASMToolsManager()._upload_exec_allowed is False
    # No deployment-wide switch exists, and the ARTEX profile does not grant it.
    assert not any("UPLOAD_EXEC" in name for name in type(settings).model_fields)
    assert is_tool_allowed_in_phase("test_upload_execution", "exploitation")


@pytest.mark.asyncio
async def test_refused_when_off(monkeypatch):
    app = FakeApp()
    _patch_transport(monkeypatch, app)
    manager = _manager(allowed=False)
    direct = await manager.test_upload_execution(upload_url=UPLOAD, language="php")
    dispatched = await manager._execute_impl("test_upload_execution",
                                             {"upload_url": UPLOAD, "language": "php"})
    for result in (direct, dispatched):
        assert result["success"] is False and result["error"] == "upload_exec_not_authorized"
    assert app.requests == []


def test_specialist_tool_is_removed_without_the_grant():
    from app.services.agent import fireteam_service

    profiles = {p.name: p for p in fireteam_service.DEFAULT_SPECIALISTS}
    tools = profiles["file_upload"].allowed_tools
    assert "test_upload_execution" in tools
    assert "test_upload_execution" in profiles["independent_verifier"].allowed_tools
    off, on = ASMToolsManager(), ASMToolsManager()
    on._upload_exec_allowed = True
    assert "test_upload_execution" not in fireteam_service.operator_granted_tools(off, tools)
    assert "test_upload_execution" in fireteam_service.operator_granted_tools(on, tools)
    # The upload pack keeps its prohibition; the grant text is separate.
    from app.services.agent.specialist_skills import skill_pack_for

    assert "never upload a webshell" in skill_pack_for("file_upload")


@pytest.mark.asyncio
async def test_upload_needs_the_runs_write_rules(monkeypatch):
    app = FakeApp()
    _patch_transport(monkeypatch, app)
    manager = _manager(allowed=True, writes=False)
    result = await manager.test_upload_execution(upload_url=UPLOAD, language="php")
    assert result["error"] == "upload_exec_refused" and "operator-approved" in result["output"]
    assert app.requests == []


# -- the canary ---------------------------------------------------------------

@pytest.mark.parametrize("language", sorted(LANGUAGES))
def test_canary_template_is_arithmetic_only(language):
    for _ in range(50):
        canary = new_canary(language, "0123abcd" * 2)
        source = canary["source"]
        assert canary_is_safe(language, source)
        assert canary["expected"] not in source
        assert f"{canary['marker']}:{canary['expected']}" not in source
        parsed = parse_canary(language, source)
        assert (parsed["a"], parsed["b"]) == (canary["a"], canary["b"])
        if language != "ssi":
            assert canary["expected"] == str(canary["a"] * canary["b"])
        lowered = source.lower()
        for word in ("system", "exec(", "shell", "eval", "include", "file", "fopen", "socket",
                     "http", "$_", "request.", "runtime", "processbuilder", "createobject",
                     "#exec", "#include", "cmd", "base64"):
            assert word not in lowered, (language, word)


@pytest.mark.parametrize("tampered", [
    '<?php echo "prowlux0123abcd:" . (1234 * 5678); system($_GET["c"]); ?>\n',
    '<?php echo "prowlux0123abcd:" . (1234 * $_GET["x"]); ?>\n',
    '<?php eval("prowlux0123abcd:" . (1234 * 5678)); ?>\n',
    '<?php echo "prowlux0123abcd:" . (1234 * 5678); ?>\n<?php include "x"; ?>\n',
])
def test_static_check_rejects_anything_but_the_template(tampered):
    assert not canary_is_safe("php", tampered)
    assert canary_is_safe("php", render_canary("php", 1234, 5678, "prowlux0123abcd"))
    assert not canary_is_safe("ssi", '<!--#exec cmd="id" -->\n')
    assert not canary_is_safe("cobol", "x")


def test_template_sources_never_reference_input_or_side_effects():
    """Every rendered template, for every language, from the module's own text."""
    for language in LANGUAGES:
        source = render_canary(language, 1111, 2222, "prowlux" + "a" * 16)
        assert canary_is_safe(language, source)
        assert expected_output(language, 1111, 2222) not in source


# -- the probe ----------------------------------------------------------------

@pytest.mark.asyncio
async def test_product_absent_from_upload_and_both_proof_halves(monkeypatch):
    app = FakeApp()
    _patch_transport(monkeypatch, app)
    manager = _manager()
    approved = []

    async def approve(mgr, url, reason=""):
        approved.append(url)
        return True

    monkeypatch.setattr("app.services.agent.write_ledger.ensure_delete_approved", approve)
    result = await manager.test_upload_execution(
        upload_url=UPLOAD, language="php", extension=".php", file_field="avatar",
        extra_fields={"csrf": "token-1"},
        delete_url_template=ORIGIN + "/api/files/{filename}")
    assert result["success"] and result["proof_confirmed"] is True, result
    record = evidence_store(manager).records[result["evidence_id"]]
    payload = record["payload"]
    # The uploaded bytes never contain the computed value.
    assert payload["expected"] not in payload["canary_source"]
    assert payload["expected_in_upload"] is False
    assert payload["retrieval"]["executed"] is True
    assert payload["control"]["source_seen"] is True and payload["control"]["executed"] is False
    # Both files were deleted through the app and the deletion was checked.
    assert app.files == {}
    assert len(approved) == 2 and result["residual_canaries"] == []
    assert "token-1" not in json.dumps(payload)
    assert manager._upload_exec_params[result["evidence_id"]]["extra_fields"] == {"csrf": "token-1"}


@pytest.mark.asyncio
async def test_uploaded_bytes_hold_no_product(monkeypatch):
    app = FakeApp(delete_route=False)
    seen = []
    original_handler = app.handler

    def handler(request):
        if request.method == "POST":
            seen.append(request.content.decode("latin-1"))
        return original_handler(request)

    app.handler = handler
    _patch_transport(monkeypatch, app)
    manager = _manager()
    result = await manager.test_upload_execution(upload_url=UPLOAD, language="php")
    assert result["proof_confirmed"] is True
    expected = evidence_store(manager).records[result["evidence_id"]]["payload"]["expected"]
    assert len(seen) == 2  # canary and .txt control
    for body in seen:
        found = re.search(r"\((\d{4}) \* (\d{4})\)", body)
        assert str(int(found.group(1)) * int(found.group(2))) == expected
        assert expected not in body


def _receipt(nonce="feedc0de" * 2, **changes):
    canary = new_canary("php", nonce)
    proof = f"{canary['marker']}:{canary['expected']}"
    payload = {
        "language": "php", "extension": ".php", "file_field": "avatar",
        "upload_url": UPLOAD, "nonce": nonce, "marker": canary["marker"],
        "operands": [canary["a"], canary["b"]], "expected": canary["expected"],
        "canary_source": canary["source"],
        "canary_sha256": __import__("hashlib").sha256(canary["source"].encode()).hexdigest(),
        "retrieval": {"url": ORIGIN + "/uploads/x.php", "status": 200, "excerpt": f"<p>{proof}</p>"},
        "control": {"extension": ".txt", "status": 200, "excerpt": canary["source"]},
    }
    for key, value in changes.items():
        payload[key] = value
    return payload


def test_proof_needs_the_computed_value_and_the_control():
    good = _receipt()

    def variant(**changes):
        return {**good, **changes}

    assert receipt_valid(good)
    # No computed value at the object URL (it came back as source).
    assert not receipt_valid(variant(retrieval={**good["retrieval"], "excerpt": good["canary_source"]}))
    # No control, or a control that was not served as source.
    assert not receipt_valid(variant(control={**good["control"], "status": 404}))
    assert not receipt_valid(variant(control={**good["control"], "excerpt": "nothing here"}))
    executed_control = {**good["control"], "excerpt": good["marker"] + ":" + good["expected"]}
    assert not receipt_valid(variant(control=executed_control))
    assert not receipt_valid(variant(control={**good["control"], "extension": ".php"}))
    # A forged result field cannot stand in for the recomputed one.
    assert not receipt_valid(variant(expected="42"))
    assert not receipt_valid(variant(canary_source=good["canary_source"].replace("echo", "print")))
    other = _receipt(nonce="beefcafe" * 2)
    assert pair_valid(good, other)
    assert not pair_valid(good, dict(good))


@pytest.mark.asyncio
async def test_not_confirmed_without_execution_or_without_control(monkeypatch):
    app = FakeApp(executes=False)
    _patch_transport(monkeypatch, app)
    result = await _manager().test_upload_execution(upload_url=UPLOAD, language="php")
    assert result["proof_confirmed"] is False and result["executed"] is False
    # Every .txt also "executes": no control, no proof.
    app2 = FakeApp(run_txt=True)
    _patch_transport(monkeypatch, app2)
    result = await _manager().test_upload_execution(upload_url=UPLOAD, language="php")
    assert result["executed"] is True and result["proof_confirmed"] is False


# -- cleanup ledger -------------------------------------------------------------

@pytest.mark.asyncio
async def test_cleanup_ledger_records_every_canary_and_residuals(monkeypatch):
    rows = []
    monkeypatch.setattr("app.services.agent.action_ledger.append_action",
                        lambda run, action_id, event, tool, **kw: rows.append((event, kw)))
    app = FakeApp(delete_route=True)
    _patch_transport(monkeypatch, app)

    async def decline(mgr, url, reason=""):
        return False

    monkeypatch.setattr("app.services.agent.write_ledger.ensure_delete_approved", decline)
    manager = _manager()
    result = await manager.test_upload_execution(
        upload_url=UPLOAD, language="php",
        delete_url_template=ORIGIN + "/api/files/{filename}")
    assert result["proof_confirmed"] is True
    uploads = [kw for event, kw in rows if event == upload_exec.LEDGER_EVENT]
    cleanups = [kw for event, kw in rows if event == upload_exec.LEDGER_CLEANUP_EVENT]
    assert len(uploads) == 2 and len(cleanups) == 2
    for kw in uploads:
        assert re.match(r"uploaded prowl-ux-[0-9a-f]+(-control)?\.(php|txt) at \d{4}-\d\d-\d\dT"
                        r"[\d:]+Z -> https://shop\.example\.test/uploads/", kw["detail"])
        assert kw["evidence_ids"] == [result["evidence_id"]]
    assert all("RESIDUAL (delete_not_approved)" in kw["detail"] for kw in cleanups)
    assert {r["reason"] for r in result["residual_canaries"]} == {"delete_not_approved"}
    assert "NOT CLEANED UP" in result["output"]
    assert len(app.files) == 2  # declined: nothing was deleted


@pytest.mark.asyncio
async def test_no_delete_route_is_reported(monkeypatch):
    monkeypatch.setattr("app.services.agent.action_ledger.append_action", lambda *a, **k: None)
    app = FakeApp()
    _patch_transport(monkeypatch, app)
    result = await _manager().test_upload_execution(upload_url=UPLOAD, language="php")
    assert {r["reason"] for r in result["residual_canaries"]} == {"no_delete_route"}


def test_ledger_listing_reads_back_cleanup_state(monkeypatch):
    from sqlalchemy import create_engine
    from sqlalchemy.orm import sessionmaker
    from sqlalchemy.pool import StaticPool

    from app.db.database import Base
    from app.models.agent_run_ledger import AgentRunLedger

    engine = create_engine("sqlite://", connect_args={"check_same_thread": False},
                           poolclass=StaticPool)
    Base.metadata.create_all(engine, tables=[AgentRunLedger.__table__,
                                             __import__("app.models.agent_run_ledger", fromlist=["x"])
                                             .AgentActionReceipt.__table__])
    factory = sessionmaker(bind=engine)
    monkeypatch.setattr("app.db.database.SessionLocal", factory)
    monkeypatch.setattr("app.services.agent.action_ledger.SessionLocal", factory)
    with factory() as db:
        db.add(AgentRunLedger(id="run-1", session_id="sess", organization_id=7, user_id=1))
        db.commit()
    payload = {"upload_url": UPLOAD, "uploads": [
        {"filename": "prowl-ux-aa.php", "url": ORIGIN + "/uploads/prowl-ux-aa.php",
         "status": 200, "uploaded_at": time.time()},
        {"filename": "prowl-ux-aa-control.txt", "url": ORIGIN + "/uploads/prowl-ux-aa-control.txt",
         "status": 200, "uploaded_at": time.time()}],
        "cleanup": [{"filename": "prowl-ux-aa.php", "deleted": True, "verified": True},
                    {"filename": "prowl-ux-aa-control.txt", "deleted": False,
                     "reason": "delete_failed"}]}
    assert upload_exec.ledger_record("run-1", payload, "ev1") == 2
    rows = {r["filename"]: r for r in upload_exec.list_upload_canaries("sess", 7)}
    assert rows["prowl-ux-aa.php"]["residual"] is False
    assert rows["prowl-ux-aa-control.txt"]["residual"] is True
    assert "delete_failed" in rows["prowl-ux-aa-control.txt"]["cleanup"]
    assert rows["prowl-ux-aa.php"]["url"].endswith("/uploads/prowl-ux-aa.php")
    assert upload_exec.list_upload_canaries("sess", 8) == []


# -- independent verification ---------------------------------------------------

@pytest.mark.asyncio
@pytest.mark.parametrize("still_executes", [True, False])
async def test_verifier_repeats_with_fresh_operands(monkeypatch, still_executes):
    from app.core.config import settings

    # Isolates from AGENT_PUBLISH_RECHECK (ARTEX profile): its final re-check of
    # a critical candidate is a verifier model run, which this test has none of.
    monkeypatch.setattr(settings, "AGENT_PUBLISH_RECHECK", False)
    monkeypatch.setattr("app.services.agent.action_ledger.append_action", lambda *a, **k: None)
    app = FakeApp()
    _patch_transport(monkeypatch, app)
    manager = _manager()
    hunter = await manager.test_upload_execution(upload_url=UPLOAD, language="php")
    assert hunter["proof_confirmed"] is True
    app.executes = still_executes
    brain = engagement_brain_from_dict(manager._engagement_brain)
    candidate = submit_candidate(
        brain, title="Remote code execution via avatar upload", target=UPLOAD,
        vulnerability_class="upload_execution", identity="anonymous", severity="critical",
        evidence_ids=[hunter["evidence_id"]])
    manager._engagement_brain = brain.to_dict()
    time.sleep(0.002)
    reports = await run_independent_verifiers([candidate], llm=None, tools_manager=manager,
                                              targets=[UPLOAD])
    assert reports[0]["status"] == ("confirmed" if still_executes else "inconclusive"), reports
    receipts = [r for r in evidence_store(manager).records.values()
                if r["kind"] == upload_exec.PROBE_KIND]
    assert len(receipts) == 2
    assert receipts[0]["payload"]["operands"] != receipts[1]["payload"]["operands"]


@pytest.mark.asyncio
async def test_verifier_inconclusive_when_grant_is_gone(monkeypatch):
    monkeypatch.setattr("app.services.agent.action_ledger.append_action", lambda *a, **k: None)
    app = FakeApp()
    _patch_transport(monkeypatch, app)
    manager = _manager()
    hunter = await manager.test_upload_execution(upload_url=UPLOAD, language="php")
    manager._upload_exec_allowed = False
    sent = len(app.requests)
    brain = engagement_brain_from_dict(manager._engagement_brain)
    candidate = submit_candidate(
        brain, title="Remote code execution via avatar upload", target=UPLOAD,
        vulnerability_class="upload_execution", identity="anonymous",
        evidence_ids=[hunter["evidence_id"]])
    manager._engagement_brain = brain.to_dict()
    reports = await run_independent_verifiers([candidate], llm=None, tools_manager=manager,
                                              targets=[UPLOAD])
    assert reports[0]["status"] == "inconclusive"
    assert len(app.requests) == sent


def test_policy_class_and_proof_kind_are_bound():
    from types import SimpleNamespace

    from app.services.agent.proof_policy import inferred_vulnerability_class, proof_kind_allowed

    claim = SimpleNamespace(title="Remote code execution via file upload", description="",
                            vulnerability_class="upload_execution")
    assert proof_kind_allowed(claim, "upload_exec") == (True, "")
    assert proof_kind_allowed(claim, "quoted_replay")[0] is False
    xss = SimpleNamespace(title="Stored XSS via SVG upload", description="",
                          vulnerability_class="")
    assert inferred_vulnerability_class(xss) == "xss"
    assert proof_kind_allowed(xss, "upload_exec")[0] is False


@pytest.mark.asyncio
async def test_launch_with_grant_is_audited(monkeypatch):
    from app.api.routes import agent as agent_routes

    calls = []
    monkeypatch.setattr("app.services.platform_audit.record",
                        lambda action, **kw: calls.append((action, kw)))
    user = type("U", (), {"id": 1, "email": "a@example.test", "organization_id": 3})()
    await asyncio.to_thread(agent_routes._audit_upload_exec_grant, user, 3, "s1",
                            {"upload_exec_allowed": False}, channel="http")
    assert calls == []
    await asyncio.to_thread(agent_routes._audit_upload_exec_grant, user, 3, "s1",
                            {"upload_exec_allowed": True}, channel="ws")
    assert calls[0][0] == "agent.upload_exec_granted"
    assert calls[0][1]["organization_id"] == 3 and calls[0][1]["detail"]["channel"] == "ws"
