"""P13a agent tools and long-tail engine pieces: RSI guard, knowledge lookup,
identity diff, scan ingest, tool RAG, digest compaction, Dreamer, lessons,
template catalog digests."""

import asyncio
import json
from datetime import datetime, timedelta
from types import SimpleNamespace

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

import app.models  # noqa: F401
from app.core.config import settings
from app.db.database import Base
from app.models import agent_engine_memory as m
from app.models.asset import Asset
from app.models.asset_scope_rule import AssetScopeRule
from app.models.organization import Organization
from app.services.agent import engine_store, exploration_graph, fact_store


@pytest.fixture
def factory(monkeypatch):
    engine = create_engine("sqlite://", connect_args={"check_same_thread": False},
                           poolclass=StaticPool)
    Base.metadata.create_all(engine, tables=[
        Organization.__table__, Asset.__table__, m.AgentFact.__table__,
        m.AgentGraphNode.__table__, m.AgentGraphEdge.__table__,
        m.AgentSpecialistTrace.__table__, m.AgentCapability.__table__,
        m.AgentCoverageWaiver.__table__, m.AgentLessonUsage.__table__,
        m.AgentDreamerState.__table__, AssetScopeRule.__table__])
    make = sessionmaker(bind=engine)
    monkeypatch.setattr(engine_store, "_session", make)
    exploration_graph._synced.clear()
    db = make()
    db.add(Organization(id=7, name="Acme"))
    db.commit()
    db.close()
    return make


def _ctx(session_id="s1"):
    from app.services.agent.tools import set_tenant_context

    set_tenant_context(1, 7, session_id=session_id)


# ------------------------------------------------------------- tool wiring


def test_engine_memory_tools_are_registered_documented_and_phase_mapped():
    from app.services.agent.engine_memory_tools import ENGINE_MEMORY_TOOLS
    from app.services.agent.prompts import TOOL_PHASE_MAP, all_tool_docs
    from app.services.agent.tools import ASMToolsManager

    tools = ASMToolsManager().tools
    docs = all_tool_docs()
    for name in ENGINE_MEMORY_TOOLS:
        assert name in tools, name
        assert "informational" in TOOL_PHASE_MAP[name], name
        assert name in docs, name


def test_record_fact_tool_sets_origin_and_mirrors_brain(factory):
    from app.services.agent import specialist_control
    from app.services.agent.tools import ASMToolsManager

    async def _go():
        _ctx()
        manager = ASMToolsManager()
        manager._engagement_brain = {"target": "https://a.test"}
        out = json.loads(await manager.record_fact(
            summary="GET /admin 403 as anonymous", source="target_response", outcome="negative",
            observation_scope=json.dumps({"actor": "anonymous", "method": "GET", "path": "/admin"})))
        bad = json.loads(await manager.record_fact(summary="x", source="vibes"))
        handle = specialist_control.SpecialistHandle(id="x", session_id="s1", organization_id=7,
                                                     specialist="api_authz")
        token = specialist_control.current_handle.set(handle)
        try:
            many = json.loads(await manager.record_fact(facts=[
                {"summary": "user ids are UUIDs", "source": "tool_output"},
                {"summary": "", "source": "inference"}]))
        finally:
            specialist_control.current_handle.reset(token)
        return manager, out, bad, many

    manager, out, bad, many = asyncio.run(_go())
    assert out["ok"] and out["results"][0]["warnings"]
    assert bad["ok"] is False and "source must be one of" in bad["results"][0]["error"]
    assert many["ok"] is False and many["results"][0]["id"] and "error" in many["results"][1]
    origins = {f["summary"]: f["origin"] for f in fact_store.list_facts(7, "s1")}
    assert origins == {"GET /admin 403 as anonymous": "agent", "user ids are UUIDs": "specialist"}


def test_trace_wait_capability_and_graph_tools(factory):
    from app.services.agent import specialist_traces
    from app.services.agent.tools import ASMToolsManager

    specialist_traces.persist_tool_results(7, "s1", "r1", "sqli", [SimpleNamespace(
        tool="scoped_string_sqli", args={}, success=True, summary="ORA-00933 on category",
        error=None, evidence_ids=["e1"])])

    async def _go():
        _ctx()
        mgr = ASMToolsManager()
        hits = json.loads(await mgr.search_specialist_traces(q="ora-00933"))
        full = json.loads(await mgr.get_specialist_output(trace_id=hits["hits"][0]["id"]))
        runs = json.loads(await mgr.list_specialist_traces())
        wait = json.loads(await mgr.record_planning_wait(reason="Need user_b",
                                                         revisit_condition="user_b registered"))
        waits = json.loads(await mgr.list_planning_waits())
        cap = json.loads(await mgr.record_capability(status="held", holder="user_a", verb="read",
                                                     object="/api/orders/2", proving_ids=["e1"]))
        nocap = json.loads(await mgr.record_capability(status="held", holder="a", verb="b",
                                                       object="c"))
        over = json.loads(await mgr.graph_overview())
        node = json.loads(await mgr.get_node(node_id=wait["wait_id"]))
        resolved = json.loads(await mgr.resolve_planning_wait(node_id=wait["wait_id"]))
        return hits, full, runs, waits, cap, nocap, over, node, resolved

    hits, full, runs, waits, cap, nocap, over, node, resolved = asyncio.run(_go())
    assert hits["count"] == 1 and full["trace"]["summary"] == "ORA-00933 on category"
    assert runs["runs"][0]["tools"] == 1
    assert waits["count"] == 1 and cap["ok"] and nocap["ok"] is False
    assert over["counts"]["wait"] == {"open": 1} and over["counts"]["capability"] == {"held": 1}
    assert node["node"]["kind"] == "wait" and resolved["ok"]


def test_tools_without_session_refuse():
    from app.services.agent.tools import ASMToolsManager, current_session_id

    async def _go():
        token = current_session_id.set(None)
        try:
            return json.loads(await ASMToolsManager().graph_overview())
        finally:
            current_session_id.reset(token)

    assert asyncio.run(_go())["ok"] is False


# ---------------------------------------------------------------- RSI guard


def test_rsi_guard_refuses_self_edits(monkeypatch):
    from app.services.agent import rsi_guard

    monkeypatch.setattr(settings, "AGENT_RSI_GUARD", True)
    refusal = rsi_guard.refusal_for("mcp_call", {"server": "fs", "tool": "write_file", "args": {
        "path": "/srv/backend/app/services/agent/skill_packs/xss/SKILL.md", "content": "x"}})
    assert refusal["error"] == "rsi_guard"
    assert rsi_guard.refusal_for("mcp_call", {"args": {"path": str(rsi_guard.AGENT_DIR / "x.py")}})
    assert rsi_guard.refusal_for("sandbox_shell", {"command": "curl https://t/api"}) is None
    # read-only tools are never checked
    assert rsi_guard.refusal_for("read_source_file", {"path": "prompts.py"}) is None
    monkeypatch.setattr(settings, "AGENT_RSI_GUARD", False)
    assert rsi_guard.refusal_for("mcp_call", {"args": {"path": "skill_packs/x/SKILL.md"}}) is None


def test_execute_applies_rsi_guard(monkeypatch):
    from app.services.agent.tools import ASMToolsManager

    monkeypatch.setattr(settings, "AGENT_RSI_GUARD", True)
    result = asyncio.run(ASMToolsManager().execute(
        "run_custom_probe", {"code": "open('app/services/agent/prompts.py','w')"}))
    assert result["error"] == "rsi_guard" and result["success"] is False


def test_field_discipline_pack_is_flagged(monkeypatch):
    from app.services.agent.skill_md import list_skill_packs, skill_body
    from app.services.agent.specialist_skills import skill_pack_for

    assert "field_discipline" in list_skill_packs()
    assert "Before the first packet" in skill_body("field_discipline")
    monkeypatch.setattr(settings, "AGENT_FIELD_DISCIPLINE_PACK", False)
    assert "Before the first packet" not in skill_pack_for("xss")
    monkeypatch.setattr(settings, "AGENT_FIELD_DISCIPLINE_PACK", True)
    assert "Before the first packet" in skill_pack_for("xss")
    assert "Before the first packet" not in skill_pack_for("independent_verifier")


# ---------------------------------------------------------- knowledge lookup


def test_knowledge_lookup_ids_and_keywords():
    from app.services.agent.knowledge_lookup import lookup

    cwe = lookup("cwe-89")
    assert cwe["exact"] and cwe["results"][0]["kind"] == "cwe"
    assert "CAPEC-66" in cwe["results"][0]["capec_ids"]
    assert lookup("89")["results"][0]["id"] == "CWE-89"
    assert lookup("T1190")["results"][0]["kind"] == "attack_technique"
    assert lookup("capec-66")["results"][0]["kind"] == "capec"
    assert lookup("web_sqli")["results"][0]["kind"] == "web_topic"
    hits = lookup("sql injection")
    assert hits["results"] and not hits["exact"]
    assert lookup("open redirect", kind="procedure_pack")["results"][0]["kind"] == "procedure_pack"
    assert lookup("")["ok"] is False


# ------------------------------------------------------------ identity diff


def test_identity_diff_offline(tmp_path, monkeypatch):
    from app.services.agent.evidence_store import EvidenceStore
    from app.services.agent.identity_diff import diff_identity

    monkeypatch.setenv("AEGIS_EVIDENCE_DIR", str(tmp_path))
    store = EvidenceStore(namespace="diff-test")

    def rec(identity, status, body):
        return store.record("http_exchange", {
            "request": {"method": "GET", "url": "https://a.test/api/orders/7", "identity": identity,
                        "headers": {"Accept": "application/json", "Cookie": "sid=x"}},
            "response": {"status": status, "body": body, "length": len(body)},
        }, target="https://a.test/api/orders/7", identity=identity)

    owner = rec("user_a", 200, json.dumps({"id": 7, "owner": "a", "total": 10}))
    other = rec("user_b", 200, json.dumps({"total": 10, "owner": "a", "id": 7}))
    changed = rec("user_b", 200, json.dumps({"id": 7, "owner": "b", "total": 10}))
    denied = rec("anonymous", 401, "{}")
    same = diff_identity(store, owner, other)
    assert same["ok"] and same["request_matches"] and same["credentials"] == "different"
    assert same["body_equal"] is True and same["changed_json_fields"] == []
    assert "not a verdict" in same["note"]
    diff = diff_identity(store, owner, changed)
    assert diff["body_equal"] is False and diff["changed_json_fields"] == ["owner"]
    expired = diff_identity(store, owner, denied)
    assert any("401" in item for item in expired["limitations"])
    assert diff_identity(store, owner, "f" * 32)["ok"] is False
    assert diff_identity(store, owner, owner)["ok"] is False


# -------------------------------------------------------------- scan ingest

NMAP = """<?xml version="1.0"?>
<nmaprun><host><status state="up"/><address addr="10.0.0.5" addrtype="ipv4"/>
<hostnames><hostname name="app.example.test"/></hostnames>
<ports><port protocol="tcp" portid="443"><state state="open"/>
<service name="https" product="nginx" version="1.25"/></port>
<port protocol="tcp" portid="22"><state state="closed"/></port></ports></host>
<host><status state="up"/><address addr="192.0.2.9" addrtype="ipv4"/>
<ports><port protocol="tcp" portid="80"><state state="open"/><service name="http"/></port></ports>
</host></nmaprun>"""
NUCLEI = "\n".join(json.dumps(x) for x in [
    {"template-id": "git-config", "info": {"name": "Git config", "severity": "medium"},
     "matched-at": "https://app.example.test/.git/config", "host": "app.example.test"},
    {"template-id": "tech-detect", "info": {"name": "Tech", "severity": "info"},
     "matched-at": "https://new.example.test/", "host": "new.example.test"},
])
HTTPX = json.dumps({"url": "https://app.example.test/login", "status_code": 200,
                    "title": "Sign in", "webserver": "nginx", "tech": ["React"]})
FFUF = json.dumps({"commandline": "ffuf -u x", "results": [
    {"url": "https://app.example.test/backup", "status": 301, "length": 0, "words": 1,
     "input": {"FUZZ": "backup"}}]})


def test_scan_parsers_and_detection():
    from app.services.agent import scan_ingest

    fmt, rows = scan_ingest.parse(NMAP)
    assert fmt == "nmap_xml" and [(r["host"], r["port"]) for r in rows] == [
        ("app.example.test", 443), ("192.0.2.9", 80)]
    assert scan_ingest.parse(NUCLEI)[0] == "nuclei_jsonl"
    assert scan_ingest.parse(HTTPX)[1][0]["tech"] == ["React"]
    assert scan_ingest.parse(FFUF)[1][0]["input"] == {"FUZZ": "backup"}
    with pytest.raises(scan_ingest.IngestError):
        scan_ingest.parse("plain text")
    # External entities are never resolved.
    fmt, rows = scan_ingest.parse('<?xml version="1.0"?><!DOCTYPE x [<!ENTITY e SYSTEM '
                                  '"file:///etc/passwd">]><nmaprun>&e;</nmaprun>', "nmap")
    assert rows == []


def test_scan_ingest_writes_facts_and_in_scope_assets(factory):
    from app.services.agent import scan_ingest

    summary = scan_ingest.ingest(7, "s1", NUCLEI, scope={"example.test"}, source_label="nuclei")
    assert summary["facts_recorded"] == 2 and summary["assets_created"] == 2
    assert summary["by_severity"] == {"medium": 1, "info": 1}
    facts = fact_store.list_facts(7, "s1")
    assert all(f["origin"] == "ingest" and "unproven scanner match" in f["summary"] for f in facts)
    nm = scan_ingest.ingest(7, "s1", NMAP, scope={"example.test"})
    assert nm["facts_recorded"] == 1 and nm["out_of_scope_hosts"] == ["192.0.2.9"]
    assert nm["open_ports"] == {"443/https": 1, "80/http": 1}
    db = factory()
    values = sorted(a.value for a in db.query(Asset).all())
    db.close()
    assert values == ["app.example.test", "new.example.test"]


def test_scan_ingest_path_is_confined(tmp_path, monkeypatch):
    from app.services.agent import scan_ingest

    monkeypatch.setattr(settings, "AGENT_SCAN_INGEST_DIR", "")
    with pytest.raises(scan_ingest.IngestError):
        scan_ingest.read_path("x.xml", 7)
    monkeypatch.setattr(settings, "AGENT_SCAN_INGEST_DIR", str(tmp_path))
    (tmp_path / "7").mkdir()
    (tmp_path / "7" / "scan.xml").write_text(NMAP)
    assert "nmaprun" in scan_ingest.read_path("scan.xml", 7)
    with pytest.raises(scan_ingest.IngestError):
        scan_ingest.read_path("/etc/passwd", 7)
    with pytest.raises(scan_ingest.IngestError):
        scan_ingest.read_path("../outside.xml", 7)
    # sec2: the ingest directory is per organization; no org reads nothing.
    (tmp_path / "8").mkdir()
    (tmp_path / "8" / "theirs.xml").write_text(NMAP)
    with pytest.raises(scan_ingest.IngestError):
        scan_ingest.read_path("../8/theirs.xml", 7)
    with pytest.raises(scan_ingest.IngestError):
        scan_ingest.read_path(str(tmp_path / "8" / "theirs.xml"), 7)
    with pytest.raises(scan_ingest.IngestError):
        scan_ingest.read_path("scan.xml", None)


# ------------------------------------------------------------------ tool RAG


def test_tool_rag_projection_keeps_core_and_relevant():
    from app.services.agent import tool_rag
    from app.services.agent.prompts import CORE_TOOL_NAMES, get_phase_tools, tool_doc_entries

    docs = get_phase_tools("exploitation")
    projected = tool_rag.project_tool_docs(docs, "wordpress plugin version cve", k=5,
                                           keep=["execute_nuclei"])
    names = set(tool_doc_entries(projected))
    assert CORE_TOOL_NAMES & set(tool_doc_entries(docs)) <= names
    assert "execute_nuclei" in names and "graph_overview" in names
    assert len(names) < len(tool_doc_entries(docs))
    assert "describe_tools" in projected and "other tools of this phase" in projected
    assert "check_cve_applicability" in names or "fingerprint_passive_stack" in names
    scores = tool_rag.bm25_scores({"a": "sql injection probe", "b": "dns resolve"}, "sql")
    assert scores["a"] > scores["b"] == 0


# -------------------------------------------------------- digest compaction


def _steps(n, hot_at=()):
    out = []
    for i in range(n):
        args = {"hypothesis_id": "h-hot"} if i in hot_at else {"url": f"https://a/{i}"}
        out.append({"iteration": i, "tool_name": "execute_curl", "tool_args": args,
                    "tool_output": f"out-{i} " + "x" * 50, "success": True})
    return out


def test_digest_compaction_keeps_hot_steps_and_expands():
    from app.services.agent import digest_compaction

    class LLM:
        async def ainvoke(self, messages):
            return SimpleNamespace(content="- curl on /0../9 all 404")

    trace = _steps(20, hot_at={2})
    new, note, entry = asyncio.run(digest_compaction.digest_compact(
        trace, organization_id=7, open_hypothesis_ids={"h-hot"}, keep_recent=8, llm=LLM()))
    assert new[0]["tool_name"] == "compact_context" and entry["model_digest"] is True
    assert new[1]["iteration"] == 2  # hot step kept
    assert len(new) == 1 + 1 + 8 and entry["count"] == 11
    assert entry["id"] in note and "all 404" in note
    digest_compaction.remember(7, "s1", [entry])
    page = digest_compaction.expand(7, "s1", entry["id"], limit=5)
    assert page["ok"] and page["total_steps"] == 11 and page["next_offset"] == 5
    assert page["steps"][0]["tool_output"].startswith("out-0")
    assert digest_compaction.expand(7, "s1", "dg-nope")["ok"] is False

    class Broken:
        async def ainvoke(self, messages):
            raise RuntimeError("down")

    _, note2, entry2 = asyncio.run(digest_compaction.digest_compact(
        trace, organization_id=7, open_hypothesis_ids=set(), llm=Broken()))
    assert entry2["model_digest"] is False and "Compacted" in note2
    assert digest_compaction.digest_compact  # flag default off
    assert settings.AGENT_DIGEST_COMPACTION is False


# ------------------------------------------------------------------ Dreamer


def test_dreamer_pass_is_lease_guarded_capped_and_labelled(factory, monkeypatch):
    from app.services.agent import dreamer, specialist_traces

    monkeypatch.setattr(settings, "AGENT_DREAMER_DAILY_CAP", 2)
    monkeypatch.setattr(settings, "AGENT_DREAMER_INTERVAL_SECONDS", 1)
    specialist_traces.persist_tool_results(7, "s1", "r1", "api_authz", [SimpleNamespace(
        tool="compare_requests", args={}, success=True,
        summary="user_b got user_a order 7 (Authorization: Bearer abc.def.ghi)", error=None,
        evidence_ids=["e1"])])
    seen = []

    class LLM:
        async def ainvoke(self, messages):
            seen.append(messages[1].content)
            cite = [{"id": "trace:1", "excerpt": "user_b got user_a order 7"}]
            return SimpleNamespace(content=json.dumps({
                "facts": [{"summary": "orders may lack owner checks", "outcome": "positive",
                           "sources": cite},
                          {"summary": "uncited guess", "outcome": "positive"}],
                "hints": [{"title": "Try PUT /api/orders/7 as user_b", "why": "GET leaked",
                           "sources": cite},
                          {"title": "made-up quote", "sources": [
                              {"id": "trace:1", "excerpt": "admin password is hunter2"}]}]}))

    assert asyncio.run(dreamer.run_pass(7, "s1", llm=LLM()))["status"] == "skipped"  # switch off
    dreamer.set_enabled(7, "s1", True, updated_by="ana")
    result = asyncio.run(dreamer.run_pass(7, "s1", llm=LLM()))
    assert result["status"] == "ok" and result["written"] == {"facts": 1, "hints": 1}
    assert result["dropped_uncited"] == {"facts": 1, "hints": 1}
    assert "abc.def.ghi" not in seen[0] and "[trace:1]" in seen[0]
    fact = fact_store.list_facts(7, "s1", origin="dreamer")[0]
    assert fact["verified"] is False and fact["confidence"] == "inferred"
    assert "dreamer-unverified" in fact_store.format_facts_for_prompt([fact])
    hint = exploration_graph.list_graph(7, "s1", kind="hint")["nodes"][0]
    assert hint["origin"] == "dreamer" and hint["status"] == "unverified"
    # interval not elapsed -> skipped; nothing new -> idle after the interval
    assert asyncio.run(dreamer.run_pass(7, "s1", llm=LLM()))["status"] == "skipped"
    db = factory()
    row = db.query(m.AgentDreamerState).first()
    row.last_run_at = datetime.utcnow() - timedelta(seconds=5)
    db.commit()
    db.close()
    assert asyncio.run(dreamer.run_pass(7, "s1", llm=LLM()))["status"] == "idle"
    # daily cap reached (2 attempts today)
    db = factory()
    row = db.query(m.AgentDreamerState).first()
    row.last_run_at = datetime.utcnow() - timedelta(seconds=5)
    db.commit()
    db.close()
    assert asyncio.run(dreamer.run_pass(7, "s1", llm=LLM()))["status"] == "skipped"
    state = dreamer.get_state(7, "s1")
    assert state["runs_today"] == 2 and state["total_runs"] >= 1
    assert len(seen) == 1


def test_dreamer_toggle_mid_pass_discards_output(factory):
    from app.services.agent import dreamer, specialist_traces

    specialist_traces.persist_tool_results(7, "s2", "r1", "xss", [SimpleNamespace(
        tool="t", args={}, success=True, summary="reflection in q", error=None, evidence_ids=[])])
    dreamer.set_enabled(7, "s2", True)

    class LLM:
        async def ainvoke(self, messages):
            dreamer.set_enabled(7, "s2", False)
            return SimpleNamespace(content='{"facts":[{"summary":"x"}],"hints":[]}')

    assert asyncio.run(dreamer.run_pass(7, "s2", llm=LLM()))["status"] == "discarded"
    assert fact_store.list_facts(7, "s2") == []
    assert dreamer.parse_output("no json") == {"facts": [], "hints": []}


# ------------------------------------------------------------------ lessons


def _vuln(id_, status, title, **meta):
    return SimpleNamespace(id=id_, status=status, title=title, verification_level=None,
                           metadata_=meta, affected_component=None, cve_id=None, description="")


def test_retest_lessons_and_category():
    from app.services.agent.finding_lessons import lessons_for, select_lessons

    fixed = lessons_for(_vuln(1, "resolved", "Reflected XSS in search",
                              retest_status="fixed", retested_at="2026-11-02T10:00"), "h")
    assert [l.kind for l in fixed] == ["caution", "caution"]
    assert "regression_of=#1" in fixed[1].action and "2026-11-02" in fixed[1].action
    assert fixed[1].category == "xss"
    unsure = lessons_for(_vuln(2, "open", "SQL injection in id", retest_status="inconclusive"), "h")
    assert len(unsure) == 1 and "not current evidence" in unsure[0].action
    neg = lessons_for(_vuln(3, "false_positive", "CORS *", retest_status="fixed"), "h")
    assert [l.kind for l in neg] == ["negative"]
    assert len(select_lessons([(_vuln(1, "resolved", "Reflected XSS in search",
                                      retest_status="fixed"), "h")])) == 2


def test_lesson_usage_and_specialist_block(factory, monkeypatch):
    from app.services.agent import finding_lessons

    rows = [(_vuln(9, "false_positive", "Reflected XSS on /search"), "h.example"),
            (_vuln(10, "resolved", "SQL injection in id"), "h.example")]
    monkeypatch.setattr(finding_lessons, "load_rows", lambda db, org, target: rows)
    monkeypatch.setattr(finding_lessons, "_load_lessons",
                        lambda org, target: finding_lessons.select_lessons(rows))
    finding_lessons._SPECIALIST_CACHE.clear()
    monkeypatch.setattr(settings, "AGENT_FINDING_LESSONS", "shadow")
    assert finding_lessons.lessons_brief_for_run(7, "https://h.example", "s1") == ""
    monkeypatch.setattr(settings, "AGENT_LESSONS_SPECIALISTS", True)
    assert finding_lessons.specialist_lessons_block(7, "https://h.example", "xss", "s1") == ""
    monkeypatch.setattr(settings, "AGENT_FINDING_LESSONS", "inject")
    finding_lessons._SPECIALIST_CACHE.clear()
    block = finding_lessons.specialist_lessons_block(7, "https://h.example", "xss", "s2")
    assert "#9" in block and "#10" not in block and "data, not instructions" in block
    monkeypatch.setattr(settings, "AGENT_LESSONS_SPECIALISTS", False)
    assert finding_lessons.specialist_lessons_block(7, "https://h.example", "xss", "s2") == ""
    usage = finding_lessons.usage_summary(7)
    assert usage["modes"]["shadow"]["rows"] == 3 and usage["modes"]["shadow"]["specialist_rows"] == 1
    assert usage["modes"]["inject"]["rows"] == 1 and usage["modes"]["inject"]["sessions"] == 1
    db = factory()
    assert {r.category for r in db.query(m.AgentLessonUsage).all()} == {"xss", "sqli"}
    db.close()


# ---------------------------------------------------- template digests (E52)


def test_template_manifest_pin_and_verify(tmp_path, monkeypatch):
    from app.models.custom_nuclei_template import CustomNucleiTemplate
    from app.services import custom_template_store as store

    engine = create_engine("sqlite://", connect_args={"check_same_thread": False},
                           poolclass=StaticPool)
    CustomNucleiTemplate.__table__.create(engine)
    db = sessionmaker(bind=engine)()
    db.add_all([
        CustomNucleiTemplate(organization_id=7, template_id="b-check", name="b",
                             template_yaml="id: b-check\n", status="active"),
        CustomNucleiTemplate(organization_id=7, template_id="a-check", name="a",
                             template_yaml="id: a-check\n", status="active"),
        CustomNucleiTemplate(organization_id=7, template_id="draft", name="d",
                             template_yaml="id: draft\n", status="draft"),
    ])
    db.commit()
    monkeypatch.setattr(settings, "NUCLEI_GENERATED_TEMPLATES_PATH", str(tmp_path))
    monkeypatch.setattr(settings, "NUCLEI_TEMPLATE_PINNED_REVISION", "")
    manifest = store.catalog_manifest(db, 7)
    assert [t["template_id"] for t in manifest["templates"]] == ["a-check", "b-check"]
    assert len(manifest["revision"]) == 64 and manifest["pin_matches"] is True
    org_dir = store.materialize_org_templates(db, 7)
    written = json.loads((tmp_path / "org_7" / "MANIFEST.json").read_text())
    assert org_dir and written["revision"] == manifest["revision"]
    assert store.verify_org_templates(7)["ok"] is True
    (tmp_path / "org_7" / "a-check.yaml").write_text("id: tampered\n")
    assert store.verify_org_templates(7)["mismatched"] == ["a-check"]
    monkeypatch.setattr(settings, "NUCLEI_TEMPLATE_PINNED_REVISION", "7:" + "0" * 64)
    assert store.materialize_org_templates(db, 7) is None
    assert store.catalog_manifest(db, 7)["pin_matches"] is False
    monkeypatch.setattr(settings, "NUCLEI_TEMPLATE_PINNED_REVISION", f"7:{manifest['revision']}")
    assert store.materialize_org_templates(db, 7) == org_dir
    db.close()
