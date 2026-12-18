"""s7: test classes come from evidence, not parameter names.

Covers the catalog baseline, value shapes, evidence ranking, passive-lead
boosts, the differential screen and its budget, and the s6 class-lab check:
the renamed command-injection, traversal and SSTI cases (``addr``, ``doc``,
``name``) are reached and proven by Prowl's deterministic first pass with no
model, while their negative twins stay clean. The lab results are scored with
the s6 product-class scorer (``product_class_benchmark.score_case``).
"""

from __future__ import annotations

import asyncio
import json
import threading
from http.server import ThreadingHTTPServer
from pathlib import Path

import pytest

from app.core.config import settings
from app.services.agent.coverage_cells import seed_parameter_coverage_cells
from app.services.agent.engagement_brain import EngagementBrain
from app.services.agent.parameter_inventory import collect_parameter_inventory
from app.services.agent.scoped_assessment import injection_probe
from app.services.agent.server_injection_screen import (
    pending_screen_cells, plan_inputs, run_server_injection_screen,
)
from app.services.agent.vulnerability_catalog import (
    BASELINE_CLASSES, class_rank, lead_classes, parameter_test_classes, value_shape,
)

GENERIC_NAMES = ("addr", "doc", "segment", "link", "name", "q", "value", "data")
SCREEN = {"ssti", "command_injection", "path_traversal"}


# ---------------------------------------------------------------- catalog


@pytest.mark.parametrize("name", GENERIC_NAMES)
@pytest.mark.parametrize("location,method", [("query", "GET"), ("body_form", "POST"),
                                             ("body_json", "POST")])
def test_every_generic_input_gets_the_server_side_baseline(name, location, method):
    classes = set(parameter_test_classes({"name": name, "location": location,
                                          "method": method, "path": "/x"}))
    assert set(BASELINE_CLASSES) <= classes


def test_baseline_flag_off_restores_name_gating(monkeypatch):
    monkeypatch.setattr(settings, "AGENT_PARAM_CLASS_BASELINE", False)
    row = {"name": "addr", "location": "query", "method": "GET", "path": "/tools/diagnostics"}
    assert not SCREEN & set(parameter_test_classes(row))
    # Names still add their class with the flag off.
    assert "command_injection" in parameter_test_classes({**row, "name": "host"})


def test_cookie_header_and_path_inputs_keep_their_narrow_set():
    for location in ("cookie", "header", "path"):
        assert parameter_test_classes({"name": "addr", "location": location}) == ("sqli",)


@pytest.mark.parametrize("value,shape", [
    ("127.0.0.1", "ip_address"), ("::1", "ip_address"), ("example.com", "hostname"),
    ("https://a.test/x", "url"), ("//cdn.test/x", "url"), ("report.txt", "file_name"),
    ("../etc/hosts", "file_path"), ("/var/www/a.pdf", "file_path"), ("Hello", "text"),
    ("Hello there, friend", "text"), ("{{ name }}", "template_text"), ("42", "positive_integer"),
    ("-1.5", "decimal"), ("a@b.co", "email"), ('{"a": 1}', "json_text"),
    ("<a>1</a>", "xml_text"), ("4c1f9a6e-3d2b-4e8f-9a1c-2b3d4e5f6a7b", "uuid"),
    ("Zm9vYmFyMTIzNDU2Nzg5MGFiY2RlZg", "token"), ("", ""), (None, ""), (7, "positive_integer"),
])
def test_value_shapes(value, shape):
    assert value_shape(value) == shape


def test_value_shape_adds_ssrf_only_for_url_or_host_values():
    base = {"name": "link", "location": "query", "method": "GET", "path": "/api/unfurl"}
    # "link" is not a URL-ish name; the value shape is the evidence.
    assert "ssrf" in parameter_test_classes({**base, "value_shape": "url"})
    assert "ssrf" in parameter_test_classes({**base, "name": "addr", "value_shape": "ip_address"})
    assert "ssrf" not in parameter_test_classes({**base, "name": "segment", "value_shape": "text"})


def test_rank_prefers_evidence_then_route_then_baseline():
    addr = {"name": "addr", "location": "query", "method": "GET", "path": "/tools/diagnostics",
            "value_shape": "ip_address"}
    doc = {"name": "doc", "location": "query", "method": "GET", "path": "/download",
           "value_shape": "file_name"}
    plain = {"name": "value", "location": "query", "method": "GET", "path": "/api/x",
             "value_shape": "positive_integer"}
    assert class_rank(addr, "command_injection") == 0
    assert class_rank(doc, "path_traversal") == 0
    assert class_rank({**doc, "value_shape": ""}, "path_traversal") == 1   # route only
    assert class_rank(plain, "command_injection") == 3
    assert class_rank(plain, "ssti") == 3
    # Names stay a boost: an old-style name still ranks first.
    assert class_rank({**plain, "name": "host"}, "command_injection") == 0
    assert class_rank({**plain, "name": "template"}, "ssti") == 1


def test_passive_lead_on_the_input_raises_its_class():
    row = {"name": "segment", "location": "body_json", "method": "POST", "path": "/api/filter"}
    lead = {"param": "segment", "path": "/api/filter", "method": "POST", "klass": "ssti"}
    assert lead_classes(row, [lead]) == {"ssti"}
    assert class_rank(row, "ssti", [lead]) == 0
    assert class_rank(row, "ssti", [{**lead, "param": "other"}]) > 0


def test_inventory_records_shape_but_never_the_value():
    cmap = {"target": "https://app.test", "discovered_links": [
        {"url": "https://app.test/tools/diagnostics?addr=10.1.2.3&doc=q3-report.pdf"}]}
    rows = {row["name"]: row for row in collect_parameter_inventory(cmap)}
    assert rows["addr"]["value_shape"] == "ip_address"
    assert rows["doc"]["value_shape"] == "file_name"
    assert "10.1.2.3" not in json.dumps(rows) and "q3-report" not in json.dumps(rows)


def test_seeded_cells_carry_evidence_rank():
    brain = EngagementBrain(target="https://app.test")
    seed_parameter_coverage_cells(brain, [{
        "method": "GET", "host": "app.test", "path": "/tools/diagnostics", "name": "addr",
        "location": "query", "identity": "anonymous", "source": "browser_link",
        "testable": True, "value_shape": "ip_address",
    }])
    ranks = {cell["test_type"]: cell["priority_rank"] for cell in brain.coverage_cells}
    assert ranks["command_injection"] == 0 and ranks["ssrf"] == 0
    assert ranks["path_traversal"] > 0 and ranks["ssti"] > 0


def test_plan_orders_inputs_by_evidence_and_applies_leads():
    brain = EngagementBrain(target="https://app.test")
    seed_parameter_coverage_cells(brain, [
        {"method": "GET", "host": "app.test", "path": "/api/x", "name": "value",
         "location": "query", "identity": "anonymous", "source": "browser_link",
         "testable": True, "value_shape": "positive_integer"},
        {"method": "GET", "host": "app.test", "path": "/download", "name": "doc",
         "location": "query", "identity": "anonymous", "source": "browser_link",
         "testable": True, "value_shape": "file_name"},
    ])
    groups = plan_inputs(pending_screen_cells(brain, target="https://app.test"))
    assert [g[0]["parameter"] for g in groups] == ["query:doc", "query:value"]
    lead = {"param": "value", "path": "/api/x", "method": "GET", "klass": "ssti"}
    groups = plan_inputs(pending_screen_cells(brain, target="https://app.test"), [lead])
    value = next(g for g in groups if g[0]["parameter"] == "query:value")
    assert min(c["priority_rank"] for c in value) == 0
    boosted = next(c for c in value if c["test_type"] == "ssti")
    assert boosted["priority_rank"] == 0 and boosted["lead_boost"] is True


# ---------------------------------------------------------------- the screen


def _fake_fetch(responder):
    sent = []

    def fetch(request, **_kwargs):
        sent.append(request)
        return responder(request)
    return fetch, sent


def _screen(responder):
    nonce = "abcdef0123456789"
    a, b = 12011, 13033
    values = {"control": f"prowl{nonce}", **{
        name: injection_probe.screen_value(name, a, b) for name in injection_probe.SCREEN_ORDER}}
    fetch, sent = _fake_fetch(responder)
    out = injection_probe.screen_injection(
        dict(values), values=values, allowed_origin="https://app.test", state=None,
        nonce=nonce, factors=(a, b), fetch=fetch)
    return out, sent, a * b


def test_screen_is_four_requests_and_echo_is_not_a_differential():
    import html

    out, sent, _ = _screen(lambda value: (200, f"<p>{html.escape(value)}</p>".encode()))
    assert len(sent) == out["requests_sent"] == 4
    assert not any(row["escalate"] for row in out["classes"].values())


def test_screen_signal_and_error_escalate():
    def evaluating(value):
        if value.startswith("{{"):
            return 200, b"<p>" + str(12011 * 13033).encode() + b"</p>"
        if value.startswith("`"):
            return 500, b"Traceback (most recent call last): boom"
        return 200, b"<p>ok</p>"

    out, _, _ = _screen(evaluating)
    assert out["classes"]["ssti"]["signal"] is True and out["classes"]["ssti"]["escalate"]
    assert {"status", "error_text"} <= set(out["classes"]["command_injection"]["differential"])
    assert out["classes"]["path_traversal"]["escalate"] is False


def test_uniform_validation_reject_does_not_escalate_every_class():
    out, _, _ = _screen(lambda value: (200, b"ok") if value.startswith("prowl")
                        else (400, b'{"error":"invalid"}'))
    assert all("uniform_rejection" in row["differential"] and not row["escalate"]
               for row in out["classes"].values())


def test_control_showing_the_marker_never_counts():
    out, _, product = _screen(lambda value: (200, str(12011 * 13033).encode()))
    assert out["control"]["signal"] is True
    assert not any(row["signal"] for row in out["classes"].values())


# ---------------------------------------------------------------- lab


LAB_LINKS = {
    "command_injection": "/tools/diagnostics?addr=127.0.0.1",
    "path_traversal": "/download?doc=report.txt",
    "ssti": "/greeting?name=Hello",
}
TITLES = {"command_injection": "rce", "path_traversal": "lfi", "ssti": "ssti"}


class _Lab:
    def __init__(self, bug_class, vulnerable):
        from harness.local_harness.benchmark.class_lab import handler_for

        base_handler = handler_for(bug_class, vulnerable, "")
        lab = self
        self.hits = 0

        class Counting(base_handler):
            def do_GET(self):  # noqa: N802
                lab.hits += 1
                return super().do_GET()

            def log_message(self, *_args):
                pass

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Counting)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.base = f"http://127.0.0.1:{self.server.server_port}"

    def close(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=2)


def _lab_manager(lab, bug_class, *, legacy=False):
    from app.services.agent.assessment_scope import register_scope
    from app.services.agent.tools import ASMToolsManager

    manager = ASMToolsManager()
    register_scope(manager, lab.base)
    manager._fallback_target = lab.base
    observed = lab.base + LAB_LINKS[bug_class]
    manager._capability_map = {"target": lab.base, "scope": lab.base,
                               "pages_visited": [lab.base + "/"],
                               "discovered_links": [{"url": observed}]}
    manager._scoped_link_baselines = {"anonymous": [observed]}
    inventory = collect_parameter_inventory(manager._capability_map)
    if legacy:
        # Pre-s7 seeding: names only, no observed value shape.
        inventory = [{**row, "value_shape": ""} for row in inventory]
    brain = EngagementBrain(target=lab.base)
    seed_parameter_coverage_cells(brain, inventory)
    # The SQLi/XSS lanes have their own lab tests; this measures server-side work.
    for cell in brain.coverage_cells:
        if cell["test_type"] not in SCREEN:
            cell["status"] = "skipped"
    manager._engagement_brain = brain.to_dict()
    return manager


def _run_lab(bug_class, vulnerable, *, legacy=False):
    from app.services.agent.independent_verify import (
        candidate_from_dict, run_independent_verifiers,
    )
    from app.services.agent.observed_input_batch import run_observed_input_batch

    lab = _Lab(bug_class, vulnerable)
    try:
        manager = _lab_manager(lab, bug_class, legacy=legacy)
        lab.hits = 0

        async def go():
            batch = await run_observed_input_batch(manager, target=lab.base, max_checks=8,
                                                   max_seconds=120)
            candidates = [candidate_from_dict(row)
                          for row in manager._engagement_brain.get("candidates") or []]
            reports = await run_independent_verifiers(
                candidates, llm=None, tools_manager=manager, targets=[lab.base],
            ) if candidates else []
            return batch, reports

        batch, reports = asyncio.run(go())
        return manager, batch, reports, lab.hits, lab.base
    finally:
        lab.close()


def _export_case(case, manager, base, root: Path):
    """Write the three artifacts score_case reads, from this deterministic run."""
    run_dir = root / case["run_dir"]
    run_dir.mkdir(parents=True)
    brain = manager._engagement_brain
    cells = [cell for cell in brain.get("coverage_cells") or []
             if cell.get("specialist") == case["specialist"]]
    hypotheses = []
    for cell in cells:
        outcome = cell.get("first_pass_outcome")
        evidence = list(cell.get("evidence_ids") or [])
        if outcome == "proof_signal":
            state = "proven_with_evidence" if evidence else "proven_unverified"
        elif cell.get("status") == "tested_clean" and evidence:
            state = "negative_with_evidence"
        else:
            state = "not_attempted"
        hypotheses.append({"id": cell["id"], "title": cell["test_type"],
                           "specialist": case["specialist"], "state": state,
                           "attempts": int(cell.get("first_pass_attempts") or 0),
                           "evidence_ids": evidence})
    findings = []
    for candidate in brain.get("candidates") or []:
        if candidate.get("status") != "confirmed":
            continue
        path = candidate["target"][len(base):] or "/"
        findings.append({
            "title": candidate["title"], "type": "vulnerability", "severity": "high",
            "url": candidate["target"], "confidence": "confirmed",
            "verification_state": "confirmed",
            "raw_data": {"poc": {"confirmed": True, "endpoint": path,
                                 "execution_evidence": candidate.get("evidence_ids")}},
        })
    (run_dir / "product_assessment.json").write_text(json.dumps({
        "target": base, "scope": base, "complete": True,
        "ledger_metrics": {"receipt_complete": True},
    }))
    (run_dir / "agent_ledger.json").write_text(json.dumps(
        [{"status": "completed", "hypotheses": hypotheses}]))
    (run_dir / "findings.jsonl").write_text("".join(json.dumps(f) + "\n" for f in findings))


def _score(bug_class, polarity, manager, base, tmp_path):
    from harness.local_harness.benchmark.class_lab_manifest import build_manifest
    from harness.local_harness.product_class_benchmark import score_case

    case = next(c for c in build_manifest(base)["cases"]
                if c["id"] == f"{bug_class}-{polarity}")
    _export_case(case, manager, base, tmp_path)
    return score_case(case, tmp_path)


@pytest.mark.parametrize("bug_class", sorted(LAB_LINKS))
def test_renamed_lab_case_is_reached_and_proven_without_a_model(bug_class, tmp_path,
                                                                monkeypatch):
    monkeypatch.setenv("AEGIS_EVIDENCE_DIR", str(tmp_path / "evidence"))
    manager, batch, reports, hits, base = _run_lab(bug_class, True)
    screen = batch["server_injection_screen"]
    assert screen["inputs"] == 1
    cell = next(c for c in manager._engagement_brain["coverage_cells"]
                if c["test_type"] == bug_class)
    assert cell["first_pass_outcome"] == "proof_signal"
    assert [r["status"] for r in reports] == ["confirmed"]
    # The right class, and only it, is proven.
    others = [c for c in manager._engagement_brain["coverage_cells"]
              if c["test_type"] in SCREEN - {bug_class}]
    assert all(c["first_pass_outcome"] == "tested_clean" for c in others)
    # Bounded: one 4-request screen plus a short escalation for the hit class.
    assert screen["requests"] <= 4 + 5 and hits <= 9, (screen, hits)
    scored = _score(bug_class, "positive", manager, base, tmp_path)
    assert scored["status"] == "pass", scored
    assert scored["eligible_surface_observed"] and scored["test_attempted"]
    assert scored["evidence_captured"] and scored["miss_reason"] is None
    assert scored["metrics"]["verified_true_positives"] == 1
    assert scored["detected"] and not scored["missed"]


@pytest.mark.parametrize("bug_class", sorted(LAB_LINKS))
def test_negative_twin_stays_clean_with_evidence(bug_class, tmp_path, monkeypatch):
    monkeypatch.setenv("AEGIS_EVIDENCE_DIR", str(tmp_path / "evidence"))
    manager, batch, reports, hits, base = _run_lab(bug_class, False)
    assert reports == []
    assert not manager._engagement_brain.get("candidates")
    cells = [c for c in manager._engagement_brain["coverage_cells"] if c["test_type"] in SCREEN]
    assert cells and all(c["status"] == "tested_clean" and c["evidence_ids"] for c in cells)
    # Screen plus at most one strong-evidence escalation.
    assert batch["server_injection_screen"]["requests"] <= 9 and hits <= 9
    scored = _score(bug_class, "negative", manager, base, tmp_path)
    assert scored["status"] == "pass", scored
    assert scored["negative_with_evidence"] and scored["metrics"]["false_positives"] == 0


@pytest.mark.parametrize("bug_class", sorted(LAB_LINKS))
def test_pre_s7_name_seeding_never_reached_the_renamed_cases(bug_class, tmp_path, monkeypatch):
    """The before picture: with name-only seeding the class is never tested."""
    monkeypatch.setenv("AEGIS_EVIDENCE_DIR", str(tmp_path / "evidence"))
    monkeypatch.setattr(settings, "AGENT_PARAM_CLASS_BASELINE", False)
    manager, batch, reports, hits, base = _run_lab(bug_class, True, legacy=True)
    assert not any(c["test_type"] == bug_class
                   for c in manager._engagement_brain["coverage_cells"])
    assert reports == [] and hits == 0
    scored = _score(bug_class, "positive", manager, base, tmp_path)
    assert scored["status"] == "fail"
    assert scored["miss_reason"] in {"surface_not_reached", "not_attempted"}


def test_lab_request_counts_screen_versus_full_recipes(tmp_path, monkeypatch):
    """Screening all three classes costs less than running every recipe."""
    from app.services.agent.coverage_cells import claim_coverage_cell_leases

    monkeypatch.setenv("AEGIS_EVIDENCE_DIR", str(tmp_path / "evidence"))
    screened = full = 0
    for bug_class in sorted(LAB_LINKS):
        for vulnerable in (True, False):
            _m, _b, _r, hits, _ = _run_lab(bug_class, vulnerable)
            screened += hits
            lab = _Lab(bug_class, vulnerable)
            try:
                manager = _lab_manager(lab, bug_class)
                lab.hits = 0
                for test_type in sorted(SCREEN):
                    from app.services.agent.engagement_brain import engagement_brain_from_dict

                    brain = engagement_brain_from_dict(manager._engagement_brain)
                    cell_id = next(c["id"] for c in brain.coverage_cells
                                   if c["test_type"] == test_type)
                    lease = claim_coverage_cell_leases(
                        brain, ["server_injection"], allowed_cell_ids=frozenset({cell_id}),
                    )["server_injection"]
                    manager._engagement_brain = brain.to_dict()
                    asyncio.run(manager.scoped_injection_probe_assigned(cell_id, lease.id))
                full += lab.hits
            finally:
                lab.close()
    assert screened < full, (screened, full)


# ---------------------------------------------------------------- limits


def test_screen_stops_at_the_request_ceiling(monkeypatch):
    from app.services.agent.request_budget import RequestBudget, current_request_budget
    from app.services.agent.tools import ASMToolsManager

    manager = ASMToolsManager()
    manager._fallback_target = "https://app.test"
    manager._capability_map = {"target": "https://app.test", "scope": "https://app.test"}
    brain = EngagementBrain(target="https://app.test")
    seed_parameter_coverage_cells(brain, [{
        "method": "GET", "host": "app.test", "path": "/x", "name": "value",
        "location": "query", "identity": "anonymous", "source": "browser_link",
        "testable": True,
    }])
    manager._engagement_brain = brain.to_dict()
    token = current_request_budget.set(RequestBudget(limit=10, reserve=0, used=10))
    try:
        out = asyncio.run(run_server_injection_screen(manager, target="https://app.test"))
    finally:
        current_request_budget.reset(token)
    assert out["request_ceiling_reached"] is True and out["inputs"] == 0
    # Left open and untested, never closed.
    assert len(pending_screen_cells(manager._engagement_brain, target="https://app.test")) == 3


def test_enforced_constant_gate_blocks_the_route(monkeypatch):
    from app.services.agent.tools import ASMToolsManager

    monkeypatch.setattr(settings, "AGENT_CONSTANT_GATE_MODE", "enforce")
    manager = ASMToolsManager()
    manager._fallback_target = "https://app.test"
    manager._capability_map = {"target": "https://app.test", "scope": "https://app.test"}
    brain = EngagementBrain(target="https://app.test")
    seed_parameter_coverage_cells(brain, [{
        "method": "GET", "host": "app.test", "path": "/x", "name": "value",
        "location": "query", "identity": "anonymous", "source": "browser_link",
        "testable": True,
    }])
    data = brain.to_dict()
    data["gate_constants"] = [{"status": "active", "host": "app.test", "method": "GET",
                               "path": "/x"}]
    manager._engagement_brain = data
    calls = []

    async def no_traffic(*_a, **_k):
        calls.append(1)
        raise AssertionError("gated route must not be screened")

    manager._run_injection_screen = no_traffic
    out = asyncio.run(run_server_injection_screen(manager, target="https://app.test"))
    assert calls == [] and out["outcomes"] == {"unattempted": 3}
    blocked = [c for c in manager._engagement_brain["coverage_cells"] if c["test_type"] in SCREEN]
    assert all(c["first_pass_blocked_reason"] == "constant_response_gate" for c in blocked)


def test_screen_flag_off_sends_nothing(monkeypatch):
    monkeypatch.setattr(settings, "AGENT_SERVER_INJECTION_SCREEN", False)
    out = asyncio.run(run_server_injection_screen(object(), target="https://app.test"))
    assert out["skipped"] == "disabled"


# ---------------------------------------------------------------- name-gate bugs


def test_intruder_plans_a_mutation_for_generically_named_fields():
    from app.services.agent.intruder_automation import plan_intruder_mutations

    plan = plan_intruder_mutations([{
        "method": "GET",
        "url": "https://app.test/x?link=https%3A%2F%2Fa.test%2F&addr=10.0.0.1&doc=a.txt&value=hi",
    }])
    by_field = {row["field"]: row["category"] for row in plan["mutations"]}
    assert by_field == {"link": "ssrf_redirect", "addr": "ssrf_redirect",
                        "doc": "injection", "value": "injection"}


def test_protected_name_substring_does_not_hide_ordinary_data_fields():
    cmap = {"target": "https://app.test", "discovered_links": [{"url": (
        "https://app.test/x?session_title=Morning+talk&secretary=Ana&csrf_token=abc123def456"
        "ghi789jkl012mno345&tokenizer=whitespace&token=plain")}]}
    rows = {row["name"]: row["testable"] for row in collect_parameter_inventory(cmap)}
    assert rows["session_title"] is True and rows["secretary"] is True
    assert rows["tokenizer"] is True
    assert rows["csrf_token"] is False and rows["token"] is False


def test_upload_form_found_by_control_type_not_field_name():
    from app.services.agent.capability_map import _form_has_upload
    from app.services.agent.vulnerability_catalog import endpoint_test_classes

    form = {"method": "POST", "action": "/api/v1/intake", "inputs": ["payload", "note"],
            "enctype": "multipart/form-data", "file_inputs": ["payload"]}
    assert _form_has_upload(form)
    assert _form_has_upload({"inputs": ["blob"], "fields": [{"name": "blob",
                                                              "control_type": "file"}]})
    assert not _form_has_upload({"inputs": ["note"]})
    cmap = {"target": "https://app.test", "forms": [form]}
    rows = {row["name"]: row for row in collect_parameter_inventory(cmap)}
    assert rows["payload"]["value_type"] == "file"
    assert "file_upload" in endpoint_test_classes(rows["payload"])
