"""
Operation directives — Praetorian-style scoped hunt orders.

Each specialist receives a concrete directive (target, goal, pass/kill,
allowed tools, hypothesis ids) instead of only a shared mission dump.
"""

from __future__ import annotations

import json
from dataclasses import asdict, dataclass, field
from typing import Any, Dict, Iterable, List, Optional

from app.services.agent.aegis_pantheon import epithet_for, pantheon_line
from app.services.agent.autonomy_limits import current_autonomy_limits
from app.services.agent.coverage_cells import lead_packet_for_cell, scoped_replay_eligible
from app.services.agent.vulnerability_catalog import MASS_ASSIGNMENT_CHECK


@dataclass
class OperationDirective:
    """Scoped order for one specialist front."""

    specialist: str
    epithet: str
    target: str
    goal: str
    assumption: str = ""
    test: str = ""
    pass_criteria: str = ""
    kill_criteria: str = ""
    allowed_tools: List[str] = field(default_factory=list)
    hypothesis_ids: List[str] = field(default_factory=list)
    methodology_ids: List[str] = field(default_factory=list)
    cwe_ids: List[str] = field(default_factory=list)
    capec_ids: List[str] = field(default_factory=list)
    owasp: List[str] = field(default_factory=list)
    max_iterations: int = 6
    max_tool_calls: int = 0  # Zero keeps existing interactive behavior.
    max_seconds: int = 0
    allowed_hosts: List[str] = field(default_factory=list)
    allowed_identities: List[str] = field(default_factory=list)
    allowed_actions: List[str] = field(default_factory=list)
    max_requests: int = 0
    max_parallel_tool_calls: int = 0
    interval_ms: int = 0
    max_spend_usd: float = 0.0
    priority: str = "medium"
    rewrite_note: str = ""
    brain_slice: str = ""
    lease_id: str = ""
    coverage_cell_id: str = ""
    coverage_lease_id: str = ""
    parameter_work: Dict[str, str] = field(default_factory=dict)
    js_work: Dict[str, str] = field(default_factory=dict)
    lead_packet: Dict[str, Any] = field(default_factory=dict)
    proof_escalation_id: str = ""
    proof_strategy: str = ""
    proof_requirements: List[str] = field(default_factory=list)
    # Run goal this directive serves (run_goals.py), e.g. "G2".
    goal_id: str = ""
    goal_title: str = ""
    # Why work re-opens on a constant-response route (constant_gate strict mode).
    reopen_reason: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)

    def to_prompt_block(self) -> str:
        hyps = ", ".join(self.hypothesis_ids) if self.hypothesis_ids else "none"
        tools = ", ".join(self.allowed_tools[:20])
        if len(self.allowed_tools) > 20:
            tools += ", …"
        methods = ", ".join(self.methodology_ids[:8]) if self.methodology_ids else "—"
        cwes = ", ".join(self.cwe_ids[:8]) if self.cwe_ids else "—"
        capecs = ", ".join(self.capec_ids[:6]) if self.capec_ids else "—"
        owasp = "; ".join(self.owasp[:4]) if self.owasp else "—"
        run_goal = (f"\n- Run goal: {self.goal_id} ({self.goal_title[:200]})"
                    if self.goal_id else "")
        block = (
            f"OPERATION DIRECTIVE — {pantheon_line(self.specialist)}\n"
            f"- Target: {self.target}\n"
            f"- Goal: {self.goal}{run_goal}\n"
            f"- Assumption: {self.assumption or 'n/a'}\n"
            f"- Test: {self.test or 'n/a'}\n"
            f"- PASS: {self.pass_criteria or 'demonstrated impact with evidence'}\n"
            f"- KILL: {self.kill_criteria or 'no impact after disciplined probes'}\n"
            f"- Methodologies: {methods}\n"
            f"- CWE: {cwes}\n"
            f"- CAPEC: {capecs}\n"
            f"- OWASP: {owasp}\n"
            f"- Hypothesis IDs: {hyps}\n"
            f"- Execution lease: {self.lease_id or 'unleased'}\n"
            f"- Coverage cell: {self.coverage_cell_id or 'unassigned'}\n"
            f"- Coverage lease: {self.coverage_lease_id or 'unleased'}\n"
            f"- Max iterations: {self.max_iterations}\n"
            f"- Max tool calls: {self.max_tool_calls or 'profile default'}\n"
            f"- Time limit: {self.max_seconds or 'wave default'} seconds\n"
            f"- Scope hosts: {', '.join(self.allowed_hosts) or self.target}\n"
            f"- Identities: {', '.join(self.allowed_identities) or 'engagement default'}\n"
            f"- Actions: {', '.join(self.allowed_actions) or 'engagement default'}\n"
            f"- Request starts: {self.max_requests or 'engagement default'}, spacing {self.interval_ms or 0} ms\n"
            f"- Parallel tool calls: {self.max_parallel_tool_calls or 'profile default'}\n"
            f"- Reported spend limit: ${self.max_spend_usd:.2f}\n"
            f"- Priority: {self.priority}\n"
            f"- Allowed tools: {tools}\n"
            "Rules: stay in lane; do not call fireteam_dispatch; "
            "status 200 alone is never a finding; prove with differentials when authz/tenant; "
            "execute the listed methodologies against observed evidence before spraying scanners; "
            "return the executor summary contract (verdict/evidence/spawn) — no raw scan dumps."
        )
        if self.coverage_cell_id:
            block += (
                "\nTrace every replay/compare/candidate/coverage update with coverage_cell_id="
                f"{self.coverage_cell_id}. When closing it, also pass coverage_lease_id="
                f"{self.coverage_lease_id}."
            )
        if self.lead_packet:
            matrix = self.lead_packet.get("identity_matrix")
            if isinstance(matrix, dict) and matrix.get("steps"):
                # k1: a ready differential plan for an identity x operation cell.
                block += (
                    f"\nIdentity matrix cell: test this operation as {matrix.get('actor')} "
                    f"against {matrix.get('baseline_identity')}'s request "
                    f"({', '.join(matrix.get('reasons') or [])}). Plan:\n"
                    + "\n".join(f"  {i}. {step}" for i, step in
                                 enumerate((matrix.get("steps") or [])[:6], 1))[:1600]
                )
            proposed = self.lead_packet.get("llm_hypothesis")
            if isinstance(proposed, dict) and proposed:
                block += (
                    "\nModel hypothesis for this exact cell (untrusted suggestion; "
                    "scope and proof rules above control execution): "
                    + json.dumps(proposed, separators=(",", ":"))[:900]
                )
            block += (
                "\nPrior evidence and follow-up context for this exact cell: "
                + json.dumps({k: v for k, v in self.lead_packet.items()
                              if k not in ("llm_hypothesis", "identity_matrix")},
                             separators=(",", ":"))[:1200]
                + ". Use only applicable next tests; do not repeat a failed probe without a new hypothesis."
            )
        if self.parameter_work and self.parameter_work.get("location") == "endpoint":
            work = self.parameter_work
            block += (
                "\nAssigned observed endpoint check for this wave: "
                f"{work.get('method', 'GET')} {work.get('host', '')}{work.get('path', '/')} "
                f"class={work.get('test_type', '')} "
                f"identity={work.get('identity', 'anonymous')}. "
                "Use a class-specific baseline and bounded control on this request. "
                "Cite a live exchange ID when closing its coverage cell; leave it "
                "open if the check did not execute or the result is ambiguous."
            )
            if work.get("writes") == "closed" and str(work.get("method") or "GET").upper() in {
                    "POST", "PUT", "PATCH", "DELETE"}:
                # s9: say it up front instead of letting the write fail silently.
                block += (
                    f" Writes to {work.get('method')} {work.get('path', '/')} are closed in "
                    "this run (no operator-approved write path). Do not send it: plan the "
                    "test from the observed or stubbed-harvest request shape, then record "
                    "this cell inconclusive with reason \"needs write permission: "
                    f"{work.get('method')} {work.get('path', '/')}\"."
                )
        elif self.parameter_work:
            work = self.parameter_work
            block += (
                "\nAssigned observed input for this wave: "
                f"{work.get('method', 'GET')} {work.get('host', '')}{work.get('path', '/')} "
                f"{work.get('location', 'query')}:{work.get('name', '')} "
                f"class={work.get('test_type', '')} "
                f"identity={work.get('identity', 'anonymous')}. "
                + ("A PROWL private browser capture is available; use scoped_assessment_probe_assigned "
                   "with this cell and lease. " if work.get("scoped_capture_id") else
                   "No PROWL private browser capture is available for this input; "
                   + ("use scoped_input_probe_assigned with this cell and lease. "
                      if work.get("method") == "GET" and work.get("location") == "query"
                      and work.get("test_type") in {"xss", "sqli"}
                      and not (work.get("test_type") == "sqli" and
                               work.get("value_type") in {"positive_integer", "number"}) else
                      "use structured request replay and browser tools. ")) +
                "Test this exact input with a baseline and bounded canary, then cite the "
                "exchange evidence when closing its coverage cell. Other inputs remain open "
                "for later waves; get_parameter_inventory can page through the full worklist."
            )
        if self.parameter_work:
            # s9: endpoint cells (csrf, cors, race_condition, business_logic,
            # xxe) used to skip this class guidance: it sat under the
            # observed-input branch only.
            work = self.parameter_work
            kind = work.get("test_type")
            if kind == "sqli" and work.get("value_type") != "positive_integer":
                block += (
                    " For text SQLi, preserve the observed request shape and compare repeated "
                    "baseline, true-condition, false-condition, and unrelated-invalid controls. "
                    " If the observed query value is base64, mutate its decoded value and "
                    "re-encode every control before replay. "
                    "A lone quote response change is an inconclusive lead, not proof."
                )
                if work.get("method") == "POST" and work.get("location") in {"body_form", "body_json"}:
                    block += (
                        " For an approved captured POST, use the assigned scoped probe. "
                        "A repeated database-specific error with an escaped-quote control "
                        "can establish a candidate; hand its receipt to independent verification."
                    )
            elif kind in {"xss", "dom_xss"}:
                block += (
                    " Read xss_trace from each scoped browser probe. Use its observed "
                    "rendered context and representation to choose one bounded next_test "
                    "on this same cell and lease. Static JavaScript sink leads are not "
                    "execution proof; require a fresh nonce browser dialog and independent "
                    "verification before reporting."
                )
                if work.get("xss_next_tests"):
                    block += f" Prior scoped probe suggested: {work['xss_next_tests']}."
            elif kind == "stored_xss":
                block += (
                    " Stored XSS needs an approved reversible write, a unique harmless canary, "
                    "a separate read of the rendered comment, and fresh browser execution proof. "
                    "If the write is not approved or the comment form cannot be used, mark blocked."
                )
            elif kind == "xxe":
                block += (
                    " XML parser testing requires an observed XML request and approved replay of "
                    "this exact endpoint. For a private browser capture, call "
                    "scoped_xml_entity_assigned with this cell and lease using "
                    "technique=parser_control first. If the run separately authorizes "
                    "out-of-band callbacks, choose technique=external_callback next; "
                    "it constructs the XML from the private capture and uses a fresh callback. "
                    "Only callback_observed=true is a candidate signal. For an in-band "
                    "check, inband_xxe_probe on the request's evidence id reads one "
                    "allowlisted file next to a no-DTD control; a quoted file line only "
                    "the entity request returns is the proof. Without a captured "
                    "XML request, approved replay path, and callback authorization, leave "
                    "the proof inconclusive."
                )
            elif kind == "crlf":
                block += (
                    " Call scoped_response_probe_assigned on this exact cell and lease. "
                    "It compares a fixed X-Prowl-Probe response-header marker with an "
                    "inert control without following redirects. A body change is not proof. "
                    "For a positive receipt, submit a candidate with vulnerability_class=crlf "
                    "and the exact evidence_id for independent replay."
                )
            elif kind == "open_redirect":
                block += (
                    " Call scoped_response_probe_assigned on this exact observed query "
                    "input. Its fixed invalid-domain canary checks Location without "
                    "following the redirect. Submit a positive candidate with "
                    "vulnerability_class=open_redirect and its evidence_id for independent replay."
                )
            elif kind == "cors":
                block += (
                    " Call scoped_cors_probe_assigned on this exact cell and lease. "
                    "It compares a no-Origin control with a never-seen nonce canary "
                    "origin and confirms only when the response echoes that exact "
                    "origin with Access-Control-Allow-Credentials: true. ACAO=* or a "
                    "reflected known origin is not this bug. Submit a positive candidate "
                    "with vulnerability_class=cors and its evidence_id for independent replay."
                )
            elif kind in {"ssti", "command_injection", "path_traversal"}:
                proof_kind = {"ssti": "scoped_ssti_eval",
                              "command_injection": "scoped_cmdi_eval",
                              "path_traversal": "scoped_traversal_read"}[kind]
                block += (
                    " Call scoped_injection_probe_assigned on this exact cell and lease. "
                    "It sends a nonce-bound inert control, then fixed recipes: computed "
                    "arithmetic over fresh random factors (SSTI/command injection) or a "
                    "known world-readable file signature (traversal). Only the product or "
                    "file signature, absent from the control and with a different body, is "
                    "proof; errors, reflection, and status changes are leads. Submit a "
                    f"positive receipt with vulnerability_class={kind} and its evidence_id "
                    f"for independent replay ({proof_kind})."
                )
                if kind == "command_injection":
                    # v2: this text sat in an earlier ``elif kind ==
                    # "command_injection"`` branch, which kept command-injection
                    # cells from ever reaching the scoped probe guidance above.
                    block += (
                        " Command injection needs a benign output marker or repeatable timing "
                        "differential against controls. Do not use file reads or outbound "
                        "callbacks as the first proof. A changed status alone is not evidence "
                        "of execution."
                    )
            elif kind == "csrf":
                block += (
                    " This needs an authenticated identity, an operator-approved "
                    "csrf_action_paths entry, an observed readback URL showing the "
                    "written value, and a csrf_cleanup_paths template with __PROWL_NONCE__. "
                    "Call scoped_csrf_assigned with this cell and lease, the form field, "
                    "the readback URL, and the cleanup template. It replays a token-less, "
                    "form-encoded, cross-site request; an anonymous control must not write, "
                    "the session cookie must be SameSite=None, and the canary must appear "
                    "in the readback before cleanup. Submit a positive candidate with "
                    "vulnerability_class=csrf. Without approvals, leave the proof inconclusive."
                )
            elif kind == "race_condition":
                block += (
                    " This needs an operator-approved race_action_paths entry, an observed "
                    "readback URL that lists written records, and a race_cleanup_paths "
                    "cleanup template with __PROWL_NONCE__. Call scoped_race_assigned with "
                    "this cell and lease, the action field, the readback URL, and the "
                    "cleanup template. It enforces the limit in series with a control canary, "
                    "then fires a bounded concurrent burst with a fresh canary; one sequential "
                    "survivor and two or more concurrent survivors in the readback is the "
                    "overrun. A burst of errors or duplicate successes without a readback is "
                    "not proof. Submit a positive candidate with vulnerability_class=race_condition "
                    "and its evidence_id for independent replay. Without the approvals and a "
                    "readback, leave the proof inconclusive."
                )
            elif kind == "graphql":
                block += (
                    " GraphQL check: replay the observed operation as the baseline. Then, "
                    "one at a time: the same operation as another identity or for another "
                    "object id (resolver authorization), and the operation repeated as "
                    "aliases in one document or as a JSON array (a rate limit counted per "
                    "HTTP request lets every copy run). Use a bounded batch with wrong "
                    "values; never brute-force to completion. Close the cell with the "
                    "exchange evidence_id. For proof, test_graphql_batch (mode=limit or "
                    "field_authz; transport=get where GET is accepted) records the receipt "
                    "the verifier repeats. Subscriptions (another user's events), APQ "
                    "registration past a persisted-only allowlist, and persisted vs ad hoc "
                    "authorization go through test_graphql_transport."
                )
            elif kind == "websocket":
                block += (
                    " WebSocket check: send the upgrade (Upgrade: websocket, Connection: "
                    "Upgrade, Sec-WebSocket-Version: 13, Sec-WebSocket-Key) with the "
                    "session and the application's own Origin, then with a foreign Origin "
                    "(compare_requests), and once without the session. 101 for a foreign "
                    "Origin with the victim's session is cross-site WebSocket hijacking; "
                    "a 403 closes the cell tested_clean with that evidence_id. For proof, "
                    "test_websocket_origin records the handshakes and frames as a receipt "
                    "(submit vulnerability_class=cswsh); its exposure field says whether the "
                    "session cookie's SameSite lets another site do it."
                )
            elif kind == "authz":
                block += (
                    " Authorization check: replay this request as a different identity "
                    "(another user's object, or a lower role calling a function only a "
                    "higher role's view offers) with compare_requests against the observed "
                    "identity's request. The other identity's data or the action taking "
                    "effect is the signal; a clean 401/403 closes the cell tested_clean "
                    "with the actor's evidence_id. For proof between two registered "
                    "identities, test_authz_replay (mode=read for an object, mode=function "
                    "with a read-back and the undo request for a function) records the "
                    "receipt the verifier repeats."
                )
            elif kind == "business_logic" and work.get("check") == MASS_ASSIGNMENT_CHECK:
                block += (
                    " Mass-assignment check: send this observed write once more with one "
                    "extra privileged field the client never sent (role, is_admin, owner or "
                    "tenant id, credits, plan) carrying a unique canary, then read the object "
                    "back as the same identity. The canary persisting is the signal; a 200 "
                    "that ignores the field closes the cell tested_clean with the readback "
                    "evidence_id. Restore the original value if the write took."
                )
            elif kind == "business_logic":
                block += (
                    " Business-logic check: replay this observed request with one control "
                    "changed at a time (a negative or oversized count, a client-sent price "
                    "or total, a reused one-use code, a skipped or repeated step) and read "
                    "the resulting state (cart, order, balance). An accepted tamper that "
                    "changes the computed state is the signal; consistent server-side "
                    "rejection or recomputation closes the cell tested_clean with that "
                    "evidence_id. Do not complete a real payment or order."
                )
        if self.js_work:
            if self.js_work.get("test_type") == "dom_xss":
                block += (
                    "\nAssigned DOM XSS lead in observed JavaScript: "
                    f"{self.js_work.get('url', '')}. Source leads: "
                    f"{self.js_work.get('source_leads', '')}; transform leads: "
                    f"{self.js_work.get('transform_leads', '')}; sink leads: "
                    f"{self.js_work.get('sink_leads', '')}. Trace actual data flow from "
                    "query or fragment to an executable sink and prove it with a fresh browser "
                    "nonce in the target origin. Co-located regex matches alone are not a finding."
                )
                if self.js_work.get("xss_next_tests"):
                    block += f" Prior scoped probe suggested: {self.js_work['xss_next_tests']}."
            elif self.js_work.get("test_type") not in {"js_secret_review", "js_dependency_review"}:
                block += (
                    "\nAssigned client-side lead in observed JavaScript: "
                    f"{self.js_work.get('url', '')} "
                    f"class={self.js_work.get('test_type', '')} "
                    f"kind={self.js_work.get('kind', '')}. Source leads: "
                    f"{self.js_work.get('source_leads', '')}; candidate sinks: "
                    f"{self.js_work.get('client_leads', '')}. Reproduce on an observed page "
                    "in the allowed origin using scoped_client_probe_assigned with this "
                    "cell and lease. Show the resulting navigation, request change, DOM "
                    "change, template execution, or prototype change and its security "
                    "impact. Static pattern co-location alone cannot support a finding. "
                    "For a reproducible DOM redirect, client template execution, or "
                    "prototype change, submit a candidate with the exact test_type as "
                    "vulnerability_class, this cell ID, and the browser evidence ID. "
                    "Link, text, and request changes remain leads until impact is demonstrated."
                )
            elif self.js_work.get("test_type") == "js_dependency_review":
                block += (
                    "\nAssigned observed JavaScript dependency: "
                    f"{self.js_work.get('url', '')}. Call scan_assigned_js_dependency "
                    "with this cell and lease, then verify its library/version identity and whether "
                    "the reported vulnerable behavior is reachable. A filename or version "
                    "match alone is a lead, not a finding."
                )
            else:
                block += (
                    "\nAssigned observed JavaScript for this wave: "
                    f"{self.js_work.get('url', '')}. Call scan_assigned_js with this cell and lease; "
                    "scan this file for secrets and sensitive "
                    "client configuration, inspect its routes and sinks, and cite tool evidence. "
                    "Other observed scripts remain open for later waves."
                )
        if self.proof_escalation_id:
            block += (
                f"\nPROOF ESCALATION {self.proof_escalation_id}: strategy="
                f"{self.proof_strategy}. This signal is not a finding. Next proof bar: "
                + "; ".join(self.proof_requirements[:4])
            )
        if self.rewrite_note:
            block = f"{block}\n\n{self.rewrite_note}"
        if self.brain_slice:
            block = f"{block}\n\n{self.brain_slice}"
        # Inject short Burp-style procedure packs for open methodology cards
        try:
            from app.services.agent.methodology_procedures import (
                format_procedures_for_prompt,
                topic_ids_for_methodologies,
                topic_ids_for_test_type,
            )

            procs = format_procedures_for_prompt(self.methodology_ids, limit=3)
            if procs:
                block = f"{block}\n\n{procs}"
            assigned_type = (
                self.parameter_work.get("test_type")
                or self.js_work.get("test_type")
                or ""
            )
            topic_ids = (
                topic_ids_for_test_type(assigned_type)
                if assigned_type else topic_ids_for_methodologies(self.methodology_ids)
            )
            topic_procs = format_procedures_for_prompt(topic_ids, limit=2)
            if topic_procs:
                block = f"{block}\n\n{topic_procs}"
        except Exception:
            pass
        return block


def directives_from_hypotheses(
    *,
    brain: Any,
    profiles_by_name: Dict[str, Any],
    specialists: Iterable[str],
    default_target: str = "",
    task_leases: Optional[Dict[str, Any]] = None,
    coverage_leases: Optional[Dict[str, Any]] = None,
) -> Dict[str, OperationDirective]:
    """Build per-specialist directives from open/in_progress hypotheses."""
    open_hyps = [
        h for h in getattr(brain, "hypotheses", []) or []
        if getattr(h, "status", "") in ("open", "in_progress")
    ]
    limits = current_autonomy_limits.get()
    out: Dict[str, OperationDirective] = {}
    for name in specialists:
        profile = profiles_by_name.get(name)
        if not profile:
            continue
        lease = (task_leases or {}).get(name)
        leased_hypothesis_id = str(
            getattr(lease, "hypothesis_id", "")
            or (lease.get("hypothesis_id", "") if isinstance(lease, dict) else "")
        )
        lease_id = str(
            getattr(lease, "id", "")
            or (lease.get("id", "") if isinstance(lease, dict) else "")
        )
        coverage_lease = (coverage_leases or {}).get(name)
        coverage_cell_id = str(
            getattr(coverage_lease, "coverage_cell_id", "")
            or (
                coverage_lease.get("coverage_cell_id", "")
                if isinstance(coverage_lease, dict)
                else ""
            )
        )
        coverage_lease_id = str(
            getattr(coverage_lease, "id", "")
            or (coverage_lease.get("id", "") if isinstance(coverage_lease, dict) else "")
        )
        coverage_cell = next(
            (
                cell
                for cell in (getattr(brain, "coverage_cells", None) or [])
                if cell.get("id") == coverage_cell_id
            ),
            {},
        )
        parameter_work: Dict[str, str] = {}
        prior_xss = coverage_cell.get("xss_trace") or {}
        prior_xss = prior_xss if isinstance(prior_xss, dict) else {}
        next_xss = str(prior_xss.get("next_tests") or "")[:200]
        # v2: a passive-lead endpoint cell (s8) is an endpoint cell too: it
        # gets the same class guidance and write annotation.
        endpoint_cell = coverage_cell.get("source") in {"surface_applicability", "passive_lead"}
        if coverage_cell.get("source") == "parameter_inventory" or endpoint_cell:
            location, _, parameter_name = str(coverage_cell.get("parameter") or "").partition(":")
            if parameter_name or endpoint_cell:
                parameter_work = {
                    "method": str(coverage_cell.get("method") or "GET"),
                    "host": str(coverage_cell.get("host") or ""),
                    "path": str(coverage_cell.get("path") or "/"),
                    "location": "endpoint" if endpoint_cell else location,
                    "name": parameter_name,
                    "identity": str(coverage_cell.get("identity") or "anonymous"),
                    "capture_id": str(coverage_cell.get("capture_id") or ""),
                    "test_type": str(coverage_cell.get("test_type") or ""),
                    "check": str(coverage_cell.get("check") or ""),
                    "value_type": str(coverage_cell.get("value_type") or ""),
                    "xss_next_tests": next_xss,
                    "scoped_capture_id": (
                        str(coverage_cell.get("capture_id") or "")
                        if scoped_replay_eligible(coverage_cell)
                        else ""
                    ),
                }
        js_work: Dict[str, str] = {}
        if coverage_cell.get("source") == "js_inventory" and coverage_cell.get("script_url"):
            js_work = {
                "url": str(coverage_cell["script_url"]),
                "capture_id": str(coverage_cell.get("capture_id") or ""),
                "test_type": str(coverage_cell.get("test_type") or ""),
                "kind": str(coverage_cell.get("script_kind") or "external"),
                "source_leads": str(coverage_cell.get("source_leads") or "")[:300],
                "transform_leads": str(coverage_cell.get("transform_leads") or "")[:200],
                "sink_leads": str(coverage_cell.get("sink_leads") or "")[:300],
                "xss_next_tests": next_xss,
                "client_leads": str(coverage_cell.get("client_leads") or "")[:300],
            }
        proof_escalation_id = str(coverage_cell.get("proof_escalation_id") or "")
        proof_escalation = next(
            (
                row
                for row in (getattr(brain, "proof_escalations", None) or [])
                if row.get("id") == proof_escalation_id
            ),
            {},
        )
        matched = [h for h in open_hyps if getattr(h, "specialist", None) == name]
        if leased_hypothesis_id:
            matched = [h for h in open_hyps if h.id == leased_hypothesis_id]
        # Combined injection lane still inherits XSS/SQLi/SSRF methodology cards.
        if name == "injection" and not leased_hypothesis_id:
            related = [
                h
                for h in open_hyps
                if getattr(h, "specialist", None) in ("xss", "sqli", "ssrf")
            ]
            seen = {id(h) for h in related}
            matched = related + [h for h in matched if id(h) not in seen]
        elif not leased_hypothesis_id and name in ("xss", "sqli", "ssrf") and not any(
            getattr(h, "cwe_ids", None) or getattr(h, "methodology_id", None) for h in matched
        ):
            matched = matched + [
                h for h in open_hyps if getattr(h, "specialist", None) == "injection"
            ]
        if (parameter_work or js_work) and not leased_hypothesis_id:
            matched = []
        if matched:
            h0 = matched[0]
            # Combine tests when multiple methodology cards map to one specialist
            if len(matched) > 1:
                goal = f"{h0.title} (+{len(matched) - 1} more methodologies)"
                test = " | ".join(
                    f"{h.id}: {h.test}; PASS: {h.pass_criteria}; KILL: {h.kill_criteria}"
                    for h in matched
                )
                assumption = " | ".join(
                    (h.assumption or "")[:120] for h in matched[:3] if h.assumption
                )
            else:
                goal = h0.title
                assumption = h0.assumption
                test = h0.test
            pass_c = "Evaluate each card independently; cite its own HTTP evidence IDs"
            kill_c = "Apply the individual card criteria; omitted tests remain open"
            hyp_ids = [h.id for h in matched]
            method_ids = [
                getattr(h, "methodology_id", "") for h in matched if getattr(h, "methodology_id", "")
            ]
            cwes: List[str] = []
            capecs: List[str] = []
            owasps: List[str] = []
            for h in matched:
                for c in getattr(h, "cwe_ids", None) or []:
                    if c not in cwes:
                        cwes.append(c)
                for c in getattr(h, "capec_ids", None) or []:
                    if c not in capecs:
                        capecs.append(c)
                ow = getattr(h, "owasp", "") or ""
                if ow and ow not in owasps:
                    owasps.append(ow)
            priority = h0.priority
            target = h0.target or default_target or ""
        else:
            goal = profile.role.split(".")[0][:200]
            assumption = ""
            test = ""
            pass_c = "Demonstrable impact with concrete evidence"
            kill_c = "No impact after lane-appropriate probes"
            hyp_ids = []
            method_ids = []
            cwes = []
            capecs = []
            owasps = []
            priority = "medium"
            target = default_target or ""
        allowed_tools = list(profile.allowed_tools)
        if parameter_work and not parameter_work.get("scoped_capture_id"):
            allowed_tools = [
                tool for tool in allowed_tools
                if tool not in {"scoped_assessment_probe_assigned", "scoped_assessment_candidate"}
            ]
        out[name] = OperationDirective(
            specialist=name,
            epithet=getattr(profile, "epithet", None) or epithet_for(name),
            target=target,
            goal=goal,
            assumption=assumption,
            test=test,
            pass_criteria=pass_c,
            kill_criteria=kill_c,
            allowed_tools=allowed_tools,
            hypothesis_ids=hyp_ids,
            methodology_ids=method_ids,
            cwe_ids=cwes,
            capec_ids=capecs,
            owasp=owasps,
            max_iterations=int(getattr(profile, "max_iterations", 6) or 6),
            max_tool_calls=limits.max_specialist_tool_calls if limits else 0,
            max_seconds=limits.max_specialist_seconds if limits else 0,
            allowed_hosts=list(limits.allowed_hosts) if limits else [],
            allowed_identities=list(limits.allowed_identities) if limits else [],
            allowed_actions=list(limits.allowed_actions) if limits else [],
            max_requests=limits.max_specialist_requests if limits else 0,
            max_parallel_tool_calls=limits.max_parallel_tool_calls if limits else 0,
            interval_ms=limits.specialist_interval_ms if limits else 0,
            max_spend_usd=limits.max_specialist_spend_usd if limits else 0.0,
            priority=priority,
            lease_id=lease_id,
            coverage_cell_id=coverage_cell_id,
            coverage_lease_id=coverage_lease_id,
            parameter_work=parameter_work,
            js_work=js_work,
            lead_packet=lead_packet_for_cell(coverage_cell) if coverage_cell else {},
            proof_escalation_id=proof_escalation_id,
            proof_strategy=str(proof_escalation.get("strategy") or ""),
            proof_requirements=list(proof_escalation.get("requirements") or []),
        )
        try:
            from app.services.agent.penetration_task_graph import format_executor_slice

            out[name].brain_slice = format_executor_slice(
                brain, name, hypothesis_id=leased_hypothesis_id
            )
        except Exception:
            pass
    return out


def merge_directive_into_mission(mission: str, directive: Optional[OperationDirective]) -> str:
    if not directive:
        return mission
    block = directive.to_prompt_block()
    return f"{mission.strip()}\n\n{block}"


def annotate_write_permission(directives: Dict[str, OperationDirective], manager: Any) -> None:
    """Mark each state-changing endpoint assignment ``writes=open|closed`` (s9).

    Uses the same rule the transports enforce (assessment_scope.
    assert_method_allowed), so the directive tells a specialist whether its
    write will be refused before it spends turns finding out. Nothing is
    opened here.
    """
    from app.services.agent.assessment_scope import assert_method_allowed

    for directive in (directives or {}).values():
        work = getattr(directive, "parameter_work", None)
        if not isinstance(work, dict) or work.get("location") != "endpoint":
            continue
        method = str(work.get("method") or "GET").upper()
        if method not in {"POST", "PUT", "PATCH", "DELETE"}:
            continue
        try:
            assert_method_allowed(manager, "https://scope.invalid" + str(work.get("path") or "/"),
                                  method)
        except ValueError:
            work["writes"] = "closed"
        else:
            work["writes"] = "open"

