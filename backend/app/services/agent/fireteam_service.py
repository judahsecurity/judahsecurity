"""
Fireteam / Scatter-Gather ReAct pattern.

Joshua (orchestrator) only *schedules*. This module runs N short-lived
specialist executors in parallel. Each gets:

    * A tightly-scoped role and allowlist
    * An operation directive + brain slice (not the full engagement dump)
    * A fresh context window

Each specialist returns an ``ExecutorSummary`` contract (verdict / evidence /
spawn). The Penetration Task Graph is the planner; auto-prompter rewrites a
failed hunter instead of looping the same prompt.
"""

from __future__ import annotations

import asyncio
import inspect
import json
import logging
import re
import time
import uuid
from dataclasses import dataclass, field
from datetime import datetime
from typing import TYPE_CHECKING, Any, Awaitable, Callable, Dict, Iterable, Optional, Tuple

from app.services.agent.llm_content import llm_text
from urllib.parse import urlsplit

from langchain_core.messages import AIMessage, HumanMessage, SystemMessage

from app.services.agent.prompt_cache import conversation_breakpoints

if TYPE_CHECKING:
    from app.services.agent.operation_directive import OperationDirective

logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# Built-in specialist profiles
# ---------------------------------------------------------------------------


@dataclass
class SpecialistProfile:
    name: str
    role: str
    allowed_tools: list[str]
    max_iterations: int = 6
    max_tools_per_iteration: int = 4
    system_prompt_suffix: str = ""
    epithet: str = ""  # Aegis pantheon display name (Samson, Daniel, …)
    # model_router task: recon (cheap) vs offensive (flagship proof)
    llm_task: str = "offensive"
    # Set from an org agent definition (agent_definitions.py, f5). Defaults
    # keep the built-in behaviour.
    run_seconds: int = 0
    web_search: Optional[bool] = None
    interactive_shell: Optional[bool] = None
    llm_profile_id: Optional[int] = None
    wrapup_prompt: str = ""
    wrapup_turns: int = 0
    description: str = ""
    custom: bool = False

    def __post_init__(self) -> None:
        if not self.epithet:
            try:
                from app.services.agent.aegis_pantheon import epithet_for

                self.epithet = epithet_for(self.name)
            except Exception:
                self.epithet = self.name.replace("_", " ").title()


DEFAULT_SPECIALISTS: list[SpecialistProfile] = [
    SpecialistProfile(
        name="web_recon",
        role=(
            "Passive web reconnaissance specialist. Enumerate assets, "
            "technologies, exposed ports and HTTP surface."
        ),
        allowed_tools=[
            "query_assets",
            "query_ports",
            "query_technologies",
            "analyze_attack_surface",
            "execute_httpx",
            "execute_naabu",
            "execute_subfinder",
            "execute_subfaster",
            "execute_crtsh",
            "execute_dnsx",
            "execute_uncover",
            "execute_whatweb",
            "execute_wappalyzer",
            "execute_katana",
            "execute_gau",
            "execute_feroxbuster",
        ],
        max_iterations=8,
        llm_task="recon",
    ),
    SpecialistProfile(
        name="content_api",
        role=(
            "Content and API discovery specialist. When the page is 404, login-only, "
            "or thin: directory brute-force, crawl JS, mine parameters, find undocumented "
            "APIs. A 404 is not 'nothing else is available'."
        ),
        allowed_tools=[
            "query_assets",
            "get_api_operation_inventory",
            "execute_katana",
            "execute_gau",
            "execute_waybackurls",
            "execute_deep_crawl",
            "execute_interceptor",
            "execute_ffuf",
            "execute_feroxbuster",
            "execute_kiterunner",
            "execute_arjun",
            "spawn_recon_workers",
            "list_recon_workers",
            "discover_parameters",
            "ingest_urls_into_map",
            "create_scan",
            "mutate_list",
            "list_captured_requests",
            "plan_intruder_mutations",
            "mutate_captured_request",
            "fingerprint_api",
            "extract_js_endpoints",
            "fetch_lazy_chunks",
            "scan_js_sinks",
        ],
        max_iterations=12,
        llm_task="recon",
    ),
    SpecialistProfile(
        name="js_secrets",
        role=(
            "JavaScript recon specialist. Extract endpoints from bundles, "
            "find secrets (hostname-keyed OAuth maps, CWE-321 client HMAC via "
            "Object.keys join, MQTT/RFID ICS creds), then prove impact."
        ),
        allowed_tools=[
            "query_assets",
            "scan_assigned_js",
            "scan_js_urls_for_secrets",
            "fetch_lazy_chunks",
            "extract_js_endpoints",
            "scan_js_sinks",
            "ingest_urls_into_map",
            "execute_retirejs",
            "execute_gitleaks",
            "execute_hermes",
            "execute_curl",
            "execute_httpx",
            "execute_browser",
            "execute_interactsh",
            "run_custom_probe",
            "mutate_list",
            "get_engagement_brain",
            "add_engagement_credential",
            "queue_finding_followups",
            "record_surface_coverage",
            "update_hypothesis",
            "sanitize_evidence",
            "validate_finding",
            "submit_finding_candidate",
            "save_note",
            "create_scan",
        ],
        max_iterations=12,
        llm_task="recon",
        system_prompt_suffix=(
            "When an observed script is assigned, call scan_assigned_js with its coverage "
            "cell and lease first; then inspect its endpoints and sinks. Fetch lazy chunks (dry_run then "
            "download) on webpack/Vite/Next/Angular "
            "runtime bundles, then extract_js_endpoints, ingest_urls_into_map, then secrets. "
            "Hunt first-party /_next/static/chunks/*.js, Angular main-es2015.*.js, and "
            "main.*.js (often 5–10MB — do not skip). "
            "CWE-321: scan_js_urls_for_secrets client_signing_findings reconstructs "
            "Object.keys(obj).join('') / for-in HMAC-SHA256 keys (iLens this.waste) and "
            "MQTT/RFID creds. SUBMIT on public reconstruction + HmacSHA256/HS256 in the "
            "same unauth bundle. Live token accept is extra; backend timeout is NOT a kill. "
            "Stash hmac_key / mqtt / rfid via add_engagement_credential. Do not brute brokers. "
            "Also hunt hostname-keyed config objects (prod/dev/qa → client_id + client_secret). "
            "OAuth credentials are often sent as client_id/client_secret HTTP headers, not Bearer. "
            "Sandbox/admin UIs commonly ship PRODUCTION pairs — stash all envs, redact in evidence. "
            "For OAuth: prove impact with ONE read-only API call (count + 1-2 redacted sample fields). "
            "Do not paginate or bulk-export. Call prod APIs only if in scope. "
            "On hit: add_engagement_credential + "
            "queue_finding_followups(vuln_type='js_secrets'). "
            "Also hunt EmailJS: emailjs_userid / emailjs_serviceid / emailjs_templateid "
            "(or service_id: service_*). Prove with ONE browser-context POST to "
            "https://api.emailjs.com/api/v1.0/email/send using execute_interactsh "
            "payload_email (aegis@<payload_domain>) — never Canarytokens, never customer "
            "employees or arbitrary recipients. curl 403 from missing Origin is NOT a kill; retry execute_browser. "
            "Max one canary per template (cap two). "
            "Write description + impact + assets + remediation (rotate HMAC key, MQTT/RFID, "
            "ALL env pairs, EmailJS user_id, and any client encryption_key — file encryption_key "
            "as its own Critical CWE-321 card, not an EmailJS footnote; never ship secrets to "
            "the browser — server-side signing/proxy; EmailJS origin allowlist + rate limit). "
            "CWE-321 / CWE-798 / CWE-312 / CWE-540."
        ),
    ),
    SpecialistProfile(
        name="vuln_triage",
        role=(
            "Vulnerability triage specialist. Correlate findings with CVEs, "
            "exploit availability and blast radius. Never exploits anything."
        ),
        allowed_tools=[
            "query_vulnerabilities",
            "get_asset_details",
            "search_cve",
            "search_vulnx",
            "vulnx_query",
            "check_cve_applicability",
            "fingerprint_passive_stack",
            "analyze_attack_surface",
            "rank_attack_surface",
            "record_surface_coverage",
        ],
        llm_task="recon",
    ),
    SpecialistProfile(
        name="cms_followup",
        role=(
            "CMS follow-up specialist. Investigate fingerprinted core, plugin, theme, "
            "and configuration leads while application-input hunters run."
        ),
        allowed_tools=[
            "fingerprint_passive_stack",
            "check_cve_applicability",
            "execute_cmseek",
            "execute_wpscan",
            "search_cve",
            "search_vulnx",
            "vulnx_query",
            "execute_curl",
            "execute_browser",
            "compare_requests",
            "get_engagement_brain",
            "submit_finding_candidate",
            "update_hypothesis",
            "queue_finding_followups",
            "save_note",
        ],
        max_iterations=8,
        llm_task="recon",
        system_prompt_suffix=(
            "Use the observed CMS fingerprint and exact scoped host. Research only "
            "components and versions supported by response evidence; an unversioned "
            "label is a lead, not a finding. Investigate public plugin/theme files and "
            "CMS configuration exposures with bounded requests. On WordPress, Joshua "
            "separately runs the passive CVE map, REST user enumeration, and admin-ajax "
            "checks; focus on distinct plugin/theme/configuration follow-ups. "
            "Submit a candidate only with a matched affected range or reproduced "
            "configuration impact, including URL and evidence. Independent verification "
            "will confirm or refute it. Record uncertain leads as notes."
        ),
    ),
    SpecialistProfile(
        name="secrets_hunter",
        role=(
            "Secrets & credential exposure specialist. Focus on leaked keys, "
            "exposed source maps, github secrets, and dependency-confusion."
        ),
        allowed_tools=[
            "execute_hermes",
            "execute_argus",
            "scan_js_urls_for_secrets",
            "execute_gitleaks",
            "query_assets",
        ],
    ),
    SpecialistProfile(
        name="cloud_audit",
        role=(
            "Cloud / CSPM specialist. Look for AWS/Azure/GCP misconfig, "
            "exposed buckets, IAM issues."
        ),
        allowed_tools=[
            "query_assets",
            "execute_themis",
            "execute_curl",
            "probe_registry_anonymous",
            "validate_finding",
            "submit_finding_candidate",
            "queue_finding_followups",
            "search_cve",
            "analyze_attack_surface",
        ],
    ),
    SpecialistProfile(
        name="graphql_api",
        role=(
            "GraphQL / API specialist. Find GraphQL endpoints, probe them "
            "for introspection, verbose errors, CSRF, batching DoS."
        ),
        # v2: graphql coverage cells route here (vulnerability_catalog), so
        # the lane holds the captured-request and replay tools a resolver
        # authorization or batching check needs, besides compare_requests.
        allowed_tools=[
            "get_api_operation_inventory",
            "execute_schemathesis",
            "execute_astf",
            "execute_kiterunner",
            "execute_curl",
            "compare_requests",
            "list_captured_requests",
            "replay_http_request",
            "mutate_captured_request",
            "run_custom_probe",
            # v3: batch vs single-operation limits, and a field refused alone but
            # returned inside a batch; its receipt is the proof the verifier repeats.
            "test_graphql_batch",
            # w1: subscriptions, APQ registration, persisted vs ad hoc authz.
            "test_graphql_transport",
            "create_scan",
            "query_assets",
            "record_surface_coverage",
            "update_hypothesis",
            "queue_finding_followups",
            "validate_finding",
            "submit_finding_candidate",
        ],
        system_prompt_suffix=(
            "Batching and per-operation authorization go through test_graphql_batch "
            "(mode=limit: the observed operation with {{canary}} in place of the guessed "
            "argument, count and style; mode=field_authz: field_query, companion, data_path). "
            "On proof_confirmed submit its receipt (graphql_batching, or authorization for "
            "field_authz). transport=get sends the batch as GET ?query= where the server takes "
            "it (queries only). Subscriptions, persisted queries and APQ go through "
            "test_graphql_transport (mode=subscription: the owner's subscription document, "
            "owner, actor; mode=apq: one read-only selection; mode=persisted_authz: query, "
            "persisted_id_field, persisted_id, data_path); submit authorization "
            "(subscription, persisted_authz) or graphql_persisted_query (apq) with its receipt. "
            "A leased graphql cell: replay the observed operation as the baseline, then "
            "test one thing at a time. Resolver authorization: the same query as another "
            "identity or against another object id (compare_requests). Rate limits on "
            "batching: send the observed mutation once, then N copies as aliases in one "
            "document or as a JSON array; a limit counted per HTTP request instead of per "
            "operation lets every copy run. Use a wrong value for brute-force style "
            "operations and stop at a bounded batch (at most 50 operations). Close the "
            "cell with record_surface_coverage and the exchange evidence_id."
        ),
    ),
    SpecialistProfile(
        name="takeover",
        role=(
            "Subdomain takeover specialist. Hunt dangling CNAMEs and "
            "provider fingerprints; only report confirmed/likely takeovers."
        ),
        allowed_tools=[
            "query_assets",
            "execute_dnsx",
            "execute_subfinder",
            "create_scan",
            "execute_nuclei",
        ],
    ),
    # ── Attack specialists (spawned from capability map after browser walkthrough) ──
    SpecialistProfile(
        name="app_mapper",
        role=(
            "Application mapper. You already have a browser capability map. "
            "Summarize features, trust boundaries, and the highest-value hunt "
            "queue. Do not spray scanners — reason about what a tester would try next."
        ),
        allowed_tools=[
            "query_assets",
            "analyze_attack_surface",
            "rank_attack_surface",
            "save_note",
            "execute_curl",
            "list_captured_requests",
            "fingerprint_api",
            "mutate_list",
            "record_surface_coverage",
        ],
        max_iterations=4,
        llm_task="recon",
        system_prompt_suffix=(
            "Output a ranked hunt queue with concrete URLs/forms/APIs from the mission. "
            "Call save_note(category='artifact') with the map summary."
        ),
    ),
    SpecialistProfile(
        name="auth_logic",
        role=(
            "Auth / session specialist. Probe login, session cookies, tokens (JWT, "
            "OAuth/SAML), CSRF, WebSocket handshakes (auth on upgrade, foreign Origin) "
            "and forced browsing using concrete endpoints from the capability map and "
            "open engagement hypotheses. Object- and function-level authorization "
            "cells belong to api_authz."
        ),
        allowed_tools=[
            "get_api_operation_inventory",
            "execute_browser",
            "execute_httpx",
            "bypass_403",
            "test_saml_sso",
            "execute_jwt",
            "scoped_race_assigned",
            "scoped_csrf_assigned",
            "scoped_jwt_probe",
            "scoped_jwt_key_url_probe",
            "compare_requests",
            # v2: websocket cells route here; a handshake re-read (with and
            # without the session) is a plain replay.
            "replay_http_request",
            "list_captured_requests",
            "mutate_captured_request",
            "run_custom_probe",
            # v3: victim-cookie handshakes under own / foreign / null Origin plus an
            # anonymous one; its receipt is the cswsh proof the verifier repeats.
            "test_websocket_origin",
            "record_surface_coverage",
            "add_engagement_credential",
            "queue_finding_followups",
            "update_hypothesis",
            "log_engagement_approach",
            "save_note",
            "validate_finding",
            "submit_finding_candidate",
        ],
        max_iterations=12,
        system_prompt_suffix=(
            "Prefer compare_requests (anonymous vs supplied test identities). "
            "Login username/password (or JSON /login body) is also an injection surface — "
            "spawn sqli for error/boolean/time canaries; do not treat login as creds-only. "
            "Never invent credentials. Credential testing needs explicit operator authorization "
            "and belongs to credential_assault (Samson), not this specialist. "
            "ASP.NET SaveSettings: missing [Authorize] is sibling 401 vs unauth 200 void — "
            "hand to api_authz; queue_finding_followups(vuln_type='unauth_settings_write'). "
            "djoser reset_email: unauth 204 vs set_password 401 — hand to auth_logic; "
            "queue_finding_followups(vuln_type='email_change_ato'). One canary; do not "
            "complete ATO on a real mailbox. "
            "A leased websocket cell: send the upgrade (Upgrade: websocket, "
            "Connection: Upgrade, Sec-WebSocket-Version: 13, a Sec-WebSocket-Key) with the "
            "session and the app's own Origin as baseline, and with a foreign Origin as "
            "mutant (compare_requests). 101 for the foreign Origin with the session is "
            "cross-site WebSocket hijacking; 403 for it closes the cell tested_clean. "
            "For proof run test_websocket_origin(url, identity=<victim>) and, on "
            "proof_confirmed, submit vulnerability_class='cswsh' with its receipt."
        ),
    ),
    SpecialistProfile(
        name="credential_assault",
        role=(
            "Credential assault specialist (Samson). Prove default/weak/known credentials on "
            "mapped login forms with tiny lists; stash working creds and enqueue post-auth chains."
        ),
        allowed_tools=[
            "execute_httpx",
            "execute_curl",
            "execute_browser",
            "test_credential_spray",
            "execute_hydra",
            "execute_brutus",
            "add_engagement_credential",
            "queue_finding_followups",
            "update_hypothesis",
            "log_engagement_approach",
            "validate_finding",
            "submit_finding_candidate",
            "save_note",
        ],
        max_iterations=8,
        system_prompt_suffix=(
            "Tiny lists only (defaults / known product creds). Grafana: admin:prom-operator "
            "(kube-prometheus-stack), then admin:admin / admin:grafana. CouchDB: admin:admin, "
            "admin:password, couchdb:couchdb (nuclei couchdb-default-login). Prefer "
            "execute_brutus validation; use hydra -f only as a fallback. Never select mass "
            "mode unless the user explicitly requested mass brute forcing. "
            "On hit: add_engagement_credential + queue_finding_followups(vuln_type='default_login') "
            "+ validate_finding before submit_finding_candidate. Login is a foothold — coverage proves "
            "privileged APIs. Never invent credentials; no rockyou. "
            "Keycloak: POST /auth/realms/master/protocol/openid-connect/token "
            "grant_type=password client_id=admin-cli with NO client_secret. invalid_grant "
            "proves the public password grant. At most 8 fake-password attempts for lockout/"
            "429 — then stop. Tiny defaults only (admin:admin, admin:password, admin:keycloak). "
            "queue_finding_followups(vuln_type='keycloak_password_grant'). Master is highest impact."
        ),
    ),
    SpecialistProfile(
        name="api_authz",
        role=(
            "API authorization specialist. Test captured first-party APIs for IDOR, "
            "function-level authorization (BFLA), verb tampering, missing auth, and "
            "mass assignment on concrete paths."
        ),
        allowed_tools=[
            "get_api_operation_inventory",
            "fingerprint_api",
            "execute_httpx",
            "execute_kiterunner",
            "execute_schemathesis",
            "execute_astf",
            "discover_parameters",
            "execute_arjun",
            "scoped_jwt_probe",
            "compare_requests",
            # s9: mass-assignment cells need a plain write and a read-back of
            # the object (record_surface_coverage cites the read-back).
            "replay_http_request",
            # v1: control + extra-field write with read-backs and restore; its
            # receipt is the mass_assignment_readback proof.
            "test_logic_tamper",
            # v4: cors cells route here (the cors_credentials hunt, both CORS
            # methodology cards and passive cors leads already did).
            "scoped_cors_probe_assigned",
            # v4: the identity-matrix plan compares the baseline and actor
            # exchanges offline; reads the session evidence store, sends nothing.
            "diff_identity",
            # v3: owner vs actor vs anonymous replay (IDOR/BOLA read) and the
            # owner-only function attempt with read-back and undo (BFLA).
            "test_authz_replay",
            "mutate_captured_request",
            "list_captured_requests",
            "plan_intruder_mutations",
            "run_intruder_batch",
            "run_custom_probe",
            "record_surface_coverage",
            "update_hypothesis",
            "queue_finding_followups",
            "log_engagement_approach",
            "validate_finding",
            "submit_finding_candidate",
            "save_note",
        ],
        max_iterations=12,
        system_prompt_suffix=(
            "Start with get_api_operation_inventory and fingerprint_api; prioritize browser-captured "
            "operations, then validate static JavaScript leads. Use capture references and "
            "parameter names to plan bounded authorization and input checks. "
            "Prove with compare_requests across identities/object IDs. "
            "Status 200 alone is not a finding — show other-user fields. "
            "For a proof receipt run test_authz_replay: mode=read (owner, actor, the owner's "
            "GET url, optional actor_own_url) for IDOR/BOLA; mode=function (the owner-only "
            "write, readback_url/readback_field, and the cleanup request that undoes it) for "
            "BFLA. On proof_confirmed submit vulnerability_class='authorization' with it. "
            "Leased authz cells (identity matrix, captured references) are yours: "
            "object level (identity B reads or writes A's object) and function level "
            "(a lower-role identity calls an action only a higher role's view links, "
            "e.g. a manage/suspend/approve endpoint). Replay as the cell's identity "
            "with compare_requests against the baseline identity's request; a clean "
            "401/403 closes the cell tested_clean with the actor's evidence_id. "
            "OpenAPI/DRF (GET /api/schema/ or swagger.json): count request serializers "
            "where id, created, updated, user, owner, schedule, periodic_task are writable "
            "(not readOnly). SUBMIT on that schema even if writes 500 / DB down. "
            "List descriptions that say 'all users' / 'shared across' are missing isolation. "
            "One bounded canary write if the DB is up — do not enable ICS schedules or dump "
            "OT/ICS asset trees. queue_finding_followups(vuln_type='mass_assignment'). "
            "Kill only if fields are readOnly / extra_kwargs or object-level 403. "
            "A leased business_logic cell with check=mass_assignment is yours: run "
            "test_logic_tamper(mode='mass_assignment') on the observed write (or its "
            "stubbed-harvest shape) with one extra privileged field and a unique canary "
            "value, plus the GET that reads the object back. It sends the control, the "
            "tamper and the read-backs, and restores the field. Close the cell with "
            "record_surface_coverage citing an exchange evidence_id from its steps; on "
            "proof_confirmed submit vulnerability_class='mass_assignment' with the receipt. "
            "Unauth account lookup: schema security: {} on /api/auth/account/?email= "
            "plus is_staff/role, or compare_requests sibling 401 vs lookup 200/404/500. "
            "One canary email (aegis-enum-canary@example.invalid) — do not spray. "
            "DB down or 404 existence oracle is SUBMIT Critical. Do not claim a 200 "
            "role body unless stdout has it. "
            "queue_finding_followups(vuln_type='unauth_account_lookup'). "
            "Unauth settings write: compare_requests protected write 401 vs POST "
            "/api/Settings/SaveSettings 200 Content-Length: 0 (void) with "
            "use_auth_session=false. GET 500 is SUBMIT. "
            "One canary key (aegis-verify-*); do not replace production settings. "
            "queue_finding_followups(vuln_type='unauth_settings_write'). "
            "Auth header bypass: no Authorization vs Bearer aegis-invalid — SUBMIT if "
            "no-header is 200/400 AND invalid-bearer is 401. 400 missing-params is a bypass. "
            "queue_finding_followups(vuln_type='auth_header_bypass'). "
            "Socket.IO get_stream: Engine.IO polling + fabricated siteId → url_key. "
            "Do not fetch video; do not send null crash loops. "
            "queue_finding_followups(vuln_type='socketio_idor'). "
            "ML train/delete: self-reg JWT often has no RBAC. Do not delete production models. "
            "queue_finding_followups(vuln_type='ml_pipeline_rbac'). "
            "CORS: canary Origin (not evil.com) vs none. SUBMIT if ACAO echoes AND "
            "credentials=true. OPTIONS preflight Authorization+POST. Keycloak: repeat on "
            "token, userinfo, /auth/admin/realms/<realm>/users — header proof is enough; "
            "do not dump users; webOrigins explicit or '+', never '*'. "
            "queue_finding_followups(vuln_type='cors_credentials'). "
            "A leased cors cell: scoped_cors_probe_assigned on that cell and lease "
            "(no-Origin control vs a never-seen nonce origin); submit "
            "vulnerability_class='cors' only from its positive receipt. "
            "Keycloak admin-cli: if CORS is proven, queue_finding_followups("
            "vuln_type='keycloak_password_grant') — do not spray passwords."
        ),
    ),
    SpecialistProfile(
        name="host_tenant",
        role=(
            "Host-header / tenant-isolation specialist. Keep the same session and mutate "
            "Host or X-Forwarded-Host toward a peer tenant to prove cross-tenant access."
        ),
        allowed_tools=[
            "compare_requests",
            "execute_curl",
            "replay_http_request",
            "mutate_captured_request",
            "update_hypothesis",
            "queue_finding_followups",
            "log_engagement_approach",
            "validate_finding",
            "submit_finding_candidate",
            "save_note",
        ],
        max_iterations=8,
        system_prompt_suffix=(
            "Baseline = tenant A host + session A. Mutant = peer tenant Host/X-Forwarded-Host "
            "with the SAME cookies. PASS only if tenant B data appears. "
            "Kill on vhost reject or unchanged tenant A body. "
            "On proven: queue_finding_followups(vuln_type='host_header')."
        ),
    ),
    SpecialistProfile(
        name="business_logic",
        role=(
            "Business-logic specialist. Abuse workflows: step skipping, price/quantity "
            "tamper, mass assignment, insecure state transitions on mapped forms/APIs."
        ),
        # s9: business_logic and race_condition coverage cells route here, so
        # the lane holds the tools that close them: record_surface_coverage for
        # every cell, scoped_race_assigned for race cells, the operation and
        # capture inventories to find the observed (or stubbed-harvest) request
        # shape. Writes still pass assessment_scope.assert_method_allowed: nothing
        # here opens a write the run's policy keeps closed.
        allowed_tools=[
            "get_api_operation_inventory",
            "list_captured_requests",
            "compare_requests",
            "replay_http_request",
            "mutate_captured_request",
            "run_custom_probe",
            "execute_curl",
            "execute_browser",
            "scoped_race_assigned",
            # x1: synchronized race burst (last-byte / h2 single packet); a race
            # cell closes tested_clean only on its receipt.
            "test_race_condition",
            # v1: control vs tampered write, read back from the same state, restored.
            "test_logic_tamper",
            "record_surface_coverage",
            "update_hypothesis",
            "queue_finding_followups",
            "log_engagement_approach",
            "validate_finding",
            "submit_finding_candidate",
            "save_note",
        ],
        max_iterations=8,
        system_prompt_suffix=(
            "Start from cells opened by evidence: value_traits money, count, "
            "negative_number or one_use_code in the parameter inventory, and passive "
            "leads for running totals, objects returned whole after a write, or an "
            "object moving between states. "
            "Mutate one control at a time. Demonstrate expected vs actual state; "
            "do not complete fraudulent transactions — prove the bypass. "
            "A leased race_condition cell goes through scoped_race_assigned (operator-"
            "approved action path, observed readback, cleanup template); otherwise use "
            "test_race_condition (synchronized burst; reads on the same barrier; a cleanup "
            "request) and never emulate a race with sequential requests or threads. A "
            "race_condition cell closes tested_clean only with its receipt_id. A price, "
            "quantity, coupon or state tamper goes through test_logic_tamper(mode='workflow'): "
            "the observed write and body, the one field to tamper, tamper_value, the GET that "
            "shows the resulting total/balance/state (readback_url, readback_field) and, for a "
            "POST that adds something, the request that undoes it (cleanup). On "
            "proof_confirmed submit vulnerability_class='business_logic' with the receipt. "
            "Close every "
            "leased cell with record_surface_coverage and the live exchange evidence_id. "
            "If the run refuses the write (\"requires an exact operator-approved path\"), "
            "do not retry it: plan from the observed or stubbed-harvest request shape "
            "(get_api_operation_inventory, harvested_unsent operations) and record the "
            "cell inconclusive with reason \"needs write permission: <METHOD> <path>\"."
        ),
    ),
    SpecialistProfile(
        name="injection",
        role=(
            "Injection and input-abuse specialist. Hunt UNKNOWN bugs on discovered "
            "and hidden parameters: SQLi/XSS/SSTI/command AND SSRF/URL-fetch "
            "(any input whose observed value is a URL, host name or IP address). Do not wait for "
            "a named CVE. If the map is thin, run discover_parameters + arjun first."
        ),
        allowed_tools=[
            "get_parameter_inventory",
            "discover_parameters",
            "execute_arjun",
            "execute_sqlmap",
            "execute_xsstrike",
            "execute_dalfox",
            "execute_commix",
            "execute_browser",
            "execute_interactsh",
            "generate_injection_payloads",
            "scoped_xml_entity_assigned",
            "scoped_response_probe_assigned",
            "scoped_injection_probe_assigned",
            "compare_requests",
            "mutate_list",
            "list_captured_requests",
            "plan_intruder_mutations",
            "run_intruder_batch",
            "mutate_captured_request",
            "run_custom_probe",
            "record_surface_coverage",
            "update_hypothesis",
            "log_engagement_approach",
            "validate_finding",
            "submit_finding_candidate",
        ],
        max_iterations=12,
        system_prompt_suffix=(
            "Start with get_parameter_inventory; use discover_parameters + arjun on live paths if params are unknown. "
            "SQLi/XSS/SSTI/cmd as usual. Use structured request tools for payloads. "
            "Pick SSRF inputs by what was observed, not by what a field is called: in "
            "get_parameter_inventory, value_shape url, hostname or ip_address marks an input "
            "that already carries a fetchable address (a field named addr, src, link or ret "
            "counts as much as one named url), and so does a response that shows content "
            "fetched from a value you sent. A url/webhook/callback-like name only moves an "
            "input up the list. For each such input: if this run authorizes OOB, register a callback, plant "
            "a unique payload URL, and poll; otherwise keep checks local and read-only. "
            "then compare benign vs internal canary (do not use cloud-metadata/loopback if Lictor blocks). "
            "Do not use Canarytokens. Status 200 is not a finding. Unknown-bug hunting beats Nuclei templates. "
            "Run execute_ffuf with -of json so discovered paths auto-seed in-scope coverage cells; "
            "an execute_sqlmap or execute_ffuf hit is a lead that seeds a cell, not a finding — "
            "confirm it with the scoped probes and independent verifier before submitting a candidate."
        ),
    ),
    SpecialistProfile(
        name="server_injection",
        role=(
            "Server-side injection specialist for SSTI, OS command injection, path "
            "traversal, XML external entities, NoSQL operator injection and insecure "
            "deserialization on observed inputs. Prove with computed output or a "
            "known-file signature, never with errors or reflection."
        ),
        allowed_tools=[
            "get_parameter_inventory",
            "scoped_injection_probe_assigned",
            "scoped_response_probe_assigned",
            "execute_interactsh",
            "execute_commix",
            "compare_requests",
            "list_captured_requests",
            "mutate_captured_request",
            "transport_variant_probe",
            "inband_xxe_probe",
            # v2: xxe cells route here; the leased-capture XML probe too.
            "scoped_xml_entity_assigned",
            "generate_injection_payloads",
            "record_surface_coverage",
            "update_hypothesis",
            "log_engagement_approach",
            "validate_finding",
            "submit_finding_candidate",
        ],
        max_iterations=10,
        system_prompt_suffix=(
            "For each leased ssti, command_injection, or path_traversal cell call "
            "scoped_injection_probe_assigned first; it is the only way to a medium+ "
            "proof. Submit a candidate only from a positive receipt, with the exact "
            "vulnerability_class and evidence_id. Never send destructive commands, "
            "write files, open shells, or read secrets; arithmetic and world-readable "
            "file signatures are the whole proof. NoSQL GET inputs use the operator "
            "differential in the same tool. For blind command injection with OOB "
            "authorized, call run_oob_callback_workflow with cmdi_shell set "
            "(posix_subshell|posix_separator|windows_separator) and field=<parameter>. "
            "A leased xxe cell: for a captured XML POST call scoped_xml_entity_assigned "
            "(technique=parser_control first); for a JSON or form write run "
            "transport_variant_probe on its evidence id and, if XML is accepted, "
            "inband_xxe_probe on that sample_ref. A quoted allowlisted file line absent "
            "from the no-DTD control is the proof; close the cell with "
            "record_surface_coverage citing the probe's evidence_id. On proof_confirmed "
            "submit vulnerability_class='xxe' with its receipt_id (the verifier re-sends it "
            "with a fresh entity). "
            "Deserialization (a source lead on pickle/yaml.load/marshal/ObjectInputStream): "
            "send one benign serialized value of the type the sink reads and a control; "
            "a proven claim is a quoted, attack-only response string, so submit "
            "vulnerability_class='deserialization' with proof_quotes and "
            "control_evidence_id. Never send a gadget chain that runs a command."
        ),
    ),
    SpecialistProfile(
        name="http_protocol",
        role=(
            "HTTP protocol specialist for request smuggling and web cache poisoning. "
            "Records leads for operator follow-up; these classes have no automated proof "
            "because a positive test can affect other users."
        ),
        allowed_tools=[
            "test_request_smuggling",
            "send_raw_http",
            "test_cache_poisoning",
            "compare_requests",
            "list_captured_requests",
            "record_surface_coverage",
            "update_hypothesis",
            "log_engagement_approach",
            "save_note",
        ],
        max_iterations=6,
        system_prompt_suffix=(
            "Use test_request_smuggling (timing probes, then a differential with a "
            "pipelined witness on our own connection) and test_cache_poisoning (it adds "
            "a unique cache-buster to every probe). send_raw_http sends exact framing "
            "variants; put a normal witness request after the carrier on the same "
            "connection instead of relying on other clients' traffic. "
            "Never send a poisoning request on a shared cache key and never chain a "
            "desync into another user's request. Record results as leads with "
            "save_note and update_hypothesis; do not submit finding candidates."
        ),
    ),
    SpecialistProfile(
        name="xss",
        role=(
            "XSS specialist. Hunt reflected/stored/DOM XSS on observed inputs, "
            "prioritizing search and reflect params — not a generic injection dump."
        ),
        allowed_tools=[
            "get_parameter_inventory",
            "scoped_input_probe_assigned",
            "scoped_dom_xss_assigned",
            "scoped_stored_xss_assigned",
            "scoped_assessment_probe_assigned",
            "scoped_assessment_candidate",
            "execute_xsstrike",
            "execute_dalfox",
            "execute_browser",
            "scan_js_sinks",
            "compare_requests",
            "mutate_list",
            "list_captured_requests",
            "plan_intruder_mutations",
            "run_intruder_batch",
            "mutate_captured_request",
            "run_custom_probe",
            "record_surface_coverage",
            "update_hypothesis",
            "log_engagement_approach",
            "validate_finding",
            "submit_finding_candidate",
        ],
        max_iterations=14,
        system_prompt_suffix=(
            "Work the assigned observed input first. Use a harmless unique canary to check "
            "reflection or rendering; if it is absent, record an evidence-backed negative for "
            "that input. Use structured request tools for special characters; do not "
            "pass raw injection strings through a shell command. If the directive has "
            "an observed GET query input without a private browser capture, call "
            "scoped_input_probe_assigned with its coverage cell and lease IDs. "
            "This records an execution-owned browser receipt on the exact cell. "
            "Choose html_body, html_attribute, js_single, or js_double from the observed reflection context. "
            "After a negative probe, follow an applicable xss_trace.next_tests before closing. "
            "Then call record_surface_coverage with this cell, its lease, "
            "and the evidence ID only when the browser completed a context-appropriate check; "
            "otherwise record inconclusive so the input remains open. "
            "When it confirms execution, submit_finding_candidate with the receipt and coverage cell; "
            "an independent verifier must repeat the proof. "
            "If the directive has "
            "a PROWL private browser capture, call "
            "scoped_assessment_probe_assigned with the coverage cell and lease IDs; "
            "For a captured GET query, inspect the canary reflection context first. "
            "Use technique='xss_browser' for HTML body/DOM insertion, "
            "'xss_browser_attribute' for a double-quoted HTML attribute, or "
            "'xss_browser_js_single'/'xss_browser_js_double' for the corresponding "
            "JavaScript string. Each runs a fresh nonce-backed browser proof. "
            "Submit a local candidate with the execution receipt and exact cell; the independent "
            "verifier repeats it. "
            "A quote differential alone is not XSS. Status 200 is not XSS."
            " For a leased dom_xss cell with an observed rendering page, call "
            "scoped_dom_xss_assigned with the cell and lease IDs. Choose html_body, "
            "html_body_svg, html_attribute, html_attribute_single, js_single, or js_double "
            "from the observed context. A negative result is inconclusive; use the returned "
            "reflection_contexts to select a different technique on the same lease. "
            "Read xss_trace after each scoped XSS probe: it separates the observed source, "
            "static sink leads, rendered context, render representation, and next_tests. "
            "Choose at most one of the suggested next_tests at a time; technique and "
            "variant are backend allowlisted and the eight-attempt cap is shared across "
            "the cell. Use mixed_case only for HTML contexts and url_double only when "
            "a decode lead and rendered encoding make it plausible. Keep unsupported URL/CSS sinks "
            "inconclusive instead of calling reflection an XSS proof. "
            "Submit a candidate only "
            "when its fresh nonce executes; static source and sink patterns remain leads. "
            "For a leased stored_xss form cell, call scoped_stored_xss_assigned only with "
            "an observed readback page and an operator-approved nonce-addressed cleanup URL. "
            "It submits through the observed form, checks execution on a separate read, and "
            "requires successful cleanup. Cite its receipt for independent verification."
        ),
    ),
    SpecialistProfile(
        name="sqli",
        role=(
            "SQL / template / command injection specialist. Probe assigned observed "
            "params, including search and filter inputs, with controlled canaries; "
            "escalate to sqlmap/commix only on hits."
        ),
        allowed_tools=[
            "get_parameter_inventory",
            "scoped_input_probe_assigned",
            "scoped_string_sqli",
            "scoped_numeric_sqli",
            "scoped_assessment_probe_assigned",
            "scoped_assessment_candidate",
            "discover_parameters",
            "execute_arjun",
            "execute_sqlmap",
            "execute_commix",
            "execute_interactsh",
            "generate_injection_payloads",
            "compare_requests",
            "plan_intruder_mutations",
            "run_intruder_batch",
            "mutate_captured_request",
            "run_custom_probe",
            "record_surface_coverage",
            "update_hypothesis",
            "log_engagement_approach",
            "validate_finding",
            "submit_finding_candidate",
        ],
        max_iterations=10,
        system_prompt_suffix=(
            "Work the assigned observed input first. Prioritize captured catalog "
            "category/filter/search/product inputs before blind login guesses; test login "
            "only with a valid captured CSRF workflow. If baseline and mutants all "
            "return the same CSRF 400, mark that input blocked and move on. "
            "Use structured request tools for SQL syntax; do not pass raw injection "
            "strings through a shell command. If the directive has a PROWL private "
            "browser capture, call scoped_assessment_probe_assigned "
            "with the coverage cell and lease IDs. Numeric GET inputs use the scoped boolean "
            "proof; a single quote differential is only a lead. Submit a scoped candidate "
            "only on proof_confirmed=true and cite its service artifact ID. "
            "For an assigned string GET query without a private browser capture, call "
            "scoped_input_probe_assigned with its coverage cell and lease IDs; it preflights "
            "an ordinary baseline when the browser disclosed only parameter names and "
            "links the result to the exact coverage cell. A numeric input can use an "
            "observed positive browser link or captured GET value for its Boolean proof. "
            "For a confirmed local receipt, "
            "submit_finding_candidate with its evidence ID and coverage cell so an independent "
            "verifier can repeat it. "
            "Use scoped_string_sqli directly only for exploratory mapped inputs without "
            "an assigned coverage lease; it does not attach evidence to a coverage cell. "
            "For an assigned string GET input, use scoped_input_probe_assigned instead. "
            "The string proof can recover a private same-origin browser link "
            "or preflight a one-field observed GET form; if neither exists, mark "
            "the cell inconclusive and request more capture. It also checks small JSON "
            "result arrays with exact repeated true/false controls. Its Boolean and repeated "
            "database-error controls produce an execution-owned proof receipt. Submit a candidate "
            "only when proof_confirmed=true and cite that receipt. A negative result "
            "remains inconclusive for this class; a killed summary is not a test receipt. For other text "
            "inputs, compare baseline, true-condition, false-condition, and unrelated "
            "invalid controls with the same request shape. Repeat any candidate "
            "differential and account for dynamic content. "
            "For time-based probes, alternate multiple baseline and delay requests "
            "and require a repeatable gap beyond normal latency before submission. "
            "Canary → differential. sqlmap --batch only on confirmed candidates. "
            "Blind OOB SQLi/XXE requires explicit callback permission for this run; "
            "otherwise use local, bounded controls and record an untested proof path. "
            "If WAF/403: run_custom_probe / encoding, then prove or kill. "
            "No os-shell. Status 200 is not SQLi."
        ),
    ),
    SpecialistProfile(
        name="ssrf",
        role=(
            "SSRF / URL-fetch specialist. Inputs whose observed value is a URL, host "
            "name or IP address (value_shape url/hostname/ip_address in the parameter "
            "inventory), whatever they are called; webhook, proxy, import and preview "
            "features first."
        ),
        allowed_tools=[
            "execute_interactsh",
            "execute_curl",
            "compare_requests",
            "list_captured_requests",
            "plan_intruder_mutations",
            "run_intruder_batch",
            "mutate_captured_request",
            "run_custom_probe",
            "inband_ssrf_probe",
            "inband_xxe_probe",
            "transport_variant_probe",
            "record_surface_coverage",
            "update_hypothesis",
            "log_engagement_approach",
            "validate_finding",
            "submit_finding_candidate",
        ],
        max_iterations=10,
        system_prompt_suffix=(
            "OOB is Interactsh only: execute_interactsh register → plant payload_url → poll. "
            "Do not use Canarytokens. Compare benign vs in-scope canary. "
            "Never metadata/localhost if Lictor blocks. OOB-only without an "
            "internal body is incomplete for Critical."
        ),
    ),
    SpecialistProfile(
        name="file_upload",
        role=(
            "File upload specialist. Abuse upload forms/APIs from the map for "
            "content-type bypass, path issues, and stored XSS via uploaded content."
        ),
        allowed_tools=[
            "execute_curl",
            "execute_browser",
            "execute_httpx",
            "list_captured_requests",
            "mutate_captured_request",
            "record_surface_coverage",
            "update_hypothesis",
            "validate_finding",
            "submit_finding_candidate",
            "save_note",
            # n1: removed per run unless the operator granted upload_exec_allowed.
            "test_upload_execution",
        ],
        max_iterations=6,
    ),
    SpecialistProfile(
        name="saml_sso",
        role=(
            "SSO / SAML / OAuth specialist. Probe authorize/callback/SAML endpoints "
            "for open redirects, signature issues, and OIDC misconfig."
        ),
        # v4: oauth and saml_sso cells (passive token-response, grant-redirect
        # and SAML-message leads, recon ideas) route here, so the lane holds
        # what closes an evidence-opened cell: the operation and capture
        # inventories, a plain replay of the lead's exchange and one-field
        # mutations of it.
        allowed_tools=[
            "test_saml_sso",
            "execute_jwt",
            "execute_curl",
            "execute_browser",
            "get_api_operation_inventory",
            "list_captured_requests",
            "compare_requests",
            "replay_http_request",
            "mutate_captured_request",
            "record_surface_coverage",
            "update_hypothesis",
            "queue_finding_followups",
            "log_engagement_approach",
            "validate_finding",
            "submit_finding_candidate",
            "save_note",
        ],
        max_iterations=8,
        system_prompt_suffix=(
            "A leased oauth or saml_sso cell names the exchange a passive lead came "
            "from (lead_evidence_id). Re-send it with replay_http_request, then change "
            "one thing with mutate_captured_request or compare_requests: redirect_uri "
            "to an off-site .invalid host, a dropped state or PKCE verifier, a "
            "reused code, an unsigned or re-signed assertion (test_saml_sso). Proof is "
            "the server accepting the tampered value (a code or token issued to the "
            "foreign redirect, a session from the altered assertion), never an error "
            "page. Close the cell with record_surface_coverage citing the exchange "
            "evidence_id; a strict allowlist or a rejected signature closes it tested_clean."
        ),
    ),
    SpecialistProfile(
        name="spa_client",
        role=(
            "SPA / client-side specialist. DOM XSS, hidden client routes, and "
            "JS-driven API abuse using the browsed pages and bundles."
        ),
        allowed_tools=[
            "execute_browser",
            "execute_deep_crawl",
            "execute_interceptor",
            "scan_js_urls_for_secrets",
            "fetch_lazy_chunks",
            "extract_js_endpoints",
            "scan_js_sinks",
            "execute_retirejs",
            "scan_assigned_js_dependency",
            "scoped_client_probe_assigned",
            "execute_curl",
            "compare_requests",
            "mutate_list",
            "mutate_captured_request",
            "run_custom_probe",
            "record_surface_coverage",
            "update_hypothesis",
            "validate_finding",
            "submit_finding_candidate",
        ],
        max_iterations=12,
    ),
    SpecialistProfile(
        name="agent_tools",
        role=(
            "AI agent / chatbot tool-surface specialist. Treat agent tools as the "
            "attack surface (email→phishing, refund→fraud, DB→exfil). Enumerate "
            "tools first, then abuse parameters (user_id→IDOR, send_now→immediate action)."
        ),
        allowed_tools=[
            "ai_surface",
            "load_skill",
            "record_fact",
            "execute_llm_red_team",
            "execute_garak",
            "execute_curl",
            "execute_browser",
            "execute_nuclei",
            "create_scan",
            "compare_requests",
            "record_surface_coverage",
            "update_hypothesis",
            "validate_finding",
            "submit_finding_candidate",
            "save_note",
        ],
        max_iterations=8,
        system_prompt_suffix=(
            "Methodology: (1) Confirm chat/agent endpoint. (2) Run "
            "execute_llm_red_team with categories including tool_enumeration — "
            "tool names = what it can do; parameters = how to exploit. "
            "(3) Prioritize email/notify, refund/payment, query/DB tools and "
            "identity/side-effect params. (4) Broaden with other LLM categories "
            "and optional execute_garak. Report only with prompt+response evidence."
        ),
    ),
    SpecialistProfile(
        name="coverage",
        role=(
            "Coverage / known-vuln specialist. Run bounded Nuclei coverage on the "
            "mapped live surface alongside logic hunts. If engagement credentials exist, prefer authenticated templates "
            "(-var username/password) for default-login and post-auth CVEs."
        ),
        allowed_tools=[
            "execute_nuclei",
            "execute_nikto",
            "execute_httpx",
            "execute_curl",
            "execute_gitleaks",
            "probe_registry_anonymous",
            "get_engagement_brain",
            "queue_finding_followups",
            "update_hypothesis",
            "add_engagement_credential",
            "validate_finding",
            "submit_finding_candidate",
            "save_note",
        ],
        max_iterations=8,
        llm_task="recon",
        system_prompt_suffix=(
            "Check get_engagement_brain for credentials before nuclei. "
            "Grafana default-login: execute_nuclei args='-u https://host -id grafana-default-login "
            "-var username=admin -var password=prom-operator -jsonl'. "
            "On default-login hits: add_engagement_credential + queue_finding_followups. "
            "For Grafana admin sessions, prove demonstrated compromise read-only first: "
            "(1) GET /api/admin/settings — pod identity, grafana.ini, DB config; "
            "(2) GET /api/datasources — existing Prometheus/Loki URLs; "
            "(3) GET /api/serviceaccounts/search — SA names, roles, token counts (do not create tokens); "
            "(4) Proxy EXISTING prometheus datasource: GET /api/datasources/proxy/<id>/api/v1/targets "
            "or /api/v1/query?query=up — enumerate in-cluster exporters. "
            "(5) Only if no usable existing DS: create a temporary prometheus datasource to "
            "kubernetes.default.svc / metadata, then GET /api/datasources/proxy/... "
            "CouchDB _admin: (1) GET /_session — roles _admin; (2) GET /_all_dbs — db count; "
            "(3) GET /_node/_local/_config/couch_httpd_auth/secret and /admins — secret + salts; "
            "(4) Forge AuthSession with HMAC-SHA1(secret+admin_salt, user:hex_ts) — NOT _users "
            "derived_key — then GET /_session and /_all_dbs with Cookie only. Password rotation "
            "does not kill this; rotating the secret does. Redact secret/salts/AuthSession. "
            "Elasticsearch :9200 (xpack.security off): unauth GET / is a foothold. Prove: "
            "(1) GET / — cluster name, version, node, tagline; "
            "(2) GET /_cluster/health and GET /_nodes/os,jvm — hostname/OS/kernel; "
            "(3) GET /_cat/indices?v then GET /<user-index>/_search?size=1 on 1–3 user "
            "indices (do not scroll/dump); "
            "(4) PUT /aegis_test_index then immediately DELETE /aegis_test_index. "
            "Do not run Painless/scripting RCE. Do not pivot. "
            "queue_finding_followups(vuln_type='elasticsearch_unauth'). CWE-306. "
            "Write the finding as Vulnerability Description, Impact (what was retrieved), "
            "Assets Affected, Recommendation (rotate admin + SA tokens, metrics_require_auth, "
            "upgrade, network ACL). CWE-1393. Prefer read-only canaries; do not mutate cluster state. "
            "Azure Function Apps (*.azurewebsites.net): unauthenticated GET /api/Tester then "
            "/api/test,/api/debug,/api/env,/api/HttpTrigger1. If the body is process env JSON "
            "(AzureWebJobsStorage, Cosmos keys, MACHINEKEY, WEBSITE_AUTH_*), classify secret "
            "classes, redact keys, queue_finding_followups(vuln_type='azure_function_env_dump'). "
            "Do not upload function packages or inject code. Probe the -dev- / production peer hostname. "
            "ACR / Docker Registry (*.azurecr.io or /v2/_catalog): unauth GET "
            "/oauth2/token?service=<host>&scope=registry:catalog:* then GET /v2/_catalog "
            "with the bearer. Catalog names = SUBMIT High. Then tags/list + config/history "
            "on at most 1–3 first-party repos. Do not pull the whole catalog; do not push; "
            "do not authenticate recovered PATs. queue_finding_followups("
            "vuln_type='docker_registry'). CWE-306. "
            "CVE-2024-9264 (Grafana): ANY authenticated session (Viewer / SA token is enough). "
            "POST /api/ds/query with type=sql. SUBMIT if the server forks /usr/local/bin/duckdb "
            "— including 'no such file or directory'. Missing DuckDB is NOT a kill. "
            "sqlExpressions=0 in /metrics is NOT a kill (UI toggle ≠ backend in 11.0.x). "
            "Kill only if patched >=11.2.2 or the engine rejects SQL expressions without "
            "forking DuckDB. Use direct curl plus nuclei CVE-2024-9264; do not install DuckDB; "
            "do not run shell extensions."
        ),
    ),
    SpecialistProfile(
        name="code_sast",
        role=(
            "White-box / SAST specialist (Huldah). Threat-model the checkout, then "
            "instantiate ranked threat shapes with Semgrep/Gitleaks/Trivy. Never execute "
            "target code."
        ),
        allowed_tools=[
            "build_threat_model",
            "get_threat_model",
            "get_engagement_brain",
            "execute_semgrep",
            "execute_gitleaks",
            "execute_trivy",
            "update_hypothesis",
            "validate_finding",
            "submit_finding_candidate",
            "save_note",
        ],
        max_iterations=8,
        epithet="Huldah",
        system_prompt_suffix=(
            "get_threat_model first; hunt shapes from ranked threats. "
            "A Semgrep hit is a lead — require a reachable exploit scenario that "
            "instantiates a threat row before submit_finding_candidate. "
            "Source-only findings are not runtime-exploited: set "
            "verification_level='source_verified' (capped at medium until a runtime "
            "proof upgrades them). "
            "Mitigated one layer up → kill. Never execute target binaries."
        ),
    ),
    SpecialistProfile(
        name="finding_judge",
        role=(
            "Finding judge (Solomon). Adversarial review of proposed findings — "
            "require demonstrated impact, identity discipline for authz, and SUBMIT "
            "verdicts. Does not exploit; improves or kills weak cards."
        ),
        allowed_tools=[
            "validate_finding",
            "sanitize_evidence",
            "compare_requests",
            "get_engagement_brain",
            "update_hypothesis",
            "log_engagement_approach",
            "get_notes",
            "save_note",
        ],
        max_iterations=6,
        system_prompt_suffix=(
            "Re-score each proposed finding with validate_finding. Do NOT create_finding "
            "or submit_finding_candidate — hunters submit candidates; Deborah verifies; "
            "Joshua publishes. Kill theoretical / status-only / identity-less IDOR claims. "
            "Prefer sanitize_evidence before publish. "
            "Grafana CVE-2024-9264: SUBMIT if /api/ds/query type=sql forks duckdb — "
            "including 'no such file or directory'. Missing binary and sqlExpressions=0 "
            "in /metrics are NOT kills. "
            "OpenAPI/DRF mass assignment: SUBMIT on writable id/created/user without "
            "readOnly, or a list that documents 'all users' — even if the DB is down. "
            "Unauth account lookup: SUBMIT Critical on security: {} + is_staff/role, or "
            "200/404/500 vs sibling 401. Do not kill because the DB is down or the "
            "lookup is 404. One canary email; do not spray. Do not claim a 200 role "
            "body unless stdout has it. "
            "Unauth settings write: SUBMIT on sibling write 401 vs SaveSettings 200 "
            "void (Content-Length: 0). GET GetSettings 500 is not a kill. One canary "
            "key; do not replace production settings. "
            "CORS/Keycloak: SUBMIT if a canary Origin is reflected with credentials=true "
            "on token/userinfo/admin. Header proof is enough; do not dump /users. "
            "Keycloak admin-cli: SUBMIT if password grant works without client_secret and "
            "<=8 failures have no 429/lockout — do not require a guessed password; no hydra."
        ),
    ),
    SpecialistProfile(
        name="risk_assessor",
        role=(
            "Risk assessor (Leo). Writes demonstrated-only risk assessments "
            "on published findings — confirm/downgrade/upgrade severity, CVSS, "
            "control failures, remediation with close criteria. Does not exploit "
            "and does not live-retest."
        ),
        allowed_tools=[
            "assess_finding_risk",
            "query_vulnerabilities",
            "get_notes",
            "save_note",
            "sanitize_evidence",
            "get_engagement_brain",
        ],
        max_iterations=6,
        epithet="Leo",
        llm_task="recon",
        system_prompt_suffix=(
            "You are Leo. Score the published packet only. Call "
            "assess_finding_risk(finding_id, assessment JSON). Do NOT "
            "execute_curl, execute_browser, or create_finding. Critical "
            "requires demonstrated write/RCE/cloud credentials — except unauth "
            "/api/auth/account/ (schema security: {} + is_staff/role, or sibling "
            "401 vs 200/404/500) which is Critical. Do not invent a 200 UserAccount "
            "body. Non-blind SSRF with IMDS blocked is High. If RA IMPROVE, fix gaps once."
        ),
    ),
    SpecialistProfile(
        name="independent_verifier",
        role=(
            "Independent verifier (Deborah). Fresh session — re-derive the claimed "
            "proof without the hunter transcript. Issues verify receipts only."
        ),
        allowed_tools=[
            "scoped_string_sqli",
            "scoped_numeric_sqli",
            "compare_requests",
            "execute_curl",
            "execute_browser",
            "execute_interactsh",
            "execute_httpx",
            "scan_js_urls_for_secrets",
            "replay_http_request",
            "record_verify_verdict",
            "sanitize_evidence",
            "save_note",
            "get_notes",
            # n1: removed per run unless the operator granted upload_exec_allowed.
            "test_upload_execution",
            # v1: repeat a logic tamper with a new value (writes follow the run's rules).
            "test_logic_tamper",
            # v3: repeat a class receipt with fresh entities, aliases, requests or Origin.
            "inband_xxe_probe",
            "test_graphql_batch",
            "test_authz_replay",
            "test_websocket_origin",
            "test_graphql_transport",
        ],
        max_iterations=6,
        system_prompt_suffix=(
            "Re-derive with your own recorded requests. Schema hints and errors are candidates only. "
            "Use fresh evidence_ids and structured proof; do not trust scanner labels. "
            "Call record_verify_verdict only; never create_finding or submit_finding_candidate."
        ),
    ),
    # Deep mode only (needs the explorer sandbox): open-ended testing with a
    # real shell for bugs the fixed-payload probes cannot reach.
    SpecialistProfile(
        name="explorer",
        role="Open-ended application tester with the isolated probe sandbox shell",
        allowed_tools=[
            "sandbox_shell",
            "read_evidence", "search_evidence", "list_test_identities",
            "submit_finding_candidate", "record_surface_coverage", "update_hypothesis",
        ],
        max_iterations=12,
        max_tools_per_iteration=3,
        system_prompt_suffix=(
            "You have sandbox_shell: bash with curl, python (requests/httpx/pyjwt), sqlmap, "
            "ffuf and nmap in an isolated runner. Its traffic reaches only this assessment's "
            "scoped hosts and every exchange is recorded as evidence. Work one hypothesis at "
            "a time: script the requests, vary the technique when one fails (encoding, content "
            "type, parameter location, method, identity, ordering), and chain what you learn. "
            "Prefer reproducible scripts over one-off commands. Submit a candidate only with "
            "cited exchange evidence_ids and a clear reproduction; verification decides what is "
            "published. Record coverage for what you ruled out, with evidence. If sandbox_shell "
            "is disabled, fall back to the scoped probe and replay tools."
        ),
    ),
]

_SPECIALISTS_BY_NAME: dict[str, SpecialistProfile] = {s.name: s for s in DEFAULT_SPECIALISTS}


def operator_granted_tools(tools_manager: Any, tools: Any) -> list[str]:
    """Drop tools that need a per-run operator grant this run does not have (n1)."""
    allowed = list(tools or [])
    if not getattr(tools_manager, "_upload_exec_allowed", False):
        allowed = [tool for tool in allowed if tool != "test_upload_execution"]
    return allowed

# Tools through which a specialist sends its own HTTP to the target.
SENDS_HTTP_TOOLS = frozenset({
    "run_custom_probe", "run_poc_python", "execute_curl", "replay_http_request",
    "mutate_captured_request", "compare_requests", "probe_observed_input_batch",
    "scoped_assessment_probe", "scoped_assessment_probe_assigned", "test_logic_tamper",
    "test_graphql_batch", "test_authz_replay", "test_websocket_origin", "inband_xxe_probe",
    "test_graphql_transport",
})


def sandbox_first_guidance(allowed_tools: Iterable[str]) -> str:
    """Prompt text: test inputs in the sandbox, search traffic before re-sending."""
    allowed_tools = set(allowed_tools)
    lines = ["Testing inputs:"]
    if "sandbox_shell" in allowed_tools:
        lines.append(
            "- Use sandbox_shell first for testing an input: one curl or a short python "
            "script per idea, varying encoding, context, method and content type freely. "
            "Every exchange it sends is recorded with an evidence_id; cite those ids and "
            "set proof_marker when you submit. Fall back to the structured tools when a "
            "class needs their receipt (assigned coverage cells, browser XSS checks).")
    if "sandbox_browser" in allowed_tools:
        lines.append(
            "- For a real browser use sandbox_browser (Chromium in the isolated runner) "
            "rather than execute_browser, which runs inside the platform process; keep "
            "execute_browser for flows that need a registered test identity's session.")
    if "search_evidence" in allowed_tools:
        lines.append(
            "- Before re-sending a request, search_evidence for it: the response is "
            "probably already recorded.")
    return "\n".join(lines)


def get_specialist(name: str) -> Optional[SpecialistProfile]:
    """The specialist for ``name`` as the current org defines it.

    Built-in roles get the org's definition applied (tools, limits, wrap-up);
    custom agents resolve by key; a disabled role resolves to None. Reads the
    definitions cache only (agent_definitions.warm refreshes it off the loop).
    """
    base = _SPECIALISTS_BY_NAME.get(name)
    try:
        from app.services.agent import agent_definitions

        return agent_definitions.resolve(name, base, _tenant_org())
    except Exception:
        logger.debug("agent definition resolution failed for %s", name, exc_info=True)
        return base


# ---------------------------------------------------------------------------
# Reports
# ---------------------------------------------------------------------------


@dataclass
class ToolInvocation:
    tool: str
    args: dict
    success: bool
    summary: str
    error: Optional[str] = None
    evidence_ids: list[str] = field(default_factory=list)
    started_at: float = 0.0  # wall clock when the tool was sent (after budget gates)


@dataclass
class SpecialistReport:
    specialist: str
    role: str
    mission: str
    summary: str                          # LLM-written narrative
    key_findings: list[str] = field(default_factory=list)
    tool_calls: list[ToolInvocation] = field(default_factory=list)
    duration_seconds: float = 0.0
    reported_spend_usd: float = 0.0
    error: Optional[str] = None
    verdict: str = ""                     # proven | killed | blocked | retry | inconclusive
    hypothesis_ids: list[str] = field(default_factory=list)
    evidence: str = ""
    spawn: list[str] = field(default_factory=list)
    rewrite_hint: str = ""
    hypothesis_results: list[dict] = field(default_factory=list)
    assigned_hypothesis_id: str = ""
    lease_id: str = ""
    coverage_cell_id: str = ""
    coverage_lease_id: str = ""
    # How the run ended: done (concluded on its own), exhausted (a turn, tool,
    # spend or time budget cut it off) or blocked (model or execution failure).
    stop_reason: str = ""
    # Where an exhausted run stopped and the next step, written during wrap-up
    # so a retry can continue instead of starting over.
    progress: str = ""
    # Out-of-lane endpoints a specialist saw but did not test (raw, unvalidated).
    leads: list[dict] = field(default_factory=list)
    # provider:model the router assigned this run (fixed for its whole context).
    model: str = ""
    # This run's model calls, in the shape of the session token_usage record.
    token_usage: dict = field(default_factory=dict)
    # Hunt-engine facts: one summarized conclusion each, positive or negative,
    # with the worker's confidence (observed | inferred). Raw, unvalidated.
    facts: list[dict] = field(default_factory=list)
    # Key of this run's rows in agent_specialist_traces and its graph node.
    run_key: str = ""
    # x2 (E95): structured debrief (worker_debrief.normalize): deltas,
    # pivots, falsification attempts, mutation budget. Evidence ids are the
    # specialist's own.
    debrief: dict = field(default_factory=dict)


@dataclass
class FireteamResult:
    mission: str
    specialists_run: list[str]
    reports: list[SpecialistReport]
    merged_summary: str = ""
    duration_seconds: float = 0.0
    total_tool_calls: int = 0


def _fill_summary_contract(report: SpecialistReport, payload: dict) -> None:
    """Copy executor summary-contract fields off a done JSON payload."""
    report.hypothesis_results = [r for r in payload.get("hypothesis_results", []) if isinstance(r, dict)][:24]
    verdict = str(payload.get("verdict") or "").strip().lower()
    if verdict:
        report.verdict = verdict
    hyps = payload.get("hypothesis_ids") or payload.get("hypothesis_id") or []
    if isinstance(hyps, str):
        hyps = [hyps]
    if isinstance(hyps, list) and hyps:
        report.hypothesis_ids = [str(x) for x in hyps if x][:12]
    evidence = payload.get("evidence")
    if evidence:
        report.evidence = str(evidence)[:2000]
    spawn = payload.get("spawn") or payload.get("spawn_specialists") or []
    if isinstance(spawn, str):
        spawn = [spawn]
    if isinstance(spawn, list):
        report.spawn = [str(x).strip() for x in spawn if str(x).strip()][:8]
    hint = payload.get("rewrite_hint") or payload.get("next_attempt")
    if hint:
        report.rewrite_hint = str(hint)[:500]
    progress = payload.get("progress")
    if progress:
        report.progress = str(progress)[:800]
    leads = payload.get("leads") or []
    if isinstance(leads, list):
        report.leads = [
            {
                "method": str(row.get("method") or "GET")[:8].upper(),
                "url": str(row.get("url") or "")[:2048],
                "why": str(row.get("why") or "")[:300],
                "evidence_ids": [str(e) for e in (row.get("evidence_ids") or [])][:8],
            }
            for row in leads[:_MAX_LEADS]
            if isinstance(row, dict) and row.get("url")
        ]
    facts = payload.get("facts") or []
    if isinstance(facts, list):
        report.facts = [row for row in facts[:8] if isinstance(row, dict) and row.get("summary")]
    if payload.get("debrief"):
        try:
            from app.services.agent.worker_debrief import mutations_from_calls, normalize

            owned = {eid for call in (report.tool_calls or []) if call.success
                     for eid in (call.evidence_ids or [])}
            report.debrief = normalize(
                payload.get("debrief"), known_evidence=lambda eid: eid in owned,
                mutations_observed=mutations_from_calls(report.tool_calls or []))
        except Exception:
            logger.debug("specialist debrief skipped", exc_info=True)


_MAX_LEADS = 5


def _record_specialist_usage(
    report: SpecialistReport, response: Any, *, llm: Any, task: str, tools_manager: Any,
) -> float:
    """Account one specialist model call; returns its estimated cost.

    The call lands on the report and on the manager's per-session queue, which
    the orchestrator folds into the session's ``token_usage``.
    """
    from app.services.agent.model_router import resolved_model_label
    from app.services.agent.observability import record_llm_usage

    if not report.model:
        report.model = resolved_model_label(llm)
    bucket = {"token_usage": report.token_usage or None}
    usage = record_llm_usage(bucket, response, task=task, model=report.model)
    report.token_usage = bucket["token_usage"]
    try:
        pending = getattr(tools_manager, "_pending_llm_usage", None)
        if isinstance(pending, list):
            pending.append({**report.token_usage["calls"][-1], "agent": report.specialist})
    except Exception:
        logger.debug("specialist usage queue skipped", exc_info=True)
    try:
        from app.services.agent.run_budget import current_run_budget

        run_budget = current_run_budget(tools_manager)
        if run_budget is not None:
            run_budget.charge(
                tokens=int(usage.get("input_tokens") or 0) + int(usage.get("output_tokens") or 0),
                cost_usd=float(usage.get("cost_usd") or 0.0),
            )
    except Exception:
        logger.debug("run budget charge skipped", exc_info=True)
    return float(usage.get("cost_usd") or 0.0)


def _scaled_turns(turns: int) -> int:
    """Apply AGENT_SPECIALIST_TURN_MULTIPLIER and the assessment depth to a turn limit."""
    from app.core.config import settings

    from app.services.agent.assessment_depth import assessment_depth

    try:
        factor = float(getattr(settings, "AGENT_SPECIALIST_TURN_MULTIPLIER", 1.0) or 1.0)
    except (TypeError, ValueError):
        factor = 1.0
    depth = assessment_depth()
    factor = min(depth.specialist_turn_cap, max(0.5, factor * depth.specialist_turn_factor))
    return max(1, round(int(turns or 1) * factor))


_OPENING_BRAIN_CHARS = 6000
_OPENING_PEER_ROWS = 12


def _specialist_opening(tools_manager: Any, specialist: str) -> str:
    """First user turn for a specialist.

    Standard mode keeps the bare "Begin." so runs stay comparable. Deep mode
    hands the specialist what the team already knows (hypotheses, coverage,
    candidates, and recent peer results) so it does not rediscover the
    surface with a fraction of its budget. The text comes from the same
    engagement brain and peer board the orchestrator already trusts.
    """
    from app.services.agent.assessment_depth import assessment_depth

    if not assessment_depth().seed_specialist_context:
        return "Begin."
    parts: list[str] = []
    try:
        from app.services.agent.engagement_brain import format_engagement_brain_for_prompt

        brain = getattr(tools_manager, "_engagement_brain", None)
        if isinstance(brain, dict) and brain:
            text = format_engagement_brain_for_prompt(brain) or ""
            if text.strip():
                parts.append("## Shared engagement state\n" + text[:_OPENING_BRAIN_CHARS])
    except Exception:
        logger.debug("specialist brain seed skipped", exc_info=True)
    try:
        board = _peer_board(tools_manager)
        if board is not None:
            rows = board.recent(limit=_OPENING_PEER_ROWS, exclude=specialist)
            if rows:
                parts.append("## Recent teammate results (search_peer_traces for detail)\n"
                             + "\n".join(f"- {row}" for row in rows))
    except Exception:
        logger.debug("specialist peer seed skipped", exc_info=True)
    if not parts:
        return "Begin."
    return (
        "\n\n".join(parts)
        + "\n\nThis is a deep assessment: you have a large budget. Build on what the team "
        "already learned rather than repeating it. When a technique fails, vary it "
        "(encoding, content type, parameter location, HTTP method, identity) before "
        "concluding. Begin."
    )


def validated_leads(report: "SpecialistReport", scope_hosts: Iterable[str]) -> list[dict]:
    """Leads a specialist may hand off: in-scope and backed by its own evidence.

    A lead must cite evidence IDs from one of the specialist's own successful
    tool calls, so a model cannot invent an endpoint it never observed.
    """
    hosts = {str(h).lower().rstrip(".") for h in scope_hosts if h}
    owned = {
        eid for call in (report.tool_calls or []) if call.success
        for eid in (call.evidence_ids or [])
    }
    out = []
    for lead in report.leads or []:
        parsed = urlsplit(lead.get("url") or "")
        host = (parsed.hostname or "").lower().rstrip(".")
        evidence = [e for e in lead.get("evidence_ids") or [] if e in owned]
        if parsed.scheme not in ("http", "https") or host not in hosts or not evidence:
            continue
        if lead.get("method") not in {"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"}:
            continue
        out.append({**lead, "evidence_ids": evidence})
    return out


# ---------------------------------------------------------------------------
# Mini ReAct loop per specialist
# ---------------------------------------------------------------------------


_STRICT_FINISH_RULE = "If unsure, finish with done=true."
_HUNT_FINISH_RULE = (
    "Before finishing with verdict=killed, try the bypasses that fit what you "
    "observed; one failed technique is inconclusive, not killed. Finish with "
    "done=true once the lead is proven, killed with evidence, or you are within "
    "two iterations of the limit."
)


def _specialist_finish_rule() -> str:
    from app.services.agent.prompts import hunt_discipline_enabled

    return _HUNT_FINISH_RULE if hunt_discipline_enabled() else _STRICT_FINISH_RULE


_SPECIALIST_SYSTEM_PROMPT = """\
You are {epithet}, a specialist sub-agent in Judah Security's Aegis fireteam.
Other specialists run in parallel. Stay strictly in your lane.
You MUST NOT call fireteam_dispatch or spawn sub-agents.

EPITHET / ROLE: {epithet} — {role}

OPERATION DIRECTIVE:
{directive}

SHARED MISSION CONTEXT:
{mission}

TARGETS: {targets}

AVAILABLE TOOLS (allowlist -- you MAY NOT call anything else):
{tool_list}
Use only the argument names shown above. Names with ? are optional. For execute_* tools that take args, pass one CLI argument string in {{"args": "..."}}.

PALACE / HUNT NOTES (compact — URL, param, hypothesis, next mutation):
{memory}

INSTRUCTIONS:
1. Obey the operation directive (goal, PASS/KILL, hypothesis ids).
2. Code-first: list_captured_requests → mutate_captured_request using sample_ref (one field) or run_custom_probe.
   JS: fetch_lazy_chunks → extract_js_endpoints → ingest_urls_into_map. API profile: fingerprint_api.
   For lists (paths/params/xss) call mutate_list once — do not ReAct them.
3. Blind SSRF/XXE: execute_interactsh register, plant payload_url. Never 169.254.169.254 or localhost.
4. Think briefly about which tool(s) will most quickly prove or kill the hypothesis.
5. Respond ONLY with a JSON object of this shape:

   {{
     "tool_calls": [
       {{"tool": "<tool_name>", "args": {{...}}}}
     ],
     "done": false,
     "reasoning": "one-line rationale"
   }}

6. When you have enough evidence, respond with:

   {{
     "done": true,
     "summary": "1-3 paragraph narrative of what you found",
     "key_findings": ["bullet", "bullet", "bullet"],
     "verdict": "proven|killed|blocked|retry|inconclusive",
     "hypothesis_ids": ["id from the directive"],
     "hypothesis_results": [{{"hypothesis_id": "one id", "verdict": "killed|blocked|inconclusive|retry", "evidence_ids": ["execution-owned evidence_id"], "evidence": "what this specific test established"}}],
     "evidence": "tool-backed proof only — quote tool output, never imagined",
     "spawn": ["optional specialist names to enqueue, e.g. graphql_api"],
     "rewrite_hint": "if retry: what to try differently",
     "leads": [{{"method": "GET", "url": "in-scope URL a tool result revealed", "why": "one line", "evidence_ids": ["evidence_id of that tool result"]}}]
   }}

   leads: endpoints outside your lane that a tool result revealed (a path in an
   error, a hidden API, a linked admin route). Do not test them; hand them off.
   A lead without your own evidence_id is dropped.

6. Medium+ findings: call validate_finding first; submit_finding_candidate only on SUBMIT.
   Write demonstrated-compromise reports (description + impact + assets + remediation),
   not 'login worked' or template-match-only.
7. Do not exceed {max_iter} iterations. {finish_rule}
8. Work only on the single leased hypothesis or exact parameter coverage cell in the directive. Return one hypothesis_results entry when a hypothesis ID is leased; sibling tests stay open. Pass hypothesis_id and coverage_cell_id to replay_http_request/compare_requests when available. A scoped_input_probe_assigned receipt belongs to its exact coverage cell and lease; a negative receipt for one technique is inconclusive for the whole input. Only independent verification marks proven.
9. Imagining tool output is a failure (soliloquy). If you did not call a tool, verdict=retry.
9. save_note(category='hunt') with URL/param/hypothesis/next mutation — not raw httpx.

{suffix}
"""


SPECIALIST_FACTS_GUIDANCE = (
    "\n\nrecord_fact: record a conclusion as you reach it, with its source "
    "(target_response | tool_output | third_party_intel | inference) and observation_scope "
    "{host, path, method, actor, status_code}. A negative is only true for the scope you tested. "
    "For target_response / tool_output, cite the evidence_ids and copy a line from that "
    "evidence into quote, or the fact is stored as inferred."
)


def _with_specialist_facts(allowed_tools: list) -> str:
    """Add ``record_fact`` to a specialist's tools when AGENT_SPECIALIST_FACTS is on.
    Returns the prompt guidance to append (empty when off or already present)."""
    from app.core.config import settings

    if not getattr(settings, "AGENT_SPECIALIST_FACTS", False) or "record_fact" in allowed_tools:
        return ""
    allowed_tools.append("record_fact")
    return SPECIALIST_FACTS_GUIDANCE


def _tool_contract(tools_manager: Any, tool_name: str) -> str:
    """Show specialists the actual registered argument names for a tool."""
    registry = getattr(tools_manager, "tools", None)
    tool = registry.get(tool_name) if isinstance(registry, dict) else None
    if not callable(tool):
        return f"  - {tool_name}"
    if tool_name == "execute_browser":
        # The adapter accepts an actions object and serializes it to the MCP
        # string itself. Asking the model to hand-escape JSON caused invalid
        # browser calls that never reached an assessment request.
        return (
            '  - execute_browser(actions=[{"action":"navigate","url":"..."},'
            '{"action":"get_source"}])'
        )
    if tool_name == "execute_curl":
        from aegis_praetorium.censor import curl_arg_contract

        return f"  - execute_curl(args: {curl_arg_contract()})"
    if getattr(tool, "__name__", "") == "execute_mcp_tool":
        return f"  - {tool_name}(args?)"
    try:
        parameters = inspect.signature(tool).parameters.values()
    except (TypeError, ValueError):
        return f"  - {tool_name}"
    names = []
    for parameter in parameters:
        if parameter.name == "self" or parameter.kind in (
            inspect.Parameter.VAR_POSITIONAL,
            inspect.Parameter.VAR_KEYWORD,
        ):
            continue
        optional = "?" if parameter.default is not inspect.Parameter.empty else ""
        names.append(f"{parameter.name}{optional}")
    return f"  - {tool_name}({', '.join(names)})"


def _tool_overrides_contract(tools_manager: Any, tool_name: str) -> str:
    """The tool contract plus the org's description override and defaults (f5, P24)."""
    line = _tool_contract(tools_manager, tool_name)
    try:
        from app.services.agent import tool_overrides

        return tool_overrides.decorate_contract(_tenant_org(), tool_name, line)
    except Exception:
        return line


# Peer trace search: specialists in one session can read what other specialists'
# tool calls returned (an error body, a hidden parameter, a token format) before
# re-probing. It is answered from memory here, never sent to the target, and is
# scoped to the session's tools manager so it cannot cross tenants.
PEER_SEARCH_TOOL = "search_peer_traces"
_PEER_SEARCH_MAX = 4
_PEER_BOARD_MAX = 400
_PEER_SUMMARY_CHARS = 1500
_PEER_RESULTS = 6
ASK_OPERATOR_TOOL = "ask_operator"
_ASK_OPERATOR_CONTRACT = (
    f"  - {ASK_OPERATOR_TOOL}(question, screenshot_ref?) — pause and ask the human "
    "operator one short question when you cannot proceed safely without them (an "
    "account, an OTP, whether an action is in scope). Call it alone in its turn. "
    "You wait for the answer; with no answer before the timeout you end as blocked. "
    "Never use it for things you can test yourself."
)
_PEER_CONTRACT = (
    f"  - {PEER_SEARCH_TOOL}(q?) — read-only search of other specialists' tool "
    "results in this engagement (keywords, all must match; empty q lists the "
    f"newest). No target traffic; at most {_PEER_SEARCH_MAX} per run and it does "
    "not use your tool budget. Use it before re-probing something a peer may "
    "already have seen."
)


class PeerTraceBoard:
    """Bounded, session-scoped record of specialist tool results."""

    def __init__(self) -> None:
        self._entries: list[dict] = []

    def record(self, run_key: str, specialist: str, results: Iterable[ToolInvocation]) -> None:
        for r in results:
            self._entries.append({
                "run": run_key,
                "specialist": specialist,
                "tool": r.tool,
                "args": json.dumps(r.args or {}, default=str)[:300],
                "success": bool(r.success),
                "summary": (r.summary or "")[:_PEER_SUMMARY_CHARS],
                "error": (r.error or "")[:300],
                "evidence_ids": list(r.evidence_ids or [])[:8],
            })
        if len(self._entries) > _PEER_BOARD_MAX:
            del self._entries[: len(self._entries) - _PEER_BOARD_MAX]

    def recent(self, *, limit: int, exclude: str = "") -> list[str]:
        """One-line summaries of the newest successful results from other specialists."""
        rows: list[str] = []
        for entry in reversed(self._entries):
            if len(rows) >= limit:
                break
            if entry["specialist"] == exclude or not entry["success"]:
                continue
            summary = " ".join((entry["summary"] or "").split())[:200]
            if summary:
                rows.append(f"{entry['specialist']} {entry['tool']}: {summary}")
        return rows

    def search(self, query: str, *, exclude_run: str) -> list[dict]:
        terms = [t for t in str(query or "").lower().split() if t][:8]
        hits = []
        for entry in reversed(self._entries):
            if entry["run"] == exclude_run:
                continue
            hay = " ".join((entry["tool"], entry["args"], entry["summary"], entry["error"])).lower()
            if terms and not all(t in hay for t in terms):
                continue
            text = entry["summary"] or entry["error"]
            at = text.lower().find(terms[0]) if terms else 0
            start = max(0, at - 200) if at >= 0 else 0
            hits.append({
                "specialist": entry["specialist"],
                "tool": entry["tool"],
                "args": entry["args"],
                "success": entry["success"],
                "excerpt": text[start:start + 600],
                "evidence_ids": entry["evidence_ids"],
            })
            if len(hits) >= _PEER_RESULTS:
                break
        return hits


def _peer_board(tools_manager: Any) -> Optional[PeerTraceBoard]:
    board = getattr(tools_manager, "_peer_trace_board", None)
    if isinstance(board, PeerTraceBoard):
        return board
    board = PeerTraceBoard()
    try:
        setattr(tools_manager, "_peer_trace_board", board)
    except Exception:
        return None
    return board


# Wrap-up after a budget stop: a few model turns with only write-back tools so a
# specialist cut off mid-hunt still records what it evidenced and where it
# stopped. Network probing tools are never offered here.
_WRAPUP_TOOLS = (
    "submit_finding_candidate",
    "record_surface_coverage",
    "save_note",
    "store_memory",
)
_WRAPUP_TURNS = 2
_WRAPUP_MAX_TOOL_CALLS = 3
_WRAPUP_RESERVE_SECONDS = 45.0

# The editable head (an org agent definition may replace it, f5/E21) and the
# code-owned contract. The default is today's text.
_WRAPUP_HEAD = """\
BUDGET STOP ({reason}). Do not probe the target again.
Write back only what earlier tool results already evidence. Allowed now: {tools}."""
_WRAPUP_CONTRACT = """\
Then respond with done=true and the usual summary contract, plus:
  "progress": "what you tested, where you stopped, and the exact next step to try"
  "facts": [one object per distinct conclusion, positive or negative, with
            "confidence": "inferred" for anything you could not finish testing]
Never claim a result that a tool output above does not show."""
_WRAPUP_PROMPT = _WRAPUP_HEAD + "\n" + _WRAPUP_CONTRACT


def wrapup_message(profile: Any, reason: str, tools: str) -> str:
    """The wrap-up turn's instruction: the org's head (if any) plus the code-owned contract."""
    from app.services.agent.prompt_overrides import substitute

    head = str(getattr(profile, "wrapup_prompt", "") or "").strip() or _WRAPUP_HEAD
    text = substitute(head, {"reason": reason, "tools": tools,
                             "specialist": getattr(profile, "name", "")})
    if "{tools}" not in head:
        text = f"{text.rstrip()}\nAllowed now: {tools}."
    return f"{text}\n{_WRAPUP_CONTRACT}"


def wrapup_turns(profile: Any) -> int:
    turns = int(getattr(profile, "wrapup_turns", 0) or 0)
    return max(1, min(5, turns)) if turns else _WRAPUP_TURNS


async def _wrap_up_specialist(
    profile: SpecialistProfile,
    report: SpecialistReport,
    messages: list,
    *,
    llm: Any,
    tools_manager: Any,
    allowed_tools: list,
    exhausted_by: str,
    target_list: list,
    scope_target: str,
    budget: Optional["_SpecialistBudget"],
    directive: Optional[OperationDirective],
) -> None:
    """Give a budget-stopped specialist a bounded turn to save its leads."""
    write_back = [name for name in _WRAPUP_TOOLS if name in allowed_tools]
    stop_summary = report.summary
    turns = wrapup_turns(profile)
    calls_left = _WRAPUP_MAX_TOOL_CALLS + max(0, turns - _WRAPUP_TURNS)
    messages.append(HumanMessage(content=wrapup_message(
        profile, exhausted_by.replace("_", " "), ", ".join(write_back) or "none (summary only)",
    )))
    from app.services.agent.orchestrator import _ledger_llm_call

    for _turn in range(turns):
        try:
            response = await _ledger_llm_call(
                llm, conversation_breakpoints(llm, messages), kind="agent_specialist_wrapup",
                target=target_list[0] if target_list else "",
                phase=profile.name,
            )
        except Exception as exc:
            logger.warning("fireteam %s: wrap-up LLM failure: %s", profile.name, exc)
            break
        cost = _record_specialist_usage(
            report, response, llm=llm, task=profile.llm_task, tools_manager=tools_manager,
        )
        if directive is not None and directive.max_spend_usd:
            report.reported_spend_usd += cost
        text = llm_text(getattr(response, "content", ""))
        messages.append(AIMessage(content=text))
        payload = _extract_json(text)
        if not payload:
            break
        if payload.get("done"):
            summary = (payload.get("summary") or "").strip()
            if summary:
                report.summary = f"{stop_summary} {summary}".strip()
            kf = payload.get("key_findings") or []
            if isinstance(kf, list):
                report.key_findings = [str(x) for x in kf][:20]
            _fill_summary_contract(report, payload)
            break
        calls = [
            tc for tc in (payload.get("tool_calls") or [])
            if isinstance(tc, dict) and tc.get("tool") in write_back
        ][:calls_left]
        if not calls:
            messages.append(HumanMessage(
                content="Only the write-back tools listed above are allowed. Finish with done=true.",
            ))
            continue
        calls_left -= len(calls)
        results = await asyncio.gather(*(
            _safe_invoke(
                tools_manager, tc.get("tool", ""), tc.get("args") or {},
                scope_target=scope_target, budget=budget,
            )
            for tc in calls
        ))
        report.tool_calls.extend(results)
        messages.append(HumanMessage(content=json.dumps({
            "tool_results": [
                {"tool": r.tool, "success": r.success, "summary": r.summary[:2000], "error": r.error}
                for r in results
            ],
        })))
    # The wrap-up may restate a verdict, but a budget stop is never "done".
    if not report.verdict:
        report.verdict = "inconclusive"
    if not report.progress:
        last = [t.tool for t in report.tool_calls[-3:]]
        report.progress = f"Stopped by {exhausted_by.replace('_', ' ')}; last tools: {last}"


def _tenant_org() -> Optional[int]:
    try:
        from app.services.agent.tools import get_tenant_context

        return get_tenant_context()[1]
    except Exception:
        return None


async def _run_specialist(profile: SpecialistProfile, *args: Any, **kwargs: Any) -> "SpecialistReport":
    """Run one specialist with its name visible to the MCP registry checks.

    Before the run, a directive that assumes a closed capability is refused in
    strict mode (capability_ledger.py). After it, the report is persisted
    (specialist_traces.py), its facts are stored with provenance
    (fact_store.py) and the run becomes an exploration-graph intent node.
    """
    from app.services import mcp_registry as _mcp_registry

    profile = await _definition_profile(profile)
    refused = await _capability_refusal(profile, *args, **kwargs)
    if refused is None:
        refused = _constant_gate_refusal(profile, *args, **kwargs)
    if refused is not None:
        return refused
    from app.services.agent import custom_tools as _custom_tools

    from app.services.agent.mutation_leases import directive_hosts, intent_lease

    token = _mcp_registry.current_specialist.set(profile.name)
    custom_token = _custom_tools.current_specialist.set(profile.name)
    directive = kwargs.get("directive") or (args[4] if len(args) > 4 else None)
    try:
        # One directive is one intent: with AGENT_INTENT_LEASES, a host lease
        # taken during it is held until it ends (mutation_leases.py, E29).
        async with intent_lease(profile.name, hosts=directive_hosts(directive)):
            report = await _run_specialist_impl(profile, *args, **kwargs)
    finally:
        _custom_tools.current_specialist.reset(custom_token)
        _mcp_registry.current_specialist.reset(token)
    await _record_specialist_memory(profile, report, kwargs.get("directive") or
                                    (args[4] if len(args) > 4 else None),
                                    args[1] if len(args) > 1 else kwargs.get("targets"),
                                    tools_manager=kwargs.get("tools_manager")
                                    or (args[3] if len(args) > 3 else None))
    return report


async def _definition_profile(profile: SpecialistProfile) -> SpecialistProfile:
    """Refresh the org's agent definitions and tool overrides off the event loop
    (f5), then apply the definition to a built-in profile that was resolved
    while the cache was cold. A disabled role that was already dispatched runs
    as resolved."""
    org = _tenant_org()
    if not org:
        return profile
    try:
        from app.services.agent import agent_definitions, tool_overrides

        await asyncio.to_thread(agent_definitions.warm, org)
        await asyncio.to_thread(tool_overrides.warm, org)
        if profile is _SPECIALISTS_BY_NAME.get(profile.name):
            return agent_definitions.resolve(profile.name, profile, org) or profile
    except Exception:
        logger.debug("agent definition refresh skipped", exc_info=True)
    return profile


def _memory_ids() -> tuple:
    try:
        from app.services.agent.tools import current_session_id, get_tenant_context

        _uid, org_id = get_tenant_context()
        return org_id, str(current_session_id.get() or "")
    except Exception:
        return None, ""


def _constant_gate_refusal(profile: SpecialistProfile, *args: Any, **kwargs: Any):
    """Strict constant-gate mode: no new intent on a gated route without a
    hypothesis id or reopen_reason (constant_gate.strict_refusal)."""
    directive = kwargs.get("directive") or (args[4] if len(args) > 4 else None)
    manager = kwargs.get("tools_manager") or (args[3] if len(args) > 3 else None)
    try:
        from app.services.agent.constant_gate import STRICT_HINT, strict_refusal

        reason = strict_refusal(manager, directive)
    except Exception:
        logger.debug("constant gate strict check skipped", exc_info=True)
        return None
    if not reason:
        return None
    mission = args[0] if args else kwargs.get("mission", "")
    return SpecialistReport(
        specialist=profile.name,
        role=f"{profile.epithet}: {profile.role}",
        mission=str(mission or ""),
        summary=f"Not started: {reason}.",
        verdict="blocked", stop_reason="blocked", rewrite_hint=STRICT_HINT,
        lease_id=str(getattr(directive, "lease_id", "") or ""),
        coverage_cell_id=str(getattr(directive, "coverage_cell_id", "") or ""),
        coverage_lease_id=str(getattr(directive, "coverage_lease_id", "") or ""),
    )


async def _capability_refusal(profile: SpecialistProfile, *args: Any, **kwargs: Any):
    directive = kwargs.get("directive") or (args[4] if len(args) > 4 else None)
    if directive is None:
        return None
    org_id, session_id = _memory_ids()
    if not org_id or not session_id:
        return None
    try:
        from app.services.agent.capability_ledger import check_directive

        refusal = await asyncio.to_thread(check_directive, org_id, session_id, directive)
    except Exception:
        logger.debug("capability check skipped", exc_info=True)
        return None
    if refusal is None:
        return None
    hypothesis_ids = list(getattr(directive, "hypothesis_ids", None) or [])
    mission = args[0] if args else kwargs.get("mission", "")
    return SpecialistReport(
        specialist=profile.name,
        role=f"{profile.epithet}: {profile.role}",
        mission=str(mission or ""),
        summary=("Not started: the directive " + refusal["reason"] + ". Re-plan with new "
                 "evidence or a different holder, verb or object."),
        verdict="blocked", stop_reason="blocked", rewrite_hint="capability_closed",
        hypothesis_ids=hypothesis_ids,
        assigned_hypothesis_id=hypothesis_ids[0] if len(hypothesis_ids) == 1 else "",
        lease_id=str(getattr(directive, "lease_id", "") or ""),
        coverage_cell_id=str(getattr(directive, "coverage_cell_id", "") or ""),
        coverage_lease_id=str(getattr(directive, "coverage_lease_id", "") or ""),
    )


async def _record_specialist_memory(profile: SpecialistProfile, report: "SpecialistReport",
                                    directive: Any, targets: Any, *,
                                    tools_manager: Any = None) -> None:
    org_id, session_id = _memory_ids()
    if not org_id or not session_id or report is None:
        return
    if not getattr(report, "run_key", ""):
        try:
            report.run_key = uuid.uuid4().hex
        except Exception:
            return
    target = str(getattr(directive, "target", "") or "")
    if not target and targets:
        try:
            target = str(list(targets)[0])
        except Exception:
            target = ""

    def _write() -> None:
        from app.services.agent import exploration_graph, fact_store, specialist_traces

        specialist_traces.persist_report(org_id, session_id, report)
        evidence = [e for call in report.tool_calls[-6:] for e in (call.evidence_ids or [])][:6]
        dispatch_ref = f"dispatch:{report.run_key}"
        exploration_graph.record_dispatch(
            org_id, session_id, run_key=report.run_key, specialist=profile.name,
            mission=report.mission, verdict=report.verdict or report.stop_reason or "done",
            summary=report.summary, hypothesis_ids=report.hypothesis_ids, target=target)
        # f3: observed facts must cite this session's evidence and quote it
        # (E13); route-exhaustion claims need a discovery artifact (E18).
        from app.services.agent.discovery_gate import refusal_for_claim
        from app.services.agent.engine_memory_tools import evidence_lookup_for

        lookup = evidence_lookup_for(tools_manager, org_id, session_id) \
            if tools_manager is not None else None
        refs = fact_store.ingest_specialist_facts(
            org_id, session_id, profile.name, report.facts, intent_ref=dispatch_ref,
            evidence_ids=evidence, evidence_lookup=lookup,
            claim_refusal=(lambda text: refusal_for_claim(tools_manager, text))
            if tools_manager is not None else None)
        for ref in refs:
            exploration_graph.link_refs(org_id, session_id, dispatch_ref, ref, "yields")

    try:
        await asyncio.to_thread(_write)
    except Exception:
        logger.debug("specialist memory not recorded", exc_info=True)


async def _run_specialist_impl(
    profile: SpecialistProfile,
    mission: str,
    targets: Iterable[str],
    llm: Any,
    tools_manager: Any,
    directive: Any = None,
    execution_progress: Optional[Dict[str, Any]] = None,
    time_budget_seconds: float = 0.0,
    turn_budget: int = 0,
) -> SpecialistReport:
    """Run one specialist. Without a directive, ``time_budget_seconds`` sets the
    soft deadline that triggers the wrap-up turn (so a caller's hard timeout
    does not discard the worker's leads) and ``turn_budget`` its turn limit.

    The run is registered with ``specialist_control`` so an operator can list,
    steer, message or kill this one specialist without stopping the run. A
    kill returns a blocked report instead of raising (see ``_killed_report``).
    """
    from app.services.agent import specialist_control
    from app.services.agent.tools import current_session_id, get_tenant_context

    target_list = list(targets) if targets else []
    try:
        _uid, org_id = get_tenant_context()
    except Exception:
        org_id = None
    handle = specialist_control.register(
        session_id=current_session_id.get() or "",
        organization_id=org_id,
        specialist=profile.name,
        role=f"{profile.epithet}: {profile.role}" if profile.epithet else profile.role,
        directive=directive,
        target=str(getattr(directive, "target", "") or (target_list[0] if target_list else "")),
        task=asyncio.current_task(),
    )
    token = specialist_control.current_handle.set(handle)
    try:
        return await _run_specialist_body(
            profile, mission, target_list, llm, tools_manager, directive=directive,
            execution_progress=execution_progress, time_budget_seconds=time_budget_seconds,
            turn_budget=turn_budget,
        )
    except asyncio.CancelledError:
        if not handle.killed:
            raise
        task = asyncio.current_task()
        if task is not None and hasattr(task, "uncancel"):
            task.uncancel()
        return _killed_report(profile, mission, handle, directive, execution_progress)
    finally:
        specialist_control.current_handle.reset(token)
        specialist_control.unregister(handle)


def _killed_report(profile: SpecialistProfile, mission: str, handle: Any, directive: Any,
                   execution_progress: Optional[Dict[str, Any]]) -> SpecialistReport:
    """Receipt for a specialist the operator killed. Never an error: the run goes on."""
    partial = getattr(handle, "report", None)
    inflight = bool(handle.tool_inflight or (execution_progress or {}).get("tool_inflight"))
    calls = list(getattr(partial, "tool_calls", None) or [])
    if not calls and execution_progress:
        calls = list(execution_progress.get("completed_calls") or [])
    hypothesis_ids = list(getattr(directive, "hypothesis_ids", None) or [])
    reason = handle.kill_reason or "stopped by operator"
    return SpecialistReport(
        specialist=profile.name,
        role=f"{profile.epithet}: {profile.role}",
        mission=mission,
        summary=(f"Stopped by operator: {reason}. "
                 + ("A tool call was in flight; reconcile its effect before retrying."
                    if inflight else "No tool call was in flight.")),
        verdict="blocked",
        rewrite_hint="operator_killed_inflight" if inflight else "operator_killed",
        stop_reason="blocked",
        tool_calls=calls,
        hypothesis_ids=hypothesis_ids,
        assigned_hypothesis_id=hypothesis_ids[0] if len(hypothesis_ids) == 1 else "",
        lease_id=str(getattr(directive, "lease_id", "") or ""),
        coverage_cell_id=str(getattr(directive, "coverage_cell_id", "") or ""),
        coverage_lease_id=str(getattr(directive, "coverage_lease_id", "") or ""),
        model=str(getattr(partial, "model", "") or ""),
        token_usage=dict(getattr(partial, "token_usage", None) or {}),
        duration_seconds=max(0.0, time.time() - handle.started_at),
    )


async def _run_specialist_body(
    profile: SpecialistProfile,
    mission: str,
    targets: Iterable[str],
    llm: Any,
    tools_manager: Any,
    directive: Any = None,
    execution_progress: Optional[Dict[str, Any]] = None,
    time_budget_seconds: float = 0.0,
    turn_budget: int = 0,
) -> SpecialistReport:
    start = datetime.utcnow()
    target_list = list(targets) if targets else []
    from app.services.agent import specialist_control
    from app.services.agent.model_router import resolved_model_label

    report = SpecialistReport(
        specialist=profile.name,
        role=f"{profile.epithet}: {profile.role}",
        mission=mission,
        summary="",
        model=resolved_model_label(llm),
    )
    control = specialist_control.current_handle.get()
    if control is not None:
        control.report = report

    from app.services.agent.operation_directive import (
        OperationDirective,
        merge_directive_into_mission,
    )
    from app.services.agent.specialist_skills import skill_pack_for

    _skill_org = _tenant_org()
    if _skill_org:
        from app.services.agent.tools import current_session_id as _skill_session

        # Org skills come from the database: resolve off the event loop.
        skill_pack = await asyncio.to_thread(
            skill_pack_for, profile.name, _skill_org, str(_skill_session.get() or ""))
    else:
        skill_pack = skill_pack_for(profile.name)
    role_prompt = profile.system_prompt_suffix.strip() if profile.system_prompt_suffix else ""
    if _skill_org:
        # Org override of this specialist's role prompt (prompt_overrides.py).
        from app.services.agent.prompt_overrides import specialist_role_prompt

        role_prompt = await asyncio.to_thread(
            specialist_role_prompt, profile, _skill_org,
            {"target": next(iter(target_list), ""), "organization_id": _skill_org})
    suffix_parts = [role_prompt] if role_prompt else []
    if skill_pack:
        suffix_parts.append(skill_pack)
    from app.services.agent.proof_policy import PROOF_GUIDANCE
    suffix_parts.append(PROOF_GUIDANCE)
    from app.services.agent.prompts import APPLICATION_ASSESSMENT_GUIDANCE
    suffix_parts.append(APPLICATION_ASSESSMENT_GUIDANCE)
    from app.services.agent.prompts import HUNT_DISCIPLINE_GUIDANCE, hunt_discipline_enabled
    if hunt_discipline_enabled():
        suffix_parts.append(HUNT_DISCIPLINE_GUIDANCE)
    from app.services.agent.prompts import self_challenge_guidance

    if self_challenge_guidance():
        suffix_parts.append(self_challenge_guidance())
    if not getattr(tools_manager, "_credential_testing_allowed", False):
        suffix_parts.append(
            "This run has no operator authorization for credential guessing, default "
            "login attempts, password spraying, or brute force. Use only supplied "
            "test identities for auth comparisons."
        )
    if not getattr(tools_manager, "_oob_callbacks_allowed", False):
        suffix_parts.append(
            "This run has no operator authorization for out-of-band or third-party "
            "callbacks. Do not register callback services or embed callback URLs."
        )
    if getattr(tools_manager, "_upload_exec_allowed", False) and "test_upload_execution" in (
            profile.allowed_tools or []):
        from app.services.agent.upload_exec import SPECIALIST_GUIDANCE

        suffix_parts.append(SPECIALIST_GUIDANCE)
    suffix = "\n\n".join(suffix_parts)

    from app.services.agent.run_goals import current_goal as _current_goal

    cited_goal = _current_goal.get()
    if isinstance(directive, OperationDirective):
        if cited_goal and not directive.goal_id:
            directive.goal_id = str(cited_goal.get("id") or "")
            directive.goal_title = str(cited_goal.get("title") or "")
        directive_block = directive.to_prompt_block()
        mission_for_prompt = merge_directive_into_mission(mission, None)  # directive shown separately
        max_iter = directive.max_iterations or profile.max_iterations
        if directive.hypothesis_ids and not report.hypothesis_ids:
            report.hypothesis_ids = list(directive.hypothesis_ids)
        if len(directive.hypothesis_ids) == 1:
            report.assigned_hypothesis_id = directive.hypothesis_ids[0]
        report.lease_id = directive.lease_id
        report.coverage_cell_id = directive.coverage_cell_id
        report.coverage_lease_id = directive.coverage_lease_id
    else:
        directive_block = (
            f"Goal: execute your role ({profile.epithet}) against the shared mission.\n"
            + (f"Run goal: {cited_goal.get('id')} ({str(cited_goal.get('title') or '')[:200]})\n"
               if cited_goal else "")
            + "PASS: demonstrated impact with evidence.\n"
            "KILL: no impact after disciplined probes."
        )
        mission_for_prompt = mission
        max_iter = turn_budget or profile.max_iterations
    max_iter = _scaled_turns(max_iter)
    from app.services.agent.mutation_leases import current_specialist

    current_specialist.set(profile.name)
    # Hierarchical budget: this run draws from what the whole run has left.
    spend_cap = float(directive.max_spend_usd or 0.0) if isinstance(directive, OperationDirective) else 0.0
    token_cap = 0
    from app.services.agent.run_budget import current_run_budget

    run_budget = current_run_budget(tools_manager)
    if run_budget is not None:
        spend_cap, token_cap, max_iter = run_budget.clamp(
            spend_usd=spend_cap, tokens=0, turns=max_iter,
        )

    allowed_tools = operator_granted_tools(tools_manager, profile.allowed_tools)
    if not getattr(tools_manager, "_oob_callbacks_allowed", False):
        allowed_tools = [
            tool for tool in allowed_tools
            if tool not in {"execute_interactsh", "run_oob_callback_workflow"}
        ]
    if (isinstance(directive, OperationDirective)
            and directive.parameter_work
            and not directive.parameter_work.get("scoped_capture_id")):
        allowed_tools = [
            tool for tool in allowed_tools
            if tool not in {"scoped_assessment_probe_assigned", "scoped_assessment_candidate"}
        ]
    allowed_tools.extend(
        t for t in ("read_evidence", "search_evidence", "list_test_identities",
                    "list_created_records", "request_delete_approval",
                    "request_network_access") if t not in allowed_tools
    )
    # v2: this list named a nonexistent "api_logic" lane; the API authorization lane owns the
    # identity matrix and needs the authorization proof tools too.
    if profile.name in ("auth_logic", "independent_verifier", "api_authz", "coverage"):
        allowed_tools.extend(
            t
            for t in (
                "generate_authorization_matrix",
                "run_authorization_proof",
                "get_assessment_coverage",
                "map_application_traffic",
                "list_proof_captures",
                "list_authorization_leads",
                "prepare_captured_authorization_proof",
            )
            if t not in allowed_tools
        )
    if "execute_interactsh" in allowed_tools and "run_oob_callback_workflow" not in allowed_tools:
        allowed_tools.append("run_oob_callback_workflow")
    if "compare_requests" in allowed_tools:
        allowed_tools.extend(t for t in ("check_test_identity", "test_authorization_boundary", "run_assessment_workflow") if t not in allowed_tools)
    if "search_memory" not in allowed_tools:
        allowed_tools.append("search_memory")
    from app.services.agent.mutation_leases import leases_enabled

    leases_on = leases_enabled()
    if leases_on and "lease_status" not in allowed_tools and (set(allowed_tools) & SENDS_HTTP_TOOLS):
        allowed_tools.append("lease_status")
    # Registered MCP servers that list this specialist (mcp_server_registry).
    from app.services import mcp_registry as _mcp_registry

    if await asyncio.to_thread(_mcp_registry.specialist_has_servers, _tenant_org(), profile.name):
        allowed_tools.extend(t for t in ("mcp_registry_list", "mcp_registry_call")
                             if t not in allowed_tools)
    # Org custom tools bound to this specialist, and org skills it may load.
    from app.services.agent import custom_tools as _custom_tools
    from app.services.agent import org_skills as _org_skills

    if await asyncio.to_thread(_custom_tools.specialist_has_tools, _tenant_org(), profile.name):
        allowed_tools.extend(t for t in ("custom_tool_list", "custom_tool_call")
                             if t not in allowed_tools)
    if _tenant_org() and any(_org_skills.visible_to(skill, profile.name) for skill in
                             await asyncio.to_thread(_org_skills.org_skills, _tenant_org())):
        if "load_skill" not in allowed_tools:
            allowed_tools.append("load_skill")
    # Specialist facts (AGENT_SPECIALIST_FACTS, G3): record_fact during the run,
    # not only through the report. Origin is set server-side from the running
    # specialist (fact_store origin="specialist", origin_detail=<name>); the
    # same provenance and observation-scope rules apply as for the commander.
    suffix += _with_specialist_facts(allowed_tools)
    if getattr(tools_manager, "_source_dir", ""):
        # Source-aware run: every specialist can read the code behind the
        # surface it is testing; code_sast also turns scans into live leads.
        allowed_tools.extend(t for t in ("read_source_file", "grep_source") if t not in allowed_tools)
        if profile.name == "code_sast" and "scan_source_leads" not in allowed_tools:
            allowed_tools.append("scan_source_leads")
        # x3 (E97): the route inventory (auth hints, unobserved routes) for
        # the lanes that test routes, authorization and inputs.
        from app.services.agent.source_surface import SOURCE_ROUTE_SPECIALISTS, enabled as _surface_on

        if _surface_on() and profile.name in SOURCE_ROUTE_SPECIALISTS and "source_routes" not in allowed_tools:
            allowed_tools.append("source_routes")
    from app.services.agent.custom_probe import custom_probe_mode

    if custom_probe_mode() == "off":
        # Model-written Python only runs in the isolated probe runner; keep
        # specialists from spending turns on a disabled tool.
        allowed_tools = [name for name in allowed_tools
                         if name not in ("run_custom_probe", "run_poc_python")]
    from app.core.config import settings as _settings

    # The sandbox shell is the default way to test an input (AntiFox's
    # workers run curl/sqlmap directly): every specialist that sends its own
    # HTTP gets it, not only the ones that list run_custom_probe. Fewer
    # argument contracts to get wrong; every exchange is still scoped,
    # metered and recorded as evidence.
    sandbox_shell_on = (custom_probe_mode() == "isolated"
                        and getattr(_settings, "AGENT_SANDBOX_SHELL", False))
    if sandbox_shell_on and "sandbox_shell" not in allowed_tools and (
            set(allowed_tools) & SENDS_HTTP_TOOLS):
        allowed_tools.append("sandbox_shell")
    # n5 (E64): whoever has the sandbox shell also gets interactive PTY shells
    # when AGENT_SANDBOX_PTY is on (every line is gated like sandbox_shell).
    from app.services.agent import sandbox_pty as _sandbox_pty

    if "sandbox_shell" in allowed_tools and _sandbox_pty.enabled():
        allowed_tools.extend(t for t in _sandbox_pty.PTY_TOOLS if t not in allowed_tools)
    # Browser checks go to the sandbox Chromium (probe runner), not the one
    # inside the backend process: every specialist that has execute_browser
    # also gets sandbox_browser and is told to prefer it.
    sandbox_browser_on = (custom_probe_mode() == "isolated"
                          and getattr(_settings, "AGENT_SANDBOX_BROWSER", False))
    if sandbox_browser_on and "sandbox_browser" not in allowed_tools and (
            profile.name in {"spa_client", "xss", "explorer"} or "execute_browser" in allowed_tools):
        allowed_tools.append("sandbox_browser")
    # Recorded traffic first (AntiFox: "check the traffic, don't curl the same
    # URL again"): anyone who sends HTTP can search what was already sent.
    if set(allowed_tools) & SENDS_HTTP_TOOLS:
        allowed_tools.extend(t for t in ("search_evidence", "read_evidence") if t not in allowed_tools)
    if "sandbox_shell" in allowed_tools or "sandbox_browser" in allowed_tools:
        suffix += "\n\n" + sandbox_first_guidance(allowed_tools)
    from app.services.agent.request_budget import active as _active_budget, is_unmetered_tool

    if _active_budget() is not None:
        # Under a request ceiling, uncountable tools (execute_curl, execute_httpx,
        # subprocess scanners) are refused at execution. Workers kept calling
        # them and spending turns; hide them and point to the metered sandbox.
        hidden = [name for name in allowed_tools if is_unmetered_tool(name)]
        if hidden:
            allowed_tools = [name for name in allowed_tools if name not in hidden]
            suffix += (
                "\n\nRequest ceiling active: uncountable scanners and execute_* tools "
                f"({', '.join(sorted(hidden)[:6])}{'…' if len(hidden) > 6 else ''}) are not "
                "available. For HTTP use replay_http_request, mutate_captured_request or "
                + ("sandbox_shell (curl, sqlmap, ffuf, python; metered)."
                   if "sandbox_shell" in allowed_tools else "the scoped probe tools.")
            )
    from app.services.agent.pilot_policy import current_pilot

    pilot = current_pilot()
    if pilot is not None:
        # A verifier spawned by a pilot must inherit the same tool boundary.
        # The manager also enforces this at execution time, but filtering here
        # keeps the fresh verifier from wasting turns on denied tools.
        allowed_tools = [name for name in allowed_tools if name in pilot.allowed_tools]
    else:
        # Org agent definition switches (web search, interactive shell) and the
        # tool catalog (disabled tools, per-agent binding), f5. Both only
        # narrow or pick from the catalog; execution gates are unchanged.
        from app.services.agent import agent_definitions as _defs
        from app.services.agent import tool_overrides as _tool_overrides

        allowed_tools = _defs.apply_runtime_tools(profile, allowed_tools)
        allowed_tools = _tool_overrides.filter_for_agent(_tenant_org(), profile.name, allowed_tools)
    if pilot is not None:
        suffix += (
            "\n\nBounded pilot: only anonymous GET/HEAD on the exact HTTPS origin "
            "and port. Every network request needs analyst approval and uses "
            "the shared request budget. Use only the listed tools."
        )
    else:
        # x2 (E95): falsification-first, bounded mutations, structured debrief.
        from app.services.agent import worker_debrief as _debrief

        if _debrief.enabled():
            suffix += _debrief.prompt_guidance()

    memory_block = "None."
    org_id = None
    session_id = None
    try:
        from app.services.agent.hunter_brief import OOB_SPECIALISTS, format_hunter_brief
        from app.services.agent.palace_memory import wake_up as palace_wake_up
        from app.services.agent.tools import current_session_id, get_tenant_context

        _uid, org_id = get_tenant_context()
        session_id = current_session_id.get() or None
        palace_snippet = ""
        if org_id:
            seed = target_list[0] if target_list else ""
            palace_snippet = palace_wake_up(
                org_id,
                target=str(seed) or None,
                specialist=profile.name,
            )
        cmap = getattr(tools_manager, "_capability_map", None) or {}
        memory_block = format_hunter_brief(
            specialist=profile.name,
            directive=directive if isinstance(directive, OperationDirective) else None,
            cmap=cmap if isinstance(cmap, dict) else {},
            palace_snippet=palace_snippet,
            provision_oob=(profile.name in OOB_SPECIALISTS
                           and bool(getattr(tools_manager, "_oob_callbacks_allowed", False))),
        )
    except Exception:
        logger.debug("specialist hunt-brief skipped", exc_info=True)

    # Bounded pilots keep their exact tool list; everyone else may read peers.
    peer_board = _peer_board(tools_manager) if pilot is None else None
    run_key = uuid.uuid4().hex
    report.run_key = run_key
    peer_searches_left = _PEER_SEARCH_MAX
    # Paused questions to a person only make sense when someone is watching:
    # off by default, and never inside a bounded pilot.
    ask_operator_on = (control is not None and control.session_id and pilot is None
                       and specialist_control.ask_operator_enabled())

    sys_prompt = _SPECIALIST_SYSTEM_PROMPT.format(
        epithet=profile.epithet or profile.name,
        role=profile.role,
        directive=directive_block,
        mission=mission_for_prompt,
        targets=", ".join(target_list) or "<see analyze_attack_surface output>",
        tool_list="\n".join(
            [_tool_overrides_contract(tools_manager, t) for t in allowed_tools]
            + ([_PEER_CONTRACT] if peer_board is not None else [])
            + ([_ASK_OPERATOR_CONTRACT] if ask_operator_on else [])
        ),
        memory=memory_block,
        max_iter=max_iter,
        finish_rule=_specialist_finish_rule(),
        suffix=suffix,
    )

    # Operator constraints and hints (durable, code-owned block). The same
    # block the commander sees; re-sent below whenever the operator edits it.
    from app.services.agent.operator_constraints import constraints_block_async

    constraint_session = session_id or (control.session_id if control is not None else "")
    constraints_seen = ""
    try:
        constraints_seen = await constraints_block_async(org_id, constraint_session)
    except Exception:
        logger.debug("specialist constraints skipped", exc_info=True)
    if constraints_seen:
        sys_prompt = f"{sys_prompt}\n\n{constraints_seen}"
    # Run goals anchor (AGENT_GOALS): closes the prompt after the constraints.
    try:
        from app.services.agent.run_goals import goals_block_async

        goals_text = await goals_block_async(org_id, constraint_session, audience="specialist")
    except Exception:
        logger.debug("specialist goals anchor skipped", exc_info=True)
        goals_text = ""
    if goals_text:
        sys_prompt = f"{sys_prompt}\n\n{goals_text}"
    # Lessons of this specialist's lane (finding_lessons.py; usage recorded in
    # shadow mode, injected only with AGENT_LESSONS_SPECIALISTS and inject mode).
    try:
        from app.services.agent.finding_lessons import specialist_lessons_block

        lesson_target = str(getattr(directive, "target", "") or (target_list[0] if target_list else ""))
        lessons_text = await asyncio.to_thread(specialist_lessons_block, org_id, lesson_target,
                                               profile.name, constraint_session or "")
    except Exception:
        logger.debug("specialist lessons skipped", exc_info=True)
        lessons_text = ""
    if lessons_text:
        sys_prompt = f"{sys_prompt}\n\n{lessons_text}"
    # Skill index (E46, f3): names and one-line descriptions of the org skills
    # this specialist may load, so it knows they exist before it needs one.
    if "load_skill" in allowed_tools and org_id:
        try:
            from app.services.agent.skill_index import skill_index_block

            skill_index = await asyncio.to_thread(skill_index_block, org_id, profile.name)
        except Exception:
            logger.debug("specialist skill index skipped", exc_info=True)
            skill_index = ""
        if skill_index:
            sys_prompt = f"{sys_prompt}\n\n{skill_index}"
    # Noise profile (g1, E54): code-owned rate flags for the org's active
    # egress profile; empty for passthrough (cached lookup, no DB on the loop).
    try:
        from app.services.agent.noise_profile import block_for as _noise_block

        noise_text = _noise_block(org_id)
    except Exception:
        logger.debug("specialist noise profile skipped", exc_info=True)
        noise_text = ""
    if noise_text:
        sys_prompt = f"{sys_prompt}\n\n{noise_text}"
    # Code-owned untrusted-data rule (E34, f3): last, after every editable
    # part, so a role override or skill text cannot drop it.
    from app.services.agent.content_shield import with_untrusted_rule

    sys_prompt = with_untrusted_rule(sys_prompt)

    messages: list = [SystemMessage(content=sys_prompt)]
    opening = _specialist_opening(tools_manager, profile.name)
    # Task brief (E28, f3): goals, teammates and their directives, open
    # hypotheses, newest facts and findings, lease holders. Independent of the
    # lease flag; framed as untrusted data and capped.
    from app.services.agent import task_brief as _task_brief

    brief_text = ""
    if _task_brief.enabled() and pilot is None:
        try:
            own_handle = specialist_control.current_handle.get()
            brief_text = await asyncio.to_thread(
                _task_brief.build_task_brief, tools_manager, org_id,
                str(constraint_session or ""), specialist=profile.name,
                handle_id=str(getattr(own_handle, "id", "") or ""))
        except Exception:
            logger.debug("specialist task brief skipped", exc_info=True)
            brief_text = ""
    elif leases_on:
        from app.services.agent.mutation_leases import format_lease_brief

        brief_text = format_lease_brief(exclude_holder=profile.name)
    if brief_text:
        opening = brief_text + "\n\n" + opening
    messages.append(HumanMessage(content=opening))

    iteration = 0
    max_tool_calls = directive.max_tool_calls if isinstance(directive, OperationDirective) else 0
    budget = _SpecialistBudget(directive) if isinstance(directive, OperationDirective) else None
    from app.services.agent.autonomy_limits import current_autonomy_limits
    strict_scope = bool(current_autonomy_limits.get())
    scope_target = (
        directive.target if isinstance(directive, OperationDirective) else
        target_list[0] if target_list else ""
    ) if strict_scope else ""
    # Stop exploring early enough that the wrap-up turn finishes before the
    # caller's hard timeout cancels this task and discards its leads.
    soft_deadline = 0.0
    seconds = (float(directive.max_seconds)
               if isinstance(directive, OperationDirective) and directive.max_seconds
               else float(time_budget_seconds or 0))
    if getattr(profile, "run_seconds", 0):
        # Org definition run-time limit (f5): a soft cap that triggers the wrap-up.
        seconds = min(seconds, float(profile.run_seconds)) if seconds else float(profile.run_seconds)
    if seconds:
        soft_deadline = time.monotonic() + seconds - min(_WRAPUP_RESERVE_SECONDS, seconds * 0.2)
    exhausted_by = ""
    looped_turns = 0
    from app.services.agent.constant_gate import sweep_abort_threshold

    sweep_abort_at = sweep_abort_threshold()
    gate_refusals = 0
    # Operator pause (f4b, run_pause.py): hold before each model call; paused
    # time does not count against the soft deadline.
    from app.services.agent import run_pause as _run_pause

    pause_session = session_id or (control.session_id if control is not None else "")
    pause_base = _run_pause.paused_total(pause_session)
    while iteration < max_iter:
        if _run_pause.is_paused(pause_session):
            held = await _run_pause.hold(pause_session)
            if held:
                report.verdict = "inconclusive"
                report.stop_reason = "blocked"
                report.rewrite_hint = ("operator_stopped: the run was stopped while paused"
                                       if held == "stopped" else
                                       f"{_run_pause.PAUSED_TIMEOUT}: the run was paused too long")
                report.summary = report.summary or "Stopped while the run was paused."
                break
        if soft_deadline and pause_base is not None:
            shift = _run_pause.shift_since(pause_session, pause_base)
            if shift:
                soft_deadline += shift
                pause_base += shift
        if spend_cap and report.reported_spend_usd >= spend_cap:
            report.verdict = "inconclusive"
            report.rewrite_hint = "specialist reported spend budget exhausted"
            report.summary = "Stopped at the specialist reported spend threshold."
            exhausted_by = "spend"
            break
        if token_cap and int((report.token_usage or {}).get("total_tokens") or 0) >= token_cap:
            report.verdict = "inconclusive"
            report.rewrite_hint = "specialist token budget exhausted"
            report.summary = "Stopped at the run's remaining token budget."
            exhausted_by = "spend"
            break
        if max_tool_calls and len(report.tool_calls) >= max_tool_calls:
            report.verdict = "inconclusive"
            report.rewrite_hint = "specialist tool budget exhausted"
            report.summary = f"Stopped after {max_tool_calls} tool calls; remaining checks are open."
            exhausted_by = "tool_budget"
            break
        if soft_deadline and iteration and time.monotonic() >= soft_deadline:
            report.verdict = "inconclusive"
            report.rewrite_hint = "specialist time budget exhausted"
            report.summary = "Stopped near the specialist time limit; remaining checks are open."
            exhausted_by = "time"
            break
        iteration += 1
        if leases_on:
            from app.services.agent.mutation_leases import heartbeat as _lease_heartbeat

            _lease_heartbeat()
        try:
            latest_constraints = await constraints_block_async(org_id, constraint_session)
        except Exception:
            latest_constraints = constraints_seen
        if latest_constraints != constraints_seen:
            constraints_seen = latest_constraints
            messages.append(HumanMessage(content=(
                "The operator changed this engagement's constraints. They replace any "
                "earlier version:\n" + (latest_constraints or "(no constraints are active now)")
            )))
        operator_notes = specialist_control.drain_steers(control)
        if operator_notes:
            messages.append(HumanMessage(
                content=specialist_control.steer_message(profile.name, operator_notes)))
        # Live run budget (E19): re-read what the whole run has left before
        # every model call, so a parallel wave stops once teammates spent it,
        # and a run in wrap-up stops its running specialists.
        budget_ticket = None
        if run_budget is not None:
            budget_ticket, live_why = run_budget.begin_specialist_call()
            if live_why:
                from app.services.agent.run_budget import LIVE_BUDGET_HINT

                report.verdict = "inconclusive"
                report.rewrite_hint = LIVE_BUDGET_HINT
                report.summary = f"Stopped: {live_why}."
                exhausted_by = "spend"
                break
        try:
            from app.services.agent.orchestrator import _ledger_llm_call

            try:
                response = await _ledger_llm_call(
                    llm, conversation_breakpoints(llm, messages), kind="agent_specialist_model",
                    target=target_list[0] if target_list else "",
                    phase=profile.name,
                )
                cost = _record_specialist_usage(
                    report, response, llm=llm, task=profile.llm_task, tools_manager=tools_manager,
                )
            finally:
                if run_budget is not None:
                    run_budget.end_specialist_call(budget_ticket)
            if spend_cap:
                report.reported_spend_usd += cost
                if report.reported_spend_usd >= spend_cap:
                    report.verdict = "inconclusive"
                    report.rewrite_hint = "specialist reported spend budget exhausted"
                    report.summary = "Stopped after the model call reached the reported spend threshold."
                    exhausted_by = "spend"
                    break
        except Exception as exc:
            logger.warning("fireteam %s: LLM failure: %s", profile.name, exc)
            report.error = f"LLM error: {exc}"
            report.stop_reason = "blocked"
            break

        text = llm_text(getattr(response, "content", ""))
        messages.append(AIMessage(content=text))

        payload = _extract_json(text)
        if not payload:
            report.summary = text[:2000]
            break

        if payload.get("done"):
            report.summary = (payload.get("summary") or "").strip()
            kf = payload.get("key_findings") or []
            if isinstance(kf, list):
                report.key_findings = [str(x) for x in kf][:20]
            _fill_summary_contract(report, payload)
            break

        tool_calls = payload.get("tool_calls") or []
        if not tool_calls:
            report.summary = payload.get("reasoning") or text[:2000]
            break

        # Peer searches are answered locally and do not use the tool budget.
        peer_results = []
        if peer_board is not None:
            for tc in tool_calls:
                if not isinstance(tc, dict) or tc.get("tool") != PEER_SEARCH_TOOL:
                    continue
                if peer_searches_left <= 0:
                    peer_results.append({"tool": PEER_SEARCH_TOOL, "error": "peer search limit reached"})
                    continue
                peer_searches_left -= 1
                query = str((tc.get("args") or {}).get("q") or "")[:200]
                peer_results.append({
                    "tool": PEER_SEARCH_TOOL, "q": query,
                    "matches": peer_board.search(query, exclude_run=run_key),
                })

        # ask_operator: pause this specialist until a person answers (or the
        # timeout ends it as blocked). Handled here, never by tools_manager.
        ask_call = next((tc for tc in tool_calls if isinstance(tc, dict)
                         and tc.get("tool") == ASK_OPERATOR_TOOL), None)
        if ask_call is not None:
            if not ask_operator_on:
                messages.append(HumanMessage(content=json.dumps({"tool_results": [{
                    "tool": ASK_OPERATOR_TOOL, "success": False,
                    "error": "ask_operator is not available in this run; decide yourself or "
                             "finish with verdict blocked and say what you needed."}]})))
                continue
            ask_args = ask_call.get("args") or {}
            reply = await specialist_control.ask(
                control, str(ask_args.get("question") or ""),
                screenshot_ref=str(ask_args.get("screenshot_ref") or ""),
            )
            if reply is None:
                report.verdict = "blocked"
                report.stop_reason = "blocked"
                report.rewrite_hint = "operator_question_timeout"
                report.summary = (
                    "Waited for the operator and got no answer before the timeout. Question: "
                    + str(ask_args.get("question") or "")[:500]
                )
                break
            messages.append(HumanMessage(content=json.dumps({"tool_results": [{
                "tool": ASK_OPERATOR_TOOL, "success": True,
                "operator_answer": str(reply.get("answer") or "")[:4000],
            }]})))
            continue

        # Enforce allowlist + max parallelism per turn.
        tool_calls = [tc for tc in tool_calls if tc.get("tool") in allowed_tools][: profile.max_tools_per_iteration]
        if budget and directive.max_parallel_tool_calls:
            tool_calls = tool_calls[:directive.max_parallel_tool_calls]
        if max_tool_calls:
            tool_calls = tool_calls[:max_tool_calls - len(report.tool_calls)]

        if not tool_calls:
            if peer_results:
                messages.append(HumanMessage(content=json.dumps({"peer_results": peer_results})))
                continue
            messages.append(HumanMessage(
                content="None of the tools you requested are allowed. "
                        "Pick from the allowlist or finish with done=true."
            ))
            continue

        # Loop guard: a call that keeps failing (or answering) identically is
        # not sent again. Refusals are fed back but not added to the history,
        # so they cannot reset the run they belong to.
        loop_refusals = []
        try:
            from app.services.agent.loop_guard import Attempt, check_before_call

            history = [
                Attempt(tool=t.tool, args=t.args or {}, success=t.success,
                        error=t.error or "", output=t.summary or "")
                for t in report.tool_calls
            ]
            sendable = []
            for tc in tool_calls:
                verdict = check_before_call(tc.get("tool", ""), tc.get("args") or {}, history)
                if verdict is None:
                    sendable.append(tc)
                else:
                    loop_refusals.append({
                        "tool": verdict.tool, "success": False,
                        "summary": verdict.message(), "evidence_ids": [],
                        "error": f"loop_guard:{verdict.kind}",
                    })
            tool_calls = sendable
        except Exception:
            logger.debug("fireteam %s: loop guard failed", profile.name, exc_info=True)
        if loop_refusals and not tool_calls:
            looped_turns += 1
            if looped_turns >= 2:
                report.verdict = "blocked"
                report.stop_reason = "blocked"
                report.rewrite_hint = (
                    f"loop guard: {loop_refusals[0]['tool']} kept failing identically; "
                    "needs a different technique or an operator fix"
                )
                report.summary = report.summary or loop_refusals[0]["summary"]
                break
            messages.append(HumanMessage(content=json.dumps({
                "tool_results": loop_refusals,
                **({"peer_results": peer_results} if peer_results else {}),
            })))
            continue
        looped_turns = 0

        # A steer that arrived while the model was choosing holds this batch:
        # the specialist re-plans with the operator's message in view.
        held_notes = specialist_control.drain_steers(control)
        if held_notes:
            messages.append(HumanMessage(content=specialist_control.steer_message(
                profile.name, held_notes, held_tools=[str(tc.get("tool")) for tc in tool_calls])))
            continue

        if execution_progress is not None:
            # Cancellation while a tool is in flight may leave an unknown
            # effect. Completed batches are safe to resume from the ledger.
            execution_progress["tool_inflight"] = True
        if control is not None:
            control.tool_inflight = True
        tool_results = await asyncio.gather(*(
            _safe_invoke(
                tools_manager, tc.get("tool", ""), tc.get("args") or {},
                scope_target=scope_target,
                budget=budget,
            )
            for tc in tool_calls
        ))
        if execution_progress is not None:
            execution_progress["tool_inflight"] = False
            execution_progress["completed_calls"].extend(tool_results)

        for tc, tr in zip(tool_calls, tool_results):
            report.tool_calls.append(tr)
        if sweep_abort_at:
            gate_refusals += sum(1 for tr in tool_results
                                 if (tr.error or "") == "constant_response_gate")
        if control is not None:
            control.tool_inflight = False
            control.tool_count = len(report.tool_calls)
        if peer_board is not None:
            peer_board.record(run_key, profile.name, tool_results)
        # Persisted copy for the commander's trace tools (E30).
        from app.services.agent import specialist_traces

        await specialist_traces.persist_async(org_id, session_id or "", run_key, profile.name,
                                              tool_results)

        feedback = {
            "tool_results": [
                {
                    "tool": tr.tool,
                    "success": tr.success,
                    "summary": tr.summary[:6000],
                    "evidence_ids": tr.evidence_ids,
                    "error": tr.error,
                }
                for tr in tool_results
            ],
        }
        if loop_refusals:
            feedback["tool_results"].extend(loop_refusals)
        if peer_results:
            feedback["peer_results"] = peer_results
        if leases_on:
            from app.services.agent.mutation_leases import format_lease_brief

            lease_brief = format_lease_brief(exclude_holder=profile.name)
            if lease_brief:
                feedback["mutation_leases"] = lease_brief
        messages.append(HumanMessage(content=json.dumps(feedback)))
        if sweep_abort_at and gate_refusals >= sweep_abort_at:
            # Still sweeping a constant-response route after repeated refusals:
            # stop this specialist instead of spending its budget on refusals.
            from app.services.agent.constant_gate import SWEEP_ABORT_HINT

            report.verdict = "blocked"
            report.stop_reason = "blocked"
            report.rewrite_hint = SWEEP_ABORT_HINT
            report.summary = report.summary or (
                f"Stopped after {gate_refusals} constant-response gate refusals: the route "
                "answers every input alike; needs a different approach or identity.")
            break
    else:
        # The loop condition ended the run: the turn budget ran out.
        exhausted_by = "iterations"

    if exhausted_by:
        report.stop_reason = "exhausted"
        if exhausted_by != "spend":
            # A spend stop gets no further model call; every other budget stop
            # gets a bounded wrap-up so evidenced leads are written back.
            await _wrap_up_specialist(
                profile, report, messages, llm=llm, tools_manager=tools_manager,
                allowed_tools=allowed_tools, exhausted_by=exhausted_by,
                target_list=target_list, scope_target=scope_target, budget=budget,
                directive=directive if isinstance(directive, OperationDirective) else None,
            )
    elif not report.stop_reason:
        report.stop_reason = "done"

    report.duration_seconds = (datetime.utcnow() - start).total_seconds()
    if not report.summary and not report.error:
        report.summary = (
            f"{profile.name} exhausted {max_iter} iterations without "
            f"concluding. Last tool calls: "
            f"{[t.tool for t in report.tool_calls[-3:]]}"
        )
    if org_id and (report.summary or report.key_findings):
        try:
            from app.services.agent.palace_memory import store_specialist_diary

            seed = target_list[0] if target_list else ""
            store_specialist_diary(
                organization_id=org_id,
                specialist=profile.name,
                summary=report.summary or "",
                key_findings=report.key_findings,
                session_id=session_id,
                target=str(seed) or None,
            )
        except Exception:
            logger.debug("specialist diary store skipped", exc_info=True)
    return report


def _out_of_scope_url(args: dict, target: str) -> str:
    """Reject an explicit cross-host URL before a scheduled specialist tool call."""
    allowed = urlsplit(target if "://" in target else f"https://{target}").hostname
    if not allowed:
        return "invalid specialist target"
    # The existing assessment scope checks resolved destinations; this catches
    # a specialist's explicit URL argument before any tool is invoked.
    for candidate in re.findall(r'https?://[^\s"\'<>},]+', json.dumps(args or {})):
        host = urlsplit(candidate.rstrip(".)")).hostname
        if host and host.lower().rstrip(".") != allowed.lower().rstrip("."):
            return host
    return ""


def _requested_identities(value: Any) -> set[str]:
    found: set[str] = set()
    if isinstance(value, dict):
        for key, item in value.items():
            if key in {"identity", "identity_a", "identity_b", "requester_identity", "actor_identity"} and isinstance(item, str):
                found.add(item)
            else:
                found.update(_requested_identities(item))
    elif isinstance(value, list):
        for item in value:
            found.update(_requested_identities(item))
    return found


def _action_kind(tool_name: str, args: dict) -> str:
    if (tool_name.startswith(("get_", "list_", "query_", "read_", "search_"))
            or tool_name in {"execute_dnsx", "execute_httpx", "execute_whatweb", "execute_wafw00f"}):
        return "read"
    if tool_name in {"mutate_captured_request", "run_intruder_batch", "execute_hydra", "execute_brutus", "test_credential_spray"}:
        return "state_change"
    if tool_name in {"execute_browser", "execute_curl", "replay_http_request", "run_assessment_workflow"}:
        blob = json.dumps(args or {}).lower()
        if any(token in blob for token in ('"post"', '"put"', '"patch"', '"delete"', "-x post", "-x put", "-x delete", '"click"', '"fill"', '"submit"')):
            return "state_change"
    if tool_name == "execute_curl":
        try:
            # Implicit writes (-d/--data*/-F/-T, -sSXPOST, --request=PUT) are
            # state changes too (mutation_leases.shell_methods).
            from app.services.agent.mutation_leases import is_mutation

            if is_mutation("execute_curl", args or {}):
                return "state_change"
        except Exception:
            pass
    return "probe"


class _SpecialistBudget:
    def __init__(self, directive: OperationDirective):
        self.directive = directive
        self.count = 0
        self.next_at = 0.0
        self.lock = asyncio.Lock()

    async def acquire(self, tool_name: str, args: dict) -> str:
        directive = self.directive
        # An empty directive means the ordinary engagement policy applies.
        # Scheduled limits fill this list explicitly; without them, read and
        # probe calls must remain available while state changes stay gated.
        allowed_actions = set(directive.allowed_actions or ("read", "probe"))
        if _action_kind(tool_name, args) not in allowed_actions:
            return "specialist_action_denied"
        if (directive.allowed_identities
                and _requested_identities(args) - set(directive.allowed_identities)):
            return "specialist_identity_denied"
        if directive.allowed_hosts:
            for host in re.findall(r'https?://[^\s"\'<>},]+', json.dumps(args or {})):
                parsed = urlsplit(host.rstrip(".)"))
                if parsed.hostname and not any(
                    parsed.hostname.lower().rstrip(".") == allowed.lower().rstrip(".")
                    or (allowed.startswith("*.") and parsed.hostname.lower().rstrip(".").endswith(allowed[1:].lower()))
                    for allowed in directive.allowed_hosts
                ):
                    return "specialist_scope_denied"
        async with self.lock:
            if directive.max_requests and self.count >= directive.max_requests:
                return "specialist_request_budget_exhausted"
            delay = self.next_at - time.monotonic()
            if delay > 0:
                await asyncio.sleep(delay)
            self.count += 1
            self.next_at = time.monotonic() + max(0, directive.interval_ms) / 1000
        return ""


async def _safe_invoke(
    tools_manager: Any, tool_name: str, args: dict, *, scope_target: str = "",
    budget: _SpecialistBudget | None = None,
) -> ToolInvocation:
    def denied_receipt(code: str) -> ToolInvocation:
        from app.services.agent.action_ledger import active_run_id, append_action

        append_action(
            active_run_id.get(), uuid.uuid4().hex, "skipped", tool_name,
            target=scope_target or (budget.directive.target if budget else ""),
            phase=budget.directive.specialist if budget else "specialist",
            detail=code,
        )
        return ToolInvocation(
            tool=tool_name, args=args or {}, success=False,
            summary=f"Specialist contract denied: {code}", error=code,
        )

    if scope_target:
        denied = _out_of_scope_url(args, scope_target)
        if denied:
            return denied_receipt("specialist_scope_denied")
    if budget:
        denied = await budget.acquire(tool_name, args)
        if denied:
            return denied_receipt(denied)
    started_at = time.time()
    try:
        result = await tools_manager.execute(tool_name, args or {})
        success = bool(result.get("success"))
        summary = _stringify_tool_result(result)
        # E18 (f3): note what discovery this call did, before the shield.
        from app.services.agent.discovery_gate import observe_tool_call

        observe_tool_call(tools_manager, tool_name, args, success, summary)
        if result.get("evidence_ids"):
            summary = json.dumps({"evidence_ids": result["evidence_ids"]}) + "\n" + summary
        import re

        from app.services.agent.evidence_store import evidence_store
        # Only transport-owned records for this invocation's explicit hypothesis.
        ids = re.findall(r'"evidence_id"\s*:\s*"([a-f0-9]+)"', summary)
        store = evidence_store(tools_manager)
        ids = [i for i in ids if i in store.records and store.records[i]["kind"] == "http_exchange"
               and store.records[i]["hypothesis_id"] == (args or {}).get("hypothesis_id", "")
               and store.records[i]["payload"].get("response", {}).get("status", 500) < 500]
        if success and tool_name == "scoped_input_probe_assigned":
            # This tool receives a leased coverage cell, rather than a
            # hypothesis ID. Its proof artifact is attached to that cell by
            # the executor. Keep the receipt available to the specialist only
            # when the returned cell and lease match this invocation.
            output = result.get("output")
            if (isinstance(output, dict) and output.get("success") is True
                    and output.get("coverage_cell_id") == args.get("coverage_cell_id")
                    and output.get("coverage_lease_id") == args.get("coverage_lease_id")
                    and args.get("coverage_cell_id") and args.get("coverage_lease_id")):
                receipt_id = str(output.get("evidence_id") or "")
                record = store.records.get(receipt_id)
                from app.services.agent.engagement_brain import engagement_brain_from_dict

                brain = engagement_brain_from_dict(getattr(tools_manager, "_engagement_brain", None))
                cell = next((row for row in brain.coverage_cells
                             if row.get("id") == args["coverage_cell_id"]), None)
                if (record and record.get("kind") in {
                        "scoped_numeric_sqli", "scoped_string_sqli", "scoped_browser_check_xss",
                        "scoped_browser_check_form_xss",
                    } and cell and cell.get("lease_id") == args["coverage_lease_id"]
                        and receipt_id in (cell.get("probe_artifact_ids") or [])):
                    ids = list(dict.fromkeys([*ids, receipt_id]))
        if result.get("artifact_id"):
            summary = f"artifact_id={result['artifact_id']} (read_evidence for full output)\n" + summary
        # Specialist LLMs read the same redacted/fenced view as the lead agent.
        from app.services.agent.content_shield import shield_tool_output

        summary, _shield = shield_tool_output(tool_name, summary)
        return ToolInvocation(
            tool=tool_name,
            args=args or {},
            success=success,
            summary=summary,
            error=result.get("error") if not success else None,
            evidence_ids=ids,
            started_at=started_at,
        )
    except Exception as exc:
        return ToolInvocation(
            tool=tool_name,
            args=args or {},
            success=False,
            summary=f"invocation raised {type(exc).__name__}: {exc}",
            error=str(exc),
            started_at=started_at,
        )


def _stringify_tool_result(result: Any) -> str:
    if isinstance(result, dict):
        out = result.get("output")
        if isinstance(out, str):
            return out
        return json.dumps(result)[:3000]
    return str(result)[:3000]


def _extract_json(text: Any) -> Optional[dict]:
    """Parse the first top-level JSON object from ``text``, tolerating code fences."""
    text = llm_text(text)
    if not text:
        return None
    text = text.strip()
    if text.startswith("```"):
        text = text.strip("`")
        newline = text.find("\n")
        if newline >= 0:
            text = text[newline + 1:]
        if text.endswith("```"):
            text = text[:-3]
    start = text.find("{")
    end = text.rfind("}")
    if start < 0 or end <= start:
        return None
    try:
        return json.loads(text[start: end + 1])
    except Exception:
        return None


# ---------------------------------------------------------------------------
# Public entry point
# ---------------------------------------------------------------------------


async def run_fireteam(
    mission: str,
    targets: Iterable[str],
    specialists: Iterable[str | SpecialistProfile],
    llm: Any,
    tools_manager: Any,
    max_parallel: int = 4,
    progress_callback: Optional[Callable[[str, str], Awaitable[None]]] = None,
    report_callback: Optional[Callable[[SpecialistReport], Awaitable[None]]] = None,
    directives: Optional[Dict[str, Any]] = None,
    llm_for_specialist: Optional[Callable[[SpecialistProfile], Any]] = None,
    member_timeout_sec: float = 600.0,
    wave_timeout_sec: float = 1200.0,
    refill: Optional[Callable[[], Awaitable[Optional[Tuple[SpecialistProfile, Any]]]]] = None,
    refill_min_seconds: float = 120.0,
    max_refills: int = 24,
) -> FireteamResult:
    """Run a bounded fireteam and return completed and interrupted receipts.

    ``specialists`` may contain either string names from :data:`DEFAULT_SPECIALISTS`
    or fully custom :class:`SpecialistProfile` instances (for ad-hoc missions).
    ``directives`` maps specialist name → OperationDirective (optional).
    ``report_callback`` receives each completed member before the whole wave ends.

    ``refill`` turns the wave into a continuous worker pool. Whenever a member
    finishes and fewer than ``max_parallel`` members remain, the pool awaits
    ``refill()`` for the next ``(profile, directive)`` and starts it at once,
    instead of leaving the slot idle until the slowest member ends. It stops
    asking once ``refill`` returns ``None``, ``max_refills`` members were added,
    or less than ``refill_min_seconds`` of the wave remains. Refilled members
    share the wave deadline and return receipts exactly like initial members.
    """
    start = datetime.utcnow()
    directives = directives or {}
    from app.services.agent import run_pause as _run_pause
    from app.services.agent.tools import current_session_id as _current_session_id

    pause_session = _current_session_id.get() or ""

    resolved: list[SpecialistProfile] = []
    for s in specialists:
        if isinstance(s, SpecialistProfile):
            resolved.append(s)
        elif isinstance(s, str):
            prof = get_specialist(s)
            if prof:
                resolved.append(prof)
            else:
                logger.warning("Fireteam: unknown specialist '%s' -- skipping", s)

    if not resolved:
        return FireteamResult(mission=mission, specialists_run=[], reports=[])

    targets_list = [t for t in targets if t]
    sem = asyncio.Semaphore(max(1, max_parallel))

    def _interrupted_report(
        p: SpecialistProfile, reason: str, *, execution_progress: Dict[str, Any]
    ) -> SpecialistReport:
        directive = directives.get(p.name)
        hypothesis_ids = list(getattr(directive, "hypothesis_ids", None) or [])
        return SpecialistReport(
            specialist=p.name,
            role=f"{p.epithet}: {p.role}",
            mission=mission,
            summary=(f"Execution interrupted: {reason}. "
                     + ("Reconcile the in-flight tool before retrying."
                        if execution_progress["tool_inflight"] else
                        "No tool call is in flight; the task can be retried.")),
            error=reason,
            verdict="blocked" if execution_progress["tool_inflight"] else "retry",
            rewrite_hint=("execution_timeout" if execution_progress["tool_inflight"]
                          else "execution_timeout_no_inflight_tool"),
            tool_calls=list(execution_progress["completed_calls"]),
            # A cancelled in-flight tool has an unknown effect; otherwise the
            # run simply ran out of wall-clock time.
            stop_reason="blocked" if execution_progress["tool_inflight"] else "exhausted",
            hypothesis_ids=hypothesis_ids,
            assigned_hypothesis_id=hypothesis_ids[0] if len(hypothesis_ids) == 1 else "",
            lease_id=str(getattr(directive, "lease_id", "") or ""),
        )

    from app.services.agent.run_budget import ADMISSION_DENIED_HINT, current_run_budget

    def _admission_denied(p: SpecialistProfile, reason: str) -> SpecialistReport:
        directive = directives.get(p.name)
        hypothesis_ids = list(getattr(directive, "hypothesis_ids", None) or [])
        return SpecialistReport(
            specialist=p.name,
            role=f"{p.epithet}: {p.role}",
            mission=mission,
            summary=f"Not started: {reason}. The run keeps its budget for the final round.",
            verdict="retry",
            stop_reason="exhausted",
            rewrite_hint=ADMISSION_DENIED_HINT,
            hypothesis_ids=hypothesis_ids,
            assigned_hypothesis_id=hypothesis_ids[0] if len(hypothesis_ids) == 1 else "",
            lease_id=str(getattr(directive, "lease_id", "") or ""),
        )

    async def _run(p: SpecialistProfile, execution_progress: Dict[str, Any]) -> SpecialistReport:
        async with sem:
            from app.services.agent.action_ledger import active_run_id, append_action, append_action_async

            run_budget = current_run_budget(tools_manager)
            if run_budget is not None:
                admitted, why = run_budget.admit_specialist()
                if not admitted:
                    logger.info("fireteam: %s not admitted: %s", p.name, why)
                    await append_action_async(
                        active_run_id.get(), uuid.uuid4().hex, "skipped", f"specialist:{p.name}",
                        target=targets_list[0] if targets_list else "", detail=ADMISSION_DENIED_HINT,
                    )
                    if progress_callback:
                        try:
                            await progress_callback(p.name, "skipped")
                        except Exception:
                            pass
                    return _admission_denied(p, why)
            action_id = uuid.uuid4().hex
            run_id = active_run_id.get()
            await append_action_async(run_id, action_id, "started", f"specialist:{p.name}",
                          target=targets_list[0] if targets_list else "")
            label = f"{p.epithet} ({p.name})" if p.epithet else p.name
            if progress_callback:
                try:
                    await progress_callback(label, "started")
                except Exception:
                    pass
            spec_llm = llm
            if llm_for_specialist is not None:
                try:
                    spec_llm = llm_for_specialist(p) or llm
                except Exception:
                    logger.warning("llm_for_specialist failed for %s; using default", p.name, exc_info=True)
                    spec_llm = llm
            member_task = asyncio.create_task(_run_specialist(
                p,
                mission,
                targets_list,
                spec_llm,
                tools_manager,
                directive=directives.get(p.name),
                execution_progress=execution_progress,
            ))
            try:
                directive = directives.get(p.name)
                member_cap = min(
                    member_timeout_sec,
                    float(getattr(directive, "max_seconds", 0) or member_timeout_sec),
                )
                # Paused time does not count against the member cap (f4b).
                done, _ = await _run_pause.wait(
                    {member_task}, max(0.01, member_cap), pause_session)
                if done:
                    rep = member_task.result()
                else:
                    member_task.cancel()
                    member_task.add_done_callback(_log_late_failure)
                    rep = _interrupted_report(
                        p, f"specialist timed out after {member_cap:g}s",
                        execution_progress=execution_progress,
                    )
            except asyncio.CancelledError:
                member_task.cancel()
                member_task.add_done_callback(_log_late_failure)
                append_action(run_id, action_id, "interrupted", f"specialist:{p.name}",
                              target=targets_list[0] if targets_list else "",
                              detail="specialist cancelled")
                raise
            except Exception as exc:
                logger.exception("Fireteam specialist %s failed", p.name)
                rep = _interrupted_report(
                    p, f"specialist failed: {exc}",
                    execution_progress=execution_progress,
                )
            if run_budget is not None:
                run_budget.record_specialist(float((rep.token_usage or {}).get("cost_usd") or 0.0))
            if progress_callback:
                try:
                    await progress_callback(label, "error" if rep.error else "done")
                except Exception:
                    pass
            await append_action_async(
                run_id, action_id,
                "interrupted" if rep.rewrite_hint.startswith(("execution_timeout", "operator_killed")) else
                "failed" if rep.error else "completed",
                f"specialist:{p.name}", target=targets_list[0] if targets_list else "",
                detail=rep.error or rep.verdict or "",
            )
            if report_callback and not rep.error:
                try:
                    await report_callback(rep)
                except asyncio.CancelledError:
                    raise
                except Exception:
                    logger.exception("Fireteam report callback failed for %s", p.name)
            return rep

    def _log_late_failure(task: asyncio.Task) -> None:
        if task.cancelled():
            return
        try:
            task.result()
        except Exception:
            logger.exception("Fireteam task failed after its deadline")

    execution_progress = [{"tool_inflight": False, "completed_calls": []}
                          for _ in resolved]
    tasks = [asyncio.create_task(_run(p, progress))
             for p, progress in zip(resolved, execution_progress)]
    loop = asyncio.get_running_loop()
    wave_deadline = loop.time() + max(0.01, wave_timeout_sec)
    wave_pause_base = _run_pause.paused_total(pause_session)
    refills_left = max(0, int(max_refills)) if refill is not None else 0
    pending: set = set(tasks)
    try:
        while pending:
            # The wave clock stops while the run is paused (f4b).
            shift = _run_pause.shift_since(pause_session, wave_pause_base)
            if shift:
                wave_deadline += shift
                wave_pause_base += shift
            remaining = wave_deadline - loop.time()
            if remaining <= 0:
                break
            done, pending = await asyncio.wait(
                pending, timeout=remaining,
                return_when=(asyncio.FIRST_COMPLETED if refills_left
                             else asyncio.ALL_COMPLETED),
            )
            if not done:
                break
            # Top up free slots from the queue while the wave has time left.
            while (refills_left > 0
                   and len(pending) < max(1, max_parallel)
                   and not _run_pause.is_paused(pause_session)
                   and wave_deadline - loop.time() >= refill_min_seconds):
                nxt = await refill()
                if not nxt:
                    refills_left = 0
                    break
                profile, directive = nxt
                directives[profile.name] = directive
                progress = {"tool_inflight": False, "completed_calls": []}
                resolved.append(profile)
                execution_progress.append(progress)
                task = asyncio.create_task(_run(profile, progress))
                tasks.append(task)
                pending.add(task)
                refills_left -= 1
    except BaseException:
        for task in tasks:
            task.cancel()
            task.add_done_callback(_log_late_failure)
        raise
    for task in pending:
        task.cancel()
        task.add_done_callback(_log_late_failure)

    reports = []
    for profile, task, progress in zip(resolved, tasks, execution_progress):
        if task in pending:
            reports.append(_interrupted_report(
                profile, f"fireteam wave timed out after {wave_timeout_sec:g}s",
                execution_progress=progress,
            ))
            if progress_callback:
                try:
                    label = f"{profile.epithet} ({profile.name})" if profile.epithet else profile.name
                    await progress_callback(label, "timeout")
                except Exception:
                    pass
        else:
            try:
                reports.append(task.result())
            except BaseException as exc:
                reports.append(_interrupted_report(
                    profile, f"specialist failed: {exc}",
                    execution_progress=progress,
                ))

    merged = _merge_reports(mission, reports)

    result = FireteamResult(
        mission=mission,
        specialists_run=[r.specialist for r in reports],
        reports=list(reports),
        merged_summary=merged,
        duration_seconds=(datetime.utcnow() - start).total_seconds(),
        total_tool_calls=sum(len(r.tool_calls) for r in reports),
    )
    logger.info(
        "Fireteam complete: %d specialists, %d tool calls, %.2fs",
        len(result.specialists_run), result.total_tool_calls, result.duration_seconds,
    )
    return result


def _merge_reports(mission: str, reports: list[SpecialistReport]) -> str:
    lines: list[str] = [f"# Aegis fireteam debrief (Joshua) — {mission}\n"]
    for r in reports:
        lines.append(f"## {r.specialist} ({r.role})")
        if r.error:
            lines.append(f"- status: **error** -- {r.error}")
        lines.append(f"- tool calls: {len(r.tool_calls)}  duration: {r.duration_seconds:.1f}s")
        if r.key_findings:
            lines.append("- key findings:")
            for kf in r.key_findings:
                lines.append(f"  * {kf}")
        if r.summary:
            lines.append(r.summary.strip())
        if r.debrief:
            # x2 (E95): deltas, falsification and unpursued pivots for the planner.
            from app.services.agent.worker_debrief import lines as _debrief_lines

            lines.append("- debrief:")
            lines.extend(f"  * {row}" for row in _debrief_lines(r.debrief))
        lines.append("")
    return "\n".join(lines)
