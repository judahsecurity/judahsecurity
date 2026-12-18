"""PROWL's bounded assessment operations inside the Aegis agent tool manager.

The model receives metadata, evidence IDs, and redacted text excerpts of what
recon fetched (see ``content_shield``). Browser exchanges with request values
and full response bodies remain private to the current assessment session so
verifiers can replay them.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import re
import secrets
from contextvars import ContextVar
from urllib.parse import parse_qsl, quote, unquote_plus, urlencode, urljoin, urlsplit, urlunsplit

from app.services.agent.assessment_depth import hunter_budget
from app.services.agent.assessment_scope import assert_url_in_scope
from app.services.agent.assessment_sessions import browser_storage_state, identity_registry
from app.services.agent.evidence_store import evidence_store, verification_run
from app.services.agent.private_capture_store import delete_capture, load_capture, persist_capture
from app.services.agent.scoped_assessment import (
    authz_proof, body_probe, browser, browser_post_replay, browser_traffic, http_observe,
    planning, query_probe, sqli_boolean, sqli_string, sqli_time, sqli_union, technology,
)
from app.services.agent.scoped_assessment.browser_actions import allowed_discovery_path
from app.services.agent.write_ledger import replay_approved, scoped_writes_open


SCOPED_ASSESSMENT_TOOLS = (
    "scoped_browser_assessment",
    "scoped_http_get",
    "scoped_http_compare",
    "scoped_query_probe",
    "scoped_numeric_sqli",
    "scoped_string_sqli",
    "scoped_body_probe",
    "scoped_owner_only",
    "list_scoped_browser_exchanges",
    "scoped_ingest_caido_exchange",
    "scoped_assessment_summary",
    "complete_scoped_assessment",
    "get_finding_candidate",
)

# The inventory can promote a visited page's query input to form_action when
# a GET form points at that same URL. It remains an observed GET input.
_OBSERVED_GET_SQL_SOURCES = frozenset({
    "page_url", "form_action", "observed_form", "captured_api",
    "browser_traffic", "browser_link", "browser_request", "api_endpoint",
    "application_operation",
})

# Exploratory probes cannot consume the capacity needed to give observed
# SQLi/XSS inputs a first pass. The total cap still bounds target traffic.
# Hunter budgets scale with assessment depth (hunter_budget); verifier
# budgets never do, so a deep run cannot buy a looser proof.
HUNTER_GET_BUDGET = 1024
HUNTER_GENERAL_GET_BUDGET = 256
VERIFIER_GET_BUDGET = 80
first_pass_get_context: ContextVar[bool] = ContextVar(
    "prowl_first_pass_get", default=False,
)
get_sql_verifier_capture: ContextVar[str] = ContextVar(
    "prowl_get_sql_verifier_capture", default="",
)
# One blind SQLi first pass uses eight POSTs including its exploratory pair.
# Keep the full eight-input batch reachable while still bounding the session.
HUNTER_POST_BUDGET = 64
VERIFIER_POST_BUDGET = 24
# A race burst is high-volume by nature, so it is reserved separately from the
# careful single-probe POST budget and bounded to a few attempts per actor.
HUNTER_RACE_BUDGET = 3
VERIFIER_RACE_BUDGET = 3


class ScopedAssessmentTools:
    async def complete_scoped_assessment(self, reason: str = "") -> str:
        """Close complete work, or record why an assessment ended partial.

        A partial closure preserves open coverage and candidate counts. It must
        never be represented as a fully completed assessment.
        """
        summary = json.loads(await self.scoped_assessment_summary())
        if summary["complete"]:
            self._scoped_assessment_partial_reason = ""
            return json.dumps({**summary, "status": "completed"})
        reason = str(reason or "").strip()
        if not reason:
            raise ValueError("Assessment has no threat model or has unfinished coverage or candidates")
        self._scoped_assessment_partial_reason = reason[:500]
        return json.dumps({**summary, "status": "partial", "reason": self._scoped_assessment_partial_reason})

    async def get_finding_candidate(self, candidate_id: str) -> str:
        """Read one Aegis agent finding candidate and its review state."""
        from app.services.agent.engagement_brain import engagement_brain_from_dict

        brain = engagement_brain_from_dict(getattr(self, "_engagement_brain", None))
        row = next((row for row in brain.candidates or []
                    if (row.get("id") if isinstance(row, dict) else row.id) == candidate_id), None)
        if row is None:
            raise ValueError("Unknown finding candidate in this assessment")
        return json.dumps(row if isinstance(row, dict) else row.to_dict())

    async def scoped_assessment_summary(self) -> str:
        """Require a threat model and accounted coverage before declaring completion."""
        from app.services.agent.engagement_brain import coverage_progress, engagement_brain_from_dict

        self._scoped_assessment_started = True
        brain = engagement_brain_from_dict(getattr(self, "_engagement_brain", None))
        coverage = coverage_progress(brain)
        pending = [row.get("id") if isinstance(row, dict) else row.id
                   for row in brain.candidates or []
                   if (row.get("status") if isinstance(row, dict) else row.status) == "pending"]
        unpublished = [row.get("id") if isinstance(row, dict) else row.id
                       for row in brain.candidates or []
                       if (row.get("status") if isinstance(row, dict) else row.status) == "confirmed"
                       and not (row.get("finding_id") if isinstance(row, dict) else row.finding_id)]
        complete = bool(brain.threat_model and coverage["denominator"]
                        and coverage["untested_count"] == 0
                        and coverage.get("blocking_open_cell_count",
                                     coverage.get("static_open_cell_count",
                                                  coverage["open_cell_count"])) == 0
                        and coverage["pending_proof_escalation_count"] == 0
                        and not pending and not unpublished)
        self._engagement_brain = brain.to_dict()
        return json.dumps({"complete": complete, "threat_model_present": bool(brain.threat_model),
                           "coverage": coverage, "pending_candidates": pending,
                           "unpublished_candidates": unpublished})

    def _scoped_browser_write_gate(self):
        """The run's write decision for the scoped browser's routes, or None when writes are open.

        s5: the scoped browser's route used to let any same-origin write the
        page sent go out during ``check_xss`` (and discovery with the harvest
        off). With writes closed, a POST/PUT/PATCH/DELETE now goes out only
        when ``assert_method_allowed`` (operator-approved paths) allows it.
        """
        if scoped_writes_open(self):
            return None
        from app.services.agent.assessment_scope import assert_method_allowed

        def write_allowed(method: str, url: str) -> bool:
            try:
                assert_method_allowed(self, url, method)
                return True
            except ValueError:
                return False

        return write_allowed

    def _scoped_browser_harvest(self, operation: str, allowed: str):
        """A harvest recorder for a scoped browser call, or None.

        Only when writes are not open for the run: a non-safe request the
        page sends is then stubbed and recorded unless the operator rules
        (approved POST/DELETE paths) allow it. With writes open the browser
        behaves as before.
        """
        from app.services.agent.stubbed_harvest import (
            DEFAULT_MAX_STUBS, HarvestRecorder, _setting, is_state_changing_get,
            stubbed_harvest_enabled,
        )

        if not stubbed_harvest_enabled() or scoped_writes_open(self):
            return None
        if operation not in ("map", "crawl", "inspect_js"):
            # s5: the check operations keep their exact-approval routing; a
            # write it refuses is recorded as it is aborted (never stubbed, so
            # the page sees the same failure and proof semantics are unchanged).
            return HarvestRecorder(allowed_origin=allowed, observe_only=True,
                                   max_stubs=_setting("AGENT_STUBBED_HARVEST_MAX_STUBS",
                                                      DEFAULT_MAX_STUBS))
        from app.services.agent.assessment_scope import assert_method_allowed

        def write_allowed(method: str, url: str) -> bool:
            if str(method).upper() in ("GET", "HEAD", "OPTIONS"):
                return not is_state_changing_get(url)
            try:
                assert_method_allowed(self, url, method)
                return True
            except ValueError:
                return False

        return HarvestRecorder(allowed_origin=allowed, write_allowed=write_allowed,
                               max_stubs=_setting("AGENT_STUBBED_HARVEST_MAX_STUBS",
                                                  DEFAULT_MAX_STUBS))

    def _ingest_harvested_operations(self, operations: list) -> None:
        if not operations:
            return
        ingest = getattr(self, "_ingest_observed_operations", None)
        if callable(ingest):
            ingest(operations)
            return
        from app.services.agent.engagement_brain import engagement_brain_from_dict
        from app.services.agent.runtime_mapper import ingest_operations, merge_operations

        brain = engagement_brain_from_dict(getattr(self, "_engagement_brain", None))
        brain.application_operations = merge_operations(brain.application_operations, operations)
        ingest_operations(brain, [])
        self._engagement_brain = brain.to_dict()

    def set_scoped_assessment_policy(self, policy: dict | None) -> None:
        """Install operator supplied rules for this agent session, never model supplied rules."""
        policy = policy or {}
        self._scoped_policy_applied = True
        from app.core.config import settings as _settings

        # POST/PUT/PATCH to any in-scope path; DELETE still needs approval.
        allow = policy.get("allow_writes")
        self._scoped_allow_writes = bool(getattr(_settings, "AGENT_ALLOW_WRITES", False)
                                         if allow is None else allow)
        paths = policy.get("body_replay_paths") or []
        cleanup_paths = policy.get("stored_xss_cleanup_paths") or []
        race_action_paths = policy.get("race_action_paths") or []
        race_cleanup_paths = policy.get("race_cleanup_paths") or []
        csrf_action_paths = policy.get("csrf_action_paths") or []
        csrf_cleanup_paths = policy.get("csrf_cleanup_paths") or []
        expectations = policy.get("owner_only_resources") or []
        auth_login_path = policy.get("auth_login_path") or ""
        if (auth_login_path and (not isinstance(auth_login_path, str)
                or not auth_login_path.startswith("/") or auth_login_path.startswith("//")
                or auth_login_path == "/" or len(auth_login_path) > 256
                or ".." in auth_login_path
                or any(not (char.isascii() and (char.isalnum() or char in "/_.-")) for char in auth_login_path))):
            raise ValueError("Invalid authenticated login path")
        if (not isinstance(paths, list) or len(paths) > 8
                or not isinstance(cleanup_paths, list) or len(cleanup_paths) > 8
                or not isinstance(race_action_paths, list) or len(race_action_paths) > 8
                or not isinstance(race_cleanup_paths, list) or len(race_cleanup_paths) > 8
                or not isinstance(csrf_action_paths, list) or len(csrf_action_paths) > 8
                or not isinstance(csrf_cleanup_paths, list) or len(csrf_cleanup_paths) > 8
                or not isinstance(expectations, list) or len(expectations) > 8):
            raise ValueError("Invalid bounded assessment policy")
        for path in [*paths, *cleanup_paths, *race_action_paths, *race_cleanup_paths,
                     *csrf_action_paths, *csrf_cleanup_paths]:
            if (not isinstance(path, str) or not path.startswith("/") or path.startswith("//")
                    or path == "/" or len(path) > 256 or any(char in path for char in "?#\\\r\n\t ")):
                raise ValueError("Invalid approved write or cleanup path")
        approved = {}
        for row in expectations:
            if not isinstance(row, dict):
                raise ValueError("Invalid owner-only policy")
            target = row.get("target")
            owner, other = row.get("owner_identity"), row.get("other_identity")
            if (not isinstance(target, str) or len(target) > 2048
                    or not isinstance(owner, str) or not isinstance(other, str)
                    or not owner or not other or owner == other):
                raise ValueError("Owner-only resource needs two distinct identities")
            parts = urlsplit(target)
            if (parts.query or parts.fragment or not allowed_discovery_path(parts.path or "/")
                    or target != browser.origin(target) + (parts.path or "/")):
                raise ValueError("Owner-only resource needs an exact safe path")
            approved[target] = (owner, other)
        self._scoped_body_replay_paths = set(paths)
        self._scoped_stored_xss_cleanup_paths = set(cleanup_paths)
        self._scoped_race_action_paths = set(race_action_paths)
        self._scoped_race_cleanup_paths = set(race_cleanup_paths)
        self._scoped_csrf_action_paths = set(csrf_action_paths)
        self._scoped_csrf_cleanup_paths = set(csrf_cleanup_paths)
        self._scoped_owner_expectations = approved
        self._scoped_auth_login_path = auth_login_path
        if (paths or cleanup_paths or race_action_paths or race_cleanup_paths
                or csrf_action_paths or csrf_cleanup_paths or approved):
            self._scoped_assessment_started = True

    def _scoped_origin(self, url: str) -> str:
        assert_url_in_scope(self, url)
        selected = browser.origin(url)
        from app.services.agent.tools import current_seed_target

        targets = [current_seed_target.get(), getattr(self, "_fallback_target", "")]
        registry = identity_registry(self)
        targets.extend(session["target"] for session in registry.identities.values())
        known = set()
        for target in targets:
            try:
                if target:
                    known.add(browser.origin(target))
            except ValueError:
                continue
        if selected not in known:
            raise ValueError("The exact origin must be part of this assessment's target or a registered identity")
        browser.assert_in_scope(url, [selected])
        return selected

    def _scoped_state(self, identity: str, url: str) -> dict | None:
        if identity == "anonymous":
            return None
        if identity == "legacy":
            from app.services.agent.evidence_store import origin

            session = getattr(self, "_auth_session", None) or {}
            try:
                same_origin = origin(str(session.get("target") or "")) == origin(url)
            except ValueError:
                same_origin = False
            if session.get("authenticated") is not True or not same_origin:
                raise ValueError("Legacy test identity requires an authenticated session on this origin")
            return browser_storage_state(session, url)
        session = identity_registry(self).resolve(identity, url)
        return browser_storage_state(session, url)

    def _observed_get_query_template(
        self, url: str, parameter: str, payload: str, identity: str,
        capture_id: str = "",
    ) -> tuple[str, str]:
        """Replace one observed GET value while retaining its other query fields.

        The raw baseline stays session local. Only the resulting scoped browser
        request and a value-free source label enter the probe receipt.
        """
        target = urlsplit(url)
        cmap = getattr(self, "_capability_map", None) or {}
        private_captures = []
        capture_ids = [capture_id] if capture_id else list(reversed(self._scoped_capture_ids()))[:40]
        for artifact_id in capture_ids:
            try:
                captured = json.loads(self._scoped_exchange(artifact_id, identity))
            except (TypeError, ValueError):
                continue
            if (isinstance(captured, dict) and captured.get("method") == "GET"
                    and captured.get("resource_type") in {"document", "xhr", "fetch"}):
                private_captures.append(("browser_traffic", captured.get("url")))
        private_links = (getattr(self, "_scoped_link_baselines", None) or {}).get(identity) or []
        candidates = [*private_captures, *(("browser_link", value) for value in private_links)]
        if identity == "anonymous":
            candidates.extend(("page_url", value) for value in (cmap.get("pages_visited") or []))
        candidates.extend(
            ("captured_api", sample.get("url"))
            for sample in (cmap.get("api_samples") or [])
            if isinstance(sample, dict)
            and str(sample.get("method") or "GET").upper() == "GET"
            and str(sample.get("identity") or "anonymous") == identity
        )
        for source, candidate in candidates:
            if not isinstance(candidate, str) or len(candidate) > 2048:
                continue
            try:
                parts = urlsplit(candidate)
            except ValueError:
                continue
            if (parts.scheme, parts.netloc, parts.path or "/") != (
                target.scheme, target.netloc, target.path or "/"
            ) or parts.fragment or len(parts.query) > 2048:
                continue
            fields = parts.query.split("&")
            if len(fields) > 40:
                continue
            matches = [index for index, field in enumerate(fields)
                       if field and unquote_plus(field.split("=", 1)[0]) == parameter]
            if len(matches) != 1:
                continue
            index = matches[0]
            raw_name = fields[index].split("=", 1)[0]
            fields[index] = raw_name + "=" + quote(payload, safe="")
            template = urlunsplit(parts._replace(query="&".join(fields)))
            if len(template) <= 2048:
                return template, source
        return f"{url}?{quote(parameter, safe='')}={quote(payload, safe='')}", "single_parameter"

    def _observed_get_query_sample(
        self, url: str, parameter: str, identity: str, capture_id: str = "",
    ) -> tuple[str, str, dict[str, str]]:
        """Return an exact observed GET request; never invent a baseline value."""
        from app.services.agent.scoped_assessment.body_probe import safe_replay_headers

        target = urlsplit(url)
        candidates: list[tuple[str, str, dict[str, str]]] = []
        # A discovery pass can retain 120 exchanges. Search all of them:
        # limiting this lookup to the newest 40 makes older observed inputs
        # appear to have no baseline even while their capture is still saved.
        capture_ids = list(reversed(self._scoped_capture_ids()))
        if capture_id:
            capture_ids = [capture_id, *(item for item in capture_ids
                                         if item != capture_id)]
        for artifact_id in capture_ids:
            try:
                private = self._scoped_exchange(artifact_id, identity)
                captured = json.loads(private)
                if (captured.get("method") == "GET" and
                        captured.get("resource_type") in {"document", "xhr", "fetch"}):
                    candidates.append((str(captured.get("url") or ""),
                                       "browser_traffic", safe_replay_headers(private)))
            except (TypeError, ValueError):
                continue
        links = (getattr(self, "_scoped_link_baselines", None) or {}).get(identity) or []
        candidates.extend((value, "browser_link", {}) for value in links)
        cmap = getattr(self, "_capability_map", None) or {}
        if identity == "anonymous":
            candidates.extend(
                (value, "page_url", {})
                for value in (cmap.get("pages_visited") or [])
                if isinstance(value, str)
            )
        candidates.extend(
            (str(sample.get("url") or ""), "captured_api", {})
            for sample in (cmap.get("api_samples") or [])
            if isinstance(sample, dict)
            and str(sample.get("method") or "GET").upper() == "GET"
            and str(sample.get("identity") or "anonymous") == identity
        )
        for candidate, source, headers in candidates:
            if len(candidate) > 2048:
                continue
            try:
                parts = urlsplit(candidate)
            except ValueError:
                continue
            if ((parts.scheme, parts.netloc, parts.path or "/") !=
                    (target.scheme, target.netloc, target.path or "/")
                    or parts.fragment or len(parts.query) > 2048):
                continue
            fields = parts.query.split("&")
            if len(fields) > 40:
                continue
            if sum(bool(field) and unquote_plus(field.split("=", 1)[0]) == parameter
                   for field in fields) == 1:
                return candidate, source, headers
        raise ValueError("observed_query_baseline_missing")

    def _scoped_claim_gets(self, count: int) -> None:
        if count < 1 or count > 9:
            raise ValueError("Invalid assessment request reservation")
        verifier = verification_run.get() is not None
        counter = "_scoped_verify_get_count" if verifier else "_scoped_get_count"
        limit = VERIFIER_GET_BUDGET if verifier else hunter_budget(HUNTER_GET_BUDGET)
        used = int(getattr(self, counter, 0) or 0)
        if used + count > limit:
            raise ValueError("Scoped HTTP GET budget exhausted for this assessment session")
        if not verifier and not first_pass_get_context.get():
            general_used = int(getattr(self, "_scoped_general_get_count", 0) or 0)
            if general_used + count > hunter_budget(HUNTER_GENERAL_GET_BUDGET):
                raise ValueError(
                    "Exploratory HTTP GET budget exhausted; observed-input first passes remain reserved"
                )
            setattr(self, "_scoped_general_get_count", general_used + count)
        setattr(self, counter, used + count)

    def _scoped_capture_ids(self) -> list[str]:
        """Find current and recovered capture IDs without exposing private bytes."""
        live = list((getattr(self, "_scoped_browser_exchanges", None) or {}).keys())
        historical = [artifact_id for artifact_id, record in evidence_store(self).records.items()
                      if record.get("kind") == "scoped_browser_exchange"]
        return list(dict.fromkeys([*(artifact_id for artifact_id in live
                                   if artifact_id not in historical), *historical]))[-120:]

    def _scoped_claim_posts(self, count: int) -> None:
        """Charge actual POST probe requests to the hunter or verifier budget."""
        verifier = verification_run.get() is not None
        counter = "_scoped_verifier_post_count" if verifier else "_scoped_post_count"
        limit = VERIFIER_POST_BUDGET if verifier else hunter_budget(HUNTER_POST_BUDGET)
        used = int(getattr(self, counter, 0) or 0)
        if used + count > limit:
            raise ValueError("Scoped POST request budget exhausted for this assessment session")
        setattr(self, counter, used + count)

    def _scoped_claim_race(self) -> None:
        """Reserve one bounded concurrency burst for the hunter or verifier."""
        verifier = verification_run.get() is not None
        counter = "_scoped_verifier_race_count" if verifier else "_scoped_race_count"
        limit = VERIFIER_RACE_BUDGET if verifier else hunter_budget(HUNTER_RACE_BUDGET)
        used = int(getattr(self, counter, 0) or 0)
        if used + 1 > limit:
            raise ValueError("Scoped race-burst budget exhausted for this assessment session")
        setattr(self, counter, used + 1)

    def _scoped_capture_row(self, artifact_id: str) -> dict | None:
        row = (getattr(self, "_scoped_browser_exchanges", None) or {}).get(artifact_id)
        if row is not None:
            return row
        store = evidence_store(self)
        record = store.records.get(artifact_id)
        if not record or record.get("kind") != "scoped_browser_exchange":
            return None
        recovered = load_capture(store.namespace, artifact_id)
        from app.services.agent.observability import redact_string

        if (not recovered or record["identity"] not in {
                recovered["identity"], redact_string(recovered["identity"])}
                or recovered["verifier_run_id"] != (record.get("verifier_run_id") or None)
                or not isinstance(record.get("payload"), dict)):
            return None
        return {**recovered, "public": record["payload"]}

    def _scoped_exchange(self, artifact_id: str, identity: str) -> bytes:
        row = self._scoped_capture_row(artifact_id)
        if not row or row["identity"] != identity:
            raise ValueError("Unknown browser exchange for this identity")
        current = verification_run.get()
        if row.get("verifier_run_id") != (current.id if current else None):
            raise ValueError("Browser exchange must be fresh for this verifier run")
        return row["private"]

    def _scoped_get_sql_capture(self, artifact_id: str, identity: str) -> bytes:
        """Allow one exact hunter GET capture to an independent SQL verifier."""
        run = verification_run.get()
        if run is None or get_sql_verifier_capture.get() != artifact_id:
            return self._scoped_exchange(artifact_id, identity)
        record = evidence_store(self).records.get(artifact_id)
        row = self._scoped_capture_row(artifact_id)
        if (not record or record.get("kind") != "scoped_browser_exchange"
                or record.get("run_id") or not row or row.get("identity") != identity
                or row.get("verifier_run_id") or not isinstance(row.get("private"), bytes)):
            raise ValueError("Verifier requires a hunter-owned GET capture for this identity")
        if json.loads(row["private"]).get("method") != "GET":
            raise ValueError("Verifier GET capture method changed")
        return row["private"]

    async def list_scoped_browser_exchanges(self) -> str:
        """List execution-owned browser XHR/fetch samples without request values."""
        rows = []
        for artifact_id in self._scoped_capture_ids():
            row = self._scoped_capture_row(artifact_id)
            if row:
                rows.append({**row["public"], "artifact_id": artifact_id, "identity": row["identity"]})
        return json.dumps({"exchanges": rows[-40:]})

    async def scoped_ingest_caido_exchange(
        self, method: str, url: str, response_status: int,
        response_content_type: str = "", request_content_type: str = "",
        request_body_base64: str = "", response_body_base64: str = "",
        request_headers: dict[str, str] | None = None,
        resource_type: str = "xhr", page_url: str = "", identity: str = "anonymous",
    ) -> str:
        """Ingest one operator-captured Caido proxy exchange as a scoped replay source.

        Lets the scoped lanes act on traffic the operator proxied through Caido,
        not only Judah's own browser captures. The exchange is treated exactly
        like an execution-owned browser capture: the request must be in the
        assessment origin, only safe non-credential headers are kept (replay
        credentials come solely from a named identity, so any captured Cookie or
        Authorization is dropped), and the full URL and bodies stay in the private
        store. The returned capture feeds the same scoped SQLi/XSS replay — a POST
        path still needs separate operator approval before body probes run.
        """
        import base64
        import binascii

        allowed = self._scoped_origin(url)
        if resource_type not in {"xhr", "fetch", "document"}:
            raise ValueError("Caido capture must be xhr, fetch, or an input-bearing GET document")
        try:
            request_body = base64.b64decode(request_body_base64 or "", validate=True)
            response_body = base64.b64decode(response_body_base64 or "", validate=True)
        except (binascii.Error, ValueError) as exc:
            raise ValueError("Caido request and response bodies must be valid base64") from exc
        public, private = browser_traffic.package_exchange(
            url=url, expected_origin=allowed, action_ref="caido_ingest",
            method=method, resource_type=resource_type, status=int(response_status),
            content_type=response_content_type, request_body=request_body,
            response_body=response_body, request_content_type=request_content_type,
            page_url=page_url, request_headers=request_headers,
        )
        artifact_id = evidence_store(self).record(
            "scoped_browser_exchange", public, target=allowed + public["path"],
            identity=identity,
        )
        current = verification_run.get()
        store_row = {
            "identity": identity, "private": private, "public": public,
            "verifier_run_id": current.id if current else None,
        }
        private_store = dict(getattr(self, "_scoped_browser_exchanges", None) or {})
        private_store[artifact_id] = store_row
        persist_capture(evidence_store(self).namespace, artifact_id, store_row)
        self._scoped_browser_exchanges = private_store
        self._scoped_assessment_started = True
        return json.dumps({**public, "artifact_id": artifact_id,
                           "identity": identity, "source": "caido"})

    async def scoped_browser_assessment(
        self, operation: str, url: str, identity: str = "anonymous",
        max_pages: int = 1, max_actions: int = 3,
        form_action: str = "", form_field: str = "",
        form_payload_template: str = "",
        xhr_path: str = "", xhr_parameter: str = "",
        xhr_payload_template: str = "",
        xhr_query_keys: list[str] | None = None,
        xhr_actions: list[dict] | None = None,
        xhr_capture_id: str = "",
        readback_url: str = "", cleanup_url_template: str = "",
        client_test_type: str = "",
    ) -> str:
        """Run scoped map, crawl, JS inspection, or nonce XSS execution in Chromium."""
        if operation not in ("map", "crawl", "inspect_js", "check_xss", "check_form_xss", "check_xhr_xss", "check_stored_xss", "check_client"):
            raise ValueError("Unsupported scoped browser operation")
        if xhr_capture_id and operation != "check_xhr_xss":
            raise ValueError("A POST XHR capture requires the XHR browser check")
        allowed = self._scoped_origin(url)
        xhr_post = None
        if operation == "check_xhr_xss" and xhr_capture_id:
            record = evidence_store(self).records.get(xhr_capture_id)
            row = self._scoped_capture_row(xhr_capture_id)
            run = verification_run.get()
            if (not record or record.get("kind") != "scoped_browser_exchange"
                    or not row or row.get("identity") != identity
                    or row.get("verifier_run_id")
                    or (run is not None and record.get("run_id"))):
                raise ValueError("POST XHR requires an execution-owned browser capture")
            private = row["private"]
            observed = json.loads(private)
            if (observed.get("page_url") != url
                    or observed.get("replay_actions", []) != (xhr_actions or [])):
                raise ValueError("POST XHR rendering page or actions differ from capture")
            captured_url, mime, baseline, changed = body_probe.plan_observed_body(
                private, parameter=xhr_parameter, allowed_origins=[allowed],
                payload=xhr_payload_template,
            )
            if (captured_url != allowed + xhr_path or xhr_query_keys not in (None, [])
                    or not replay_approved(self, urlsplit(captured_url).path or "/")
                    or browser.NONCE_MARKER.encode() not in changed):
                raise ValueError("POST XHR must match an approved captured request")
            xhr_post = (baseline, changed, mime)
            self._scoped_claim_posts(1)
        if operation in {"check_form_xss", "check_stored_xss"}:
            if self._scoped_origin(form_action) != allowed:
                raise ValueError("Form action is outside the assessment origin")
            action_path = urlsplit(form_action).path or "/"
            if not replay_approved(self, action_path):
                raise ValueError("POST form path was not approved by the assessment operator")
            if operation == "check_stored_xss":
                if (self._scoped_origin(readback_url) != allowed
                        or urlsplit(readback_url).query or urlsplit(readback_url).fragment):
                    raise ValueError("Stored XSS needs an exact same-origin readback page")
                if (self._scoped_origin(cleanup_url_template) != allowed
                        or (urlsplit(cleanup_url_template).path or "/") not in
                        (getattr(self, "_scoped_stored_xss_cleanup_paths", None) or set())):
                    raise ValueError("Stored XSS cleanup path was not approved by the assessment operator")
            self._scoped_claim_posts(1)
        state = self._scoped_state(identity, url)
        sources: list[dict] = []
        exchanges: list[dict] = []
        link_baselines: list[str] = []
        # Chromium goes through the assessment proxy. Make sure the proxy has
        # a selected project and can actually reach this origin first, so a
        # broken proxy is one clear failure instead of fake 500 pages.
        from app.services.agent.assessment_proxy_bootstrap import (
            ensure_assessment_proxy_ready, invalidate as invalidate_proxy_ready,
        )

        await ensure_assessment_proxy_ready(url)

        websocket_sessions: list[dict] = []
        harvest_holder: dict = {}

        async def run_browser():
            for collected in (sources, exchanges, link_baselines, websocket_sessions):
                collected.clear()
            harvest_holder["recorder"] = self._scoped_browser_harvest(operation, allowed)
            return await browser.check_browser(
            websocket_sessions=websocket_sessions,
            harvest=harvest_holder["recorder"],
            write_allowed=self._scoped_browser_write_gate(),
            operation=operation, url=url, allowed_origins=[allowed],
            storage_state=state, max_pages=max_pages,
            javascript_sources=sources if operation == "inspect_js" else None,
            traffic_exchanges=exchanges if operation in {"map", "crawl", "inspect_js"} else None,
            link_baselines=link_baselines if operation in {"map", "crawl", "inspect_js"} else None,
            max_actions=max_actions,
            form_action=form_action, form_field=form_field,
            form_payload_template=form_payload_template,
            xhr_path=xhr_path, xhr_parameter=xhr_parameter,
            xhr_payload_template=xhr_payload_template,
            xhr_query_keys=xhr_query_keys,
            xhr_actions=xhr_actions,
            xhr_post_baseline=xhr_post[0] if xhr_post else None,
            xhr_post_template=xhr_post[1] if xhr_post else None,
            xhr_post_content_type=xhr_post[2] if xhr_post else "",
            xhr_capture_id=xhr_capture_id,
            xhr_body_location=("body_json" if xhr_post and
                               (xhr_post[2] == "application/json" or xhr_post[2].endswith("+json"))
                               else "body_form" if xhr_post else ""),
            xhr_baseline_request_sha256=hashlib.sha256(xhr_post[0]).hexdigest() if xhr_post else "",
            readback_url=readback_url, cleanup_url_template=cleanup_url_template,
            client_test_type=client_test_type,
            )

        try:
            result, screenshot = await run_browser()
        except browser.AssessmentProxyError:
            # Caido answered instead of the target, so nothing reached the
            # site. The usual cause is a restart that dropped its temporary
            # project: forget the cached readiness and bootstrap again. Only
            # read-only operations are retried; write-capable ones re-raise.
            invalidate_proxy_ready(url)
            if operation not in {"map", "crawl", "inspect_js"}:
                raise
            await ensure_assessment_proxy_ready(url)
            result, screenshot = await run_browser()
        result["identity"] = identity
        if websocket_sessions:
            # WebSocket frames the page exchanged, as evidence (T14).
            from app.services.agent.websocket_recording import record_session

            result["websocket_evidence_ids"] = [
                record_session(evidence_store(self), session, identity=identity)
                for session in websocket_sessions]
        if link_baselines:
            private = dict(getattr(self, "_scoped_link_baselines", None) or {})
            private[identity] = list(dict.fromkeys([
                *(private.get(identity) or []), *link_baselines,
            ]))[-120:]
            self._scoped_link_baselines = private
        self._scoped_assessment_started = True
        target = allowed + (xhr_path if operation == "check_xhr_xss" else
                            (urlsplit(form_action if operation in {"check_form_xss", "check_stored_xss"} else url).path or "/"))
        result["screenshot_sha256"] = hashlib.sha256(screenshot).hexdigest() if screenshot else None
        if operation in ("map", "crawl", "inspect_js"):
            result["directory_candidates"] = http_observe.observed_parent_directories(
                result.get("requests") or [], allowed,
            )
            result["technology_detection"] = await asyncio.to_thread(
                technology.detect_technologies,
                result.get("requests") or [], allowed, result.get("final_path", "/"),
            )
            result["recommended_specialists"] = planning.routes_from_observation(result)
            result["suggested_coverage"] = planning.coverage_from_observation(result)
        if operation == "inspect_js":
            from app.services.agent.scoped_assessment.javascript import analyze_javascript

            scripts = []
            for source in sources[:20]:
                data = source["data"]
                source_url = allowed + (urlsplit(source["url"]).path or "/")
                analysis = analyze_javascript(data, source_url=source_url, expected_origin=allowed)
                source_id = evidence_store(self).record(
                    "scoped_js_analysis",
                    {"url": source_url, "sha256": hashlib.sha256(data).hexdigest(),
                     "analysis": analysis, "action_ref": source.get("action_ref")},
                    target=source_url, identity=identity,
                )
                scripts.append({"url": source_url, "kind": source["kind"],
                                "page_path": source.get("page_path", ""),
                                "page_paths": source.get("page_paths", []),
                                "action_ref": source.get("action_ref"), "artifact_id": source_id,
                                "sha256": hashlib.sha256(data).hexdigest(), "analysis": analysis})
            result["scripts"] = scripts
        if operation in ("map", "crawl", "inspect_js"):
            from app.services.agent.scoped_assessment.surface_inventory import build_surface_inventory
            traffic = []
            private_store = dict(getattr(self, "_scoped_browser_exchanges", None) or {})
            retained_ids = [artifact_id for artifact_id in self._scoped_capture_ids()
                            if self._scoped_capture_row(artifact_id) is not None]
            from app.services.agent.engagement_brain import engagement_brain_from_dict
            active_brain = engagement_brain_from_dict(getattr(self, "_engagement_brain", None))
            pinned = {str(cell.get("capture_id")) for cell in active_brain.coverage_cells
                      if isinstance(cell, dict) and cell.get("capture_id")
                      and cell.get("status") not in {"finding", "tested_clean", "skipped"}}
            dropped = 0
            for row in exchanges[:120]:
                if len(retained_ids) >= 120:
                    oldest = next((key for key in retained_ids if key not in pinned), None)
                    if oldest is None:
                        dropped += 1
                        continue
                    retained_ids.remove(oldest)
                    private_store.pop(oldest, None)
                    delete_capture(evidence_store(self).namespace, oldest)
                public = row["public"]
                private = row["private"]
                if operation == "inspect_js":
                    action_ref = public.get("action_ref")
                    prior_actions = []
                    for action in (result.get("actions") or [])[:12]:
                        if not isinstance(action, dict):
                            continue
                        if (action.get("kind") in {"tab", "disclosure", "summary"}
                                and action.get("status") == "completed"
                                and action.get("before_path") == public.get("page_path")
                                and action.get("after_path") == public.get("page_path")):
                            prior_actions.append({key: action.get(key) for key in (
                                "kind", "label", "aria_controls", "before_path",
                            )})
                        if action.get("ref") == action_ref:
                            if action.get("kind") in {"tab", "disclosure", "summary"} and prior_actions:
                                payload = json.loads(private)
                                payload["replay_actions"] = prior_actions[-6:]
                                private = json.dumps(payload, sort_keys=True).encode()
                                public["replay_action_count"] = len(payload["replay_actions"])
                            break
                artifact_id = evidence_store(self).record(
                    "scoped_browser_exchange", public, target=allowed + public["path"],
                    identity=identity,
                )
                current = verification_run.get()
                private_store[artifact_id] = {
                    "identity": identity, "private": private, "public": public,
                    "verifier_run_id": current.id if current else None,
                }
                persist_capture(evidence_store(self).namespace, artifact_id, private_store[artifact_id])
                retained_ids.append(artifact_id)
                # Only captures referenced by an existing open coverage cell are
                # pinned. A new, unused capture can yield to a later route.
                public["artifact_id"] = artifact_id
                traffic.append(public)
            self._scoped_browser_exchanges = private_store
            result["traffic"] = traffic
            result["traffic_store_dropped"] = dropped
            result["surface_inventory"] = build_surface_inventory(
                result, body_replay_paths=getattr(self, "_scoped_body_replay_paths", None),
                allow_all_bodies=scoped_writes_open(self),
            )
        observed = [
            {"method": row.get("method", "GET"), "url": allowed + row["path"]}
            for row in (result.get("requests") or [])[:300]
            if isinstance(row, dict) and isinstance(row.get("path"), str)
            and row["path"].startswith("/") and not row["path"].startswith("//")
        ]
        if observed:
            await self.map_application_traffic(observed, identity=identity, source="scoped_browser")
        recorder = harvest_holder.get("recorder")
        if recorder is not None and (recorder.records or recorder.server_frames):
            # m2: writes the page sent that the run's rules refuse were stubbed
            # and recorded; they seed the same harvested-operation coverage as
            # the deep crawl (k2) and are never evidence.
            self._ingest_harvested_operations(recorder.operations(identity=identity))
        from app.services.agent.engagement_brain import engagement_brain_from_dict
        brain = engagement_brain_from_dict(getattr(self, "_engagement_brain", None))
        inventory = result.get("surface_inventory") or {}
        params = {(row.get("path"), row.get("method"))
                  for row in (inventory.get("parameters") or []) if isinstance(row, dict)}
        known = {(row.get("host"), row.get("method"), row.get("path"))
                 for row in (brain.surfaces or []) if isinstance(row, dict)}
        host = urlsplit(allowed).netloc
        for check in (result.get("suggested_coverage") or [])[:20]:
            parts = urlsplit(check["target"])
            if parts.netloc != host:
                continue
            path = parts.path or "/"
            key = (host, "GET", path)
            existing = next((row for row in brain.surfaces
                             if isinstance(row, dict) and (row.get("host"), row.get("method"), row.get("path")) == key), None)
            if existing is not None:
                existing["assessment_check"] = True
                existing["check_kind"] = check["kind"]
            elif len(brain.surfaces) < 200:
                brain.surfaces.append({"host": host, "method": "GET", "path": path,
                                       "takes_input": False, "assessment_check": True,
                                       "check_kind": check["kind"], "source": "scoped_browser"})
                known.add(key)
        for request in (result.get("requests") or [])[:300]:
            if not isinstance(request, dict) or request.get("resource_type") not in ("xhr", "fetch"):
                continue
            path, method = request.get("path"), request.get("method", "GET")
            if not isinstance(path, str) or not path.startswith("/") or path.startswith("//"):
                continue
            key = (host, method, path)
            if key not in known and len(brain.surfaces) < 200:
                brain.surfaces.append({"host": host, "method": method, "path": path,
                                       "takes_input": bool(request.get("query_keys") or method != "GET"),
                                       "source": "scoped_browser"})
                known.add(key)
        for endpoint in (inventory.get("endpoints") or [])[:100]:
            if "live_browser" not in (endpoint.get("sources") or []):
                continue
            path = endpoint.get("path")
            if not isinstance(path, str):
                continue
            for method in (endpoint.get("methods") or ["GET"])[:8]:
                key = (host, method, path)
                if key not in known:
                    brain.surfaces.append({"host": host, "method": method, "path": path,
                                           "takes_input": (path, method) in params,
                                           "source": "scoped_browser"})
                    known.add(key)
                if len(brain.surfaces) >= 200:
                    break
        self._engagement_brain = brain.to_dict()
        if operation in ("map", "crawl", "inspect_js"):
            # The browser already runs in this backend. Feed its observations
            # into the same map and specialist worklist used by the agent.
            from app.services.agent.prowl_service_bridge import capability_map_from_observation
            from app.services.agent.capability_map import merge_capability_maps
            from app.services.agent.coverage_cells import (
                seed_js_coverage_cells, seed_parameter_coverage_cells,
            )
            from app.services.agent.parameter_inventory import collect_parameter_inventory
            from app.services.agent.runtime_mapper import ingest_capability_map_operations

            observed_map = capability_map_from_observation({
                "signal": "browser_" + operation, "result": result,
            })
            if observed_map:
                merged = merge_capability_maps(getattr(self, "_capability_map", None), observed_map)
                self._capability_map = merged
                brain = engagement_brain_from_dict(self._engagement_brain)
                ingest_capability_map_operations(brain, merged)
                seed_parameter_coverage_cells(brain, collect_parameter_inventory(merged))
                seed_js_coverage_cells(brain, merged)
                self._engagement_brain = brain.to_dict()
        receipt_id = evidence_store(self).record(
            "scoped_browser_" + operation, result, target=target, identity=identity,
            success=(bool(result.get("executed")) if operation in
                     {"check_xss", "check_form_xss", "check_xhr_xss", "check_stored_xss"}
                     else bool(result.get("behavior_observed")) if operation == "check_client"
                     else True),
        )
        result["evidence_id"] = receipt_id
        output = json.dumps(result)
        if len(output) > 20_000:
            return json.dumps({
                "evidence_id": receipt_id, "truncated": True,
                "operation": operation, "target_template": result.get("target_template"),
                "final_origin": result.get("final_origin"),
                "request_count": len(result.get("requests") or []),
                "action_count": len(result.get("actions") or []),
                "technology_detection": result.get("technology_detection"),
                "recommended_specialists": result.get("recommended_specialists"),
                "suggested_coverage": (result.get("suggested_coverage") or [])[:10],
                "next_tool": "read_evidence",
            })
        return output

    async def scoped_http_get(self, url: str, identity: str = "anonymous") -> str:
        """Read one exact-origin URL without redirects.

        Text bodies (HTML, JSON, JS, CSS, readme/changelog files) come back as a
        bounded ``body_excerpt`` with secrets/PII redacted and injected
        instructions fenced, so the model can reason about versions, forms and
        endpoints. Binary bodies stay hash-only.
        """
        allowed = self._scoped_origin(url)
        self._scoped_assessment_started = True
        state = self._scoped_state(identity, url)
        self._scoped_claim_gets(1)
        result = await asyncio.to_thread(
            http_observe.observe_get, url, [allowed], state, capture_body=True,
            cache=True,
        )
        private_body = result.pop("_private_body", b"") or b""
        result.pop("_private_location", None)
        result.update(http_observe.model_body_excerpt(private_body, result.get("content_type", "")))
        artifact_id = evidence_store(self).record(
            "scoped_http_get", result, target=allowed + (urlsplit(url).path or "/"),
            identity=identity,
        )
        return json.dumps({**result, "evidence_id": artifact_id})

    async def scoped_http_compare(self, url: str, first_identity: str, second_identity: str) -> str:
        """Compare two explicit test identities; a difference is only a lead."""
        if first_identity == second_identity:
            raise ValueError("Two distinct identities are required")
        allowed = self._scoped_origin(url)
        self._scoped_assessment_started = True
        states = [self._scoped_state(name, url) for name in (first_identity, second_identity)]
        self._scoped_claim_gets(2)
        rows = [
            await asyncio.to_thread(http_observe.observe_get, url, [allowed], state)
            for state in states
        ]
        result = {
            "target": allowed + (urlsplit(url).path or "/"),
            "first_identity": first_identity, "second_identity": second_identity,
            "first": rows[0], "second": rows[1], "finding": False,
        }
        result["evidence_id"] = evidence_store(self).record(
            "scoped_http_compare", result, target=result["target"], identity=first_identity,
        )
        return json.dumps(result)

    async def scoped_query_probe(self, artifact_id: str, parameter: str, identity: str = "anonymous") -> str:
        """Replay one browser observed GET field with a fixed quote probe; lead only."""
        private = self._scoped_exchange(artifact_id, identity)
        self._scoped_assessment_started = True
        allowed = self._scoped_origin(browser.origin(json.loads(private)["url"]))
        baseline, mutated = query_probe.plan_observed_query(
            private, parameter=parameter, allowed_origins=[allowed],
        )
        state = self._scoped_state(identity, baseline)
        self._scoped_claim_gets(2)
        observed = json.loads(private)
        if (observed.get("resource_type") in {"xhr", "fetch"}
                and browser_post_replay.has_replayable_source(private, [allowed])):
            checks = await browser_post_replay.replay_observed_get_controls(
                private, parameter=parameter,
                variants={"baseline": baseline, "probe": mutated},
                allowed_origins=[allowed], storage_state=state,
            )
            result = query_probe.build_observed_query_result(
                baseline, parameter=parameter, baseline=checks["baseline"],
                probe=checks["probe"], browser_replay=True,
            )
        else:
            result = await asyncio.to_thread(
                query_probe.probe_observed_query, baseline, mutated, parameter=parameter,
                allowed_origins=[allowed], storage_state=state,
            )
        result["source_artifact_id"] = artifact_id
        result["evidence_id"] = evidence_store(self).record(
            "scoped_query_probe", result, target=result["target"], identity=identity,
            success=not result["inconclusive"],
        )
        return json.dumps(result)

    async def _scoped_fresh_post_sql(self, private: bytes, parameter: str, identity: str,
                                     allowed: str, *, recipe: str = "hunter") -> dict:
        """Replay SQLi controls from current browser headers, cookies, and body."""
        url, mime, baseline, _, _ = body_probe.plan_sql_error_body(
            private, parameter=parameter, allowed_origins=[allowed],
        )
        state = self._scoped_state(identity, url)
        replay = browser_post_replay.replay_observed_post_controls
        if recipe == "error":
            self._scoped_claim_posts(5)
            checks = await replay(private, parameter=parameter, payloads={
                "baseline_first": "", "quote_first": "'", "escaped_quote": "''",
                "quote_second": "'", "baseline_last": "",
            }, allowed_origins=[allowed], storage_state=state)
            result = body_probe.build_sql_error_result(
                url, mime, baseline, parameter=parameter, checks=checks,
            )
        elif recipe == "boolean":
            _, _, variants, nonce = body_probe.plan_sql_boolean_body(
                private, parameter=parameter, allowed_origins=[allowed],
            )
            other = nonce[:-1] + str((int(nonce[-1]) + 1) % 10)
            self._scoped_claim_posts(6)
            checks = await replay(private, parameter=parameter, payloads={
                "baseline_first": "", "true_first": f"' OR '{nonce}'='{nonce}'-- ",
                "false_first": f"' OR '{nonce}'='{other}'-- ",
                "true_second": f"' OR '{nonce}'='{nonce}'-- ",
                "false_second": f"' OR '{nonce}'='{other}'-- ",
                "baseline_last": "",
            }, allowed_origins=[allowed], storage_state=state)
            result = body_probe.build_sql_boolean_result(
                url, mime, variants, nonce, parameter=parameter, checks=checks,
            )
        elif recipe == "hunter":
            self._scoped_claim_posts(2)
            initial = await replay(private, parameter=parameter, payloads={
                "baseline_first": "", "quote_first": "'",
            }, allowed_origins=[allowed], storage_state=state)
            base, quote = initial["baseline_first"], initial["quote_first"]
            inconclusive = any(row["truncated"] or row["redirected"] or row["status"] in (401, 403)
                               for row in initial.values())
            result = {
                "operation": "body_probe", "target": allowed + (urlsplit(url).path or "/"),
                "method": "POST", "parameter": parameter,
                "location": "form" if mime == "application/x-www-form-urlencoded" else "json",
                "technique": "append_single_quote", "requests_sent": 2,
                "identity_transport": "named_identity_browser_state",
                "baseline": base, "probe": quote,
                "changed": base["status"] != quote["status"] or base["body_sha256"] != quote["body_sha256"],
                "sql_error_signal": bool(quote.get("sql_error_family") and not base.get("sql_error_family")),
                "inconclusive": inconclusive, "finding": False,
            }
            if not inconclusive and result["sql_error_signal"]:
                self._scoped_claim_posts(3)
                more = await replay(private, parameter=parameter, payloads={
                    "escaped_quote": "''", "quote_second": "'", "baseline_last": "",
                }, allowed_origins=[allowed], storage_state=state)
                result = body_probe.build_sql_error_result(
                    url, mime, baseline, parameter=parameter, checks={**initial, **more},
                )
            elif not inconclusive and base["status"] == quote["status"] == 200:
                result = await self._scoped_fresh_post_sql(
                    private, parameter, identity, allowed, recipe="boolean",
                )
        else:
            raise ValueError("Unsupported fresh POST SQL recipe")
        result["replay_mode"] = "browser_fresh_post"
        result["identity_transport"] = "named_identity_browser_state"
        result["captured_volatile_fields"] = body_probe.captured_volatile_post_fields(baseline, mime)
        return result

    async def scoped_body_probe(self, artifact_id: str, parameter: str, identity: str = "anonymous") -> str:
        """Probe one approved POST form or JSON field with bounded SQL controls."""
        private = self._scoped_exchange(artifact_id, identity)
        self._scoped_assessment_started = True
        observed = json.loads(private)
        allowed = self._scoped_origin(observed["url"])
        url, mime, baseline, changed = body_probe.plan_observed_body(
            private, parameter=parameter, allowed_origins=[allowed],
        )
        if not replay_approved(self, urlsplit(url).path or "/"):
            raise ValueError("POST path was not approved by the assessment operator")
        state = self._scoped_state(identity, url)
        if (body_probe.captured_volatile_post_fields(baseline, mime)
                or browser_post_replay.has_replayable_source(private, [allowed])):
            result = await self._scoped_fresh_post_sql(private, parameter, identity, allowed)
        else:
            self._scoped_claim_posts(2)
            result = await asyncio.to_thread(
            body_probe.probe_observed_body, url, mime, baseline, changed,
            parameter=parameter, allowed_origins=[allowed],
            storage_state=state,
            replay_headers=body_probe.safe_replay_headers(private),
            )
        if result.get("replay_mode") != "browser_fresh_post" and result.get("sql_error_signal") and result.get("inconclusive") is False:
            try:
                _, _, baseline, quote_body, escaped_body = body_probe.plan_sql_error_body(
                    private, parameter=parameter, allowed_origins=[allowed],
                )
                self._scoped_claim_posts(3)
                result = await asyncio.to_thread(
                    body_probe.probe_sql_error_body, url, mime, baseline,
                    quote_body, escaped_body, parameter=parameter,
                    allowed_origins=[allowed], storage_state=state,
                    replay_headers=body_probe.safe_replay_headers(private), initial=result,
                )
            except (ValueError, OSError, TimeoutError) as exc:
                result["error_followup_blocked"] = type(exc).__name__
        elif (result.get("replay_mode") != "browser_fresh_post" and result.get("inconclusive") is False
              and (result.get("baseline") or {}).get("status") == 200
              and (result.get("probe") or {}).get("status") == 200):
            try:
                _, _, variants, nonce = body_probe.plan_sql_boolean_body(
                    private, parameter=parameter, allowed_origins=[allowed],
                )
                self._scoped_claim_posts(6)
                result = await asyncio.to_thread(
                    body_probe.probe_sql_boolean_body, url, mime, variants, nonce,
                    parameter=parameter, allowed_origins=[allowed], storage_state=state,
                    replay_headers=body_probe.safe_replay_headers(private),
                )
            except (ValueError, OSError, TimeoutError) as exc:
                result["boolean_followup_blocked"] = type(exc).__name__
        result["source_artifact_id"] = artifact_id
        operation = result.get("operation")
        result["evidence_id"] = evidence_store(self).record(
            "scoped_body_sqli_boolean" if operation == "sqli_boolean_body" else
            "scoped_body_sqli_error" if operation in {"sqli_error_form", "sqli_error_json"} else
            "scoped_body_probe",
            result, target=result["target"], identity=identity,
            success=result.get("proof_confirmed") is True if operation in {
                "sqli_error_form", "sqli_error_json", "sqli_boolean_body",
            }
                    else not result["inconclusive"],
        )
        return json.dumps(result)

    async def _scoped_body_sql_boolean_verifier(
        self, artifact_id: str, parameter: str, identity: str,
    ) -> dict:
        """Repeat a hunter capture with a fresh Boolean nonce in the verifier run."""
        run = verification_run.get()
        record = evidence_store(self).records.get(artifact_id)
        row = self._scoped_capture_row(artifact_id)
        if (run is None or not record or record.get("kind") != "scoped_browser_exchange"
                or record.get("run_id") or not row or row.get("identity") != identity
                or row.get("verifier_run_id")):
            raise ValueError("Verifier requires a hunter-owned browser capture for this identity")
        private = row["private"]
        observed = json.loads(private)
        allowed = self._scoped_origin(observed["url"])
        url, mime, variants, nonce = body_probe.plan_sql_boolean_body(
            private, parameter=parameter, allowed_origins=[allowed],
        )
        if not replay_approved(self, urlsplit(url).path or "/"):
            raise ValueError("POST path was not approved by the assessment operator")
        if (body_probe.captured_volatile_post_fields(variants["baseline_first"], mime)
                or browser_post_replay.has_replayable_source(private, [allowed])):
            result = await self._scoped_fresh_post_sql(
                private, parameter, identity, allowed, recipe="boolean",
            )
        else:
            self._scoped_claim_posts(6)
            result = await asyncio.to_thread(
                body_probe.probe_sql_boolean_body, url, mime, variants, nonce,
                parameter=parameter, allowed_origins=[allowed],
                storage_state=self._scoped_state(identity, url),
                replay_headers=body_probe.safe_replay_headers(private),
            )
        result["source_artifact_id"] = artifact_id
        result["evidence_id"] = evidence_store(self).record(
            "scoped_body_sqli_boolean", result, target=result["target"], identity=identity,
            success=result["proof_confirmed"],
        )
        return result

    async def _scoped_body_sql_error_verifier(
        self, artifact_id: str, parameter: str, identity: str,
    ) -> dict:
        """Freshly replay an immutable hunter capture inside a verifier run."""
        run = verification_run.get()
        record = evidence_store(self).records.get(artifact_id)
        row = self._scoped_capture_row(artifact_id)
        if (run is None or not record or record.get("kind") != "scoped_browser_exchange"
                or record.get("run_id") or not row or row.get("identity") != identity
                or row.get("verifier_run_id")):
            raise ValueError("Verifier requires a hunter-owned browser capture for this identity")
        private = row["private"]
        observed = json.loads(private)
        allowed = self._scoped_origin(observed["url"])
        url, mime, baseline, quote_body, escaped_body = body_probe.plan_sql_error_body(
            private, parameter=parameter, allowed_origins=[allowed],
        )
        if not replay_approved(self, urlsplit(url).path or "/"):
            raise ValueError("POST path was not approved by the assessment operator")
        state = self._scoped_state(identity, url)
        if (body_probe.captured_volatile_post_fields(baseline, mime)
                or browser_post_replay.has_replayable_source(private, [allowed])):
            result = await self._scoped_fresh_post_sql(
                private, parameter, identity, allowed, recipe="error",
            )
        else:
            self._scoped_claim_posts(5)
            result = await asyncio.to_thread(
                body_probe.probe_sql_error_body, url, mime, baseline, quote_body, escaped_body,
                parameter=parameter, allowed_origins=[allowed],
                storage_state=state,
                replay_headers=body_probe.safe_replay_headers(private),
            )
        result["source_artifact_id"] = artifact_id
        result["evidence_id"] = evidence_store(self).record(
            "scoped_body_sqli_error", result, target=result["target"], identity=identity,
            success=result["proof_confirmed"],
        )
        return result

    async def scoped_body_xss_reflection(
        self, artifact_id: str, parameter: str, identity: str = "anonymous",
    ) -> str:
        """Probe one approved captured POST with an XSS canary; never claim execution."""
        private = self._scoped_exchange(artifact_id, identity)
        observed = json.loads(private)
        allowed = self._scoped_origin(observed["url"])
        marker = "prowl-xss-" + secrets.token_hex(8)
        payload = f'<img src=x onerror=alert("{marker}")>'
        url, mime, baseline, changed = body_probe.plan_observed_body(
            private, parameter=parameter, allowed_origins=[allowed], payload=payload,
        )
        if not replay_approved(self, urlsplit(url).path or "/"):
            raise ValueError("POST path was not approved by the assessment operator")
        state = self._scoped_state(identity, url)
        self._scoped_claim_posts(2)
        result = await asyncio.to_thread(
            body_probe.probe_observed_body_reflection, url, mime, baseline, changed,
            parameter=parameter, payload=payload, allowed_origins=[allowed],
            storage_state=state,
            replay_headers=body_probe.safe_replay_headers(private),
        )
        result["source_artifact_id"] = artifact_id
        result["probe_marker"] = marker
        result["evidence_id"] = evidence_store(self).record(
            "scoped_body_xss_reflection", result, target=result["target"], identity=identity,
            success=not result["inconclusive"],
        )
        return json.dumps(result)

    async def scoped_owner_only(self, artifact_id: str, owner_identity: str) -> str:
        """Repeat an operator declared owner-only GET as owner, other, anonymous."""
        private = self._scoped_exchange(artifact_id, owner_identity)
        self._scoped_assessment_started = True
        target = authz_proof.observed_owner_resource(private)
        allowed = self._scoped_origin(target)
        policy = (getattr(self, "_scoped_owner_expectations", None) or {}).get(target)
        if not policy or policy[0] != owner_identity:
            raise ValueError("Owner-only policy was not declared for this exact resource")
        other_identity = policy[1]
        owner_state = self._scoped_state(owner_identity, target)
        other_state = self._scoped_state(other_identity, target)
        self._scoped_claim_gets(6)
        result = await asyncio.to_thread(
            authz_proof.probe_owner_only, target,
            owner_identity=owner_identity, other_identity=other_identity,
            owner_state=owner_state,
            other_state=other_state,
            allowed_origins=[allowed], before_request=lambda: None,
        )
        result["captured_artifact_id"] = artifact_id
        result["finding"] = False
        result["evidence_id"] = evidence_store(self).record(
            "scoped_owner_only", result, target=target, identity=owner_identity,
            success=result["proof_confirmed"],
        )
        return json.dumps(result)

    def _unmapped_parameter_error(self, kind: str, url: str, parameter: str,
                                  identity: str) -> ValueError:
        """Say which GET parameters are mapped on this path, so the agent can retry."""
        from app.services.agent.parameter_inventory import collect_parameter_inventory

        parts = urlsplit(url)
        cmap = getattr(self, "_capability_map", None) or {}
        names = sorted({
            str(row.get("name")) for row in collect_parameter_inventory(cmap)
            if row.get("method") == "GET" and row.get("host") == parts.netloc
            and row.get("path") == (parts.path or "/") and row.get("location") == "query"
            and row.get("identity") == identity and row.get("testable")
        })[:20]
        mapped = (f" Mapped GET query parameters on {parts.path or '/'} for {identity}: "
                  + ", ".join(names) + ".") if names else (
            f" No GET query parameters are mapped on {parts.path or '/'} for {identity};"
            " a POST form field needs a body probe, and an unmapped page needs a crawl first.")
        return ValueError(f"{kind} proof requires a mapped GET query parameter; "
                          f"{parameter!r} is not one.{mapped}")

    def _observed_numeric_baseline(
        self, url: str, parameter: str, identity: str, allowed: str,
    ) -> tuple[str, str, str, str]:
        from app.services.agent.parameter_inventory import collect_parameter_inventory

        parts = urlsplit(url)
        cmap = getattr(self, "_capability_map", None) or {}
        observed = any(
            row.get("method") == "GET" and row.get("host") == parts.netloc
            and row.get("path") == (parts.path or "/")
            and row.get("name") == parameter and row.get("location") == "query"
            and row.get("identity") == identity and row.get("testable")
            for row in collect_parameter_inventory(cmap)
        )
        if not observed:
            raise self._unmapped_parameter_error("Numeric SQLi", url, parameter, identity)
        candidates = [
            *(page for page in cmap.get("pages_visited", [])
              if identity == "anonymous" and isinstance(page, str)),
            *(sample.get("url") for sample in cmap.get("api_samples", [])
              if isinstance(sample, dict)
              and str(sample.get("method") or "GET").upper() == "GET"
              and str(sample.get("identity") or "anonymous") == identity),
            *((getattr(self, "_scoped_link_baselines", None) or {}).get(identity) or []),
        ]
        for candidate in candidates:
            if not isinstance(candidate, str):
                continue
            try:
                candidate_parts = urlsplit(candidate)
            except ValueError:
                continue
            if (candidate_parts.scheme, candidate_parts.netloc,
                    candidate_parts.path or "/") != (
                    parts.scheme, parts.netloc, parts.path or "/"):
                continue
            if parts.query and candidate != url:
                continue
            try:
                return sqli_boolean.plan_numeric_boolean_url(
                    candidate, parameter=parameter, allowed_origins=[allowed],
                )
            except ValueError:
                continue
        raise ValueError("Numeric SQLi proof needs an observed positive numeric GET value")

    async def scoped_numeric_sqli(
        self, artifact_id: str = "", parameter: str = "", identity: str = "anonymous",
        url: str = "",
    ) -> str:
        """Prove an observed numeric GET input from a capture or mapped link."""
        if bool(artifact_id) == bool(url):
            raise ValueError("Provide exactly one captured artifact or mapped URL")
        baseline_source = "browser_traffic"
        if artifact_id:
            private = self._scoped_get_sql_capture(artifact_id, identity)
            allowed = self._scoped_origin(browser.origin(json.loads(private)["url"]))
            baseline, true_url, false_url, nonce = sqli_boolean.plan_numeric_boolean(
                private, parameter=parameter, allowed_origins=[allowed],
            )
        else:
            allowed = self._scoped_origin(url)
            baseline, true_url, false_url, nonce = self._observed_numeric_baseline(
                url, parameter, identity, allowed,
            )
            baseline_source = "observed_url"
        self._scoped_assessment_started = True
        state = self._scoped_state(identity, baseline)
        self._scoped_claim_gets(6)
        if (artifact_id and json.loads(private).get("resource_type") in {"xhr", "fetch"}
                and browser_post_replay.has_replayable_source(private, [allowed])):
            keys = sqli_boolean.CHECK_ORDER
            urls = (baseline, true_url, false_url, true_url, false_url, baseline)
            checks = await browser_post_replay.replay_observed_get_controls(
                private, parameter=parameter, variants=dict(zip(keys, urls, strict=True)),
                allowed_origins=[allowed], storage_state=state,
            )
            result = sqli_boolean.build_numeric_boolean_result(
                baseline, nonce, parameter=parameter, checks=checks,
                browser_replay=True,
            )
        else:
            result = await asyncio.to_thread(
                sqli_boolean.probe_numeric_boolean,
                baseline, true_url, false_url, nonce,
                parameter=parameter, allowed_origins=[allowed],
                storage_state=state,
                before_request=lambda: None,
            )
        if artifact_id:
            result["source_artifact_id"] = artifact_id
        result["baseline_source"] = baseline_source
        result["finding"] = False  # One actor's proof is a candidate, never publication.
        result["evidence_id"] = evidence_store(self).record(
            "scoped_numeric_sqli", result, target=result["target"], identity=identity,
            success=result["proof_confirmed"],
        )
        return json.dumps(result)

    async def scoped_string_sqli(self, url: str, parameter: str, identity: str = "anonymous",
                                 artifact_id: str = "") -> str:
        """Try bounded OR and, if needed, AND controls on an observed GET input."""
        private = self._scoped_get_sql_capture(artifact_id, identity) if artifact_id else b""
        if private:
            captured_url = json.loads(private).get("url")
            if not isinstance(captured_url, str):
                raise ValueError("Captured GET has no URL")
            source = urlsplit(captured_url)
            requested = urlsplit(url)
            if ((source.scheme, source.netloc, source.path or "/") !=
                    (requested.scheme, requested.netloc, requested.path or "/")
                    or requested.fragment or requested.query and url != captured_url):
                raise ValueError("Captured GET does not match the requested input")
            url = captured_url
        allowed = self._scoped_origin(url)
        parts = urlsplit(url)
        from app.services.agent.parameter_inventory import collect_parameter_inventory

        cmap = getattr(self, "_capability_map", None) or {}
        observed = next((row for row in collect_parameter_inventory(
            cmap,
        ) if row.get("method") == "GET" and row.get("host") == parts.netloc
            and row.get("path") == (parts.path or "/")
            and row.get("name") == parameter and row.get("location") == "query"
            and row.get("identity") == identity and row.get("testable")
            and row.get("source") in _OBSERVED_GET_SQL_SOURCES), None)
        if observed is None:
            raise self._unmapped_parameter_error("String SQLi", url, parameter, identity)
        if observed.get("value_type") == "positive_integer":
            values = [value for name, value in parse_qsl(parts.query, keep_blank_values=True)
                      if name == parameter]
            if not parts.query or (len(values) == 1 and re.fullmatch(r"[1-9][0-9]{0,8}", values[0])):
                # The model sometimes calls the string tool for a numeric GET
                # input. Use the observed numeric baseline and six-control
                # proof instead of rejecting a mapped parameter or sending
                # string probes against an integer value.
                numeric = json.loads(await self.scoped_numeric_sqli(
                    artifact_id=artifact_id if private else "", parameter=parameter,
                    identity=identity, url="" if private else url,
                ))
                numeric["delegated_from"] = "scoped_string_sqli"
                return json.dumps(numeric)
        needs_preflight = False
        baseline_source = observed["source"]
        if not parts.query:
            # The public inventory is value-free. Keep ordinary link values in
            # session-local browser state, then recover only this exact input.
            captured_urls = []
            # Search the complete session and prefer this input's exact capture.
            capture_ids = list(reversed(self._scoped_capture_ids()))
            preferred_id = str(observed.get("artifact_id") or "")
            if preferred_id in capture_ids:
                capture_ids.remove(preferred_id)
                capture_ids.insert(0, preferred_id)
            for artifact_id in capture_ids:
                try:
                    captured = json.loads(self._scoped_exchange(artifact_id, identity))
                except (TypeError, ValueError):
                    continue
                if (isinstance(captured, dict) and captured.get("method") == "GET"
                        and captured.get("resource_type") in {"document", "xhr", "fetch"}):
                    captured_urls.append(captured.get("url"))
            candidates = [
                *captured_urls,
                *(page for page in cmap.get("pages_visited", []) if isinstance(page, str)),
                *(sample.get("url") for sample in cmap.get("api_samples", [])
                  if isinstance(sample, dict) and str(sample.get("method", "GET")).upper() == "GET"),
                *((getattr(self, "_scoped_link_baselines", None) or {}).get(identity) or []),
            ]
            for candidate in candidates:
                if not isinstance(candidate, str) or urlsplit(candidate).scheme != parts.scheme \
                        or urlsplit(candidate).netloc != parts.netloc \
                        or (urlsplit(candidate).path or "/") != (parts.path or "/"):
                    continue
                try:
                    baseline, variants, nonce = sqli_string.plan_string_boolean(
                        candidate, parameter=parameter, allowed_origins=[allowed],
                    )
                    baseline_source = "observed_url"
                    break
                except ValueError:
                    continue
            else:
                # A one-field GET form can supply a harmless baseline. Observe
                # the response once before using that value for a proof recipe.
                if identity != "anonymous":
                    raise ValueError("String SQLi proof needs an ordinary observed GET URL with this parameter")
                baseline = ""
                for form in cmap.get("forms", []):
                    if not isinstance(form, dict) or str(form.get("method", "GET")).upper() != "GET":
                        continue
                    raw_action = form.get("action") or form.get("page")
                    if not isinstance(raw_action, str) or not raw_action:
                        continue
                    action = urljoin(allowed + "/", raw_action)
                    action_parts = urlsplit(action)
                    if (action_parts.scheme, action_parts.netloc, action_parts.path or "/") != (
                        parts.scheme, parts.netloc, parts.path or "/"
                    ):
                        continue
                    fields = form.get("fields") or form.get("inputs") or []
                    names = [field.get("name") if isinstance(field, dict) else field for field in fields]
                    if names != [parameter]:
                        continue
                    pairs = parse_qsl(action_parts.query, keep_blank_values=True)
                    if pairs:
                        continue
                    canary = "AegisProbe" + str(secrets.randbelow(900000) + 100000)
                    baseline = urlunsplit(action_parts._replace(
                        query=urlencode([*pairs, (parameter, canary)]),
                    ))
                    break
                if not baseline and observed["source"] in _OBSERVED_GET_SQL_SOURCES:
                    # Browser maps intentionally expose parameter names without
                    # link values. A fresh, harmless value can still establish
                    # an execution-owned baseline for an observed safe GET input.
                    # The preflight records the response shape before controls run.
                    from app.services.agent.scoped_assessment.browser_actions import allowed_discovery_path

                    if allowed_discovery_path(parts.path or "/"):
                        canary = "AegisProbe" + str(secrets.randbelow(900000) + 100000)
                        baseline = urlunsplit(parts._replace(query=urlencode([(parameter, canary)])))
                        baseline_source = "observed_parameter_preflight"
                if not baseline:
                    raise ValueError("String SQLi proof needs an ordinary observed GET URL with this parameter")
                baseline, variants, nonce = sqli_string.plan_string_boolean(
                    baseline, parameter=parameter, allowed_origins=[allowed],
                )
                needs_preflight = True
                if baseline_source != "observed_parameter_preflight":
                    baseline_source = "observed_get_form"
        else:
            baseline, variants, nonce = sqli_string.plan_string_boolean(
                url, parameter=parameter, allowed_origins=[allowed],
            )
        self._scoped_assessment_started = True
        state = self._scoped_state(identity, baseline)
        browser_ready = bool(private and json.loads(private).get("resource_type") in {"xhr", "fetch"}
                             and browser_post_replay.has_replayable_source(private, [allowed]))
        self._scoped_claim_gets(9 if needs_preflight else 8)
        preflight = None
        if needs_preflight:
            preflight = await asyncio.to_thread(http_observe.observe_get, baseline, [allowed], state)
        if browser_ready:
            checks = await browser_post_replay.replay_observed_get_controls(
                private, parameter=parameter, variants=variants,
                allowed_origins=[allowed], storage_state=state,
            )
            result = sqli_string.build_string_boolean_result(
                baseline, nonce, parameter=parameter, checks=checks, browser_replay=True,
            )
        else:
            result = await asyncio.to_thread(
                sqli_string.probe_string_boolean,
                baseline, variants, nonce,
                parameter=parameter, allowed_origins=[allowed],
                storage_state=state,
                before_request=lambda: None,
            )
        if artifact_id:
            result["source_artifact_id"] = artifact_id
        result["source"] = observed["source"]
        result["baseline_source"] = baseline_source
        if preflight is not None:
            result["baseline_preflight"] = {
                key: preflight.get(key) for key in (
                    "status", "body_sha256", "redirected", "truncated",
                )
            }
            preflight_issues = [
                label for condition, label in (
                    (preflight.get("status") != 200, "non_200_status"),
                    (preflight.get("redirected"), "redirect"),
                    (preflight.get("truncated"), "truncated_body"),
                ) if condition
            ]
            if preflight_issues:
                result["baseline_preflight_issues"] = preflight_issues
        result["finding"] = False  # One actor's proof is a candidate, never publication.
        or_result = result
        if result.get("proof_confirmed") is not True and sqli_string.error_followup_eligible(result):
            # A database-specific diagnostic needs a second controlled run;
            # one error response on its own is only a lead.
            or_evidence_id = evidence_store(self).record(
                "scoped_string_sqli", result, target=result["target"], identity=identity,
                success=False,
            )
            try:
                self._scoped_claim_gets(len(sqli_string.ERROR_CHECK_ORDER))
                if browser_ready:
                    checks = await browser_post_replay.replay_observed_get_controls(
                        private, parameter=parameter, variants={
                            "baseline_first": baseline, "quote_first": variants["quote_error"],
                            "escaped_quote": variants["escaped_quote"],
                            "quote_second": variants["quote_error"], "baseline_last": baseline,
                        }, allowed_origins=[allowed], storage_state=state,
                    )
                    error_result = sqli_string.build_string_error_result(
                        baseline, parameter=parameter, checks=checks, browser_replay=True,
                    )
                else:
                    error_result = await asyncio.to_thread(
                        sqli_string.probe_string_error,
                        baseline, variants, parameter=parameter, allowed_origins=[allowed],
                        storage_state=state, before_request=lambda: None,
                    )
            except Exception as exc:
                result["error_followup_error"] = type(exc).__name__
                result["evidence_id"] = or_evidence_id
                return json.dumps(result)
            error_result["prior_or_evidence_id"] = or_evidence_id
            error_result["total_requests_sent"] = (
                int(result.get("requests_sent") or 0)
                + int(error_result.get("requests_sent") or 0)
                + int(needs_preflight)
            )
            result = error_result
        elif result.get("proof_confirmed") is not True and sqli_string.and_fallback_eligible(result):
            # The second pattern shares the observed normal request but has
            # fresh true/false values. Reserve its own bounded request budget.
            or_evidence_id = evidence_store(self).record(
                "scoped_string_sqli", result, target=result["target"], identity=identity,
                success=False,
            )
            try:
                self._scoped_claim_gets(len(sqli_string.AND_CHECK_ORDER))
                _, and_variants, and_nonce = sqli_string.plan_string_and_boolean(
                    baseline, parameter=parameter, allowed_origins=[allowed],
                )
                if browser_ready:
                    checks = await browser_post_replay.replay_observed_get_controls(
                        private, parameter=parameter, variants=and_variants,
                        allowed_origins=[allowed], storage_state=state,
                    )
                    and_result = sqli_string.build_string_and_result(
                        baseline, and_nonce, parameter=parameter, checks=checks,
                        browser_replay=True,
                    )
                else:
                    and_result = await asyncio.to_thread(
                        sqli_string.probe_string_and_boolean,
                        baseline, and_variants, and_nonce,
                        parameter=parameter, allowed_origins=[allowed],
                        storage_state=state,
                        before_request=lambda: None,
                    )
            except Exception as exc:
                # Preserve the completed OR receipt if the optional second
                # pattern cannot run. Never turn this into a clean verdict.
                result["and_followup_error"] = type(exc).__name__
                result["evidence_id"] = or_evidence_id
                return json.dumps(result)
            and_result["prior_or_evidence_id"] = or_evidence_id
            and_result["total_requests_sent"] = (
                int(result.get("requests_sent") or 0)
                + int(and_result.get("requests_sent") or 0)
                + int(needs_preflight)
            )
            result = and_result
        else:
            result["total_requests_sent"] = int(result.get("requests_sent") or 0) + int(needs_preflight)
        if (result.get("proof_confirmed") is not True
                and not browser_ready
                and sqli_union.union_followup_eligible(or_result)):
            # When results are rendered, UNION SELECT proves injection outright
            # by making the database emit a server-owned marker the request never
            # carried in plaintext. Discover the column layout within a bounded
            # budget; a wrong family or layout never reflects, so it fails safe.
            prior_evidence_id = evidence_store(self).record(
                "scoped_string_sqli", result, target=result["target"], identity=identity,
                success=False,
            )
            union_result = None
            for family in sqli_union.FAMILIES:
                try:
                    self._scoped_claim_gets(
                        sqli_union.MAX_DISCOVERY + len(sqli_union.UNION_CHECK_ORDER),
                    )
                    attempt = await asyncio.to_thread(
                        sqli_union.probe_string_union,
                        baseline, parameter=parameter, family=family,
                        allowed_origins=[allowed], storage_state=state,
                        before_request=lambda: None,
                    )
                except Exception as exc:
                    result["union_followup_error"] = type(exc).__name__
                    break
                if attempt is not None:
                    union_result = attempt
                    if attempt.get("proof_confirmed") is True:
                        break
            if union_result is not None:
                union_result["prior_or_evidence_id"] = prior_evidence_id
                union_result["source"] = observed["source"]
                union_result["total_requests_sent"] = (
                    int(result.get("total_requests_sent") or result.get("requests_sent") or 0)
                    + int(union_result.get("requests_sent") or 0)
                )
                result = union_result
        if (result.get("proof_confirmed") is not True
                and not browser_ready
                and sqli_time.time_followup_eligible(or_result)):
            # Blind endpoints that neither reflect the query nor surface a
            # database error can still be proven by differential timing. Try
            # each family once on the recovered baseline and stop at the first
            # that sleeps only on the true branch. A wrong family never sleeps,
            # so the recipe fails safe instead of mis-attributing latency.
            prior_evidence_id = evidence_store(self).record(
                "scoped_string_sqli", result, target=result["target"], identity=identity,
                success=False,
            )
            time_result = None
            for family in sqli_time.FAMILIES:
                try:
                    self._scoped_claim_gets(len(sqli_time.TIME_CHECK_ORDER))
                    _, time_variants, time_nonce = sqli_time.plan_string_time(
                        baseline, parameter=parameter, allowed_origins=[allowed], family=family,
                    )
                    attempt = await asyncio.to_thread(
                        sqli_time.probe_string_time,
                        baseline, time_variants, time_nonce,
                        parameter=parameter, family=family, allowed_origins=[allowed],
                        storage_state=state, before_request=lambda: None,
                    )
                except Exception as exc:
                    result["time_followup_error"] = type(exc).__name__
                    break
                time_result = attempt
                if attempt.get("proof_confirmed") is True:
                    break
            if time_result is not None:
                time_result["prior_or_evidence_id"] = prior_evidence_id
                time_result["source"] = observed["source"]
                time_result["total_requests_sent"] = (
                    int(result.get("total_requests_sent") or result.get("requests_sent") or 0)
                    + int(time_result.get("requests_sent") or 0)
                )
                result = time_result
        result["source"] = observed["source"]
        result["baseline_source"] = baseline_source
        if artifact_id:
            result["source_artifact_id"] = artifact_id
        if preflight is not None:
            result["baseline_preflight"] = {
                key: preflight.get(key) for key in (
                    "status", "body_sha256", "redirected", "truncated",
                )
            }
            if preflight_issues:
                result["baseline_preflight_issues"] = preflight_issues
        result["finding"] = False
        result["evidence_id"] = evidence_store(self).record(
            "scoped_string_sqli", result, target=result["target"], identity=identity,
            success=result["proof_confirmed"],
        )
        return json.dumps(result)
