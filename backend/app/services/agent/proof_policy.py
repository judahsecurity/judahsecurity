"""Minimum deterministic proof requirements, independent of hunter prompts."""

from __future__ import annotations

import json
import re
from urllib.parse import urlsplit


PROOF_GUIDANCE = """Evidence policy (applies to every product and specialist):
HTTP errors, schema fields, a version in range, and differing status codes are leads.
Do not label them demonstrated authorization bypass, mass assignment, or Critical.
Authorization requires distinct test identities accessing a known protected object.
State changes require a bounded canary write and an independent readback.
Account enumeration requires controlled existing/nonexisting accounts and a repeatable
difference; a single nonexistent-account response is inconclusive.
Severity follows demonstrated impact and preconditions; do not auto-escalate by keyword.
Keep observations, candidates, confirmed findings, refutations, and inconclusive tests distinct.
"""

# A proof recipe demonstrates a particular mechanism. A response containing a
# marker, for example, cannot establish SQL execution or an authorization bypass.
# Keep unsupported classes inconclusive until they have their own validator.
PROOFS_BY_CLASS = {
    "exposure": frozenset({"response_match", "public_directory_index"}),
    # Deterministic hygiene checks (hygiene_checks.py): the verifier runs the
    # same check again with fresh requests; the result is recomputed here.
    "missing_hsts": frozenset({"hygiene_recheck"}),
    "cookie_httponly": frozenset({"hygiene_recheck"}),
    "password_autocomplete": frozenset({"hygiene_recheck"}),
    "request_url_override": frozenset({"hygiene_recheck"}),
    "sql_injection": frozenset({"receipt_differential", "numeric_boolean_sqli", "string_boolean_sqli", "string_error_sqli", "string_time_sqli", "string_union_sqli", "post_error_sqli", "post_boolean_sqli", "oob_callback"}),
    "xss": frozenset({"receipt_differential", "browser_xss", "scoped_browser_xss", "scoped_browser_form_xss", "scoped_browser_xhr_xss", "scoped_browser_stored_xss", "upload_xss"}),
    # v3: object_authz_replay / function_authz_replay (authz_replay_proof.py),
    # a read-only cross-identity replay (BOLA) or a bounded owner-only
    # function attempt with read-back and undo (BFLA), each repeated by the
    # scripted verifier; graphql_batch_field_authz (graphql_batch_proof.py), a
    # field refused alone but returned inside a batch.
    "authorization": frozenset({"authorization", "owner_only", "state_change", "workflow",
                                "object_authz_replay", "function_authz_replay",
                                "graphql_batch_field_authz",
                                # w1: subscription events and persisted vs ad hoc forms
                                # (graphql_transport_proof.py).
                                "graphql_subscription_authz", "graphql_persisted_authz"}),
    # quoted_replay (generic_replay_proof.py, AGENT_GENERIC_REPLAY_PROOF): the
    # in-band variant, a fresh replay whose response quotes internal content
    # or a file that a control request does not get.
    "ssrf": frozenset({"oob_callback", "quoted_replay"}),
    # v3: xxe_inband_file (inband_xxe_proof.py), an allowlisted file's
    # signature read through a declared entity, re-sent with a fresh entity.
    "xxe": frozenset({"oob_callback", "quoted_replay", "xxe_inband_file"}),
    "crlf": frozenset({"scoped_response_crlf"}),
    "open_redirect": frozenset({"scoped_response_redirect"}),
    "cors": frozenset({"scoped_cors_credentialed"}),
    "race_condition": frozenset({"scoped_race_overrun"}),
    "dom_open_redirect": frozenset({"scoped_browser_client"}),
    "client_template_injection": frozenset({"scoped_browser_client"}),
    "client_prototype_pollution": frozenset({"scoped_browser_client"}),
    "ssti": frozenset({"scoped_ssti_eval", "receipt_differential"}),
    "nosql": frozenset({"scoped_nosql_operator"}),
    # Blind command injection: a correlated DNS lookup from a server-owned
    # nslookup payload (cmdi_shell on run_oob_callback_workflow).
    "command_injection": frozenset({"scoped_cmdi_eval", "oob_callback"}),
    "path_traversal": frozenset({"scoped_traversal_read", "receipt_differential"}),
    "csrf": frozenset({"scoped_csrf_state_change"}),
    # scoped_jwt_key_url_fetch: the server fetched a jku/x5u URL Prowl supplied.
    "jwt": frozenset({"scoped_jwt_forgery", "scoped_jwt_key_url_fetch"}),
    # A version inside a published range is a lead. A CVE whose behavior is
    # proven is filed under that behavior's class (traversal, SSTI, ...);
    # version-only claims are capped at low by finding_gate.
    # A version banner in a fetched script with a known fixed version above
    # it (client_first_pass.py); the verifier re-fetches the script.
    "known_cve": frozenset({"library_version"}),
    # Controlled existing vs. nonexistent account, each replayed twice.
    "account_enumeration": frozenset({"quoted_replay"}),
    # Classes with no mechanism-specific validator: confirmable only by the
    # generic quoted replay (recorded attack + control, fresh replays, quotes
    # in the attack response only). Severity is capped at high.
    # v1: business_logic also has logic_tamper (logic_tamper.py): a recorded
    # control and tampered write, each read back from the same starting
    # state; the verifier repeats it with a fresh canary and restores.
    "business_logic": frozenset({"quoted_replay", "logic_tamper"}),
    # v1: a write with one field the observed request never sends, read back
    # with the sent value (mass_assignment_readback, logic_tamper.py). A
    # cross-identity canary write keeps the state_change proof.
    "mass_assignment": frozenset({"mass_assignment_readback", "state_change"}),
    "request_smuggling": frozenset({"quoted_replay"}),
    "cache_poisoning": frozenset({"quoted_replay"}),
    "host_header": frozenset({"quoted_replay"}),
    "oauth": frozenset({"quoted_replay"}),
    "deserialization": frozenset({"quoted_replay"}),
    "llm_injection": frozenset({"quoted_replay"}),
    # Anonymous read of personal data (no credentials at all). Cross-identity
    # access stays under "authorization" and its own validator.
    "pii_exposure": frozenset({"quoted_replay"}),
    # n1: a server-script canary uploaded under the operator's
    # upload_exec_allowed grant computes a result absent from its bytes, and a
    # .txt control of the same source comes back as source (upload_exec.py).
    "upload_execution": frozenset({"upload_exec"}),
    # v3: one request ran more operations than the limiter lets single
    # requests run (graphql_batch_proof.py).
    "graphql_batching": frozenset({"graphql_batch_limit"}),
    # v3: a foreign-Origin WebSocket upgrade with the victim's cookies
    # delivered the victim's frames (cswsh_proof.py).
    "cswsh": frozenset({"cswsh_handshake"}),
    # w1: an arbitrary query refused ad hoc as not persisted ran once registered
    # through Automatic Persisted Queries (graphql_transport_proof.py).
    "graphql_persisted_query": frozenset({"graphql_apq_bypass"}),
}

# v3 proof kinds -> the module whose proof_valid checks them, and its flag.
V3_PROOF_MODULES = {
    "xxe_inband_file": "inband_xxe_proof",
    "graphql_batch_limit": "graphql_batch_proof",
    "graphql_batch_field_authz": "graphql_batch_proof",
    "object_authz_replay": "authz_replay_proof",
    "function_authz_replay": "authz_replay_proof",
    "cswsh_handshake": "cswsh_proof",
    "graphql_subscription_authz": "graphql_transport_proof",
    "graphql_apq_bypass": "graphql_transport_proof",
    "graphql_persisted_authz": "graphql_transport_proof",
}


def _post_xhr_match_valid(row: dict) -> bool:
    from app.services.agent.scoped_assessment.body_probe import VOLATILE_POST_FIELDS

    mode = row.get("xhr_body_match_mode", "exact")
    fields = row.get("xhr_volatile_fields") or []
    if mode == "exact":
        return fields == []
    return (mode == "volatile_fields" and isinstance(fields, list)
            and 1 <= len(fields) <= 3
            and all(isinstance(field, str)
                    and field.lower().replace("-", "_") in VOLATILE_POST_FIELDS
                    for field in fields)
            and len(fields) == len(set(fields)))

_CLAIM_PATTERNS = (
    ("nosql", r"\bNoSQL\b|\bNoSQLi\b|\boperator injection\b"),
    ("sql_injection", r"\bSQLi\b|\bSQL\s+injection\b"),
    ("xss", r"\bXSS\b|cross[ -]?site scripting|\bscript injection\b"),
    ("crlf", r"\bCRLF\b|\bresponse header injection\b|\bHTTP response splitting\b"),
    ("dom_open_redirect", r"\bDOM[ -]?based open redirect\b"),
    ("open_redirect", r"\bopen redirect\b"),
    ("cors", r"\bCORS\b|cross[- ]origin resource sharing|\bACAO\b|"
     r"access-control-allow-origin"),
    ("race_condition", r"\brace condition\b|\bTOCTOU\b|\bdouble[- ]spend\b|"
     r"\bconcurrenc(?:y|e) (?:bug|flaw|abuse)\b|\blimit overrun\b"),
    ("client_template_injection", r"\bclient[ -]?side template injection\b|\bCSTI\b"),
    ("client_prototype_pollution", r"\bclient[ -]?side prototype pollution\b"),
    ("ssti", r"\bSSTI\b|server[ -]?side template injection|\btemplate injection\b"),
    ("jwt", r"\bJWT\b|JSON web token|\balg(?:orithm)?[\s:=\"']*none\b"),
    # XXE before SSRF: a blind XXE's callback is a server-side request, so
    # XXE claims routinely mention SSRF; SSRF claims rarely mention XXE.
    ("xxe", r"\bXXE\b|XML external entit(?:y|ies)"),
    ("ssrf", r"\bSSRF\b|server[ -]?side request forgery"),
    # Before command injection: an upload that executes is often called RCE.
    ("upload_execution", r"\bupload(?:ed|s)?\b.{0,80}(?:\bRCE\b|remote code execution|"
     r"server[- ]side (?:code |script )?execution|\bexecut(?:es|ed) as (?:PHP|JSP|ASPX?|SSI)\b)"
     r"|(?:\bRCE\b|remote code execution|server[- ]side (?:code )?execution).{0,80}\bupload"),
    ("command_injection", r"\b(?:OS|shell|command) injection\b|\bRCE\b|remote code execution"),
    ("path_traversal", r"\bpath traversal\b|\bdirectory traversal\b|\bLFI\b|local file inclusion"),
    # v3: before csrf; "cross-site WebSocket hijacking" is its own proof.
    ("cswsh", r"\bCSWSH\b|cross[ -]?site web ?socket hijack(?:ing)?|\bweb ?socket hijack(?:ing)?\b"),
    ("csrf", r"\bCSRF\b|cross[ -]?site request forgery"),
    ("account_enumeration", r"\baccount enumeration\b|\buser enumeration\b"),
    # v1: before authorization, so an unqualified mass-assignment claim takes
    # its own proof; "mass assignment" stays in the authorization pattern so an
    # explicit authorization class that mentions it is not a conflict.
    ("mass_assignment", r"\bmass[ -]assign(?:ment|able|ed)\b|\bBOPLA\b|"
     r"\bobject property level authori[sz]ation\b"),
    ("authorization", r"\bIDOR\b|\bBOLA\b|\b(?:unauthorized|unauthenticated)\b.{0,50}"
     r"\b(?:mutation|write|update|change|access|action|request|operation)\b|"
     r"\bauthori[sz]ation bypass\b|\bauthentication bypass\b|\bcross[ -]?(?:tenant|user)\b|"
     r"\bmass assignment\b|\baccount takeover\b|\bprivilege escalation\b|"
     # v3: function-level authorization (BFLA).
     r"\bBFLA\b|\bfunction[ -]level authori[sz]ation\b"),
    # w1: after authorization (a persisted-vs-ad-hoc authorization claim stays
    # authorization), before batching: an APQ / persisted-query
    # allowlist bypass is its own claim.
    ("graphql_persisted_query", r"\b(?:APQ|automatic persisted quer(?:y|ies))\b.{0,60}"
     r"\b(?:bypass|register|arbitrary)|\bpersisted[ -]quer(?:y|ies)\b.{0,60}\b(?:allow-?list|"
     r"safe-?list|bypass)|\b(?:allow-?list|safe-?list)\b.{0,60}\bpersisted[ -]quer"),
    # v3: after authorization, so "per-operation authorization in a batch"
    # stays an authorization claim.
    ("graphql_batching", r"\bGraphQL\b.{0,40}\bbatch(?:ing|ed)?\b|\bbatch(?:ed|ing)? "
     r"(?:GraphQL|quer(?:y|ies)|operations?)\b|\balias(?:-based)? (?:brute|batching)\b"),
    ("known_cve", r"\bCVE-\d{4}-\d{4,}\b|\bknown CVE\b"),
    ("exposure", r"\bexpos(?:ed|ure)\b|\bdisclos(?:ed|ure)\b|\bdirectory index\b|"
     r"\bdirectory listing\b|\bpublicly accessible\b"),
    # Classes with only the generic quoted-replay proof. Listed last so a
    # claim that already named an older class keeps inferring it.
    ("business_logic", r"\bbusiness[ -]logic\b|\bprice manipulation\b|"
     r"\bnegative (?:quantity|amount|price|total)\b|\bcoupon (?:reuse|stacking|abuse)\b|"
     r"\bworkflow (?:skip|bypass)\b"),
    ("request_smuggling", r"\brequest smuggling\b|\bHTTP desync\b|\bCL\.TE\b|\bTE\.CL\b"),
    ("cache_poisoning", r"\b(?:web )?cache (?:poisoning|deception)\b"),
    ("host_header", r"\bhost[ -]header (?:injection|poisoning)\b|\b(?:password[ -])?reset "
     r"(?:link )?poisoning\b"),
    ("oauth", r"\bredirect_uri\b|\bOAuth\b.{0,60}\b(?:code|token)\b.{0,20}\b(?:theft|leak|stolen)"),
    ("deserialization", r"\b(?:insecure |unsafe )?deseriali[sz]ation\b"),
    ("llm_injection", r"\bprompt injection\b|\bLLM\b.{0,40}\b(?:injection|tool abuse|jailbreak)\b"),
    ("pii_exposure", r"\bPII\b|\bpersonally identifiable\b|\bpersonal (?:data|information)\b"),
)


def inferred_vulnerability_class(candidate) -> str:
    """Infer only an obvious claim; ambiguous claims need an explicit class."""
    title = str(getattr(candidate, "title", "") or "")
    description = str(getattr(candidate, "description", "") or "")
    for source in (title, description):
        for name, pattern in _CLAIM_PATTERNS:
            if re.search(pattern, source, re.IGNORECASE):
                return name
    return ""


def claimed_vulnerability_classes(candidate) -> set:
    """Every class the title or description names."""
    text = " ".join(str(getattr(candidate, k, "") or "") for k in ("title", "description"))
    return {name for name, pattern in _CLAIM_PATTERNS if re.search(pattern, text, re.IGNORECASE)}


def proof_kind_allowed(candidate, kind: str) -> tuple[bool, str]:
    explicit = str(getattr(candidate, "vulnerability_class", "") or "").strip().lower()
    inferred = inferred_vulnerability_class(candidate)
    if explicit and explicit not in PROOFS_BY_CLASS:
        return False, f"Unsupported vulnerability class: {explicit}"
    # A conflict only when the claim never names the declared class ("XXE in the
    # stock checker, leading to SSRF" is an XXE claim that also mentions SSRF).
    if explicit and inferred and explicit != inferred and (
            explicit not in claimed_vulnerability_classes(candidate)):
        return False, f"Vulnerability class {explicit} conflicts with the {inferred} claim"
    claim_class = explicit or inferred
    if not claim_class:
        return False, "Specify a supported vulnerability class or an unambiguous claim"
    if kind == "quoted_replay":
        from app.services.agent.generic_replay_proof import enabled as _generic_enabled

        if not _generic_enabled():
            return False, "Generic quoted-replay proof is disabled; keep this candidate inconclusive"
    if kind in ("logic_tamper", "mass_assignment_readback"):
        from app.services.agent.logic_tamper import enabled as _tamper_enabled

        if not _tamper_enabled():
            return False, "Logic-tamper proof is disabled; keep this candidate inconclusive"
    if kind in V3_PROOF_MODULES:
        import importlib

        module = importlib.import_module(f"app.services.agent.{V3_PROOF_MODULES[kind]}")
        if not module.enabled():
            return False, f"{kind} proof is disabled; keep this candidate inconclusive"
    if kind not in PROOFS_BY_CLASS[claim_class]:
        return False, f"{kind or 'Missing proof'} cannot confirm {claim_class}; use a class-specific validator"
    return True, ""


def _json(row):
    try:
        value = json.loads(row["payload"]["response"].get("body") or "")
        return value if isinstance(value, dict) else {}
    except (ValueError, KeyError, TypeError):
        return {}


def _object_field(data: dict, path: str):
    """Read a named object field, including GraphQL data.node.ownerId paths."""
    if not isinstance(path, str) or not re.fullmatch(
        r"[A-Za-z_][A-Za-z_0-9]*(?:\.[A-Za-z_][A-Za-z_0-9]*){0,7}", path
    ):
        return None
    value = data
    for segment in path.split("."):
        if not isinstance(value, dict) or segment not in value:
            return None
        value = value[segment]
    return value


_SERVER_INJECTION_KINDS = {
    "scoped_nosql_operator": "nosql",
    "scoped_ssti_eval": "ssti",
    "scoped_cmdi_eval": "command_injection",
    "scoped_traversal_read": "path_traversal",
}


def _validate_hunter_verifier_pair(store, candidate, proof: dict,
                                   evidence_ids: list[str], kind: str) -> tuple[bool, str]:
    """Distinct, ordered hunter and fresh verifier receipts for one input."""
    hunter_id = proof.get("hunter_artifact_id")
    verifier_id = proof.get("artifact_id")
    hunter = (store.records.get(hunter_id)
              if isinstance(hunter_id, str) and hunter_id in (candidate.evidence_ids or []) else None)
    verifier = store.records.get(verifier_id) if verifier_id in evidence_ids else None
    expected = {"scoped_csrf_state_change": "scoped_csrf_probe",
                "scoped_jwt_forgery": "scoped_jwt_probe",
                "scoped_jwt_key_url_fetch": "scoped_jwt_probe"}.get(kind, "scoped_injection_probe")
    if (not hunter or not verifier or hunter["id"] == verifier["id"]
            or hunter["kind"] != expected or verifier["kind"] != expected
            or hunter["created_at"] >= verifier["created_at"]):
        return False, "Distinct ordered hunter and verifier execution evidence is required"
    if hunter["target"] != verifier["target"] or hunter["target"] != candidate.target:
        return False, "Both actors must prove the same candidate target"
    if hunter["identity"] != verifier["identity"]:
        return False, "Hunter and verifier must use the same test identity"
    first, second = hunter["payload"], verifier["payload"]
    if kind == "scoped_jwt_key_url_fetch":
        from app.services.agent.scoped_assessment.jwt_probe import jwt_key_url_pair_valid

        if candidate.vulnerability_class != "jwt" or not jwt_key_url_pair_valid(first, second):
            return False, "Two independent jku/x5u fetches of fresh collaborator URLs are required"
        return True, ""
    if kind == "scoped_jwt_forgery":
        from app.services.agent.scoped_assessment.jwt_probe import jwt_pair_valid

        if candidate.vulnerability_class != "jwt" or not jwt_pair_valid(first, second):
            return False, "Independent forged-token acceptance on the same endpoint is required"
        return True, ""
    if kind == "scoped_csrf_state_change":
        from app.services.agent.scoped_assessment.csrf_probe import csrf_proof_valid

        if (candidate.vulnerability_class != "csrf"
                or not csrf_proof_valid(first) or not csrf_proof_valid(second)
                or first.get("field") != second.get("field")
                or first.get("path") != second.get("path")
                or first.get("readback_url") != second.get("readback_url")):
            return False, "Independent cross-site canary write with readback and cleanup is required"
        return True, ""
    from app.services.agent.scoped_assessment.injection_probe import injection_proof_valid

    claim = _SERVER_INJECTION_KINDS[kind]
    if (candidate.vulnerability_class != claim
            or not injection_proof_valid(first) or not injection_proof_valid(second)
            or first.get("test_type") != claim or second.get("test_type") != claim
            or first.get("parameter") != second.get("parameter")
            or first.get("request_context") != second.get("request_context")
            or first.get("recipe") != second.get("recipe")):
        return False, f"Independent matching {claim} proof on the same input and recipe is required"
    return True, ""


def _validate_upload_exec(store, candidate, proof: dict,
                          evidence_ids: list[str]) -> tuple[bool, str]:
    """Hunter and fresh verifier canary uploads, each recomputed from its receipt."""
    from app.services.agent.upload_exec import PROBE_KIND, VULN_CLASS, pair_valid

    hunter_id = proof.get("hunter_artifact_id")
    verifier_id = proof.get("artifact_id")
    hunter = (store.records.get(hunter_id)
              if isinstance(hunter_id, str) and hunter_id in (candidate.evidence_ids or []) else None)
    verifier = store.records.get(verifier_id) if verifier_id in evidence_ids else None
    if (not hunter or not verifier or hunter["id"] == verifier["id"]
            or hunter["kind"] != PROBE_KIND or verifier["kind"] != PROBE_KIND
            or hunter["created_at"] >= verifier["created_at"]):
        return False, "Distinct ordered hunter and verifier execution evidence is required"
    if hunter["target"] != verifier["target"] or hunter["target"] != candidate.target:
        return False, "Both actors must prove the same candidate target"
    if hunter["identity"] != verifier["identity"]:
        return False, "Hunter and verifier must use the same test identity"
    if str(getattr(candidate, "vulnerability_class", "") or "") not in ("", VULN_CLASS):
        return False, "Upload-execution proof must match an upload_execution claim"
    if not pair_valid(hunter["payload"], verifier["payload"]):
        return False, ("Both uploads must print the server-computed result absent from the "
                       "uploaded bytes, and the .txt control must come back as source")
    return True, ""


def validate_proof(
    store, candidate, proof: dict, evidence_ids: list[str]
) -> tuple[bool, str]:
    def row(key):
        artifact_id = proof.get(key)
        return store.records.get(artifact_id) if artifact_id in evidence_ids else None

    def successful(item):
        return bool(item and 200 <= item["payload"]["response"].get("status", 0) < 300)

    kind = proof.get("kind")
    allowed, reason = proof_kind_allowed(candidate, kind)
    if not allowed:
        return False, reason
    if kind == "library_version":
        from app.services.agent.client_first_pass import library_finding

        item = row("artifact_id")
        marker = str(proof.get("contains") or "")
        request = ((item or {}).get("payload") or {}).get("request") or {}
        response = ((item or {}).get("payload") or {}).get("response") or {}
        if (not item or item.get("kind") != "http_exchange" or request.get("method") != "GET"
                or not successful(item) or len(marker) < 8
                or marker not in str(response.get("body") or "")):
            return False, "Cite a fresh GET of the script whose body contains the version banner"
        hit = library_finding(marker)
        if not hit or hit["library"] != str(proof.get("library") or ""):
            return False, "The banner does not show a version with a known advisory"
        return True, ""
    if kind == "upload_exec":
        return _validate_upload_exec(store, candidate, proof, evidence_ids)
    if kind in V3_PROOF_MODULES:
        import importlib

        module = importlib.import_module(f"app.services.agent.{V3_PROOF_MODULES[kind]}")
        return module.proof_valid(store, candidate, proof, evidence_ids)
    if kind in ("logic_tamper", "mass_assignment_readback"):
        from app.services.agent.logic_tamper import proof_valid as _tamper_valid

        return _tamper_valid(store, candidate, proof, evidence_ids)
    if kind == "quoted_replay":
        from app.services.agent.generic_replay_proof import quoted_replay_valid

        return quoted_replay_valid(store, candidate, proof, evidence_ids)
    if kind == "receipt_differential":
        # The hunter's receipt replayed with a fresh value, checked again here
        # from the stored exchanges (receipt_verify.py).
        from app.services.agent.receipt_verify import differential_valid

        return differential_valid(store, candidate, proof, evidence_ids)
    if kind == "hygiene_recheck":
        from app.services.agent.hygiene_checks import evaluate

        check = str(proof.get("check") or "")
        ids = [i for i in proof.get("artifact_ids") or [] if isinstance(i, str)]
        if check != str(getattr(candidate, "vulnerability_class", "") or "") or not ids:
            return False, "The recheck must name the candidate's check and cite its requests"
        records = []
        for artifact_id in ids:
            item = store.records.get(artifact_id) if artifact_id in evidence_ids else None
            request = ((item or {}).get("payload") or {}).get("request") or {}
            headers = {str(name).lower() for name in (request.get("headers") or {})}
            if (not item or item.get("kind") != "http_exchange" or request.get("method") != "GET"
                    or item.get("identity") != "anonymous"
                    or headers & {"authorization", "cookie", "proxy-authorization"}):
                return False, "Hygiene proof requires fresh anonymous GETs from this verification"
            records.append(item)
        return (True, "") if evaluate(check, records) else (
            False, "The fresh recheck no longer shows the issue")
    if kind in _SERVER_INJECTION_KINDS or kind in {"scoped_csrf_state_change", "scoped_jwt_forgery",
                                                    "scoped_jwt_key_url_fetch"}:
        ok, why = _validate_hunter_verifier_pair(store, candidate, proof, evidence_ids, kind)
        if not ok:
            return False, why
        from app.services.agent.proof_discipline import check_discipline

        hunter = store.records[proof["hunter_artifact_id"]]["payload"]
        verifier = store.records[proof["artifact_id"]]["payload"]
        disciplined, why = check_discipline(kind, hunter, verifier)
        return (True, "") if disciplined else (False, why)
    if kind in ("numeric_boolean_sqli", "string_boolean_sqli", "string_error_sqli", "string_time_sqli", "string_union_sqli", "post_error_sqli", "post_boolean_sqli", "owner_only", "public_directory_index", "scoped_browser_xss", "scoped_browser_form_xss", "scoped_browser_xhr_xss", "scoped_browser_stored_xss", "scoped_response_crlf", "scoped_response_redirect", "scoped_cors_credentialed", "scoped_race_overrun", "scoped_browser_client"):
        hunter_id = proof.get("hunter_artifact_id")
        verifier = row("artifact_id")
        hunter = (store.records.get(hunter_id)
                  if isinstance(hunter_id, str) and hunter_id in (candidate.evidence_ids or []) else None)
        expected_kind = {
            "numeric_boolean_sqli": "scoped_numeric_sqli",
            "string_boolean_sqli": "scoped_string_sqli",
            "string_error_sqli": "scoped_string_sqli",
            "string_time_sqli": "scoped_string_sqli",
            "string_union_sqli": "scoped_string_sqli",
            "post_error_sqli": "scoped_body_sqli_error",
            "post_boolean_sqli": "scoped_body_sqli_boolean",
            "owner_only": "scoped_owner_only",
            "public_directory_index": "scoped_http_get",
            "scoped_browser_xss": "scoped_browser_check_xss",
            "scoped_browser_form_xss": "scoped_browser_check_form_xss",
            "scoped_browser_xhr_xss": "scoped_browser_check_xhr_xss",
            "scoped_browser_stored_xss": "scoped_browser_check_stored_xss",
            "scoped_response_crlf": "scoped_response_probe",
            "scoped_response_redirect": "scoped_response_probe",
            "scoped_cors_credentialed": "scoped_response_probe",
            "scoped_race_overrun": "scoped_race_probe",
            "scoped_browser_client": "scoped_browser_check_client",
        }[kind]
        if (not hunter or not verifier or hunter["id"] == verifier["id"]
                or hunter["kind"] != expected_kind or verifier["kind"] != expected_kind
                or hunter["created_at"] >= verifier["created_at"]):
            return False, "Distinct ordered hunter and verifier execution evidence is required"
        first, second = hunter["payload"], verifier["payload"]
        if hunter["target"] != verifier["target"] or hunter["target"] != candidate.target:
            return False, "Both actors must prove the same candidate target"
        if kind in {"numeric_boolean_sqli", "string_boolean_sqli", "string_error_sqli", "string_time_sqli", "string_union_sqli"} and (
            first.get("replay_mode") == "browser_live_get"
            or second.get("replay_mode") == "browser_live_get"
        ) and (
            first.get("replay_mode") != second.get("replay_mode")
            or not first.get("source_artifact_id")
            or first.get("source_artifact_id") != second.get("source_artifact_id")
        ):
            return False, "Independent browser GET replay must use the same observed request"
        if kind in {"scoped_response_crlf", "scoped_response_redirect", "scoped_cors_credentialed"}:
            expected_type = {
                "scoped_response_crlf": "crlf",
                "scoped_response_redirect": "open_redirect",
                "scoped_cors_credentialed": "cors",
            }[kind]
            signal = {"crlf": "header_marker", "open_redirect": "redirect_canary",
                      "cors": "cors_canary"}[expected_type]
            if (candidate.vulnerability_class != expected_type
                    or hunter["identity"] != verifier["identity"]
                    or first.get("operation") != "scoped_response_probe"
                    or second.get("operation") != "scoped_response_probe"
                    or first.get("test_type") != expected_type
                    or second.get("test_type") != expected_type
                    or not first.get("nonce") or first.get("nonce") == second.get("nonce")
                    or first.get("parameter") != second.get("parameter")
                    or first.get("request_context") != second.get("request_context")
                    or any(row.get("requests_sent") != 2
                           or row.get("proof_confirmed") is not True
                           or row.get("control", {}).get(signal) is not False
                           or row.get("probe", {}).get(signal) is not True
                           for row in (first, second))):
                return False, "Independent response-header, redirect, or CORS canary proof is required"
            return True, ""
        if kind == "scoped_race_overrun":
            if (candidate.vulnerability_class != "race_condition"
                    or hunter["identity"] != verifier["identity"]
                    or first.get("operation") != "scoped_race_probe"
                    or second.get("operation") != "scoped_race_probe"
                    or first.get("test_type") != "race_condition"
                    or second.get("test_type") != "race_condition"
                    or first.get("field") != second.get("field")
                    or any(row.get("proof_confirmed") is not True
                           or row.get("cleanup_confirmed") is not True
                           or row.get("control", {}).get("single_use_enforced") is not True
                           or row.get("control", {}).get("readback_count") != 1
                           or row.get("probe", {}).get("overrun") is not True
                           or int(row.get("probe", {}).get("readback_count") or 0) < 2
                           or int(row.get("probe", {}).get("successes") or 0) < 2
                           # x1: the burst must have been released synchronized
                           # (last-byte sync or an h2 single packet).
                           or not isinstance(row.get("sync"), dict)
                           or row["sync"].get("synchronized") is not True
                           or row["sync"].get("mode") not in ("last_byte_h1",
                                                              "h2_single_packet")
                           for row in (first, second))
                    # The two runs must use distinct nonce-bound canaries.
                    or first.get("probe", {}).get("canary") == second.get("probe", {}).get("canary")):
                return False, ("Independent sequential-vs-synchronized-burst overrun proof "
                               "is required")
            return True, ""
        if kind == "scoped_browser_client":
            claim = candidate.vulnerability_class
            signal = {"dom_open_redirect": "blocked_marker_navigation",
                      "client_template_injection": "template_evaluated",
                      "client_prototype_pollution": "prototype_polluted"}.get(claim)
            if (not signal or hunter["identity"] != verifier["identity"]
                    or first.get("operation") != "check_client"
                    or second.get("operation") != "check_client"
                    or first.get("client_test_type") != claim
                    or second.get("client_test_type") != claim
                    or not first.get("nonce") or first.get("nonce") == second.get("nonce")
                    or first.get("target_template") != second.get("target_template")
                    or any(row.get("behavior_observed") is not True
                           or row.get("observations", {}).get("initial_document_ok") is not True
                           or row.get("observations", {}).get(signal) is not True
                           for row in (first, second))):
                return False, "Independent client-side browser behavior is required"
            if claim == "client_template_injection" and any(
                row.get("observations", {}).get("server_body_checked") is not True
                or row.get("observations", {}).get("server_template_evaluated") is not False
                for row in (first, second)
            ):
                return False, "Client template expression must execute after the HTTP response"
            return True, ""
        if kind == "numeric_boolean_sqli":
            from app.services.agent.scoped_assessment.sqli_boolean import numeric_sql_proof_valid
            if (not numeric_sql_proof_valid(first) or not numeric_sql_proof_valid(second)
                    or first.get("proof_confirmed") is not True
                    or second.get("proof_confirmed") is not True
                    or first.get("parameter") != second.get("parameter")
                    or first.get("nonce") == second.get("nonce")
                    or hunter["identity"] != verifier["identity"]):
                return False, "Independent matching numeric Boolean SQLi proof is required"
            return True, ""
        if kind == "string_boolean_sqli":
            from app.services.agent.scoped_assessment.sqli_string import string_sql_proof_valid
            same_recipe = first.get("proof_recipe") == second.get("proof_recipe")
            matching_keys = (
                ("baseline_first", "true_first", "false_first")
                if first.get("proof_recipe") == "string_and_boolean_v1" else
                ("baseline_first", "escaped_quote", "true_first", "false_first")
            )
            valid_first = string_sql_proof_valid(first)
            valid_second = string_sql_proof_valid(second)
            json_rows_match = (
                all(first["checks"][key].get("json_array_lengths")
                    == second["checks"][key].get("json_array_lengths")
                    for key in matching_keys)
                if first.get("proof_recipe") == "string_or_json_rows_v1"
                and second.get("proof_recipe") == "string_or_json_rows_v1"
                and valid_first and valid_second
                else first.get("proof_recipe") != "string_or_json_rows_v1"
            )
            if (not valid_first or not valid_second
                    or first.get("proof_confirmed") is not True
                    or second.get("proof_confirmed") is not True):
                return False, "Independent matching string Boolean SQLi proof is required"
            if not same_recipe:
                return False, "Hunter and verifier used different SQLi proof recipes"
            if first.get("input_encoding", "plain") != second.get("input_encoding", "plain"):
                return False, "Hunter and verifier tested different query encodings"
            if not json_rows_match:
                return False, "Independent SQLi JSON result counts changed"
            if first.get("parameter") != second.get("parameter"):
                return False, "Independent SQLi probe tested a different parameter"
            if first.get("nonce") == second.get("nonce"):
                return False, "Independent SQLi probe reused the hunter nonce"
            if hunter["identity"] != verifier["identity"]:
                return False, "Independent SQLi probe used a different identity"
            # Each run already requires stable controls and a repeated Boolean
            # differential. Absolute HTML sizes can legitimately change between
            # runs as catalog content or page chrome changes; comparing them
            # across actors rejects a fresh, independently valid proof.
            return True, ""
        if kind == "string_error_sqli":
            from app.services.agent.scoped_assessment.sqli_string import string_error_proof_valid
            if (not string_error_proof_valid(first) or not string_error_proof_valid(second)
                    or first.get("proof_confirmed") is not True
                    or second.get("proof_confirmed") is not True
                    or first.get("parameter") != second.get("parameter")
                    or first["checks"]["quote_first"]["sql_error_family"]
                        != second["checks"]["quote_first"]["sql_error_family"]
                    or hunter["identity"] != verifier["identity"]):
                return False, "Independent matching SQL error proof is required"
            return True, ""
        if kind == "string_time_sqli":
            from app.services.agent.scoped_assessment.sqli_time import time_sql_proof_valid
            if (not time_sql_proof_valid(first) or not time_sql_proof_valid(second)
                    or first.get("proof_confirmed") is not True
                    or second.get("proof_confirmed") is not True
                    or first.get("parameter") != second.get("parameter")
                    or first.get("sql_family") != second.get("sql_family")
                    or first.get("input_encoding", "plain") != second.get("input_encoding", "plain")
                    or first.get("nonce") == second.get("nonce")
                    or hunter["identity"] != verifier["identity"]):
                return False, "Independent matching time-based SQLi proof is required"
            return True, ""
        if kind == "string_union_sqli":
            from app.services.agent.scoped_assessment.sqli_union import union_sql_proof_valid
            if (not union_sql_proof_valid(first) or not union_sql_proof_valid(second)
                    or first.get("proof_confirmed") is not True
                    or second.get("proof_confirmed") is not True
                    or first.get("parameter") != second.get("parameter")
                    or first.get("sql_family") != second.get("sql_family")
                    or first.get("column_count") != second.get("column_count")
                    or first.get("reflected_position") != second.get("reflected_position")
                    or first.get("input_encoding", "plain") != second.get("input_encoding", "plain")
                    or first.get("nonce") == second.get("nonce")
                    or hunter["identity"] != verifier["identity"]):
                return False, "Independent matching UNION SQLi proof is required"
            return True, ""
        if kind == "post_error_sqli":
            from app.services.agent.scoped_assessment.body_probe import post_sql_error_proof_valid
            if (not post_sql_error_proof_valid(first) or not post_sql_error_proof_valid(second)
                    or first.get("proof_confirmed") is not True
                    or second.get("proof_confirmed") is not True
                    or first.get("parameter") != second.get("parameter")
                    or first.get("proof_recipe") != second.get("proof_recipe")
                    or first.get("location") != second.get("location")
                    or first.get("source_artifact_id") != second.get("source_artifact_id")
                    or first.get("baseline_request_sha256") != second.get("baseline_request_sha256")
                    or first["checks"]["quote_first"]["sql_error_family"]
                        != second["checks"]["quote_first"]["sql_error_family"]
                    or hunter["identity"] != verifier["identity"]):
                return False, "Independent matching POST SQL error proof is required"
            return True, ""
        if kind == "post_boolean_sqli":
            from app.services.agent.scoped_assessment.body_probe import post_sql_boolean_proof_valid
            if (not post_sql_boolean_proof_valid(first) or not post_sql_boolean_proof_valid(second)
                    or first.get("proof_confirmed") is not True
                    or second.get("proof_confirmed") is not True
                    or first.get("parameter") != second.get("parameter")
                    or first.get("location") != second.get("location")
                    or first.get("source_artifact_id") != second.get("source_artifact_id")
                    or first.get("baseline_request_sha256") != second.get("baseline_request_sha256")
                    or first.get("nonce") == second.get("nonce")
                    or hunter["identity"] != verifier["identity"]):
                return False, "Independent matching POST Boolean proof with a fresh nonce is required"
            return True, ""
        if kind == "owner_only":
            from app.services.agent.scoped_assessment.authz_proof import owner_only_proof_valid
            if (not owner_only_proof_valid(first) or not owner_only_proof_valid(second)
                    or first.get("proof_confirmed") is not True
                    or second.get("proof_confirmed") is not True
                    or first.get("owner_identity") != second.get("owner_identity")
                    or first.get("other_identity") != second.get("other_identity")
                    or not first.get("captured_artifact_id")
                    or not second.get("captured_artifact_id")
                    or first["captured_artifact_id"] == second["captured_artifact_id"]):
                return False, "Independent owner-only proof with separate browser captures is required"
            return True, ""
        if kind == "public_directory_index":
            if (hunter["identity"] != verifier["identity"] or hunter["identity"] != "anonymous"
                    or first.get("target_template") != second.get("target_template")
                    or any(row.get("operation") != "http_get" or row.get("status") != 200
                           or row.get("content_type") != "text/html"
                           or row.get("directory_index") is not True
                           or row.get("truncated") is not False
                           or row.get("redirected") is not False for row in (first, second))):
                return False, "Two complete anonymous directory index observations are required"
            return True, ""
        expected_operation = {"scoped_browser_form_xss": "check_form_xss",
                              "scoped_browser_xhr_xss": "check_xhr_xss",
                              "scoped_browser_stored_xss": "check_stored_xss"}.get(kind, "check_xss")
        if (first.get("operation") != second.get("operation")
                or first.get("operation") != expected_operation
                or first.get("executed") is not True or second.get("executed") is not True
                or hunter["identity"] != verifier["identity"]
                or not first.get("nonce") or first.get("nonce") == second.get("nonce")
                or first.get("target_template") != second.get("target_template")):
            return False, "Two fresh browser execution nonces are required"
        if kind == "scoped_browser_form_xss" and (
            first.get("form_action") != candidate.target
            or second.get("form_action") != candidate.target
            or first.get("form_field") != second.get("form_field")
            or first.get("form_payload_template") != second.get("form_payload_template")
            or first.get("post_submitted") is not True
            or second.get("post_submitted") is not True
            or first.get("post_response_seen") is not True
            or second.get("post_response_seen") is not True
        ):
            return False, "Two matching approved POST form executions are required"
        if kind == "scoped_browser_xhr_xss" and (
            first.get("xhr_path") != urlsplit(candidate.target).path
            or second.get("xhr_path") != urlsplit(candidate.target).path
            or first.get("xhr_parameter") != second.get("xhr_parameter")
            or not first.get("xhr_parameter")
            or first.get("xhr_query_keys") != second.get("xhr_query_keys")
            or not isinstance(first.get("xhr_query_keys"), list)
            or first.get("xhr_method", "GET") != second.get("xhr_method", "GET")
            or (first.get("xhr_query_keys") != [] if first.get("xhr_method", "GET") == "POST"
                else first.get("xhr_parameter") not in first["xhr_query_keys"])
            or (first.get("xhr_method", "GET") == "POST" and (
                first.get("xhr_capture_id") != second.get("xhr_capture_id")
                or not first.get("xhr_capture_id")
                or first.get("xhr_body_location") != second.get("xhr_body_location")
                or first.get("xhr_body_location") not in {"body_form", "body_json"}
                or first.get("xhr_baseline_request_sha256") != second.get("xhr_baseline_request_sha256")
                or not first.get("xhr_baseline_request_sha256")
                or not all(_post_xhr_match_valid(row) for row in (first, second))
                or (first.get("xhr_body_match_mode") == second.get("xhr_body_match_mode") == "volatile_fields"
                    and first.get("xhr_volatile_fields") != second.get("xhr_volatile_fields"))
                or (candidate.parameter and candidate.parameter !=
                    f"{first.get('xhr_body_location')}:{first.get('xhr_parameter')}")
            ))
            or first.get("xhr_payload_template") != second.get("xhr_payload_template")
            or first.get("xhr_actions", []) != second.get("xhr_actions", [])
            or any(not isinstance(row.get("xhr_actions", []), list)
                   or len(row.get("xhr_actions", [])) > 6
                   or row.get("xhr_actions_replayed", 0) != len(row.get("xhr_actions", []))
                   for row in (first, second))
            or "__PROWL_NONCE__" not in str(first.get("xhr_payload_template") or "")
            or first.get("xhr_mutated") is not True
            or second.get("xhr_mutated") is not True
            or first.get("xhr_response_seen") is not True
            or second.get("xhr_response_seen") is not True
        ):
            return False, "Two matching rendered XHR executions are required"
        if kind == "scoped_browser_stored_xss" and (
            first.get("form_action") != candidate.target
            or second.get("form_action") != candidate.target
            or first.get("form_field") != second.get("form_field")
            or first.get("form_payload_template") != second.get("form_payload_template")
            or "__PROWL_NONCE__" not in str(first.get("form_payload_template") or "")
            or first.get("readback_url") != second.get("readback_url")
            or first.get("cleanup_url_template") != second.get("cleanup_url_template")
            or not first.get("readback_url") or not first.get("cleanup_url_template")
            or any(row.get("post_submitted") is not True
                   or row.get("post_response_seen") is not True
                   or row.get("readback_response_seen") is not True
                   or row.get("readback_final_exact") is not True
                   or not isinstance(row.get("readback_status"), int)
                   or not 200 <= row["readback_status"] < 300
                   or row.get("readback_executed") is not True
                   or row.get("cleanup_success") is not True
                   for row in (first, second))
        ):
            return False, "Two matching readback executions and successful cleanups are required"
        return True, ""
    if kind == "browser_xss":
        item = row("artifact_id")
        if not item or item["kind"] != "browser_xss":
            return False, "Browser execution evidence required"
        marker = "aegis-verify-" + candidate.nonce
        if item["payload"].get("alert_text") != marker or not item["payload"].get(
            "dialog_triggered"
        ):
            return (
                False,
                "A dialog with the fresh verifier canary must execute; reflection is only a lead",
            )
        return True, ""
    if kind == "upload_xss":
        upload, read, browser, cleanup = (
            row("upload_id"), row("read_id"), row("browser_id"), row("cleanup_id")
        )
        if (not successful(upload) or not successful(read) or not successful(cleanup)
                or not browser or browser.get("kind") != "browser_xss"):
            return False, "Upload, retrieval, browser execution, and cleanup evidence are required"
        if any(item.get("kind") != "http_exchange" for item in (upload, read, cleanup)):
            return False, "Upload, retrieval, and cleanup must be recorded HTTP exchanges"
        ureq, rreq, creq = (item["payload"]["request"] for item in (upload, read, cleanup))
        marker = "aegis-verify-" + candidate.nonce
        if (ureq.get("method") not in ("POST", "PUT") or rreq.get("method") != "GET"
                or creq.get("method") != "DELETE"):
            return False, "Expected upload, GET retrieval, and DELETE cleanup"
        if not upload["created_at"] < read["created_at"] < browser["created_at"] < cleanup["created_at"]:
            return False, "Upload, retrieval, execution, and cleanup must occur in order"
        if (marker not in str(ureq.get("body") or "")
                or marker not in str(read["payload"]["response"].get("body") or "")
                or browser["payload"].get("alert_text") != marker
                or not browser["payload"].get("dialog_triggered")):
            return False, "The uploaded verifier canary must be retrieved and execute in a browser"
        from app.services.agent.evidence_store import origin

        try:
            if (len({origin(ureq["url"]), origin(rreq["url"]), origin(creq["url"])}) != 1
                    or rreq["url"] != creq["url"]
                    or browser["payload"].get("url") != rreq["url"]):
                return False, "The browser and cleanup must target the uploaded same-origin object"
        except (KeyError, ValueError):
            return False, "Upload proof contains an invalid URL"
        if not re.search(r"(?i)upload|attachment|file", candidate.title + " " + candidate.description):
            return False, "Upload proof must match a file-upload claim"
        return True, ""
    if kind == "oob_callback":
        register, plant, poll = row("register_id"), row("plant_id"), row("poll_id")
        if (
            not register
            or not plant
            or not poll
            or register["kind"] != "oob_register"
            or plant["kind"] != "http_exchange"
            or poll["kind"] != "oob_poll"
        ):
            return (
                False,
                "Fresh registration, planted HTTP request, and callback poll are required",
            )
        r, p = register["payload"], poll["payload"]
        domain = r.get("payload_domain") or ""
        if r.get("reused") or not domain or r.get("session_id") != p.get("session_id"):
            return False, "Use a newly registered collaborator session"
        from app.services.agent.evidence_store import origin

        planted_url = plant["payload"].get("request", {}).get("url", "")
        try:
            if (origin(planted_url) != origin(candidate.target)
                    or urlsplit(planted_url).hostname == domain.lower()):
                return False, "Plant the callback URL in the candidate endpoint, not as the request destination"
        except (AttributeError, ValueError, TypeError):
            return False, "Callback proof requires a valid candidate endpoint"
        from urllib.parse import unquote

        request_text = unquote(json.dumps(plant["payload"]["request"]))
        if (
            domain not in request_text
            or not register["created_at"] < plant["created_at"] < poll["created_at"]
        ):
            return (
                False,
                "Callback must follow the planted payload from this registration",
            )
        events = p.get("interactions") or []
        # q2: a run-session probe plants "<fresh token>.<session domain>"; its
        # callbacks carry the token in the interaction's full id.
        canary = domain.split(".")[0].lower()
        if not any(
            isinstance(e, dict) and e.get("protocol") in ("dns", "http", "smtp")
            and (canary in str(e.get("unique_id") or "").lower()
                 or canary in str(e.get("full_id") or "").lower().split("."))
            for e in events
        ):
            return False, "No matching callback for this canary"
        claim_class = (getattr(candidate, "vulnerability_class", "")
                       or inferred_vulnerability_class(candidate))
        if claim_class == "command_injection":
            from app.services.agent.scoped_assessment.cmdi_oob import LOOKUP_COMMAND

            # The callback must come from the injected lookup, not from a URL
            # fetch of the planted host (which would be SSRF, not command injection).
            if not re.search(re.escape(LOOKUP_COMMAND) + r"(?:\s|\+)+[\w.-]*" + re.escape(domain),
                             request_text):
                return False, "Command injection callback must follow the server-owned nslookup payload"
        if claim_class == "xxe":
            hunter_id = proof.get("hunter_artifact_id")
            hunter = (store.records.get(hunter_id)
                      if isinstance(hunter_id, str)
                      and hunter_id in (candidate.evidence_ids or []) else None)
            request = plant["payload"].get("request") or {}
            headers = {str(k).lower(): str(v).lower()
                       for k, v in (request.get("headers") or {}).items()}
            body = str(request.get("body") or "")
            xml_mime = headers.get("content-type", "").split(";", 1)[0]
            xml_request = (
                request.get("method") == "POST"
                and request.get("url") == candidate.target
                and (xml_mime in {"application/xml", "text/xml"}
                     or xml_mime.endswith("+xml"))
                and re.search(r"<!DOCTYPE\s+[A-Za-z_][\w:.-]*\s+\[", body)
                and re.search(r"<!ENTITY\s+prowl\s+SYSTEM\s+[\"'][^\"']*"
                              + re.escape(domain) + r"[^\"']*[\"']", body)
                and "&prowl;" in body
            )
            if (not hunter or hunter.get("kind") != "scoped_xml_xxe"
                    or hunter.get("target") != candidate.target
                    or hunter.get("identity") != plant.get("identity")
                    or hunter.get("created_at", 0) >= register.get("created_at", 0)
                    or hunter.get("payload", {}).get("callback_observed") is not True
                    or not xml_request):
                return False, "XXE requires an observed XML capture and a fresh external-entity callback"
        return True, ""
    if kind == "response_match":
        item, marker = row("artifact_id"), proof.get("contains")
        claim = candidate.title + " " + candidate.description
        if re.search(
            r"(?i)xss|cross.?site.?script|ssrf|xxe|idor|bola|sql.?injection|sqli|"
            r"(?:os|shell|command).?injection|\brce\b|path.?traversal|\blfi\b|"
            r"\bcsrf\b|\bcve-\d{4}-\d{4,}\b|"
            r"auth(?:entication|orization)?\s*(?:bypass|skip)|mass.?assignment|"
            r"account.?takeover|account.?lookup|enumeration|settings.?write|cross.?(?:tenant|user)",
            claim,
        ):
            return (
                False,
                "This impact claim requires differential or state-change proof",
            )
        if item:
            request, response = item["payload"].get("request", {}), item["payload"].get("response", {})
            headers = {str(name).lower() for name in (request.get("headers") or {})}
            if (item.get("kind") != "http_exchange" or item.get("identity") != "anonymous"
                    or request.get("method") != "GET"
                    or request.get("url") != response.get("url")
                    or headers & {"authorization", "cookie", "proxy-authorization", "x-api-key"}):
                return False, "Exposure requires a direct anonymous GET observation"
        if successful(item) and isinstance(marker, str) and len(marker.strip()) >= 12:
            if marker in item["payload"]["response"].get("body", ""):
                return True, ""
        return (
            False,
            "Cite a substantial literal observation from the successful response",
        )
    if kind == "authorization":
        baseline, mutant = row("baseline_id"), row("mutant_id")
        field = proof.get("field")
        if not successful(baseline) or not successful(mutant) or not field:
            return (
                False,
                "Two successful identity-specific responses and an object field are required",
            )
        b, m = baseline["payload"]["request"], mutant["payload"]["request"]
        if baseline["identity"] == mutant["identity"] or "legacy" in (
            baseline["identity"],
            mutant["identity"],
        ):
            return False, "Use two distinct explicit identities"
        if (b.get("url") != m.get("url") or b.get("method") != m.get("method")
                or b.get("body") != m.get("body")):
            return (
                False,
                "Replay the same protected object/action under both identities",
            )
        if not b.get("identity_verified") or (
            mutant["identity"] != "anonymous" and not m.get("identity_verified")
        ):
            return False, "Verify test identities before testing the boundary"
        bdata, mdata = _json(baseline), _json(mutant)
        owner = _object_field(bdata, field)
        if (
            owner in (None, "")
            or _object_field(mdata, field) != owner
        ):
            return (
                False,
                "Both responses must contain the same known protected object field",
            )
        if owner != b.get("principal_id"):
            return (
                False,
                "The ownership field must identify the verified owner principal",
            )
        if mutant["identity"] != "anonymous" and b.get("principal_id") == m.get(
            "principal_id"
        ):
            return False, "Both sessions represent the same principal"
        return True, ""
    if kind == "state_change":
        write, read, cleanup = row("write_id"), row("read_id"), row("cleanup_id")
        field, value = proof.get("field"), proof.get("value")
        if not successful(write) or not successful(read):
            return False, "A successful canary write and readback are required"
        if not successful(cleanup):
            return False, "A successful cleanup request is required for state-change proof"
        wreq, rreq = write["payload"]["request"], read["payload"]["request"]
        creq = cleanup["payload"]["request"]
        if (
            wreq.get("method") not in ("POST", "PUT", "PATCH")
            or rreq.get("method") != "GET"
            or creq.get("method") not in ("DELETE", "PUT", "PATCH")
        ):
            return False, "Expected a mutation, readback, and cleanup"
        if not write["created_at"] < read["created_at"] < cleanup["created_at"]:
            return False, "Readback and cleanup must follow the write in order"
        if (
            not isinstance(value, str)
            or value != "aegis-verify-" + candidate.nonce
        ):
            return False, "Use this candidate's fresh aegis-verify canary value"
        if (
            value not in str(wreq.get("body", ""))
            or not field
            or _json(read).get(field) != value
        ):
            return False, "The written canary must round-trip in the readback field"
        from app.services.agent.evidence_store import origin

        try:
            if len({origin(wreq["url"]), origin(rreq["url"]), origin(creq["url"])}) != 1:
                return False, "Write, readback, and cleanup must remain on one origin"
        except (KeyError, ValueError):
            return False, "State-change proof contains an invalid request URL"
        claim = f"{candidate.title} {candidate.description}".lower()
        actor = write.get("identity")
        if actor == "legacy":
            return False, "State-change proof requires an explicit identity"
        if actor == "anonymous":
            if not re.search(r"unauthenticated|without auth|anonymous|public write", claim):
                return False, "Anonymous state change must match an unauthenticated-write claim"
        else:
            owner = proof.get("owner_identity")
            if not owner or owner == actor or read.get("identity") != owner:
                return False, "Cross-identity state change requires a distinct owner readback"
            if not wreq.get("identity_verified") or not rreq.get("identity_verified"):
                return False, "Verify both state-change identities first"
            if wreq.get("principal_id") == rreq.get("principal_id"):
                return False, "Actor and owner sessions represent the same principal"
            if not re.search(
                r"cross.?user|cross.?tenant|idor|bola|authorization|mass.?assignment|other user",
                claim,
            ):
                return False, "Cross-identity proof must match an authorization-boundary claim"
        return True, ""
    return False, "Unsupported proof kind; keep this candidate inconclusive"
