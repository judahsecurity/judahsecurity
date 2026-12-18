"""Exploitation capability ledger and chain rules (ARTEX phase 7c, second row).

After ARTEX's ``capability.go`` and ``chain_perceptor.go`` (ideas only). A
capability is a power the test has gained over the target, as
holder + verb + object on a host (``member_session can read_other_user_data
orders``), not a permission granted to the agent: scope, the RoE and every
gate still decide what may be sent.

Before this, chains started only when the commander filed a finding and
called ``queue_finding_followups``. Now:

* the independent verifier's ``confirmed`` verdict records a capability from
  the candidate's vulnerability class (``CLASS_TO_VERB``);
* a credential recorded as valid on a host records ``authenticate`` for that
  identity;
* ``record_capability`` lets the commander add one by hand (held, required by
  the goal, or closed as unreachable).

Recording a *verified, held* capability runs the chain rules at once: each
rule adds a follow-up hypothesis card (``source="chain"``, depth 1, so the
killed-variant guard skips it and the endgame still dispatches it). A new
``authenticate`` capability also turns blindspot kills on that host whose
untested dimensions name an identity into re-test cards for the new identity.
Without proof (no verifier receipt, no evidence id, no validated login) a
capability is stored as unverified and unlocks nothing.

``AGENT_CAPABILITY_CHAINS`` (default on) turns the rules off; the ledger is
still recorded.
"""
from __future__ import annotations

import logging
from datetime import datetime, timezone
from typing import Any, Dict, Iterable, List, Optional, Tuple
from urllib.parse import urlsplit

logger = logging.getLogger(__name__)

STATUSES = ("held", "required", "closed")
VERBS = (
    "authenticate", "read_other_user_data", "write_other_user_data", "admin_access",
    "read_database", "read_server_files", "execute_code", "reach_internal_network",
    "forge_token", "obtain_secret",
)
# Verifier-confirmed vulnerability class -> capability verb.
CLASS_TO_VERB = {
    "sql_injection": "read_database",
    "nosql": "read_database",
    "authorization": "read_other_user_data",
    "path_traversal": "read_server_files",
    "xxe": "read_server_files",
    "ssrf": "reach_internal_network",
    "command_injection": "execute_code",
    "ssti": "execute_code",
    "jwt": "forge_token",
}
_MAX_CAPABILITIES = 100

# verb -> follow-up cards. {holder}, {host} and {object} are filled in.
_RULES: Dict[str, List[Dict[str, str]]] = {
    "authenticate": [{
        "rule": "authz-matrix", "specialist": "api_authz",
        "title": "Authorization matrix as {holder} on {host}",
        "assumption": "A working {holder} session reaches objects or functions it should not.",
        "test": "With the {holder} session, request objects and functions owned by other "
                "users and roles (own objects first, then at most three others).",
        "pass_criteria": "Another user's object or a privileged function answers with its data.",
        "kill_criteria": "Every cross-user and privileged request is denied for {holder}.",
    }],
    "read_other_user_data": [{
        "rule": "write-reach", "specialist": "api_authz",
        "title": "Write/delete reach on {object} as {holder} on {host}",
        "assumption": "The read IDOR on {object} extends to write or delete.",
        "test": "Repeat the confirmed object access with PUT/PATCH/DELETE on your own object "
                "first, then at most three others, with reversible values.",
        "pass_criteria": "A non-owned object is changed or deleted.",
        "kill_criteria": "Writes are denied for non-owned objects.",
    }],
    "write_other_user_data": [{
        "rule": "takeover-via-write", "specialist": "auth_logic",
        "title": "Account takeover via cross-user write on {host}",
        "assumption": "Writable fields of other users include email, password or role.",
        "test": "On your own second test account, change email/role through the write "
                "primitive and log in as it.",
        "pass_criteria": "Control of the second account is gained.",
        "kill_criteria": "Sensitive fields are not writable.",
    }],
    "admin_access": [{
        "rule": "admin-functions", "specialist": "business_logic",
        "title": "Privileged functions reachable as {holder} on {host}",
        "assumption": "Admin access exposes user management, configuration or data export.",
        "test": "List privileged functions and call read-only ones; no destructive actions.",
        "pass_criteria": "A privileged read returns other users' data or configuration.",
        "kill_criteria": "No privileged function is reachable.",
    }],
    "read_database": [{
        "rule": "db-reach", "specialist": "sqli",
        "title": "Credential and PII table reach through the injection on {host}",
        "assumption": "The confirmed injection reads tables beyond the vulnerable query.",
        "test": "Enumerate schema names and row counts only; never dump rows.",
        "pass_criteria": "Credential or PII tables are reachable (names and counts).",
        "kill_criteria": "The injection is confined to the original query.",
    }],
    "read_server_files": [{
        "rule": "config-secrets", "specialist": "secrets_hunter",
        "title": "Configuration secrets through the file read on {host}",
        "assumption": "The file-read primitive reaches application configuration.",
        "test": "Read a bounded list of config paths (.env, appsettings, web.config, "
                "settings files); record key names, never use the values.",
        "pass_criteria": "A config file with credentials or keys is read.",
        "kill_criteria": "Config paths are not readable through the primitive.",
    }],
    "execute_code": [{
        "rule": "exec-bounds", "specialist": "server_injection",
        "title": "Bound the code-execution impact on {host}",
        "assumption": "The execution context's identity and network position set the impact.",
        "test": "Run id/whoami/hostname only; no persistence, no lateral movement.",
        "pass_criteria": "Execution identity and host are recorded.",
        "kill_criteria": "Execution cannot be repeated.",
    }],
    "reach_internal_network": [{
        "rule": "internal-map", "specialist": "ssrf",
        "title": "Internal services reachable through the SSRF on {host}",
        "assumption": "The SSRF reaches internal services beyond the first target.",
        "test": "Probe a bounded list of internal hosts and ports from the brief; never "
                "cloud metadata endpoints, never state-changing requests.",
        "pass_criteria": "An internal service answers with identifying content.",
        "kill_criteria": "Only the first target is reachable.",
    }],
    "forge_token": [{
        "rule": "forged-identity", "specialist": "auth_logic",
        "title": "Forged token for another identity on {host}",
        "assumption": "A forged token is accepted for another user or role.",
        "test": "Forge a token for your own second account or a higher role and call one "
                "read-only privileged API.",
        "pass_criteria": "The forged identity is accepted.",
        "kill_criteria": "Forged tokens are rejected.",
    }],
    "obtain_secret": [{
        "rule": "secret-scope", "specialist": "secrets_hunter",
        "title": "Scope of the recovered secret {object} on {host}",
        "assumption": "The recovered secret grants access beyond where it was found.",
        "test": "Identify the issuer and what the secret grants by non-mutating means; do "
                "not act as third parties or change anything with it.",
        "pass_criteria": "The secret's issuer and live scope are established.",
        "kill_criteria": "The secret is revoked, test-only or out of scope.",
    }],
}


def chains_enabled() -> bool:
    try:
        from app.core.config import settings

        return bool(getattr(settings, "AGENT_CAPABILITY_CHAINS", True))
    except Exception:
        return True


def _host(value: str) -> str:
    text = str(value or "").strip().lower()
    if "://" in text:
        try:
            return (urlsplit(text).netloc or "").lower()
        except ValueError:
            return ""
    return text.split("/", 1)[0]


def _key(cap: Dict[str, Any]) -> Tuple[str, str, str, str]:
    return (cap["verb"], cap["host"], cap["holder"], cap["object"])


def record_capability(
    brain: Any,
    *,
    verb: str,
    host: str,
    holder: str = "",
    obj: str = "",
    status: str = "held",
    verified: bool = False,
    source: str = "manual",
    evidence_ids: Iterable[str] = (),
    proving: str = "",
    target: str = "",
) -> Tuple[Optional[Dict[str, Any]], List[Any]]:
    """Add or update a capability; returns (capability, new chain cards).

    An update can raise ``verified`` and change ``status`` but never lowers a
    verified capability back to unverified.
    """
    verb = str(verb or "").strip().lower()
    status = str(status or "held").strip().lower()
    host = _host(host or target)
    if verb not in VERBS or status not in STATUSES or not host:
        return None, []
    now = datetime.now(timezone.utc).isoformat()
    cap = {
        "verb": verb, "host": host, "holder": str(holder or "")[:80] or "tester",
        "object": str(obj or "")[:120], "status": status, "verified": bool(verified),
        "source": str(source or "manual")[:40], "proving": str(proving or "")[:200],
        "evidence_ids": [str(e) for e in evidence_ids or [] if e][:8],
        "target": str(target or "")[:500], "created_at": now, "updated_at": now,
    }
    rows = list(getattr(brain, "capabilities", None) or [])
    existing = next((r for r in rows if _key(r) == _key(cap)), None)
    newly_verified_held = cap["status"] == "held" and cap["verified"]
    if existing is not None:
        newly_verified_held = newly_verified_held and not (
            existing.get("status") == "held" and existing.get("verified"))
        existing.update(
            status=cap["status"],
            verified=bool(existing.get("verified")) or cap["verified"],
            evidence_ids=list(dict.fromkeys([*existing.get("evidence_ids", []),
                                             *cap["evidence_ids"]]))[:8],
            proving=existing.get("proving") or cap["proving"],
            updated_at=now,
        )
        cap = existing
    else:
        rows.append(cap)
        rows = rows[-_MAX_CAPABILITIES:]
    brain.capabilities = rows
    cards = unlock_chains(brain, cap) if newly_verified_held else []
    return cap, cards


def unlock_chains(brain: Any, cap: Dict[str, Any]) -> List[Any]:
    """Follow-up cards a verified, held capability unlocks. Returns the new ones."""
    if not chains_enabled() or cap.get("status") != "held" or not cap.get("verified"):
        return []
    from app.services.agent.engagement_brain import Hypothesis, _hyp_id

    base = cap.get("target") or f"https://{cap['host']}"
    fill = {"holder": cap["holder"], "host": cap["host"], "object": cap["object"] or "the object"}
    existing = {h.id for h in brain.hypotheses}
    created = []

    def add(hid: str, **fields: Any) -> None:
        if hid in existing:
            return
        card = Hypothesis(id=hid, source="chain",
                          parent_finding=cap.get("proving") or "", **fields)
        brain.hypotheses.append(card)
        existing.add(hid)
        created.append(card)

    for rule in _RULES.get(cap["verb"], []):
        add(
            _hyp_id(cap["host"], "capability", cap["verb"], cap["holder"], cap["object"], rule["rule"]),
            title=rule["title"].format(**fill)[:200],
            assumption=rule["assumption"].format(**fill),
            test=rule["test"].format(**fill),
            pass_criteria=rule["pass_criteria"].format(**fill),
            kill_criteria=rule["kill_criteria"].format(**fill),
            specialist=rule["specialist"],
            priority="high",
            target=base,
            identity=cap["holder"] if cap["verb"] == "authenticate" else "",
            evidence=f"Unlocked by capability {cap['holder']} {cap['verb']} on {cap['host']}",
        )

    if cap["verb"] == "authenticate":
        # Blindspot kills on this host that never tried an identity: re-test
        # them as the identity just gained (scoped_negatives.py).
        for h in list(brain.hypotheses):
            scope = getattr(h, "observation_scope", None) or {}
            dims = [d for d in scope.get("untested_dimensions") or [] if "identity" in d.lower()
                    or "role" in d.lower() or "auth" in d.lower()]
            if h.status != "killed" or not dims or _host(h.target or scope.get("host", "")) != cap["host"]:
                continue
            add(
                _hyp_id(h.id, "retest-as", cap["holder"]),
                title=f"Re-test as {cap['holder']}: {h.title}"[:200],
                assumption=h.assumption, test=h.test, pass_criteria=h.pass_criteria,
                kill_criteria=h.kill_criteria, specialist=h.specialist,
                methodology_id=h.methodology_id, parameter=h.parameter,
                priority=h.priority, target=h.target, identity=cap["holder"],
                evidence=f"Killed only for {scope.get('identity') or 'one identity'}; "
                         f"untested: {', '.join(dims)}",
            )

    if created:
        logger.info("capability %s %s on %s unlocked %d card(s)",
                    cap["holder"], cap["verb"], cap["host"], len(created))
        try:
            from app.services.agent.penetration_task_graph import sync_graph_from_brain

            sync_graph_from_brain(brain)
        except Exception:
            logger.debug("graph sync after capability failed", exc_info=True)
    return created


def from_candidate(brain: Any, candidate: Any) -> Tuple[Optional[Dict[str, Any]], List[Any]]:
    """Record the capability a verifier-confirmed candidate proves, if its class maps."""
    klass = str(getattr(candidate, "vulnerability_class", "") or "").strip().lower()
    if not klass:
        from app.services.agent.proof_policy import inferred_vulnerability_class

        klass = inferred_vulnerability_class(candidate) or ""
    verb = CLASS_TO_VERB.get(klass)
    if not verb:
        return None, []
    target = str(getattr(candidate, "target", "") or "")
    return record_capability(
        brain, verb=verb, host=target, target=target,
        holder=str(getattr(candidate, "identity", "") or "") or "anonymous",
        obj=str(getattr(candidate, "parameter", "") or ""),
        status="held", verified=True, source="independent_verify",
        evidence_ids=list(getattr(candidate, "evidence_ids", None) or []),
        proving=str(getattr(candidate, "title", "") or ""),
    )


_LOGIN_SECRET_TYPES = {"password", "session", "cookie", "bearer", "token"}


def from_credential(brain: Any, credential: Any) -> List[Any]:
    """Capabilities for each host a credential is recorded as valid on.

    A login secret (password, session, token) recorded as valid there is
    ``authenticate``, verified. A key or client secret lifted from a bundle
    was never used to log in: it is an unverified ``obtain_secret`` and
    unlocks nothing (its finding's own chain cards already cover it).
    """
    created: List[Any] = []
    source = str(getattr(credential, "source", "") or "unknown")
    secret_type = str(getattr(credential, "secret_type", "") or "password").lower()
    login = secret_type in _LOGIN_SECRET_TYPES and "js_bundle" not in source
    for where in list(getattr(credential, "valid_on", None) or []):
        _, cards = record_capability(
            brain, verb="authenticate" if login else "obtain_secret",
            host=where, target=where if "://" in where else "",
            holder=str(getattr(credential, "username", "") or "credential")[:80],
            obj="" if login else secret_type,
            status="held", verified=login, source=f"credential:{source}",
        )
        created.extend(cards)
    return created


def format_capabilities(brain: Any, limit: int = 10) -> List[str]:
    rows = list(getattr(brain, "capabilities", None) or [])
    if not rows:
        return []
    order = {"held": 0, "required": 1, "closed": 2}
    rows.sort(key=lambda r: (order.get(r.get("status"), 3), not r.get("verified"),
                             str(r.get("updated_at") or "")), reverse=False)
    lines = ["Capabilities (what the test has gained; held+verified unlock chain cards):"]
    for r in rows[:limit]:
        mark = "verified" if r.get("verified") else "UNVERIFIED"
        obj = f" {r['object']}" if r.get("object") else ""
        lines.append(f"  - [{r['status']}/{mark}] {r['holder']} {r['verb']}{obj} on {r['host']}"
                     + (f" (from {r['proving'][:80]})" if r.get("proving") else ""))
    return lines
