"""Which Prowl fireteam specialists David's workers may run, and when.

David does not reimplement Prowl's tooling. Each intent is run by a real
fireteam specialist (``fireteam_service.DEFAULT_SPECIALISTS``), whose allowed
tools already include the deep crawler, katana, the JS endpoint/sink/secret
extractors, the OOB/interactsh callback workflow and the scoped probes, and
every one of those calls goes through ``ASMToolsManager.execute``.

This module is the single place that decides which of those specialists the
planner may name, gives it a one-line menu, and maps a vuln class to a
default specialist when the planner names none (or names one that does not
exist: an unknown name must never fall back to a bare probe silently).
"""

from __future__ import annotations

from typing import Dict

# Specialists David may dispatch, with the planner-facing "use when" line.
# Judge/verifier/risk roles are excluded: verification runs as its own step.
ROSTER: Dict[str, str] = {
    "web_recon": "fingerprint the host: tech, ports, HTTP surface",
    "app_mapper": "map the app: deep crawl, forms, routes, auth surfaces",
    "content_api": "find hidden content and APIs behind 404/login pages",
    "spa_client": "SPA/client side: lazy JS chunks, client routes, DOM XSS",
    "js_secrets": "JS bundles: extract endpoints, sinks and leaked secrets",
    "graphql_api": "GraphQL introspection, batching and resolver authz",
    "api_authz": "IDOR / BOLA / BFLA on captured first-party APIs",
    "auth_logic": "login, session, reset and MFA logic flaws",
    "business_logic": "workflow abuse: price, quantity, state skipping",
    "injection": "generic input abuse on discovered parameters",
    "sqli": "SQL injection, including blind via OOB callback",
    "server_injection": "SSTI, OS command injection (blind via OOB), traversal",
    "xss": "reflected/stored XSS with browser-confirmed execution",
    "ssrf": "SSRF, confirmed with an OOB callback",
    "file_upload": "upload handling: type bypass, path, content execution",
    "http_protocol": "request smuggling and web cache poisoning",
    "takeover": "dangling DNS / subdomain takeover",
    "cloud_audit": "exposed buckets and cloud metadata",
    "secrets_hunter": "exposed credentials and config files",
    "vuln_triage": "correlate tech versions with known CVEs",
}

# vuln_class -> default specialist when the planner does not pick one.
CLASS_SPECIALIST: Dict[str, str] = {
    "authorization": "api_authz",
    "idor": "api_authz",
    "sql_injection": "sqli",
    "xss": "xss",
    "ssrf": "ssrf",
    "xxe": "server_injection",
    "ssti": "server_injection",
    "command_injection": "server_injection",
    "path_traversal": "server_injection",
    "csrf": "auth_logic",
    "account_enumeration": "auth_logic",
    "authentication": "auth_logic",
    "business_logic": "business_logic",
    "file_upload": "file_upload",
    "request_smuggling": "http_protocol",
    "cache_poisoning": "http_protocol",
    "subdomain_takeover": "takeover",
    "secrets": "js_secrets",
    "exposure": "app_mapper",
    "known_cve": "vuln_triage",
}

DEFAULT_SPECIALIST = "app_mapper"


def is_dispatchable(name: str) -> bool:
    return (name or "").strip() in ROSTER


def choose_specialist(payload: dict) -> str:
    """The specialist for an intent: the planner's pick if valid, else by class."""
    named = (payload.get("specialist") or "").strip()
    if is_dispatchable(named):
        return named
    vc = (payload.get("vuln_class") or "").strip().lower()
    return CLASS_SPECIALIST.get(vc, DEFAULT_SPECIALIST)


def planner_menu() -> str:
    lines = ["Specialists (name: use when):"]
    lines += [f"- {name}: {use}" for name, use in ROSTER.items()]
    lines.append(
        "Map before you probe: if the target's routes, APIs or JS are not yet "
        "known facts, queue app_mapper / spa_client / js_secrets first."
    )
    return "\n".join(lines)
