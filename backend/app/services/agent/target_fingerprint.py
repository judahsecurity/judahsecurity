"""Is this host serving the application we meant to test? (parity m1, G10)

A run aimed at the wrong virtual host spends its budget on a default server
page, a CDN or WAF block page, a parked domain, a catch-all 404, or a host that
only redirects somewhere else, and can then honestly report "route space
exhausted". This module watches the agent's own HTTP exchanges per host and:

* recognizes those shapes (``page_kind``) and a catch-all error page (the same
  normalized error body for at least ``CATCH_ALL_PATHS`` distinct paths while
  nothing on the host succeeded);
* warns the planner once per host, with evidence ids, and keeps one line for
  that host in the planner view until it is resolved;
* resolves the warning as soon as one exchange on the host looks like the real
  application (a success or an application auth response that is none of the
  above and differs from the catch-all page);
* lets ``discovery_gate`` hold "route space exhausted" claims for a host with
  an unresolved warning.

Suggestions only ever name hosts already in the assessment scope; nothing
here sends a request or widens scope.
"""

from __future__ import annotations

import hashlib
import re
from typing import Any, Dict, List, Optional
from urllib.parse import urlsplit

CATCH_ALL_PATHS = 6
MAX_HOSTS = 60
MAX_PATHS = 300
MAX_LINES = 3

# Each rule: (kind, compiled pattern, statuses it applies to or None for any).
_DEFAULT_VHOST = re.compile(
    r"(?i)<title>\s*(?:welcome to nginx!?|apache2? (?:ubuntu|debian) default page|"
    r"test page for the (?:apache|nginx) http server|iis windows server|it works!?|"
    r"welcome to (?:centos|openresty|caddy)|default (?:web )?site page|"
    r"web server's default page|coming soon)\s*</title>"
    r"|\bdefault backend - 404\b|\bcaddy works!?\b|<h1>\s*it works!?\s*</h1>")
_BLOCK = re.compile(
    r"(?i)attention required! \| cloudflare|cf-error-details|sorry, you have been blocked|"
    r"cloudflare ray id|the request could not be satisfied.{0,400}cloudfront|"
    r"incapsula incident id|_incapsula_resource|sucuri website firewall|"
    r"the requested url was rejected\. please consult with your administrator|"
    r"access denied.{0,300}reference(?:&#32;|\s)#\d|akamai ?ghost|"
    r"request blocked\.?.{0,200}(?:aws waf|azure front door|web application firewall)|"
    r"\bmod_security\b|not acceptable!.{0,200}mod_security|ddos protection by|"
    r"checking your browser before accessing|just a moment\.\.\.</title>")
_PARKING = re.compile(
    r"(?i)this domain (?:name )?(?:is|may be) for sale|buy this domain|domain (?:is )?parked|"
    r"parked (?:free|domain)|sedoparking|parkingcrew|bodis\.com|hugedomains|dan\.com/buy|"
    r"afternic|this domain has expired|domain registered at")
_CANONICAL = re.compile(r"""(?is)<link[^>]+rel=["']?canonical["']?[^>]+href=["']([^"'>\s]+)""")
_LABELS = {
    "default_vhost": "a default web-server or ingress page",
    "waf_block": "a CDN/WAF block or challenge page",
    "parking": "a parked or for-sale domain page",
    "offhost_redirect": "a redirect to another host",
    "catch_all": "the same error page for every path",
    "canonical_elsewhere": "a canonical link to another host",
}
# Kinds that hold route-exhaustion claims (the others are notes).
BLOCKING = frozenset({"default_vhost", "waf_block", "parking", "offhost_redirect", "catch_all"})


def enabled() -> bool:
    try:
        from app.core.config import settings

        return bool(getattr(settings, "AGENT_TARGET_FINGERPRINT", True))
    except Exception:  # pragma: no cover
        return True


def _text(value: Any) -> str:
    return str(value or "").strip()


def _host(url: str) -> str:
    try:
        return (urlsplit(url).hostname or "").lower().rstrip(".")
    except ValueError:
        return ""


def body_signature(body: str) -> str:
    text = " ".join(str(body or "")[:4000].split()).lower()
    text = re.sub(r"[0-9a-f]{8}-[0-9a-f-]{27,}|[0-9a-f]{16,}", "#", text)
    text = re.sub(r"\d+", "#", text)
    return hashlib.sha256(text.encode()).hexdigest()[:16]


def page_kind(url: str, status: int, body: str, location: str = "",
              server: str = "") -> tuple:
    """(kind, detail) for one response; ("", "") when it is none of the known shapes."""
    host = _host(url)
    sample = str(body or "")[:20000]
    if 300 <= status < 400 and location:
        target = _host(location) if "://" in location or location.startswith("//") else ""
        if target and target != host:
            return "offhost_redirect", target
    if _PARKING.search(sample):
        return "parking", _PARKING.search(sample).group(0)[:80]
    if status in (403, 406, 429, 503, 520, 521, 522, 523, 524, 200) and (
            _BLOCK.search(sample) or (status in (403, 406) and re.search(
                r"(?i)akamaighost|cloudfront|incapsula|sucuri|bigip|awselb", server or "")
                and len(sample) < 6000)):
        match = _BLOCK.search(sample)
        return "waf_block", (match.group(0) if match else server)[:80]
    if _DEFAULT_VHOST.search(sample):
        return "default_vhost", _DEFAULT_VHOST.search(sample).group(0)[:80]
    if 200 <= status < 300:
        canonical = _CANONICAL.search(sample)
        if canonical:
            target = _host(canonical.group(1))
            if target and target != host:
                return "canonical_elsewhere", target
    return "", ""


# ---------------------------------------------------------------------------
# Per-host state (kept on the manager; the brain gets the warnings)
# ---------------------------------------------------------------------------

def _hosts(manager: Any) -> Dict[str, Dict[str, Any]]:
    state = getattr(manager, "_target_fingerprint", None)
    if not isinstance(state, dict):
        state = {}
        manager._target_fingerprint = state
    return state


def _scope_hosts(manager: Any) -> List[str]:
    out = []
    for entry in sorted(getattr(manager, "_assessment_scope", None) or []):
        name = _text(entry).lower()
        if name and "*" not in name and "/" not in name and not re.fullmatch(r"[\d.:\[\]]+", name):
            out.append(name)
    return out


def _in_scope(manager: Any, host: str) -> bool:
    try:
        from app.services.agent.assessment_scope import assert_url_in_scope

        assert_url_in_scope(manager, f"https://{host}/")
        return True
    except Exception:
        return False


def suggestion(manager: Any, host: str, kinds: Dict[str, Dict[str, Any]]) -> str:
    """How to reach the real application, naming in-scope hosts only."""
    redirect = (kinds.get("offhost_redirect") or {}).get("detail", "")
    if redirect:
        if _in_scope(manager, redirect):
            return (f"{host} sends requests to {redirect}, which is in scope: test {redirect} "
                    f"directly, or send to {host} with Host: {redirect} if they share a server.")
        return (f"{host} redirects to {redirect}, which is NOT in scope: do not follow it. Look "
                f"for the application on {host} under another path or Host name in scope.")
    others = [name for name in _scope_hosts(manager) if name != host][:3]
    if others:
        return (f"Retry {host} with a Host header naming an in-scope application host "
                f"({', '.join(others)}), or test those hosts directly.")
    if "waf_block" in kinds:
        return ("Slow down, use a registered identity or the operator's allowlisted route; the "
                "edge is answering, not the application.")
    return "Confirm the right application host with the operator before claiming coverage."


def _brain_update(manager: Any, host: str, record: Optional[Dict[str, Any]]) -> None:
    from app.services.agent.engagement_brain import engagement_brain_from_dict

    raw = getattr(manager, "_engagement_brain", None)
    brain = engagement_brain_from_dict(raw if isinstance(raw, dict) else None)
    state = dict(brain.target_fingerprint or {})
    if record is None:
        state.pop(host, None)
    else:
        state[host] = record
    brain.target_fingerprint = dict(list(state.items())[-MAX_HOSTS:])
    manager._engagement_brain = brain.to_dict()


def observe(manager: Any, method: str, url: str, status: int, *, body: str = "",
            location: str = "", server: str = "", evidence_id: str = "") -> Optional[str]:
    """Record one exchange; returns "warned" / "resolved" / None."""
    if not enabled() or manager is None:
        return None
    host = _host(url)
    if not host:
        return None
    try:
        status = int(status)
    except (TypeError, ValueError):
        return None
    hosts = _hosts(manager)
    if host not in hosts and len(hosts) >= MAX_HOSTS:
        return None
    entry = hosts.setdefault(host, {"errors": {}, "ok": 0, "kinds": {}, "real_app": "",
                                    "warned": False, "resolved": False})
    path = urlsplit(url).path or "/"
    kind, detail = page_kind(url, status, body, location, server)
    if kind:
        entry["kinds"].setdefault(kind, {"detail": detail, "status": status, "path": path[:120],
                                         "evidence_id": evidence_id})
    sig = body_signature(body)
    if status >= 400 and not kind and len(entry["errors"]) < MAX_PATHS:
        entry["errors"][path] = sig
    if 200 <= status < 300 and not kind:
        entry["ok"] += 1
    if not entry["ok"] and len(entry["errors"]) >= CATCH_ALL_PATHS and len(
            set(entry["errors"].values())) == 1 and "catch_all" not in entry["kinds"]:
        entry["kinds"]["catch_all"] = {"detail": f"{len(entry['errors'])} paths, one error body",
                                       "status": status, "path": path[:120],
                                       "evidence_id": evidence_id}
        entry["catch_sig"] = sig
    catch_sig = entry.get("catch_sig", "")
    looks_real = (not kind and sig != catch_sig and (
        200 <= status < 400 or status in (401, 405)))
    if looks_real and not entry["real_app"]:
        entry["real_app"] = evidence_id or f"{status} {path}"
        if entry["warned"] and not entry["resolved"]:
            entry["resolved"] = True
            _brain_update(manager, host, {**_record(manager, host, entry), "resolved": True,
                                          "resolved_by": entry["real_app"]})
            return "resolved"
        return None
    if entry["real_app"] or not entry["kinds"]:
        return None
    if not entry["warned"] or entry.get("warned_kinds") != sorted(entry["kinds"]):
        first = not entry["warned"]
        entry["warned"] = True
        entry["warned_kinds"] = sorted(entry["kinds"])
        _brain_update(manager, host, _record(manager, host, entry))
        return "warned" if first else None
    return None


def _record(manager: Any, host: str, entry: Dict[str, Any]) -> Dict[str, Any]:
    kinds = {kind: dict(value) for kind, value in entry["kinds"].items()}
    return {"host": host, "kinds": kinds,
            "blocking": bool(set(kinds) & BLOCKING), "resolved": False,
            "suggestion": suggestion(manager, host, kinds)}


# ---------------------------------------------------------------------------
# Planner and discovery-gate views
# ---------------------------------------------------------------------------

def _warnings(brain_or_dict: Any) -> Dict[str, Dict[str, Any]]:
    raw = (brain_or_dict.get("target_fingerprint") if isinstance(brain_or_dict, dict)
           else getattr(brain_or_dict, "target_fingerprint", None))
    return raw if isinstance(raw, dict) else {}


def open_warnings(brain_or_dict: Any) -> List[Dict[str, Any]]:
    return [row for row in _warnings(brain_or_dict).values()
            if isinstance(row, dict) and not row.get("resolved")]


def planner_lines(brain: Any) -> List[str]:
    if not enabled():
        return []
    lines = []
    for row in open_warnings(brain)[:MAX_LINES]:
        parts = []
        for kind, info in list((row.get("kinds") or {}).items())[:4]:
            parts.append(f"{_LABELS.get(kind, kind)} ({info.get('status')} {info.get('path')}"
                         + (f" -> {info.get('detail')}" if kind in (
                             "offhost_redirect", "canonical_elsewhere") else "")
                         + (f", evidence {info.get('evidence_id')}" if info.get("evidence_id") else "")
                         + ")")
        hold = (" Route-exhaustion claims on this host are held until a request reaches the "
                "real application." if row.get("blocking") else "")
        lines.append((f"Target check: {row.get('host')} may not be the application under test: "
                      + "; ".join(parts) + "." + hold + " " + _text(row.get("suggestion")))[:700])
    return lines


def exhaustion_refusal(manager: Any, hosts: List[str]) -> str:
    """discovery_gate: refuse a route-exhaustion claim on a host with an open warning."""
    if not enabled():
        return ""
    raw = getattr(manager, "_engagement_brain", None)
    rows = [row for row in open_warnings(raw if isinstance(raw, dict) else {})
            if row.get("blocking")]
    wanted = {(_text(h).split(":")[0]).lower() for h in hosts if _text(h) and h != "*"}
    held = [row for row in rows if not wanted or _text(row.get("host")) in wanted]
    if not held:
        return ""
    row = held[0]
    kinds = ", ".join(_LABELS.get(k, k) for k in (row.get("kinds") or {}))
    return (f"discovery_gate: {row.get('host')} answered with {kinds}, and no request has "
            "reached the real application there yet, so its route space cannot be called "
            f"exhausted. {_text(row.get('suggestion'))}")


__all__ = ["BLOCKING", "enabled", "exhaustion_refusal", "observe", "open_warnings",
           "page_kind", "planner_lines"]
