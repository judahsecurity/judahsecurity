"""Canonical coverage risk classes (h1).

Coverage cells are keyed by ``test_type``. Prowl's own passes write built-in
class names (``sqli``, ``authz``, ``path_traversal``); models, goals and
operators write human labels ("SQL Injection", "Broken Access Control
(IDOR/BOLA)", "Mass Assignment / SSRF / Business Logic"). Without a mapping
every label became its own cell beside the built-in one, so the same surface
looked untested under one name and tested under another.

This module maps labels to built-in classes with an explicit, reviewed alias
table:

* matching folds case, punctuation and whitespace, then needs an **exact**
  hit; there is no fuzzy or substring matching;
* a built-in class always maps to itself;
* a compound label ("A / B / C", "A, B and C") expands to several classes
  only when the whole label is in the table or **every** part is a built-in
  class or an alias; otherwise the label is kept;
* an unknown label passes through unchanged (lower-cased, as before).

Writers and readers both go through :func:`canonical_test_types` /
:func:`canonical_test_type` (``coverage_cells``, ``coverage_from_traffic``,
``engagement_brain.record_surface_coverage``), so a canonical cell and its
alias can never coexist.

Idea from ARTEX (db/coverage risk-area canonicalisation); the alias list is
written from Prowl's own class names.
"""

from __future__ import annotations

import re
from typing import Dict, List, Tuple

# Classes Prowl's passes, catalog and tools write today.
BUILTIN_CLASSES: Tuple[str, ...] = (
    "sqli", "xss", "reflected_xss", "stored_xss", "dom_xss", "crlf", "nosql", "ssti", "ssrf",
    "open_redirect",
    "path_traversal", "command_injection", "authz", "authorization", "csrf", "race_condition",
    "business_logic", "oauth", "saml_sso", "file_upload", "llm_ai", "prototype_pollution",
    "graphql", "cors", "xxe", "jwt", "websocket", "directory_index", "js_secret_review",
    "js_dependency_review", "input_boundary", "operation_review", "surface_review",
    "legacy_surface", "dom_open_redirect", "dom_link_manipulation", "dom_data_manipulation",
    "request_url_override", "client_template_injection", "client_prototype_pollution",
)

# Reviewed aliases: folded label -> canonical classes. Keep entries exact and
# unambiguous; a label that could mean two different tests does not belong.
_ALIASES: Dict[str, Tuple[str, ...]] = {
    # injection
    "sql injection": ("sqli",),
    "sql injections": ("sqli",),
    "blind sql injection": ("sqli",),
    "sql injection sqli": ("sqli",),
    "nosql injection": ("nosql",),
    "server side template injection": ("ssti",),
    "template injection": ("ssti",),
    "os command injection": ("command_injection",),
    "cmdi": ("command_injection",),
    "shell command injection": ("command_injection",),
    "xml external entity": ("xxe",),
    "xml external entities": ("xxe",),
    "xml external entity injection": ("xxe",),
    "xxe injection": ("xxe",),
    "crlf injection": ("crlf",),
    "http response splitting": ("crlf",),
    # client side
    "cross site scripting": ("xss",),
    "reflected cross site scripting": ("reflected_xss",),
    "cross site scripting xss": ("xss",),
    "stored cross site scripting": ("stored_xss",),
    "persistent xss": ("stored_xss",),
    "persistent cross site scripting": ("stored_xss",),
    "dom based xss": ("dom_xss",),
    "dom based cross site scripting": ("dom_xss",),
    "open redirects": ("open_redirect",),
    "unvalidated redirect": ("open_redirect",),
    "unvalidated redirects and forwards": ("open_redirect",),
    "cors misconfiguration": ("cors",),
    "cross origin resource sharing": ("cors",),
    # server side request forgery
    "server side request forgery": ("ssrf",),
    "server side request forgery ssrf": ("ssrf",),
    # files
    "directory traversal": ("path_traversal",),
    "traversal": ("path_traversal",),
    "local file inclusion": ("path_traversal",),
    "lfi": ("path_traversal",),
    "unrestricted file upload": ("file_upload",),
    "insecure file upload": ("file_upload",),
    "directory listing": ("directory_index",),
    "directory indexing": ("directory_index",),
    # access control
    "idor": ("authz",),
    "bola": ("authz",),
    "idor bola": ("authz",),
    "insecure direct object reference": ("authz",),
    "insecure direct object references": ("authz",),
    "broken object level authorization": ("authz",),
    "broken access control": ("authz",),
    "broken access control idor bola": ("authz",),
    "broken access control idor": ("authz",),
    "access control": ("authz",),
    "broken function level authorization": ("authorization",),
    "bfla": ("authorization",),
    "privilege escalation": ("authorization",),
    "vertical privilege escalation": ("authorization",),
    "authorization matrix": ("authorization",),
    "cross site request forgery": ("csrf",),
    "xsrf": ("csrf",),
    # logic
    "business logic flaws": ("business_logic",),
    "business logic vulnerabilities": ("business_logic",),
    "logic flaws": ("business_logic",),
    "mass assignment": ("business_logic",),
    "race conditions": ("race_condition",),
    "toctou": ("race_condition",),
    # protocols and identity
    "graphql introspection": ("graphql",),
    "graphql security": ("graphql",),
    "oauth misconfiguration": ("oauth",),
    "oauth 2 0": ("oauth",),
    "openid connect": ("oauth",),
    "saml": ("saml_sso",),
    "sso": ("saml_sso",),
    "json web token": ("jwt",),
    "jwt attacks": ("jwt",),
    "jwt vulnerabilities": ("jwt",),
    "websockets": ("websocket",),
    "cross site websocket hijacking": ("websocket",),
    "llm": ("llm_ai",),
    "prompt injection": ("llm_ai",),
    "llm prompt injection": ("llm_ai",),
    "ai llm": ("llm_ai",),
    # javascript
    "js secrets": ("js_secret_review",),
    "secrets in javascript": ("js_secret_review",),
    "hardcoded secrets": ("js_secret_review",),
    "vulnerable javascript library": ("js_dependency_review",),
    "vulnerable js library": ("js_dependency_review",),
    "outdated javascript library": ("js_dependency_review",),
    "known vulnerable components": ("js_dependency_review",),
}

_SPLIT = re.compile(r"\s*(?:/|,|;|&|\+|\band\b|\|)\s*", re.IGNORECASE)
_NON_ALNUM = re.compile(r"[^a-z0-9]+")


def fold(label: object) -> str:
    """Lower-case, punctuation and whitespace runs to one space."""
    return _NON_ALNUM.sub(" ", str(label or "").lower()).strip()


_BUILTIN_BY_FOLD: Dict[str, str] = {fold(c): c for c in BUILTIN_CLASSES}


def _exact(label: str) -> Tuple[str, ...]:
    key = fold(label)
    if not key:
        return ()
    if key in _BUILTIN_BY_FOLD:
        return (_BUILTIN_BY_FOLD[key],)
    return _ALIASES.get(key, ())


def canonical_test_types(label: object) -> List[str]:
    """Canonical classes for a label; ``[]`` for an empty one.

    An unknown label is returned unchanged (stripped, lower-cased)."""
    raw = str(label or "").strip()
    if not raw:
        return []
    hit = _exact(raw)
    if hit:
        return list(dict.fromkeys(hit))
    parts = [p for p in _SPLIT.split(raw) if p.strip()]
    if len(parts) > 1:
        expanded: List[str] = []
        for part in parts:
            # Drop wrapping brackets around a part: "SSRF (blind)" stays unknown,
            # "(IDOR)" is "IDOR".
            classes = _exact(part.strip().strip("()[]"))
            if not classes:
                return [raw.lower()]
            expanded.extend(classes)
        return list(dict.fromkeys(expanded))
    return [raw.lower()]


def canonical_test_type(label: object) -> str:
    """The one canonical class for a label, else the label unchanged.

    A compound label that expands to several classes is returned unchanged
    here; writers expand it with :func:`canonical_test_types`."""
    classes = canonical_test_types(label)
    if len(classes) == 1:
        return classes[0]
    return str(label or "").strip().lower()


def is_builtin(label: object) -> bool:
    return str(label or "") in BUILTIN_CLASSES


def alias_table() -> Dict[str, Tuple[str, ...]]:
    """A copy of the reviewed table (for the docs and tests)."""
    return dict(_ALIASES)


RECORD_COVERAGE_CLASS_HINT = (
    "test_type is a canonical class: reuse the cell's or directive's class verbatim (sqli, xss, "
    "stored_xss, dom_xss, ssrf, ssti, path_traversal, command_injection, nosql, xxe, crlf, "
    "open_redirect, authz, authorization, csrf, business_logic, race_condition, file_upload, "
    "cors, graphql, jwt, oauth, saml_sso, llm_ai, prototype_pollution, directory_index); "
    "reviewed labels such as \"SQL Injection\" or \"Broken Access Control (IDOR/BOLA)\" are "
    "mapped to them, and a compound label (\"Mass Assignment / SSRF\") records one cell per class."
)


__all__ = ["BUILTIN_CLASSES", "RECORD_COVERAGE_CLASS_HINT", "alias_table", "canonical_test_type",
           "canonical_test_types", "fold", "is_builtin"]
