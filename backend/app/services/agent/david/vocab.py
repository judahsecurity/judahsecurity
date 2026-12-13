"""Shared vocabulary: risk-class names and the finding fingerprint.

One class name per weakness, whatever a model or a scanner called it (a
CWE id included), so dedup, the coverage ledger and lessons agree.

The finding fingerprint (ARTEX's idea, our implementation) is a hash of
normalized class, host (with a non-default port), path (numeric and UUID
segments folded) and parameter. If the class or host is missing it is
"", and "" never matches anything: an ambiguous finding is kept, not merged.
"""

from __future__ import annotations

import hashlib
import re

_ALIASES = {
    "sqli": ("sql_injection", "sql injection", "blind_sqli", "cwe-89"),
    "xss": ("cross_site_scripting", "cross-site scripting", "reflected_xss", "cwe-79"),
    "stored_xss": ("persistent_xss",),
    "ssti": ("template_injection", "server_side_template_injection", "cwe-1336"),
    "cmdi": ("command_injection", "os_command_injection", "cwe-78"),
    "path_traversal": ("traversal", "directory_traversal", "cwe-22"),
    "ssrf": ("server_side_request_forgery", "cwe-918"),
    "idor": ("bola", "insecure_direct_object_reference", "cwe-639"),
    "open_redirect": ("unvalidated_redirect", "cwe-601"),
    "csrf": ("cross_site_request_forgery", "cwe-352"),
    "nosqli": ("nosql_injection", "cwe-943"),
    "xxe": ("xml_external_entity", "cwe-611"),
}
_CANON = {alias: canon for canon, aliases in _ALIASES.items() for alias in aliases}
_UUID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$", re.I)


def normalize_class(value: str) -> str:
    v = " ".join(str(value or "").strip().lower().split())
    if not v:
        return ""
    key = v.replace(" ", "_").replace("-", "_") if not v.startswith("cwe-") else v
    return _CANON.get(v) or _CANON.get(key) or key


def normalize_path(path: str) -> str:
    segs = []
    for seg in (path or "/").split("/"):
        if seg.isdigit():
            seg = "{n}"
        elif _UUID.match(seg):
            seg = "{uuid}"
        segs.append(seg)
    return ("/".join(segs).rstrip("/") or "/").lower()


def finding_fingerprint(vuln_class: str, target: str, parameter: str = "") -> str:
    from app.services.agent.david.lessons import _path, scope_host

    cls = normalize_class(vuln_class)
    host = scope_host(target)
    if not cls or not host:
        return ""
    raw = "|".join((cls, host, normalize_path(_path(target)), (parameter or "").strip().lower()))
    return hashlib.sha256(raw.encode()).hexdigest()[:32]
