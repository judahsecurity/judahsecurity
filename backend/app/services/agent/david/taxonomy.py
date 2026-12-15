"""OWASP WSTG checklist and CWE IDs for David's planning and findings.

Two uses, both ideas from ARTEX's knowledge pack, built on OWASP's own data:

* **Checklist coverage.** A run is planned against the WSTG tests a David
  class can exercise. The planner sees which of them the run has touched
  (an intent, hypothesis, goal or coverage record of a mapped class), which
  produced a verified finding, and the untouched ones in a fixed priority
  order, so whole areas (authorization, client-side, business logic) are not
  skipped because the first bug class kept the planner busy.
* **Identifiers on findings.** A recorded finding gets its CWE and WSTG IDs.

``data/wstg.json`` is derived from OWASP's ``checklists/checklist.json``
(CC BY-SA 4.0, see ``data/NOTICE.md``).
"""

from __future__ import annotations

import json
import os
from functools import lru_cache
from typing import Any, Dict, List, Tuple

from sqlalchemy.orm import Session

from app.services.agent.david import graph_store as gs
from app.services.agent.david import state as S
from app.services.agent.david.vocab import normalize_class

_DATA = os.path.join(os.path.dirname(__file__), "data", "wstg.json")

# Canonical David class (vocab.normalize_class) -> WSTG tests it exercises.
CLASS_WSTG: Dict[str, Tuple[str, ...]] = {
    "sqli": ("WSTG-INJT-01",),
    "nosqli": ("WSTG-INJT-02",),
    "cmdi": ("WSTG-INJT-06",),
    "ssti": ("WSTG-INJT-07",),
    "xxe": ("WSTG-INJT-10",),
    "deserialization": ("WSTG-INJT-13",),
    "prototype_pollution": ("WSTG-INJT-15",),
    "mass_assignment": ("WSTG-INJT-16", "WSTG-APIT-07"),
    "crlf": ("WSTG-INJT-19",),
    "request_smuggling": ("WSTG-INJT-20",),
    "host_header_injection": ("WSTG-INJT-21",),
    "ssrf": ("WSTG-INJT-23",),
    "open_redirect": ("WSTG-INJT-24", "WSTG-CLNT-04"),
    "path_traversal": ("WSTG-ATHZ-01",),
    "auth_bypass": ("WSTG-ATHN-03", "WSTG-ATHZ-02"),
    "privilege_escalation": ("WSTG-ATHZ-03", "WSTG-APIT-04"),
    "idor": ("WSTG-ATHZ-04", "WSTG-APIT-02"),
    "graphql_authz": ("WSTG-APIT-08", "WSTG-APIT-02"),
    "oauth": ("WSTG-ATHZ-05",),
    "default_credentials": ("WSTG-ATHN-01",),
    "account_enumeration": ("WSTG-IDNT-04",),
    "password_reset": ("WSTG-ATHN-08",),
    "saml": ("WSTG-ATHN-11",),
    "session_fixation": ("WSTG-SESS-03",),
    "csrf": ("WSTG-SESS-05",),
    "jwt": ("WSTG-SESS-10",),
    "xss": ("WSTG-CLNT-01",),
    "dom_xss": ("WSTG-CLNT-01", "WSTG-CLNT-02"),
    "stored_xss": ("WSTG-CLNT-01",),
    "html_injection": ("WSTG-CLNT-03",),
    "cors": ("WSTG-CLNT-07",),
    "clickjacking": ("WSTG-CLNT-08",),
    "websocket": ("WSTG-CLNT-09",),
    "csti": ("WSTG-CLNT-14",),
    "business_logic": ("WSTG-BUSL-01", "WSTG-BUSL-06"),
    "race_condition": ("WSTG-BUSL-04", "WSTG-BUSL-05"),
    "unsafe_file_upload": ("WSTG-BUSL-08", "WSTG-BUSL-09"),
    "cache_poisoning": ("WSTG-CONF-14",),
    "http_methods": ("WSTG-CONF-05",),
    "info_disclosure": ("WSTG-CONF-03", "WSTG-APIT-03"),
    "rate_limiting": ("WSTG-APIT-06",),
}

# Canonical David class -> CWE ID (the weakness, not the attack).
CLASS_CWE: Dict[str, str] = {
    "sqli": "CWE-89", "nosqli": "CWE-943", "cmdi": "CWE-78", "ssti": "CWE-1336", "xxe": "CWE-611",
    "deserialization": "CWE-502", "prototype_pollution": "CWE-1321", "mass_assignment": "CWE-915",
    "crlf": "CWE-113", "request_smuggling": "CWE-444", "host_header_injection": "CWE-644",
    "ssrf": "CWE-918", "open_redirect": "CWE-601", "path_traversal": "CWE-22", "auth_bypass": "CWE-287",
    "privilege_escalation": "CWE-269", "idor": "CWE-639", "graphql_authz": "CWE-639", "oauth": "CWE-287",
    "default_credentials": "CWE-1392", "account_enumeration": "CWE-204", "password_reset": "CWE-640",
    "saml": "CWE-347", "session_fixation": "CWE-384", "csrf": "CWE-352", "jwt": "CWE-347",
    "xss": "CWE-79", "dom_xss": "CWE-79", "stored_xss": "CWE-79", "html_injection": "CWE-80",
    "cors": "CWE-942", "clickjacking": "CWE-1021", "csti": "CWE-1336", "race_condition": "CWE-362",
    "unsafe_file_upload": "CWE-434", "cache_poisoning": "CWE-349", "info_disclosure": "CWE-200",
    "rate_limiting": "CWE-770", "business_logic": "CWE-840",
}

# Order the planner sees untouched tests in: high-yield, dynamically testable first.
PRIORITY = ("ATHZ", "APIT", "INJT", "SESS", "CLNT", "ATHN", "BUSL", "IDNT", "CONF")
UNTOUCHED_SHOWN = 10


@lru_cache(maxsize=1)
def tests() -> Dict[str, Dict[str, Any]]:
    try:
        with open(_DATA, encoding="utf-8") as fh:
            rows = json.load(fh).get("tests") or []
    except Exception:
        return {}
    return {r["id"]: r for r in rows if isinstance(r, dict) and r.get("id")}


def wstg_for(vuln_class: str) -> Tuple[str, ...]:
    return CLASS_WSTG.get(normalize_class(vuln_class), ())


def cwe_for(vuln_class: str) -> str:
    return CLASS_CWE.get(normalize_class(vuln_class), "")


def identifiers(vuln_class: str) -> Dict[str, Any]:
    """The IDs a finding of this class cites (empty when the class is unknown)."""
    out: Dict[str, Any] = {}
    cwe = cwe_for(vuln_class)
    if cwe:
        out["cwe"] = cwe
    wstg = [w for w in wstg_for(vuln_class) if w in tests()]
    if wstg:
        out["wstg"] = wstg
    return out


def checklist_ids() -> List[str]:
    """The WSTG tests a David class can exercise, in planner priority order."""
    known = tests()
    ids = sorted({w for ws in CLASS_WSTG.values() for w in ws if w in known},
                 key=lambda w: (PRIORITY.index(w[5:9]) if w[5:9] in PRIORITY else 99, w))
    return ids


def status(db: Session, run_id: str) -> Dict[str, str]:
    """WSTG id -> found | touched | open, for the checklist tests."""
    touched: set = set()
    found: set = set()
    for kind in (S.KIND_INTENT, S.KIND_HYPOTHESIS, S.KIND_GOAL):
        for n in gs.nodes_by_kind(db, run_id, kind):
            cls = n.vuln_class or str((n.payload or {}).get("vuln_class") or "")
            touched.update(wstg_for(cls))
    for f in gs.nodes_by_kind(db, run_id, S.KIND_FINDING, ["confirmed"]):
        p = f.payload or {}
        if p.get("verified"):
            found.update(wstg_for(f.vuln_class or str(p.get("vuln_class") or "")))
    try:
        from app.services.agent.david import coverage

        for cell in coverage.cells(db, run_id):
            if cell.status and cell.status != coverage.WAIVED:
                touched.update(wstg_for(str(cell.risk_class or "")))
    except Exception:
        pass
    return {w: ("found" if w in found else "touched" if w in touched else "open") for w in checklist_ids()}


def render(db: Session, run_id: str) -> str:
    """The planner's checklist block (trusted: platform data and run state)."""
    st = status(db, run_id)
    if not st:
        return ""
    known = tests()
    n_found = sum(1 for v in st.values() if v == "found")
    n_touched = sum(1 for v in st.values() if v == "touched")
    untouched = [w for w, v in st.items() if v == "open"]
    lines = [f"OWASP WSTG checklist: {len(st)} tests David can exercise; {n_found} with a verified "
             f"finding, {n_touched} touched, {len(untouched)} untouched."]
    if untouched:
        lines.append("Untouched, by priority (plan for those the mapped surface makes applicable; "
                     "set the intent's vuln_class so it counts):")
        for w in untouched[:UNTOUCHED_SHOWN]:
            classes = sorted(c for c, ws in CLASS_WSTG.items() if w in ws)
            lines.append(f"- {w} {known[w]['name']} (classes: {', '.join(classes)})")
        if len(untouched) > UNTOUCHED_SHOWN:
            lines.append(f"- ... and {len(untouched) - UNTOUCHED_SHOWN} more")
    return "\n".join(lines)
