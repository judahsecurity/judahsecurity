"""Deterministic fingerprints for agent findings, so one bug is one finding.

Candidates are already merged within a run by root cause (independent_verify).
Published findings were not: every create_finding inserted a row, so the same
bug recorded twice, a low/info finding (which skips the candidate queue), or
the same bug found by a later run became a duplicate.

The fingerprint is, most specific first:

* ``cve|<CVE>|<host>`` when the finding names a CVE;
* the candidate root-cause key ``<class>|<normalized endpoint>|<parameter>``
  when the vulnerability class is known or obvious from the title;
* otherwise ``title|<normalized endpoint>|<normalized title>``.

Matching (planner flag ``finding_fingerprints``) is per asset:

* an open / in-progress finding absorbs the new sighting (last seen, a
  sighting log, severity raised if the new one is higher);
* a false-positive / accepted finding is left as the analyst set it and no
  duplicate is created;
* a resolved / mitigated finding has come back: a new finding is created and
  marked as a recurrence of the old one.
"""

from __future__ import annotations

import hashlib
import re
from datetime import datetime
from types import SimpleNamespace
from typing import Any, Optional
from urllib.parse import urlsplit

FINGERPRINT_KEY = "fingerprint"
MAX_SIGHTINGS = 20
LIVE_STATUSES = {"open", "in_progress"}
DISMISSED_STATUSES = {"false_positive", "accepted"}
SEVERITY_RANK = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}


def _normalized_title(title: str) -> str:
    text = re.sub(r"\d+", "#", str(title or "").lower())
    return " ".join(re.sub(r"[^a-z#]+", " ", text).split())


def _host(target: str) -> str:
    raw = str(target or "").strip()
    try:
        parts = urlsplit(raw if "://" in raw else "//" + raw)
        return (parts.hostname or raw).lower()
    except ValueError:
        return raw.lower()


def fingerprint_key(*, title: str, description: str = "", target: str = "",
                    cve_id: str = "", vulnerability_class: str = "",
                    parameter: str = "") -> str:
    from app.services.agent.independent_verify import normalized_endpoint, root_cause_key
    from app.services.agent.proof_policy import inferred_vulnerability_class

    cve = str(cve_id or "").strip().upper()
    if cve:
        return f"cve|{cve}|{_host(target)}"
    klass = str(vulnerability_class or "").strip().lower() or inferred_vulnerability_class(
        SimpleNamespace(title=title, description=description))
    root_cause = root_cause_key(klass, target, parameter) if klass else ""
    if root_cause:
        return root_cause
    return f"title|{normalized_endpoint(target)}|{_normalized_title(title)}"


def fingerprint(**fields: Any) -> str:
    return "fp1:" + hashlib.sha256(fingerprint_key(**fields).encode()).hexdigest()[:24]


def _status(vuln: Any) -> str:
    status = getattr(vuln, "status", None)
    return str(getattr(status, "value", status) or "open").lower()


def _severity(value: Any) -> str:
    return str(getattr(value, "value", value) or "info").lower()


def find_match(db: Any, asset_id: int, fp: str) -> Optional[Any]:
    """The newest agent finding on this asset with this fingerprint."""
    from app.models.vulnerability import Vulnerability

    rows = (db.query(Vulnerability)
            .filter(Vulnerability.asset_id == asset_id, Vulnerability.detected_by == "agent")
            .order_by(Vulnerability.id.desc())
            .limit(500)
            .all())
    for row in rows:
        if (row.metadata_ or {}).get(FINGERPRINT_KEY) == fp:
            return row
    return None


def absorb(existing: Any, *, title: str, severity: Any, session_id: str = "") -> str:
    """Record a new sighting on a matching finding; return the note for the agent."""
    status = _status(existing)
    now = datetime.utcnow()
    metadata = dict(existing.metadata_ or {})
    sightings = list(metadata.get("sightings") or [])
    sightings.append({"at": now.isoformat(), "title": (title or "")[:300],
                      "severity": _severity(severity), "session_id": session_id or ""})
    metadata["sightings"] = sightings[-MAX_SIGHTINGS:]
    existing.metadata_ = metadata
    existing.last_detected = now
    if status in DISMISSED_STATUSES:
        return (f"Already recorded as finding #{existing.id} ({existing.title!r}), which an "
                f"analyst marked {status}. No duplicate was created and it was not reopened.")
    note = (f"Already recorded as finding #{existing.id} ({existing.title!r}, same root cause). "
            "Recorded this sighting on it instead of creating a duplicate.")
    new_rank = SEVERITY_RANK.get(_severity(severity), 0)
    if new_rank > SEVERITY_RANK.get(_severity(existing.severity), 0):
        existing.severity = severity
        note += f" Severity raised to {_severity(severity)}."
    return note


def should_absorb(existing: Optional[Any]) -> bool:
    """A live or dismissed match absorbs the sighting; a resolved one recurs."""
    return existing is not None and _status(existing) in LIVE_STATUSES | DISMISSED_STATUSES


def enabled_for(org_id: Any) -> bool:
    from app.services.agent import planner_flags

    return bool(planner_flags.load_for_org(org_id).get("finding_fingerprints"))
