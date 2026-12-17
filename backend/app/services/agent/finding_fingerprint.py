"""Deterministic duplicate check for agent findings.

Before the agent files a finding, it is reduced to three axes:

1. the vulnerability class (explicit, inferred from the claim, or the CVE id),
2. the affected host,
3. the affected endpoint path (ids collapsed) and the parameter, if any.

If all three axes are clear, their SHA-256 is the finding's fingerprint. A new
finding whose fingerprint matches one already on file for the same asset is
not filed again:

* an open or in-progress match is a duplicate: extend that finding instead;
* a false_positive or accepted match was already triaged by a human: the
  agent must not re-report it without new mechanics;
* a resolved or mitigated match is a regression and is filed, linked to it.

When any axis is ambiguous the fingerprint is empty and the finding is filed
as before, so this never produces a false collision. Different entry points,
parameters or classes stay separate findings.

Idea borrowed from ARTEX's finding fingerprint (github.com/BaaRai/ARTEX,
agent/finding_fingerprint.go); independent implementation.
"""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass
from types import SimpleNamespace
from typing import Any, Iterable, Optional
from urllib.parse import parse_qsl, urlparse

from app.core.config import settings

_ID_SEGMENT = re.compile(
    r"^(?:\d+|[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}|[0-9a-f]{16,})$",
    re.IGNORECASE,
)
_CVE = re.compile(r"CVE-\d{4}-\d{4,}", re.IGNORECASE)

ACTIVE_STATUSES = frozenset({"open", "in_progress"})
TRIAGED_NEGATIVE_STATUSES = frozenset({"false_positive", "accepted"})
CLOSED_STATUSES = frozenset({"resolved", "mitigated"})


def finding_dedup_enabled() -> bool:
    return bool(getattr(settings, "AGENT_FINDING_DEDUP", True))


def _status_value(status: Any) -> str:
    return str(getattr(status, "value", status) or "").strip().lower()


def normalize_class(vulnerability_class: str = "", *, title: str = "", description: str = "",
                    cve_id: str = "") -> str:
    explicit = (vulnerability_class or "").strip().lower().replace(" ", "_")
    if explicit:
        return explicit
    cve = (cve_id or "").strip().upper()
    if not cve:
        match = _CVE.search(f"{title} {description}")
        cve = match.group(0).upper() if match else ""
    if cve:
        return cve
    try:
        from app.services.agent.proof_policy import inferred_vulnerability_class

        return inferred_vulnerability_class(SimpleNamespace(title=title, description=description))
    except Exception:
        return ""


def normalize_host(target: str) -> str:
    raw = (target or "").strip()
    if not raw:
        return ""
    parsed = urlparse(raw if "://" in raw else f"//{raw}")
    host = (parsed.hostname or "").strip(".").lower()
    if not host:
        return ""
    port = parsed.port
    default = {"http": 80, "https": 443}.get(parsed.scheme or "", None)
    return f"{host}:{port}" if port and port != default else host


def normalize_endpoint(target: str, parameter: str = "") -> str:
    """Path with id-like segments collapsed, plus the parameter name.

    A bare host with no path and no parameter is ambiguous (the claim could be
    about any endpoint) and yields "".
    """
    raw = (target or "").strip()
    parsed = urlparse(raw if "://" in raw else f"//{raw}")
    segments = [s for s in (parsed.path or "").split("/") if s]
    path = "/" + "/".join("{id}" if _ID_SEGMENT.match(s) else s.lower() for s in segments)
    param = (parameter or "").strip().lower()
    if not param:
        names = sorted({k.lower() for k, _ in parse_qsl(parsed.query or "", keep_blank_values=True)})
        param = ",".join(names)
    if path == "/" and not param:
        return ""
    return f"{path}?{param}" if param else path


def finding_fingerprint(*, vulnerability_class: str = "", title: str = "", description: str = "",
                        cve_id: str = "", target: str = "", parameter: str = "") -> str:
    """SHA-256 over (class, host, endpoint); "" when any axis is unclear."""
    cls = normalize_class(vulnerability_class, title=title, description=description, cve_id=cve_id)
    host = normalize_host(target)
    endpoint = normalize_endpoint(target, parameter)
    if not (cls and host and endpoint):
        return ""
    return hashlib.sha256(f"{cls}\n{host}\n{endpoint}".encode("utf-8")).hexdigest()


@dataclass(frozen=True)
class DuplicateDecision:
    action: str  # "file" | "duplicate" | "triaged_negative" | "regression"
    existing_id: Optional[int] = None
    existing_status: str = ""

    @property
    def blocks(self) -> bool:
        return self.action in {"duplicate", "triaged_negative"}

    def message(self, fingerprint: str) -> str:
        if self.action == "duplicate":
            return (
                f"DUPLICATE FINDING: finding #{self.existing_id} ({self.existing_status}) already "
                "covers this class, host, endpoint and parameter. Nothing was filed. If you have "
                "new evidence, extend that finding instead of registering a duplicate. A "
                "different entry point, parameter or privilege level is a separate finding: "
                "file it with that target and parameter. "
                f"fingerprint={fingerprint[:16]}"
            )
        if self.action == "triaged_negative":
            return (
                f"PREVIOUSLY TRIAGED: finding #{self.existing_id} for the same class, host, "
                f"endpoint and parameter was marked {self.existing_status} by a reviewer. "
                "Nothing was filed. Do not re-report it without new mechanics: record what you "
                "observed as a negative note instead, or file against the genuinely different "
                f"entry point. fingerprint={fingerprint[:16]}"
            )
        return ""


def decide(fingerprint: str, existing: Iterable[Any]) -> DuplicateDecision:
    """Compare a fingerprint with an asset's existing agent findings.

    ``existing`` holds rows with ``id``, ``status`` and ``metadata_``. Active
    matches win over triaged ones, which win over closed ones.
    """
    if not fingerprint:
        return DuplicateDecision("file")
    active = negative = closed = None
    for row in existing:
        meta = getattr(row, "metadata_", None) or {}
        if not isinstance(meta, dict) or meta.get("fingerprint") != fingerprint:
            continue
        status = _status_value(getattr(row, "status", ""))
        if status in ACTIVE_STATUSES and active is None:
            active = (row, status)
        elif status in TRIAGED_NEGATIVE_STATUSES and negative is None:
            negative = (row, status)
        elif status in CLOSED_STATUSES and closed is None:
            closed = (row, status)
    if active:
        return DuplicateDecision("duplicate", active[0].id, active[1])
    if negative:
        return DuplicateDecision("triaged_negative", negative[0].id, negative[1])
    if closed:
        return DuplicateDecision("regression", closed[0].id, closed[1])
    return DuplicateDecision("file")


__all__ = [
    "DuplicateDecision",
    "decide",
    "finding_dedup_enabled",
    "finding_fingerprint",
    "normalize_class",
    "normalize_endpoint",
    "normalize_host",
]
