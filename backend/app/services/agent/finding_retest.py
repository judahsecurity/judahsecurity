"""Retest a filed finding by replaying its bound proof requests.

A retest replays the HTTP ``proof`` snapshots bound to a finding
(``finding_evidence``) through the run's normal scoped HTTP path, then compares
each fresh response with what the proof showed:

* with an ``indicator`` on the binding (text the proof response contained
  that demonstrates the issue: a canary, an error signature, another tenant's
  record id), the indicator present again means **reproduced**, absent means
  **fixed**;
* without one, the fresh response is compared with the proof response and, if
  bound, the ``baseline`` response: close to the proof with the same status is
  reproduced; close to the baseline, or now refused (401/403/404/405), is fixed;
* anything else, an error, a 5xx, or a request that could not be replayed
  safely is **inconclusive**.

One reproduced replay makes the retest reproduced; all replays fixed makes it
fixed; otherwise it is inconclusive. Only GET, HEAD and OPTIONS replay by
default; a state-changing proof needs ``allow_state_change``. Each retest is
recorded on the finding (``metadata_["retests"]``) with its fresh evidence
bound as ``retest`` snapshots, so the original proof is never overwritten.
Status changes are opt-in (``AGENT_RETEST_UPDATES_STATUS``).

Idea borrowed from ARTEX's retester agent (github.com/BaaRai/ARTEX);
independent implementation.
"""

from __future__ import annotations

import difflib
import time
from dataclasses import asdict, dataclass, field
from typing import Any, Dict, List, Mapping, Optional

from app.core.config import settings

SAFE_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})
REFUSED_STATUSES = frozenset({401, 403, 404, 405})
MAX_REPLAYS = 3
MAX_RETESTS_KEPT = 20
SIMILAR = 0.9
_COMPARE_CHARS = 8000

# Headers that must not be replayed from a stored (redacted) snapshot: hop by
# hop, recomputed, credentials (the run's identity supplies those) and the
# previous verifier nonce.
_DROP_HEADERS = frozenset({
    "host", "content-length", "connection", "keep-alive", "transfer-encoding",
    "te", "upgrade", "proxy-authorization", "authorization", "cookie",
    "accept-encoding", "x-aegis-verify",
})


def retest_updates_status() -> bool:
    return bool(getattr(settings, "AGENT_RETEST_UPDATES_STATUS", False))


@dataclass
class ReplayPlan:
    snapshot_sha256: str
    method: str
    url: str
    headers: Dict[str, str]
    body: str
    identity: str
    indicator: str = ""
    proof_status: Optional[int] = None
    proof_body: str = ""
    baseline_status: Optional[int] = None
    baseline_body: str = ""
    skip_reason: str = ""


@dataclass
class ReplayResult:
    snapshot_sha256: str
    verdict: str  # reproduced | fixed | inconclusive
    reason: str
    status: Optional[int] = None
    evidence_id: str = ""


@dataclass
class RetestOutcome:
    verdict: str
    results: List[ReplayResult] = field(default_factory=list)
    at: float = field(default_factory=time.time)
    by: str = "agent"

    def to_dict(self) -> Dict[str, Any]:
        return {"verdict": self.verdict, "at": self.at, "by": self.by,
                "results": [asdict(r) for r in self.results]}


def _replayable_headers(headers: Mapping[str, Any]) -> Dict[str, str]:
    out = {}
    for key, value in (headers or {}).items():
        text = str(value)
        if str(key).lower() in _DROP_HEADERS or "[redacted" in text.lower():
            continue
        out[str(key)] = text
    return out


def plan_replays(bindings: List[Mapping[str, Any]], *, allow_state_change: bool = False) -> List[ReplayPlan]:
    """Proof snapshots to replay, with the baseline they should be compared to."""
    from app.services.agent.finding_evidence import is_http

    def http_of(binding):
        snapshot = binding.get("snapshot") or {}
        return snapshot if is_http(snapshot) else None

    baselines = [s for b in bindings if b.get("role") == "baseline" and (s := http_of(b))]
    plans: List[ReplayPlan] = []
    for binding in bindings:
        if binding.get("role") != "proof":
            continue
        snapshot = http_of(binding)
        if snapshot is None:
            continue
        request = snapshot["content"].get("request") or {}
        response = snapshot["content"].get("response") or {}
        method = str(request.get("method") or "GET").upper()
        url = str(request.get("url") or "")
        baseline = next((b for b in baselines
                         if (b["content"].get("request") or {}).get("url") == url), None)
        baseline = baseline or (baselines[0] if baselines else None)
        plan = ReplayPlan(
            snapshot_sha256=str(snapshot.get("sha256") or ""),
            method=method,
            url=url,
            headers=_replayable_headers(request.get("headers") or {}),
            body=str(request.get("body") or ""),
            identity=str(snapshot.get("identity") or "anonymous"),
            indicator=str(binding.get("indicator") or ""),
            proof_status=response.get("status"),
            proof_body=str(response.get("body") or ""),
            baseline_status=((baseline or {}).get("content", {}).get("response") or {}).get("status")
            if baseline else None,
            baseline_body=str(((baseline or {}).get("content", {}).get("response") or {}).get("body") or "")
            if baseline else "",
        )
        if not url:
            plan.skip_reason = "proof snapshot has no URL"
        elif method not in SAFE_METHODS and not allow_state_change:
            plan.skip_reason = (f"{method} changes state; pass allow_state_change=true to replay it "
                                "(only on your own test objects)")
        elif "[redacted" in plan.body.lower():
            plan.skip_reason = "the stored request body was redacted and cannot be replayed faithfully"
        plans.append(plan)
        if len(plans) >= MAX_REPLAYS:
            break
    return plans


def _similarity(a: str, b: str) -> float:
    a, b = (a or "")[:_COMPARE_CHARS], (b or "")[:_COMPARE_CHARS]
    if not a and not b:
        return 1.0
    return difflib.SequenceMatcher(None, a, b, autojunk=False).ratio()


def judge_replay(plan: ReplayPlan, status: Optional[int], body: str) -> ReplayResult:
    """Compare one fresh response with the proof (and baseline)."""
    make = lambda verdict, reason: ReplayResult(plan.snapshot_sha256, verdict, reason, status)  # noqa: E731
    if status is None:
        return make("inconclusive", "no response")
    if status >= 500:
        return make("inconclusive", f"server error {status}; cannot tell fixed from broken")
    if plan.indicator:
        if plan.indicator in (body or ""):
            return make("reproduced", "the proof indicator is present again")
        return make("fixed", f"the proof indicator is absent (status {status})")
    if status in REFUSED_STATUSES and plan.proof_status not in REFUSED_STATUSES:
        return make("fixed", f"the request is now refused with {status}")
    to_proof = _similarity(body, plan.proof_body)
    if status == plan.proof_status and to_proof >= SIMILAR:
        if plan.baseline_body and _similarity(body, plan.baseline_body) >= to_proof:
            return make("inconclusive", "the response matches the baseline as closely as the proof")
        return make("reproduced", f"same status and {to_proof:.0%} similar to the proof response")
    if plan.baseline_body:
        to_base = _similarity(body, plan.baseline_body)
        if to_base >= SIMILAR and to_base > to_proof and status == plan.baseline_status:
            return make("fixed", f"the response now matches the baseline ({to_base:.0%})")
    return make("inconclusive",
                f"status {status} vs proof {plan.proof_status}, {to_proof:.0%} similar; "
                "bind an indicator to the proof for a decisive retest")


def overall_verdict(results: List[ReplayResult]) -> str:
    if any(r.verdict == "reproduced" for r in results):
        return "reproduced"
    if results and all(r.verdict == "fixed" for r in results):
        return "fixed"
    return "inconclusive"


def record_outcome(metadata: Optional[Mapping[str, Any]], outcome: RetestOutcome) -> Dict[str, Any]:
    meta = dict(metadata or {})
    retests = [r for r in meta.get("retests") or [] if isinstance(r, Mapping)]
    retests.append(outcome.to_dict())
    meta["retests"] = retests[-MAX_RETESTS_KEPT:]
    meta["retest_status"] = outcome.verdict
    meta["retested_at"] = outcome.at
    return meta


def status_change(current: str, verdict: str) -> Optional[str]:
    """New status for a retest verdict, or None. Only applied when enabled."""
    current = (current or "").lower()
    if verdict == "fixed" and current in {"open", "in_progress"}:
        return "resolved"
    if verdict == "reproduced" and current in {"resolved", "mitigated"}:
        return "open"
    return None


__all__ = [
    "ReplayPlan",
    "ReplayResult",
    "RetestOutcome",
    "judge_replay",
    "overall_verdict",
    "plan_replays",
    "record_outcome",
    "retest_updates_status",
    "status_change",
]
