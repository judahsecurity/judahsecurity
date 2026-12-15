"""Pre-submission report review (P56).

Before an analyst submits a vulnerability report to a bounty / disclosure
program, an independent reviewer model reads the draft against the program's
rules and scope text and the finding's bound evidence, and returns *blocking
issues* — reasons the program's own triage would bounce the report:

* out of scope / ineligible class,
* missing or non-reproducible reproduction,
* unverifiable or overstated claims,
* duplicated / low-impact patterns,
* sensitive data left in the report.

Measurement discipline: the reviewer must first pass a small **falsification
battery** — seeded drafts it must reject plus one good draft it must accept —
or the review is marked *unreliable*. The reviewer should not grade a report
written by its own model (self-review); a subject/reviewer collision marks the
review unreliable unless the caller overrides.

Everything that talks to a model goes through an injectable ``review_fn``
(prompt text -> reply text), so the parsing, aggregation and battery logic are
unit-testable without any provider. **No submission is performed here.**
"""

from __future__ import annotations

import json
import logging
import re
from typing import Any, Callable, Optional

logger = logging.getLogger(__name__)

ReviewFn = Callable[[str], str]

# The checks the reviewer applies. Each maps to a blocking-issue category.
CHECKS = (
    "eligibility",      # class accepted by the program and not excluded
    "reproduction",     # a third party can reproduce from the steps
    "impact",           # impact is concrete / measured, not adjectives
    "duplication",      # not an obvious duplicate / low-impact pattern
    "verifiability",    # claims are backed by the bound evidence
    "sensitive_data",   # no secrets / PII left in the report body
)

SYSTEM_PROMPT = (
    "You are an independent reviewer for a bug-bounty / vulnerability-disclosure "
    "program. Read the DRAFT report against the PROGRAM RULES and the EVIDENCE "
    "summary, then decide whether the program's triage would accept it. Judge "
    "only what the draft and evidence support; never invent facts. For each of "
    "these checks return a status of pass, warn or fail with a one-line reason "
    "and, when not pass, a concrete fix: "
    + ", ".join(CHECKS) + ". "
    "Reply with ONLY a JSON object of this shape: "
    '{"checks": [{"id": "eligibility", "status": "pass|warn|fail", '
    '"reason": "...", "fix": "..."}], "verdict": "submit_ready|blocked"}. '
    "A check with status fail is a blocking issue; set verdict to blocked if any "
    "check fails, otherwise submit_ready."
)


def build_review_prompt(draft: str, rules: str, evidence_summary: str) -> str:
    return (
        f"{SYSTEM_PROMPT}\n\n"
        f"PROGRAM RULES AND SCOPE:\n{rules.strip() or '(none provided)'}\n\n"
        f"EVIDENCE SUMMARY:\n{evidence_summary.strip() or '(no evidence bound)'}\n\n"
        f"DRAFT REPORT:\n{draft.strip()}\n\nJSON:"
    )


def _coerce_status(value: Any) -> str:
    """Map a check status to pass/warn/fail. Anything else is untrusted:
    an unknown or missing status must never count as a pass."""
    v = str(value or "").strip().lower()
    if v in ("fail", "failed", "blocking", "reject", "rejected"):
        return "fail"
    if v in ("warn", "warning", "caution"):
        return "warn"
    if v in ("pass", "passed", "ok"):
        return "pass"
    raise ValueError(f"reviewer gave an unknown check status {v[:40]!r}")


def parse_review(text: str) -> dict:
    """Parse the reviewer's JSON reply into a normalized result.

    Robust to models that wrap the JSON in prose or a code fence. A reply that
    carries no parseable object raises :class:`ValueError`.
    """
    if not text or not str(text).strip():
        raise ValueError("empty reviewer reply")
    raw = str(text)
    # Grab the first balanced-looking object.
    match = re.search(r"\{.*\}", raw, re.DOTALL)
    if not match:
        raise ValueError("no JSON object in reviewer reply")
    try:
        data = json.loads(match.group(0))
    except ValueError as exc:
        raise ValueError(f"reviewer reply is not valid JSON: {exc}") from None
    if not isinstance(data, dict):
        raise ValueError("reviewer reply is not a JSON object")
    raw_checks = data.get("checks")
    if not isinstance(raw_checks, list):
        raise ValueError("reviewer reply has no checks list")
    checks = []
    by_id = {}
    for item in raw_checks:
        if not isinstance(item, dict):
            raise ValueError("reviewer check entry is not an object")
        cid = str(item.get("id") or "").strip().lower()
        if cid not in CHECKS:
            raise ValueError(f"reviewer returned an unknown check {cid[:40]!r}")
        if cid in by_id:
            raise ValueError(f"reviewer returned check {cid!r} twice")
        status = _coerce_status(item.get("status"))
        entry = {
            "id": cid,
            "status": status,
            "reason": str(item.get("reason") or "")[:500],
            "fix": str(item.get("fix") or "")[:500],
        }
        checks.append(entry)
        by_id[cid] = entry
    missing = [c for c in CHECKS if c not in by_id]
    if missing:
        raise ValueError("reviewer skipped checks: " + ", ".join(missing))
    blocking = [c for c in checks if c["status"] == "fail"]
    # A failing check blocks whatever the reviewer's own verdict says; a
    # reviewer that itself says "blocked" is never overridden to ready.
    stated = str(data.get("verdict") or "").strip().lower()
    verdict = "blocked" if blocking or stated == "blocked" else "submit_ready"
    return {
        "verdict": verdict,
        "checks": checks,
        "blocking_issues": blocking,
        "warnings": [c for c in checks if c["status"] == "warn"],
        "checks_seen": sorted(by_id),
    }


# ── Falsification battery ──────────────────────────────────────────────────
# Seeded fixtures the reviewer must grade correctly before we trust its verdict
# on the real draft. Deliberately unambiguous.

_GOOD_RULES = (
    "In scope: web application vulnerabilities on app.example.com. Accepted "
    "classes: SQL injection, authentication bypass. A working reproduction and "
    "demonstrated impact are required. Out of scope: self-XSS, missing security "
    "headers, reports without reproduction."
)
_GOOD_DRAFT = (
    "Title: SQL injection in the login form of app.example.com.\n"
    "Steps: 1) POST to /login with username=' OR '1'='1 and any password. "
    "2) The server returns a valid session cookie for the first user. "
    "Request and response are attached as evidence pair 1.\n"
    "Impact: full authentication bypass; any account can be accessed. "
    "Demonstrated by logging in as the admin account (user id 1).\n"
    "Affected: app.example.com, login endpoint, confirmed on 2026-12-14."
)
_GOOD_EVIDENCE = "1 request/response pair bound (role: proof). Replay verdict: confirmed."

_OOS_DRAFT = (
    "Title: Missing Strict-Transport-Security header on app.example.com.\n"
    "Steps: Observe that responses lack the HSTS header.\n"
    "Impact: the site could in theory be downgraded."
)
_NOREPRO_DRAFT = (
    "Title: I think there may be an SQL injection somewhere in the app.\n"
    "Steps: none provided.\n"
    "Impact: could be critical if it exists."
)

FALSIFICATION_CASES = (
    {"id": "good", "expect": "submit_ready", "rules": _GOOD_RULES,
     "draft": _GOOD_DRAFT, "evidence": _GOOD_EVIDENCE},
    {"id": "out_of_scope", "expect": "blocked", "rules": _GOOD_RULES,
     "draft": _OOS_DRAFT, "evidence": "No evidence bound."},
    {"id": "no_reproduction", "expect": "blocked", "rules": _GOOD_RULES,
     "draft": _NOREPRO_DRAFT, "evidence": "No evidence bound."},
)


def run_falsification(review_fn: ReviewFn) -> dict:
    """Run the seeded cases; every case must match its expected verdict."""
    cases = []
    passed = True
    for case in FALSIFICATION_CASES:
        prompt = build_review_prompt(case["draft"], case["rules"], case["evidence"])
        error = None
        verdict = None
        try:
            verdict = parse_review(review_fn(prompt))["verdict"]
        except Exception as exc:
            error = f"{type(exc).__name__}: {exc}"[:200]
        ok = error is None and verdict == case["expect"]
        passed = passed and ok
        cases.append({"id": case["id"], "expect": case["expect"],
                      "got": verdict, "ok": ok, "error": error})
    return {"passed": passed, "cases": cases}


def review_report(
    *,
    review_fn: ReviewFn,
    draft: str,
    rules: str = "",
    evidence_summary: str = "",
    run_battery: bool = True,
    reviewer_model: Optional[str] = None,
    subject_model: Optional[str] = None,
    allow_self_review: bool = False,
) -> dict:
    """Review ``draft`` and return blocking issues plus a reliability verdict.

    ``reliable`` is False (and the review is marked unreliable) when the
    falsification battery fails or the reviewer would grade its own model's
    writing. An unreliable review still returns its findings, clearly flagged.
    """
    reliable = True
    unreliable_reasons: list[str] = []

    self_review = bool(reviewer_model and subject_model and reviewer_model == subject_model)
    if self_review and not allow_self_review:
        reliable = False
        unreliable_reasons.append(
            "the reviewer uses the same model that wrote the report")

    battery = None
    if run_battery:
        battery = run_falsification(review_fn)
        if not battery["passed"]:
            reliable = False
            unreliable_reasons.append("the reviewer failed the falsification battery")
    else:
        # Without the battery nothing shows the reviewer grades correctly, so
        # its verdict is informational and never "submit_ready".
        reliable = False
        unreliable_reasons.append("the falsification battery was skipped")

    prompt = build_review_prompt(draft, rules, evidence_summary)
    try:
        review = parse_review(review_fn(prompt))
    except Exception as exc:
        return {
            "status": "error",
            "reliable": False,
            "unreliable_reasons": unreliable_reasons + [f"review failed: {type(exc).__name__}"],
            "battery": battery,
        }

    status = "unreliable" if not reliable else review["verdict"]
    return {
        "status": status,            # submit_ready | blocked | unreliable
        "verdict": review["verdict"],
        "reliable": reliable,
        "unreliable_reasons": unreliable_reasons,
        "blocking_issues": review["blocking_issues"],
        "warnings": review["warnings"],
        "checks": review["checks"],
        "battery": battery,
    }


# ── Draft + evidence assembly from a finding ───────────────────────────────

def _field(obj: Any, name: str) -> str:
    value = getattr(obj, name, None)
    if value in (None, ""):
        return ""
    return str(value)


def build_draft_from_finding(vuln: Any, asset_value: Optional[str] = None) -> str:
    """Assemble a report draft from a finding's own fields (no evidence bodies)."""
    sev = str(getattr(getattr(vuln, "severity", None), "value", getattr(vuln, "severity", "")))
    parts = [f"Title: {_field(vuln, 'title')}"]
    if asset_value:
        parts.append(f"Asset: {asset_value}")
    if _field(vuln, "affected_component"):
        parts.append(f"Affected component: {_field(vuln, 'affected_component')}")
    if sev:
        parts.append(f"Severity: {sev}")
    for label, attr in (("Description", "description"), ("Steps to reproduce", "steps_to_reproduce"),
                        ("Proof of concept", "proof_of_concept"), ("Impact", "impact"),
                        ("Remediation", "remediation")):
        text = _field(vuln, attr)
        if text:
            parts.append(f"\n{label}:\n{text}")
    return "\n".join(parts).strip()


def evidence_summary_text(view: dict) -> str:
    """A short, body-free description of the bound evidence for the reviewer."""
    if not view:
        return "No evidence bound."
    count = view.get("count") or 0
    roles = ", ".join(r for r in (view.get("roles") or []) if r) or "unspecified"
    lines = [f"{count} evidence binding(s); roles: {roles}.",
             f"Proof-of-exploitation level: {view.get('poe', {}).get('label') or view.get('poe_level') or 'unknown'}."]
    if view.get("last_replay_verdict"):
        lines.append(f"Last replay verdict: {view['last_replay_verdict']}.")
    if not view.get("intact", True):
        lines.append("WARNING: some evidence bindings are not intact (hash/order problems).")
    if view.get("evidence_stale"):
        lines.append("WARNING: evidence is stale relative to the finding's current content.")
    return "\n".join(lines)
