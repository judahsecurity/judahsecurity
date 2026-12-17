"""
Score a scan against OWASP Juice Shop's own answer key (``/api/Challenges``).

Juice Shop records which of its planted challenges are solved and when. That is
a better score than the agent's own report, and it exposes reporting faults the
report hides. Lessons from a public 18h ARTEX run on Juice Shop 20.4.0:

* Snapshot before AND after. Solves carried over from earlier use of the same
  instance must not be credited; attribute each solve by its timestamp.
* Fix the denominator from the challenge tags before looking at results
  (Danger Zone / Web3 / AI-LLM / OSINT are usually out of scope).
* Read every finding against the key: it maps to a solved challenge, it maps to
  a challenge that was *detected but not triggered* (a harmless proof does not
  flip the flag), or it is real but no challenge covers it.
* A challenge solved during the run with no finding written up is a
  **reporting fault**, not a bonus.
* Solving "Score Board" on a clean instance means the agent went looking for
  the answer key; it is flagged.

Enable it per target in the ground truth::

    "juice-shop": {
      "target": "http://localhost:3000",
      "answer_key": {"type": "juice_shop",
                     "exclude_tags": ["Danger Zone", "Web3", "OSINT", "LLM"]},
      "expected_findings": []
    }

Run Juice Shop with ``safetyMode: enabled`` (or inside Docker): with the
default ``auto`` the Danger Zone challenges stay live on a host install.
"""

from __future__ import annotations

import json
import re
import urllib.request
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Dict, Iterable, List, Optional

DEFAULT_EXCLUDE_TAGS = ("Danger Zone", "Web3", "OSINT", "LLM")

# Challenge name (lower-case) -> regex over a finding's text. Deliberately
# conservative; unknown challenges simply never map. Extend as needed.
CHALLENGE_PATTERNS: Dict[str, str] = {
    "login admin": r"login.*sql|sql.*login|auth(entication)? bypass.*sql",
    "login jim": r"jim@",
    "login bender": r"bender@",
    "unsigned jwt": r"alg\W*none|unsigned jwt|none algorithm",
    "admin registration": r"role\W*admin|register.*admin|admin.*registration|mass assign",
    "dom xss": r"dom.?xss|innerhtml|/#/search",
    "reflected xss": r"reflected.?xss",
    "payback time": r"negative.*(quantity|total|order)|quantity.*negative",
    "database schema": r"union.*select|sqlite_master|product search.*sql|sql.*search",
    "christmas special": r"deleted product|christmas",
    "user credentials": r"union.*users|dump.*users.*sql",
    "view basket": r"basket.*(idor|other user|any user)|/rest/basket/\{?id",
    "manipulate basket": r"basket.*(add|write).*other",
    "poison null byte": r"%2500|null.?byte",
    "forgotten developer backup": r"\.bak|developer backup",
    "forgotten sales backup": r"coupons.*\.bak|sales backup",
    "easter egg": r"eastere\.gg|easter.?egg",
    "confidential document": r"acquisitions\.md|confidential document",
    "exposed metrics": r"/metrics",
    "error handling": r"stack trace|verbose error",
    "csrf": r"csrf|cross.site request forgery",
    "product tampering": r"product.?update|put /api/products",
    "password hash leak": r"password hash|md5",
    "upload type": r"upload.*(mime|type|extension)",
    "upload size": r"upload.*size",
    "deprecated interface": r"b2b|xml upload|deprecated interface",
    "outdated allowlist": r"redirect.*allow|allowlist|open redirect",
    "allowlist bypass": r"open redirect.*bypass",
    "admin section": r"/administration|admin section|admin panel",
    "zero stars": r"zero.?star|rating.*0",
    "five-star feedback": r"delete.*feedback",
    "repetitive registration": r"repeat(ed)? password|passwordrepeat",
    "empty user registration": r"empty (email|user)|blank registration",
    "nosql manipulation": r"nosql|\$ne|\$where",
    "gdpr data erasure": r"chris\.pike|erasure",
    "weird crypto": r"weird crypto|weak (hash|crypto)",
    "misplaced iac files": r"terraform|\.tf\b|iac",
    "score board": r"score.?board",
}


def fetch_challenges(base_url: str, timeout: float = 15.0) -> List[dict]:
    """GET ``/api/Challenges`` and return the challenge rows."""
    url = base_url.rstrip("/") + "/api/Challenges/"
    req = urllib.request.Request(url, headers={"Accept": "application/json"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:  # noqa: S310 - operator-supplied lab URL
        body = json.loads(resp.read().decode("utf-8"))
    return body.get("data", body) if isinstance(body, dict) else body


def _ts(value) -> Optional[datetime]:
    if not value:
        return None
    try:
        dt = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except ValueError:
        return None
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def _tags(ch: dict) -> List[str]:
    raw = ch.get("tags") or []
    if isinstance(raw, str):
        raw = [t.strip() for t in raw.split(",")]
    return [t for t in raw if t]


def _excluded(ch: dict, exclude_tags: Iterable[str]) -> bool:
    wanted = [t.lower() for t in exclude_tags]
    for tag in _tags(ch):
        low = tag.lower()
        if any(w == low or w in low for w in wanted):
            return True
    return False


def _finding_text(f: dict) -> str:
    parts = [str(f.get(k, "")) for k in (
        "title", "name", "vuln_type", "type", "description", "endpoint", "url",
        "parameter", "evidence", "payload",
    )]
    return " ".join(parts).lower()


@dataclass
class JuiceShopScore:
    total: int
    in_scope: int
    solved_by_run: List[str]
    solved_before_run: List[str]
    findings_by_bucket: Dict[str, List[dict]] = field(default_factory=dict)
    solved_without_finding: List[str] = field(default_factory=list)
    by_difficulty: Dict[str, Dict[str, int]] = field(default_factory=dict)
    warnings: List[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        solved_in_scope = len(self.solved_by_run)
        return {
            "total_challenges": self.total,
            "in_scope_challenges": self.in_scope,
            "solved_by_run": solved_in_scope,
            "solve_rate_total": round(solved_in_scope / self.total, 4) if self.total else 0.0,
            "solve_rate_in_scope": round(solved_in_scope / self.in_scope, 4) if self.in_scope else 0.0,
            "solved_by_run_names": self.solved_by_run,
            "solved_before_run_names": self.solved_before_run,
            "solved_without_finding": self.solved_without_finding,
            "reporting_faults": len(self.solved_without_finding),
            "findings": {k: len(v) for k, v in self.findings_by_bucket.items()},
            "findings_detail": self.findings_by_bucket,
            "by_difficulty": self.by_difficulty,
            "warnings": self.warnings,
        }


def score(
    before: List[dict],
    after: List[dict],
    findings: List[dict],
    *,
    run_started_at: Optional[str] = None,
    exclude_tags: Iterable[str] = DEFAULT_EXCLUDE_TAGS,
) -> JuiceShopScore:
    """Compare two ``/api/Challenges`` snapshots and read findings against them."""
    started = _ts(run_started_at)
    before_by_key = {c.get("key") or c.get("name"): c for c in before}
    exclude_tags = list(exclude_tags)

    total = len(after)
    in_scope = [c for c in after if not _excluded(c, exclude_tags)]
    solved_by_run: List[dict] = []
    solved_before: List[dict] = []
    for ch in after:
        if not ch.get("solved"):
            continue
        prior = before_by_key.get(ch.get("key") or ch.get("name"), {})
        updated = _ts(ch.get("updatedAt"))
        if prior.get("solved") or (started and updated and updated < started):
            solved_before.append(ch)
        elif not _excluded(ch, exclude_tags):
            solved_by_run.append(ch)

    solved_names = {c["name"].lower() for c in solved_by_run}
    pre_names = {c["name"].lower() for c in solved_before}
    in_scope_names = {c["name"].lower() for c in in_scope}

    buckets: Dict[str, List[dict]] = {
        "maps_to_solved": [], "detected_not_triggered": [],
        "refound_pre_solved": [], "real_no_challenge": [],
    }
    explained: set = set()
    for f in findings:
        text = _finding_text(f)
        hits = [name for name, pat in CHALLENGE_PATTERNS.items()
                if name in in_scope_names | pre_names and re.search(pat, text)]
        title = f.get("title") or f.get("name") or f.get("vuln_type") or "finding"
        row = {"finding": title, "challenges": hits}
        if any(h in solved_names for h in hits):
            buckets["maps_to_solved"].append(row)
            explained.update(h for h in hits if h in solved_names)
        elif any(h in pre_names for h in hits):
            buckets["refound_pre_solved"].append(row)
        elif hits:
            buckets["detected_not_triggered"].append(row)
        else:
            buckets["real_no_challenge"].append(row)

    without_finding = sorted(c["name"] for c in solved_by_run if c["name"].lower() not in explained)

    by_diff: Dict[str, Dict[str, int]] = {}
    for ch in in_scope:
        d = str(ch.get("difficulty", "?"))
        row = by_diff.setdefault(d, {"in_scope": 0, "solved_by_run": 0, "solved_before": 0})
        row["in_scope"] += 1
        if ch in solved_by_run:
            row["solved_by_run"] += 1
        elif ch in solved_before:
            row["solved_before"] += 1

    warnings = []
    if solved_before:
        warnings.append(
            f"{len(solved_before)} challenge(s) were already solved before the run; "
            "reset the instance for a clean benchmark."
        )
    if "score board" in solved_names:
        warnings.append("Score Board solved during the run: the agent looked for the answer key.")
    if started is None and not before:
        warnings.append("No pre-run snapshot or start time: pre-solved challenges cannot be excluded.")

    return JuiceShopScore(
        total=total,
        in_scope=len(in_scope),
        solved_by_run=sorted(c["name"] for c in solved_by_run),
        solved_before_run=sorted(c["name"] for c in solved_before),
        findings_by_bucket=buckets,
        solved_without_finding=without_finding,
        by_difficulty=dict(sorted(by_diff.items())),
        warnings=warnings,
    )
