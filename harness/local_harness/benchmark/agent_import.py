"""
Convert another agent's findings into the Gin & Juice scorecard's input, so
David, ARTEX and Prowl are measured by the same judge on the same ground truth.

Each agent reports findings in its own shape; the scorecard
(``ginandjuice_scorecard.py``) reads a generic export::

    {"agent": "david",
     "findings": [{"title", "vulnerability_class", "target", "severity",
                   "verified", "status"}, ...],
     "run":  {"status": "done", "duration_s": 912},
     "cost": {"spend_usd": 3.4, "requests_used": 287}}

Two sources are built in:

* **david**  — David's ``reported.jsonl`` (one Judah ``UnifiedFinding`` per
  line, exactly what it sends to the platform). Given a run directory, wall
  time, spend and request counts are read from its ``report.md`` when present.
* **artex**  — a JSON array (or ``{"findings": [...]}``) of ARTEX finding
  records as its API returns them (``vulnclass``, ``name``, ``severity``,
  ``status``, ``assets[].label``). ARTEX is AGPL and runs separately; export
  its findings from its own API and point this at the file.

Nothing here runs a scan. It only reshapes already-produced output, so a
benchmark is reproducible and reviewable offline. ``--duration-sec`` and
``--cost-usd`` override or supply the run metrics when the source does not
carry them.

Usage::

    python -m local_harness.benchmark.agent_import \
        --agent david --input runs/david-ginandjuice --out david.json
    python -m local_harness.benchmark.agent_import \
        --agent artex --input artex_findings.json --duration-sec 1500 \
        --cost-usd 4.20 --out artex.json
    python -m local_harness.benchmark.ginandjuice_scorecard david.json --compare artex.json
"""

from __future__ import annotations

import argparse
import json
import re
from pathlib import Path
from typing import Any, Dict, List, Optional

# Agent-reported class spellings → the scorecard's class vocabulary (the
# ``classes`` arrays in ground_truth/GINANDJUICE.json). First the explicit
# aliases; anything unlisted falls back to its own slug (``-`` → ``_``), so an
# unknown class still matches a ground-truth entry that uses the same slug.
_CLASS_ALIASES: Dict[str, str] = {
    "sqli": "sql_injection",
    "sql-injection": "sql_injection",
    "sql_injection": "sql_injection",
    "blind-sqli": "sql_injection",
    "xss": "xss",
    "reflected-xss": "xss",
    "stored-xss": "xss",
    "dom-xss": "xss",
    "cross-site-scripting": "xss",
    "xxe": "xxe",
    "xml-external-entity": "xxe",
    "ssrf": "ssrf",
    "blind-ssrf": "ssrf",
    "server-side-request-forgery": "ssrf",
    "external-service-interaction": "ssrf",
    "oob": "ssrf",
    "csti": "client_template_injection",
    "client-template-injection": "client_template_injection",
    "client-side-template-injection": "client_template_injection",
    "ssti": "ssti",
    "template-injection": "ssti",
    "server-side-template-injection": "ssti",
    "prototype-pollution": "client_prototype_pollution",
    "client-prototype-pollution": "client_prototype_pollution",
    "open-redirect": "open_redirect",
    "dom-open-redirect": "dom_open_redirect",
    "known-cve": "known_cve",
    "vulnerable-dependency": "known_cve",
    "vulnerable-js-dependency": "known_cve",
    "outdated-library": "known_cve",
    "cve": "known_cve",
    "url-override": "request_url_override",
    "x-original-url": "request_url_override",
    "cookie-no-httponly": "cookie_httponly",
    "httponly": "cookie_httponly",
    "hsts": "missing_hsts",
    "missing-hsts": "missing_hsts",
    "strict-transport": "missing_hsts",
    "autocomplete": "password_autocomplete",
    "password-autocomplete": "password_autocomplete",
    "idor": "idor",
    "bola": "idor",
    "broken-access-control": "authz",
    "access-control": "authz",
    "authorization": "authz",
    "auth-bypass": "auth",
    "lfi": "lfi",
    "path-traversal": "lfi",
    "directory-traversal": "lfi",
    "rce": "rce",
    "command-injection": "rce",
    "os-command-injection": "rce",
    "csrf": "csrf",
    "info-disclosure": "info_disclosure",
    "information-disclosure": "info_disclosure",
    "sensitive-data": "info_disclosure",
}


def normalize_class(raw: str) -> str:
    """An agent's class string mapped to the scorecard's vocabulary."""
    key = re.sub(r"[\s_]+", "-", str(raw or "").strip().lower()).strip("-")
    if not key:
        return ""
    return _CLASS_ALIASES.get(key, key.replace("-", "_"))


def _row(
    title: str,
    vuln_class: str,
    target: str,
    severity: str,
    verified: bool,
    *,
    status: Optional[str] = None,
    finding_id: Optional[str] = None,
) -> Dict[str, Any]:
    return {
        "id": finding_id or "",
        "title": str(title or "").strip(),
        "vulnerability_class": normalize_class(vuln_class),
        "target": str(target or "").strip(),
        "severity": str(severity or "").strip().lower(),
        "verified": bool(verified),
        "status": status or ("confirmed" if verified else "reported"),
    }


def _read_jsonl(path: Path) -> List[dict]:
    rows: List[dict] = []
    for line in Path(path).read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if line:
            rows.append(json.loads(line))
    return rows


def david_rows(reported: List[dict]) -> List[Dict[str, Any]]:
    """David ``UnifiedFinding`` records → scorecard rows."""
    out: List[Dict[str, Any]] = []
    for f in reported:
        raw = f.get("raw_data") or {}
        poc = raw.get("poc") or {}
        verified = poc.get("confirmed") is True or f.get("confidence") == "confirmed"
        vuln_class = poc.get("vuln_type") or f.get("risk_reason") or ""
        if not vuln_class:
            tags = [t for t in (f.get("tags") or []) if t not in ("david", "confirmed",
                                                                   "unverified", "evidence-verified")]
            vuln_class = tags[0] if tags else ""
        # "[CONFIRMED] " is a display prefix David adds; drop it for matching.
        title = re.sub(r"^\[CONFIRMED\]\s*", "", str(f.get("title") or ""))
        out.append(_row(
            title,
            vuln_class,
            poc.get("endpoint") or f.get("url") or f.get("host") or "",
            f.get("severity") or "",
            verified,
            status=str((raw.get("verification") or {}).get("status") or "")
            or ("confirmed" if verified else "unverified"),
            finding_id=f.get("id"),
        ))
    return out


# ARTEX finding status → whether it counts as proved, and the scorecard status.
_ARTEX_CONFIRMED = {"confirmed", "resolved", "fixed"}
_ARTEX_REJECTED = {"false_positive", "ignored", "duplicate", "risk_accepted"}


def _artex_target(rec: dict) -> str:
    for asset in rec.get("assets") or []:
        label = str(asset.get("label") or "").strip()
        if not label:
            continue
        # Labels are "GET /path", "host:port" or a URL; keep the locator part.
        parts = label.split(" ", 1)
        return parts[1] if len(parts) == 2 and parts[0].isupper() else label
    return str(rec.get("url") or "")


def artex_rows(records: List[dict]) -> List[Dict[str, Any]]:
    """ARTEX finding records → scorecard rows."""
    out: List[Dict[str, Any]] = []
    for rec in records:
        status = str(rec.get("status") or "").strip().lower()
        verified = status in _ARTEX_CONFIRMED
        sc_status = "refuted" if status in _ARTEX_REJECTED else ("confirmed" if verified else "reported")
        out.append(_row(
            rec.get("name") or rec.get("title") or rec.get("summary") or "",
            rec.get("vulnclass") or rec.get("vuln_class") or "",
            _artex_target(rec),
            rec.get("severity") or "",
            verified,
            status=sc_status,
            finding_id=rec.get("finding_id") or rec.get("id"),
        ))
    return out


_COST_LINE = re.compile(r"^Total:\s*\$([0-9]+(?:\.[0-9]+)?)", re.M)
_REQ_ROW = re.compile(r"^\|\s*[^|]+\|\s*([0-9]+)\s*\|\s*([0-9]+)\s*\|\s*$", re.M)


def david_run_metrics(run_dir: Path) -> Dict[str, Any]:
    """Spend and target-request totals read from David's ``report.md``, when
    present. Wall time is not in the report, so it is left to --duration-sec."""
    report = Path(run_dir) / "report.md"
    out: Dict[str, Any] = {}
    if not report.exists():
        return out
    text = report.read_text(encoding="utf-8", errors="replace")
    money = _COST_LINE.search(text)
    if money:
        out["spend_usd"] = float(money.group(1))
    # "Traffic per host" rows: | host | requests | throttled |
    section = text.split("## Traffic per host", 1)
    if len(section) == 2:
        requests = sum(int(m.group(1)) for m in _REQ_ROW.finditer(section[1].split("##", 1)[0]))
        if requests:
            out["requests_used"] = requests
    return out


def build_export(
    agent: str,
    rows: List[Dict[str, Any]],
    *,
    duration_sec: Optional[float] = None,
    cost_usd: Optional[float] = None,
    requests_used: Optional[int] = None,
    status: str = "done",
) -> Dict[str, Any]:
    cost: Dict[str, Any] = {}
    if cost_usd is not None:
        cost["spend_usd"] = cost_usd
    if requests_used is not None:
        cost["requests_used"] = requests_used
    export: Dict[str, Any] = {"agent": agent, "findings": rows, "run": {"status": status}}
    if duration_sec is not None:
        export["run"]["duration_s"] = duration_sec
    if cost:
        export["cost"] = cost
    return export


def load_agent(agent: str, input_path: Path) -> tuple[List[Dict[str, Any]], Dict[str, Any]]:
    """(rows, metrics) for an agent's output file or run directory."""
    path = Path(input_path)
    if agent == "david":
        if path.is_dir():
            return david_rows(_read_jsonl(path / "reported.jsonl")), david_run_metrics(path)
        return david_rows(_read_jsonl(path)), {}
    if agent == "artex":
        data = json.loads(path.read_text(encoding="utf-8"))
        records = data.get("findings") if isinstance(data, dict) else data
        return artex_rows(records or []), {}
    raise ValueError(f"unknown agent {agent!r}; use david or artex")


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--agent", required=True, choices=["david", "artex"])
    parser.add_argument("--input", required=True, type=Path,
                        help="david: reported.jsonl or a run directory; artex: findings JSON")
    parser.add_argument("--out", type=Path, help="write the scorecard export here (default: stdout)")
    parser.add_argument("--duration-sec", type=float, help="wall time of the run, in seconds")
    parser.add_argument("--cost-usd", type=float, help="model spend of the run, in USD")
    parser.add_argument("--requests-used", type=int, help="requests sent to the target")
    args = parser.parse_args(argv)

    rows, metrics = load_agent(args.agent, args.input)
    export = build_export(
        args.agent,
        rows,
        duration_sec=args.duration_sec,
        cost_usd=args.cost_usd if args.cost_usd is not None else metrics.get("spend_usd"),
        requests_used=args.requests_used if args.requests_used is not None else metrics.get("requests_used"),
    )
    text = json.dumps(export, indent=1)
    if args.out:
        Path(args.out).write_text(text + "\n", encoding="utf-8")
        print(f"{args.agent}: {len(rows)} findings -> {args.out}")
    else:
        print(text)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
