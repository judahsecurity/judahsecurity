"""Per-run Markdown report (g2): outcome, findings with their proof, coverage gaps.

Read-only. Built from data the platform already stores for a session:

* the outcome card (``run_outcome.build_outcome``),
* the findings the run filed or retested, with their proof fields
  (verification level, proof-of-exploit level, the hunter's proof packet,
  bound evidence and whether its hashes still match),
* the coverage frontier (in-scope assets with no traffic, finding or settled
  card) and the open coverage cells of the run's saved coverage map.

A report that silently left out proof or coverage would read as "nothing to
see"; when one of those cannot be read the builder raises
``ReportDataError`` and the route answers with an error instead.

Free text from findings (titles, steps, proof) is target- and model-derived,
so it is put in code spans/blocks or escaped, never emitted as raw Markdown.
"""

from __future__ import annotations

import re
from datetime import datetime
from typing import Any, Dict, Iterable, List, Optional

MAX_FINDINGS = 200
MAX_FIELD_CHARS = 4000
MAX_LIST = 50
# q4: an accepted reporter draft is included up to this many characters.
MAX_REPORT_CHARS = 12_000


class ReportDataError(RuntimeError):
    """A section the report must contain could not be read."""

    def __init__(self, section: str, cause: BaseException):
        super().__init__(f"{section} could not be read ({type(cause).__name__})")
        self.section = section


def _enum(value: Any) -> str:
    return str(getattr(value, "value", value) or "")


_INLINE = re.compile(r"[\\`*_{}\[\]<>()#+!|~]")


def inline(value: Any, limit: int = 300) -> str:
    """One line of untrusted text, Markdown-escaped."""
    text = " ".join(str(value or "").split())
    if len(text) > limit:
        text = text[: limit - 1] + "…"
    return _INLINE.sub(lambda m: "\\" + m.group(0), text)


def block(value: Any, limit: int = MAX_FIELD_CHARS) -> str:
    """Untrusted multi-line text as a fenced block that its content cannot close."""
    text = str(value or "").replace("\r\n", "\n").strip()
    if len(text) > limit:
        text = text[:limit] + "\n… (truncated)"
    longest = max((len(m.group(0)) for m in re.finditer(r"`+", text)), default=0)
    fence = "`" * max(3, longest + 1)
    return f"{fence}text\n{text}\n{fence}"


def _duration(seconds: Optional[int]) -> str:
    seconds = int(seconds or 0)
    hours, rest = divmod(seconds, 3600)
    minutes, secs = divmod(rest, 60)
    return f"{hours}h {minutes:02d}m {secs:02d}s" if hours else f"{minutes}m {secs:02d}s"


# ---------------------------------------------------------------- data


def finding_proofs(db: Any, organization_id: int, session_id: str) -> List[Dict[str, Any]]:
    """Findings this run filed or retested, with proof-quality fields (at most MAX_FINDINGS)."""
    return _finding_proofs(db, organization_id, session_id)[0]


def _finding_proofs(db: Any, organization_id: int, session_id: str) -> tuple:
    """``(items, total)``; raises ``ReportDataError`` when findings or proof cannot be read."""
    from app.services.agent import finding_evidence
    from app.services.agent.run_outcome import is_confirmed, session_findings
    from app.services.report_drafts import accepted_draft

    try:
        rows = session_findings(db, organization_id, session_id)
        out = []
        for row in rows[:MAX_FINDINGS]:
            meta = row.metadata_ if isinstance(row.metadata_, dict) else {}
            poe = meta.get("poe") if isinstance(meta.get("poe"), dict) else {}
            packet = meta.get("proof_packet") if isinstance(meta.get("proof_packet"), dict) else {}
            evidence = finding_evidence.summary(meta)
            status = _enum(row.status)
            level = str(row.verification_level or meta.get("verification_level") or "")
            retests = [r for r in meta.get("retests") or []
                       if isinstance(r, dict) and str(r.get("session_id") or "") == str(session_id)]
            asset = getattr(row, "asset", None)
            out.append({
                "id": row.id,
                "title": row.title,
                "severity": _enum(row.severity).lower(),
                "status": status,
                "asset": getattr(asset, "value", None) if asset is not None else None,
                "affected_component": row.affected_component,
                "verification_level": level or None,
                "poe_level": poe.get("level"),
                "confirmed": is_confirmed(status, level, poe.get("level")),
                "validation": row.last_validation_verdict,
                "proof_packet": {"complete": packet.get("complete"),
                                 "missing": list(packet.get("missing") or [])} if packet else None,
                "evidence": {"count": evidence["count"], "intact": evidence["intact"],
                             "roles": evidence["roles"],
                             "indicators_found": sum(1 for b in evidence["bindings"]
                                                     if b.get("indicator_found") is True),
                             "indicators_missing": sum(1 for b in evidence["bindings"]
                                                       if b.get("indicator_found") is False)},
                "created_here": str(meta.get("session_id") or "") == str(session_id),
                "retests": [{"verdict": r.get("verdict"), "basis": r.get("basis")} for r in retests],
                "steps_to_reproduce": row.steps_to_reproduce,
                "proof_of_concept": row.proof_of_concept,
                "impact": row.impact,
                "accepted_report": accepted_draft(row, limit=MAX_REPORT_CHARS),
            })
        return out, len(rows)
    except ReportDataError:
        raise
    except Exception as exc:
        raise ReportDataError("finding proof data", exc) from exc


def coverage_map(db: Any, organization_id: int, session_id: str) -> Optional[Dict[str, Any]]:
    """Open/total coverage cells from the run's saved snapshot; None when none was saved."""
    from app.services.agent.coverage_cells import CELL_TERMINAL, coverage_vector_summary

    try:
        from app.models.agent_autonomy_work import AgentRunSnapshot

        row = db.get(AgentRunSnapshot, str(session_id))
        payload = row.payload if row is not None and row.organization_id == int(organization_id) else None
        if payload is None:
            from app.services.agent.run_snapshot import load_run_snapshot

            payload = load_run_snapshot(organization_id, session_id) or None
        brain = (payload or {}).get("engagement_brain") if isinstance(payload, dict) else None
        cells = [c for c in (brain or {}).get("coverage_cells") or [] if isinstance(c, dict)]
    except Exception as exc:
        raise ReportDataError("coverage map", exc) from exc
    if not payload:
        return None
    open_cells = [c for c in cells if c.get("status") not in CELL_TERMINAL]
    summary = coverage_vector_summary(cells)
    return {"total": len(cells), "open": len(open_cells), "by_vector": summary["by_vector"],
            "open_cells": [{k: c.get(k) for k in ("method", "path", "host", "parameter", "test_type",
                                                  "status", "reason")}
                           for c in open_cells[:MAX_LIST]]}


# ---------------------------------------------------------------- render

SEVERITY_KEYS = ("critical", "high", "medium", "low", "info", "unrated")


def severity_line(findings: Dict[str, Any]) -> str:
    """Severity counts (triaged-invalid findings left out and counted apart)."""
    sev = findings.get("by_severity") or {}
    text = ", ".join(f"{k} {sev.get(k, 0)}" for k in SEVERITY_KEYS if k != "unrated" or sev.get(k))
    if findings.get("invalid"):
        text += f"; {findings['invalid']} triaged invalid (not counted)"
    return text


def verification_line(findings: Dict[str, Any], escape) -> str:
    levels = findings.get("by_verification") or {}
    return ", ".join(f"{escape(k, 40)} {v}" for k, v in sorted(levels.items()))



def _table(headers: List[str], rows: Iterable[List[Any]]) -> List[str]:
    lines = ["| " + " | ".join(headers) + " |", "|" + "---|" * len(headers)]
    for row in rows:
        lines.append("| " + " | ".join(inline(v, 160) if v not in (None, "") else "—" for v in row) + " |")
    return lines


def render(outcome: Dict[str, Any], findings: List[Dict[str, Any]], frontier: Dict[str, Any],
           coverage: Optional[Dict[str, Any]], *, generated_at: Optional[datetime] = None,
           findings_total: Optional[int] = None) -> str:
    when = (generated_at or datetime.utcnow()).replace(microsecond=0).isoformat() + "Z"
    sid = outcome.get("session_id") or ""
    out: List[str] = [f"# Run report: {inline(outcome.get('title') or sid, 200)}", ""]
    out += [f"- Session: `{inline(sid, 80)}`", f"- Generated: {when}",
            f"- Status: {inline(outcome.get('status') or 'unknown')}",
            f"- Runs: {outcome.get('runs', 0)}; wall time {_duration(outcome.get('wall_seconds'))}",
            f"- Started: {outcome.get('started_at') or '—'}; ended: {outcome.get('ended_at') or '—'}", ""]

    f = outcome.get("findings") or {}
    usage = outcome.get("usage") or {}
    tools = outcome.get("tool_calls") or {}
    out += ["## Outcome", ""]
    out.append(f"- Findings filed: {f.get('total', 0)} ({f.get('confirmed', 0)} confirmed); "
               + severity_line(f))
    if f.get("by_verification"):
        out.append("- By verification level: " + verification_line(f, inline))
    rt = outcome.get("retests") or {}
    if rt.get("total"):
        out.append(f"- Retests: {rt['total']} ("
                   + ", ".join(f"{inline(k, 40)} {v}" for k, v in sorted((rt.get('by_verdict') or {}).items()))
                   + ")")
    out.append(f"- Tool calls: {tools.get('total', 0)} ({tools.get('failed', 0)} failed)")
    out.append(f"- Model calls: {usage.get('llm_calls', 0)}; tokens in {usage.get('input_tokens', 0)}, "
               f"out {usage.get('output_tokens', 0)}; cost ${float(usage.get('cost_usd') or 0):.4f}")
    if outcome.get("cost_per_confirmed_finding_usd") is not None:
        out.append(f"- Cost per confirmed finding: ${outcome['cost_per_confirmed_finding_usd']:.4f}")
    if outcome.get("specialists"):
        out.append("- Specialists: " + ", ".join(inline(s, 60) for s in outcome["specialists"]))
    goals = outcome.get("goals") or []
    if goals:
        out += ["", "### Goals", ""] + _table(["Goal", "Status"], ([g.get("title"), g.get("status")] for g in goals))
    out.append("")

    out += ["## Findings", ""]
    if not findings:
        out += ["This run filed or retested no findings.", ""]
    else:
        out += _table(
            ["#", "Title", "Severity", "Status", "Verification", "PoE", "Proof packet", "Evidence"],
            ([f"#{x['id']}", x["title"], x["severity"], x["status"], x["verification_level"],
              x["poe_level"],
              ("complete" if x["proof_packet"]["complete"] else "incomplete") if x["proof_packet"] else None,
              f"{x['evidence']['count']} bound, {'intact' if x['evidence']['intact'] else 'HASH MISMATCH'}"]
             for x in findings))
        out.append("")
        if findings_total and findings_total > len(findings):
            out += [f"Only the first {len(findings)} of {findings_total} findings are listed.", ""]
        for x in findings:
            out += [f"### #{x['id']} {inline(x['title'], 200)}", ""]
            out.append(f"- Severity: {inline(x['severity'])}; status: {inline(x['status'])}; "
                       f"{'confirmed' if x['confirmed'] else 'not confirmed'}"
                       + ("" if x["created_here"] else " (retested by this run)"))
            if x.get("asset") or x.get("affected_component"):
                out.append(f"- Asset: {inline(x.get('asset'))}"
                           + (f"; component: {inline(x['affected_component'])}" if x.get("affected_component") else ""))
            out.append(f"- Verification level: {inline(x['verification_level'] or 'none')}; "
                       f"proof-of-exploit level: {x['poe_level'] if x['poe_level'] is not None else 'none'}"
                       + (f"; last validation: {inline(x['validation'])}" if x.get("validation") else ""))
            ev = x["evidence"]
            out.append(f"- Evidence: {ev['count']} bound ({', '.join(inline(r, 30) for r in ev['roles'] if r) or 'no roles'}); "
                       f"hashes {'intact' if ev['intact'] else 'DO NOT MATCH'}; "
                       f"indicators found {ev['indicators_found']}, not found {ev['indicators_missing']}")
            if x["proof_packet"]:
                missing = x["proof_packet"]["missing"]
                out.append("- Proof packet: " + ("complete" if x["proof_packet"]["complete"] else
                                                  "incomplete" + (" (missing: " + ", ".join(inline(m, 60) for m in missing) + ")" if missing else "")))
            else:
                out.append("- Proof packet: not recorded")
            for r in x["retests"]:
                out.append(f"- Retest: {inline(r.get('verdict'))}" + (f" ({inline(r.get('basis'))})" if r.get("basis") else ""))
            for label, key in (("Steps to reproduce", "steps_to_reproduce"),
                               ("Proof of concept", "proof_of_concept"), ("Impact", "impact")):
                if x.get(key):
                    out += ["", f"**{label}**", "", block(x[key])]
            accepted = x.get("accepted_report")
            if accepted:
                from app.services.report_drafts import embed_markdown

                head = "**Accepted report**"
                if accepted.get("reviewed_by"):
                    head += f" (reviewed by {inline(accepted['reviewed_by'], 120)})"
                out += ["", head, ""]
                if accepted.get("stale"):
                    out += ["> Out of date: the finding's evidence changed after this report was written.", ""]
                out.append(embed_markdown(accepted["markdown"], limit=MAX_REPORT_CHARS))
            out.append("")

    out += ["## Coverage", ""]
    total, tested = frontier.get("total", 0), frontier.get("tested", 0)
    untested = frontier.get("untested") or []
    waived = frontier.get("waived") or []
    out.append(f"- In-scope assets: {total}; tested {tested}; waived {len(waived)}; untested {len(untested)}")
    if coverage is None:
        out.append("- Coverage map: none saved for this run")
    else:
        out.append(f"- Coverage cells: {coverage['total']}; open {coverage['open']}")
        by_vector = coverage.get("by_vector") or {}
        if by_vector:
            out.append("- By vector: " + ", ".join(f"{inline(k, 30)} {v['open']}/{v['total']} open"
                                                  for k, v in sorted(by_vector.items())))
    out.append("")
    out += ["## Gaps", ""]
    gaps = 0
    if untested:
        gaps += 1
        out += ["### Untested in-scope assets", ""]
        out += [f"- {('#' + str(a['asset_id']) + ' ') if a.get('asset_id') else '(run) '}{inline(a.get('value') or a.get('host'))}"
                for a in untested[:MAX_LIST]]
        if len(untested) > MAX_LIST:
            out.append(f"- … and {len(untested) - MAX_LIST} more")
        out.append("")
    if waived:
        out += ["### Waived assets", ""]
        out += [f"- #{a.get('asset_id')} {inline(a.get('value'))}: {inline(a.get('reason'))}" for a in waived[:MAX_LIST]]
        out.append("")
    if coverage and coverage["open_cells"]:
        gaps += 1
        out += ["### Open coverage cells", ""]
        out += _table(["Method", "Path", "Parameter", "Test", "Status", "Reason"],
                      ([c.get("method"), c.get("path"), c.get("parameter"), c.get("test_type"),
                        c.get("status"), c.get("reason")] for c in coverage["open_cells"]))
        if coverage["open"] > len(coverage["open_cells"]):
            out.append(f"\n… and {coverage['open'] - len(coverage['open_cells'])} more open cells")
        out.append("")
    if outcome.get("planner_failures"):
        gaps += 1
        out += [f"- The hunt planner failed {outcome['planner_failures']} time(s) after retries; "
                "a stop there does not mean nothing was left to test.", ""]
    misses = outcome.get("skill_misses") or {}
    if misses.get("items"):
        gaps += 1
        out += ["### Skills requested but not found", ""]
        out += [f"- {inline(m['name'], 80)} ({m['count']}×)" for m in misses["items"][:MAX_LIST]]
        out.append("")
    if not gaps:
        out += ["No coverage gaps recorded.", ""]
    return "\n".join(out).rstrip() + "\n"


def collect(db: Any, organization_id: int, session_id: str, *,
            frontier: Dict[str, Any]) -> Dict[str, Any]:
    """Every section's data, read once; raises ``ReportDataError`` (n3: shared by all formats)."""
    from app.services.agent.run_outcome import build_outcome

    try:
        outcome = build_outcome(db, organization_id, session_id)
    except Exception as exc:
        raise ReportDataError("run outcome", exc) from exc
    findings, findings_total = _finding_proofs(db, organization_id, session_id)
    coverage = coverage_map(db, organization_id, session_id)
    return {"outcome": outcome, "findings": findings, "findings_total": findings_total,
            "frontier": frontier, "coverage": coverage}


def safe_name(session_id: str) -> str:
    return re.sub(r"[^A-Za-z0-9._-]+", "-", str(session_id))[:64] or "run"


def build_report(db: Any, organization_id: int, session_id: str, *,
                 frontier: Dict[str, Any]) -> Dict[str, Any]:
    """``{"markdown", "filename", "findings", "confirmed"}``; raises ``ReportDataError``."""
    data = collect(db, organization_id, session_id, frontier=frontier)
    findings = data["findings"]
    markdown = render(data["outcome"], findings, frontier, data["coverage"],
                      findings_total=data["findings_total"])
    return {"markdown": markdown, "filename": f"run-report-{safe_name(session_id)}.md",
            "findings": len(findings), "confirmed": sum(1 for f in findings if f["confirmed"]),
            "data": data}


__all__ = ["ReportDataError", "build_report", "collect", "coverage_map", "finding_proofs", "render",
           "safe_name"]
