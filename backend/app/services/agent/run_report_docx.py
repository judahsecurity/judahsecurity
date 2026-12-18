"""Per-run report as a Word document (s5; n3 shipped Markdown, HTML and PDF).

Built from the same ``run_report.collect`` data as the other formats, so all
four agree and fail the same way.

Sanitization follows the HTML report's rules, adapted to Word:

* every value goes through ``text`` (control characters removed, whitespace
  folded for one-line values, length capped), the same limits as ``esc`` /
  ``esc_block``;
* nothing from a finding, the target or the model becomes structure: no
  hyperlink, field code, style name, image or heading level is built from
  data. Free text (steps, proof of concept, impact, the accepted draft) is
  added as plain runs in a monospace block, never parsed as Markdown;
* an accepted reporter draft is included only when it is accepted, with the
  same "out of date" warning when its evidence changed.

Uses python-docx (already a backend dependency for the findings DOCX export).
"""

from __future__ import annotations

import re
from datetime import datetime
from io import BytesIO
from typing import Any, Dict, Iterable, List, Optional

from app.services.agent.run_report import (
    MAX_FIELD_CHARS, MAX_LIST, MAX_REPORT_CHARS, _duration, severity_line, verification_line,
)

# Word's XML cannot hold C0 controls other than tab/newline/carriage return.
_CONTROL = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f\ufffe\uffff]")
SEVERITY_RGB = {
    "critical": (0xB0, 0x00, 0x20), "high": (0xD8, 0x43, 0x15), "medium": (0xA6, 0x6B, 0x00),
    "low": (0x15, 0x65, 0xC0), "info": (0x55, 0x55, 0x55),
}


class DocxUnavailable(RuntimeError):
    """python-docx is not installed on the server."""


def text(value: Any, limit: int = 300) -> str:
    """One line of untrusted text for Word: controls removed, whitespace folded, capped."""
    out = " ".join(_CONTROL.sub("", str(value if value is not None else "")).split())
    return out if len(out) <= limit else out[: limit - 1] + "…"


def block(value: Any, limit: int = MAX_FIELD_CHARS) -> str:
    """Untrusted multi-line text for Word: controls removed, capped."""
    out = _CONTROL.sub("", str(value or "").replace("\r\n", "\n")).strip()
    return out if len(out) <= limit else out[:limit] + "\n… (truncated)"


def _identity(value: Any, limit: int = 300) -> str:
    return text(value, limit)


class _Doc:
    def __init__(self) -> None:
        try:
            from docx import Document
            from docx.shared import Pt
        except ImportError as exc:
            raise DocxUnavailable("DOCX export needs python-docx on the server") from exc
        self.document = Document()
        style = self.document.styles["Normal"]
        style.font.name = "Calibri"
        style.font.size = Pt(10.5)

    def heading(self, value: str, level: int) -> None:
        self.document.add_heading(text(value, 240), level=level)

    def para(self, value: str = "", *, bold: bool = False, color: Optional[tuple] = None) -> Any:
        paragraph = self.document.add_paragraph()
        if value:
            run = paragraph.add_run(value)
            run.bold = bold
            if color:
                from docx.shared import RGBColor

                run.font.color.rgb = RGBColor(*color)
        return paragraph

    def bullets(self, items: Iterable[str]) -> None:
        for item in items:
            self.document.add_paragraph(item, style="List Bullet")

    def table(self, headers: List[str], rows: Iterable[List[Any]]) -> None:
        rows = list(rows)
        table = self.document.add_table(rows=1, cols=len(headers))
        table.style = "Table Grid"
        for cell, header in zip(table.rows[0].cells, headers):
            cell.text = text(header, 80)
            for run in cell.paragraphs[0].runs:
                run.bold = True
        for row in rows:
            cells = table.add_row().cells
            for cell, value in zip(cells, row):
                cell.text = text(value, 160) if value not in (None, "") else "—"
        self.document.add_paragraph()

    def pre(self, value: Any, limit: int = MAX_FIELD_CHARS) -> None:
        from docx.shared import Pt

        for chunk in block(value, limit).split("\n\n"):
            run = self.document.add_paragraph().add_run(chunk)
            run.font.name = "Consolas"
            run.font.size = Pt(9)

    def bytes(self) -> bytes:
        buffer = BytesIO()
        self.document.save(buffer)
        return buffer.getvalue()


def render_docx(outcome: Dict[str, Any], findings: List[Dict[str, Any]], frontier: Dict[str, Any],
                coverage: Optional[Dict[str, Any]], *, generated_at: Optional[datetime] = None,
                findings_total: Optional[int] = None) -> bytes:
    when = (generated_at or datetime.utcnow()).replace(microsecond=0).isoformat() + "Z"
    sid = outcome.get("session_id") or ""
    doc = _Doc()
    doc.heading("Run report: " + text(outcome.get("title") or sid, 200), 0)
    doc.bullets([
        f"Session: {text(sid, 80)}",
        f"Generated: {text(when)}",
        f"Status: {text(outcome.get('status') or 'unknown')}",
        f"Runs: {text(outcome.get('runs', 0))}; wall time {text(_duration(outcome.get('wall_seconds')))}",
        f"Started: {text(outcome.get('started_at') or '—')}; ended: {text(outcome.get('ended_at') or '—')}",
    ])

    f = outcome.get("findings") or {}
    usage = outcome.get("usage") or {}
    tools = outcome.get("tool_calls") or {}
    items = [f"Findings filed: {text(f.get('total', 0))} ({text(f.get('confirmed', 0))} confirmed); "
             + text(severity_line(f), 400)]
    if f.get("by_verification"):
        items.append("By verification level: " + text(verification_line(f, _identity), 400))
    rt = outcome.get("retests") or {}
    if rt.get("total"):
        items.append(f"Retests: {text(rt['total'])} ("
                     + ", ".join(f"{text(k, 40)} {text(v)}"
                                 for k, v in sorted((rt.get('by_verdict') or {}).items())) + ")")
    items.append(f"Tool calls: {text(tools.get('total', 0))} ({text(tools.get('failed', 0))} failed)")
    items.append(f"Model calls: {text(usage.get('llm_calls', 0))}; tokens in "
                 f"{text(usage.get('input_tokens', 0))}, out {text(usage.get('output_tokens', 0))}; "
                 f"cost ${float(usage.get('cost_usd') or 0):.4f}")
    if outcome.get("cost_per_confirmed_finding_usd") is not None:
        items.append(f"Cost per confirmed finding: ${float(outcome['cost_per_confirmed_finding_usd']):.4f}")
    if outcome.get("specialists"):
        items.append("Specialists: " + ", ".join(text(s, 60) for s in outcome["specialists"]))
    doc.heading("Outcome", 1)
    doc.bullets(items)
    goals = outcome.get("goals") or []
    if goals:
        doc.heading("Goals", 2)
        doc.table(["Goal", "Status"], ([g.get("title"), g.get("status")] for g in goals))

    doc.heading("Findings", 1)
    if not findings:
        doc.para("This run filed or retested no findings.")
    else:
        doc.table(
            ["#", "Title", "Severity", "Status", "Verification", "PoE", "Proof packet", "Evidence"],
            ([f"#{x['id']}", x["title"], x["severity"], x["status"], x["verification_level"],
              x["poe_level"],
              ("complete" if x["proof_packet"]["complete"] else "incomplete") if x["proof_packet"] else None,
              f"{x['evidence']['count']} bound, {'intact' if x['evidence']['intact'] else 'HASH MISMATCH'}"]
             for x in findings))
        if findings_total and findings_total > len(findings):
            doc.para(f"Only the first {len(findings)} of {text(findings_total)} findings are listed.")
        for x in findings:
            sev = x["severity"] if x["severity"] in SEVERITY_RGB else "info"
            doc.heading(f"#{text(x['id'])} {text(x['title'], 200)}", 2)
            doc.para(text(x["severity"]).upper(), bold=True, color=SEVERITY_RGB[sev])
            items = [f"Status: {text(x['status'])}; {'confirmed' if x['confirmed'] else 'not confirmed'}"
                     + ("" if x["created_here"] else " (retested by this run)")]
            if x.get("asset") or x.get("affected_component"):
                items.append(f"Asset: {text(x.get('asset'))}"
                             + (f"; component: {text(x['affected_component'])}"
                                if x.get("affected_component") else ""))
            items.append(f"Verification level: {text(x['verification_level'] or 'none')}; "
                         f"proof-of-exploit level: "
                         f"{text(x['poe_level'] if x['poe_level'] is not None else 'none')}"
                         + (f"; last validation: {text(x['validation'])}" if x.get("validation") else ""))
            ev = x["evidence"]
            roles = ", ".join(text(r, 30) for r in ev["roles"] if r) or "no roles"
            items.append(f"Evidence: {text(ev['count'])} bound ({roles}); hashes "
                         f"{'intact' if ev['intact'] else 'DO NOT MATCH'}; indicators found "
                         f"{text(ev['indicators_found'])}, not found {text(ev['indicators_missing'])}")
            if x["proof_packet"]:
                missing = x["proof_packet"]["missing"]
                items.append("Proof packet: " + (
                    "complete" if x["proof_packet"]["complete"] else
                    "incomplete" + (" (missing: " + ", ".join(text(m, 60) for m in missing) + ")"
                                    if missing else "")))
            else:
                items.append("Proof packet: not recorded")
            for r in x["retests"]:
                items.append(f"Retest: {text(r.get('verdict'))}"
                             + (f" ({text(r.get('basis'))})" if r.get("basis") else ""))
            doc.bullets(items)
            for label, key in (("Steps to reproduce", "steps_to_reproduce"),
                               ("Proof of concept", "proof_of_concept"), ("Impact", "impact")):
                if x.get(key):
                    doc.para(label, bold=True)
                    doc.pre(x[key])
            accepted = x.get("accepted_report")
            if accepted:
                by = (f" (reviewed by {text(accepted['reviewed_by'], 120)})"
                      if accepted.get("reviewed_by") else "")
                doc.para("Accepted report" + by, bold=True)
                if accepted.get("stale"):
                    doc.para("Out of date: the finding's evidence changed after this report was "
                             "written.", bold=True, color=SEVERITY_RGB["critical"])
                # Plain text: no Markdown or markup from the draft is interpreted.
                doc.pre(accepted["markdown"], MAX_REPORT_CHARS + 200)

    doc.heading("Coverage", 1)
    total, tested = frontier.get("total", 0), frontier.get("tested", 0)
    untested = frontier.get("untested") or []
    waived = frontier.get("waived") or []
    items = [f"In-scope assets: {text(total)}; tested {text(tested)}; waived {len(waived)}; "
             f"untested {len(untested)}"]
    if coverage is None:
        items.append("Coverage map: none saved for this run")
    else:
        items.append(f"Coverage cells: {text(coverage['total'])}; open {text(coverage['open'])}")
        by_vector = coverage.get("by_vector") or {}
        if by_vector:
            items.append("By vector: " + ", ".join(f"{text(k, 30)} {text(v['open'])}/{text(v['total'])} open"
                                                   for k, v in sorted(by_vector.items())))
    doc.bullets(items)

    doc.heading("Gaps", 1)
    gaps = 0
    if untested:
        gaps += 1
        rows = [(("#" + text(a["asset_id"]) + " ") if a.get("asset_id") else "(run) ")
                + text(a.get("value") or a.get("host")) for a in untested[:MAX_LIST]]
        if len(untested) > MAX_LIST:
            rows.append(f"… and {len(untested) - MAX_LIST} more")
        doc.heading("Untested in-scope assets", 2)
        doc.bullets(rows)
    if waived:
        doc.heading("Waived assets", 2)
        doc.bullets(f"#{text(a.get('asset_id'))} {text(a.get('value'))}: {text(a.get('reason'))}"
                    for a in waived[:MAX_LIST])
    if coverage and coverage["open_cells"]:
        gaps += 1
        doc.heading("Open coverage cells", 2)
        doc.table(["Method", "Path", "Parameter", "Test", "Status", "Reason"],
                  ([c.get("method"), c.get("path"), c.get("parameter"), c.get("test_type"),
                    c.get("status"), c.get("reason")] for c in coverage["open_cells"]))
        if coverage["open"] > len(coverage["open_cells"]):
            doc.para(f"… and {coverage['open'] - len(coverage['open_cells'])} more open cells")
    if outcome.get("planner_failures"):
        gaps += 1
        doc.para(f"The hunt planner failed {text(outcome['planner_failures'])} time(s) after retries; "
                 "a stop there does not mean nothing was left to test.")
    misses = outcome.get("skill_misses") or {}
    if misses.get("items"):
        gaps += 1
        doc.heading("Skills requested but not found", 2)
        doc.bullets(f"{text(m['name'], 80)} ({text(m['count'])}×)" for m in misses["items"][:MAX_LIST])
    if not gaps:
        doc.para("No coverage gaps recorded.")
    return doc.bytes()


def render_data(data: Dict[str, Any], *, generated_at: Optional[datetime] = None) -> bytes:
    """DOCX bytes from ``run_report.collect`` output."""
    return render_docx(data["outcome"], data["findings"], data["frontier"], data["coverage"],
                       generated_at=generated_at, findings_total=data["findings_total"])


__all__ = ["DocxUnavailable", "block", "render_data", "render_docx", "text"]
