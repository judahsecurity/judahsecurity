"""Per-run report as a self-contained HTML document, and as PDF (n3).

Built from the same data as the Markdown report (``run_report.collect``), so
the three formats always agree and fail the same way.

Sanitization: every value that reaches the document goes through ``esc``
(``html.escape`` with quotes, control characters removed). Nothing from a
finding, the target or the model is ever emitted as markup: no raw HTML, no
links, no attributes built from data. The only markup is the fixed template
below. The document has no script, no external resource and one inline
stylesheet, pinned by its SHA-256 in the Content-Security-Policy, so it opens
under ``default-src 'none'``.

PDF: rendered from that HTML with WeasyPrint (already a backend dependency,
used by the platform report builder) with a URL fetcher that refuses every
URL, so rendering can never reach the network or the file system.
"""

from __future__ import annotations

import base64
import hashlib
import html
import re
from datetime import datetime
from typing import Any, Dict, Iterable, List, Optional

from app.services.agent.run_report import (
    MAX_FIELD_CHARS, MAX_LIST, MAX_REPORT_CHARS, _duration, severity_line, verification_line,
)

_CONTROL = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")

STYLE = """
body{font-family:-apple-system,"Segoe UI",Helvetica,Arial,sans-serif;color:#111;margin:2rem auto;
max-width:60rem;padding:0 1rem;font-size:14px;line-height:1.45}
h1{font-size:1.6rem;margin-bottom:.25rem}h2{font-size:1.25rem;border-bottom:1px solid #ccc;
padding-bottom:.2rem;margin-top:2rem}h3{font-size:1.05rem;margin-top:1.4rem}
table{border-collapse:collapse;width:100%;margin:.5rem 0;font-size:12px}
th,td{border:1px solid #ccc;padding:.25rem .4rem;text-align:left;vertical-align:top;
word-break:break-word}th{background:#f3f3f3}
pre{background:#f6f6f6;border:1px solid #ddd;padding:.5rem;white-space:pre-wrap;
word-break:break-all;font-size:12px}
code{font-family:Menlo,Consolas,monospace;font-size:12px}
.muted{color:#666}.bad{color:#b00020;font-weight:600}.ok{color:#1b5e20}
.sev-critical{color:#b00020;font-weight:600}.sev-high{color:#d84315;font-weight:600}
.sev-medium{color:#a66b00}.sev-low{color:#1565c0}.sev-info{color:#555}
ul{padding-left:1.25rem}
@page{size:A4;margin:16mm}
""".strip()

STYLE_HASH = "sha256-" + base64.b64encode(hashlib.sha256(STYLE.encode("utf-8")).digest()).decode()
CSP = (f"default-src 'none'; style-src '{STYLE_HASH}'; img-src 'none'; base-uri 'none'; "
       "form-action 'none'")
# The response header adds what a <meta> policy cannot carry.
CSP_HEADER = CSP + "; frame-ancestors 'none'; sandbox"


def esc(value: Any, limit: int = 300) -> str:
    """One line of untrusted text, HTML-escaped."""
    text = " ".join(_CONTROL.sub("", str(value if value is not None else "")).split())
    if len(text) > limit:
        text = text[: limit - 1] + "…"
    return html.escape(text, quote=True)


def esc_block(value: Any, limit: int = MAX_FIELD_CHARS) -> str:
    """Untrusted multi-line text as an escaped ``<pre>`` block."""
    text = _CONTROL.sub("", str(value or "").replace("\r\n", "\n")).strip()
    if len(text) > limit:
        text = text[:limit] + "\n… (truncated)"
    return f"<pre>{html.escape(text, quote=True)}</pre>"


def _table(headers: List[str], rows: Iterable[List[Any]]) -> List[str]:
    out = ["<table><thead><tr>" + "".join(f"<th>{esc(h)}</th>" for h in headers) + "</tr></thead><tbody>"]
    for row in rows:
        out.append("<tr>" + "".join(
            f"<td>{esc(v, 160) if v not in (None, '') else '—'}</td>" for v in row) + "</tr>")
    out.append("</tbody></table>")
    return out


def _li(items: Iterable[str]) -> List[str]:
    return ["<ul>"] + [f"<li>{item}</li>" for item in items] + ["</ul>"]


def render_html(outcome: Dict[str, Any], findings: List[Dict[str, Any]], frontier: Dict[str, Any],
                coverage: Optional[Dict[str, Any]], *, generated_at: Optional[datetime] = None,
                findings_total: Optional[int] = None) -> str:
    when = (generated_at or datetime.utcnow()).replace(microsecond=0).isoformat() + "Z"
    sid = outcome.get("session_id") or ""
    title = esc(outcome.get("title") or sid, 200)
    body: List[str] = [f"<h1>Run report: {title}</h1>"]
    body += _li([
        f"Session: <code>{esc(sid, 80)}</code>",
        f"Generated: {esc(when)}",
        f"Status: {esc(outcome.get('status') or 'unknown')}",
        f"Runs: {esc(outcome.get('runs', 0))}; wall time {esc(_duration(outcome.get('wall_seconds')))}",
        f"Started: {esc(outcome.get('started_at') or '—')}; ended: {esc(outcome.get('ended_at') or '—')}",
    ])

    f = outcome.get("findings") or {}
    usage = outcome.get("usage") or {}
    tools = outcome.get("tool_calls") or {}
    items = [f"Findings filed: {esc(f.get('total', 0))} ({esc(f.get('confirmed', 0))} confirmed); "
             + esc(severity_line(f), 400)]
    if f.get("by_verification"):
        items.append("By verification level: " + verification_line(f, esc))
    rt = outcome.get("retests") or {}
    if rt.get("total"):
        items.append(f"Retests: {esc(rt['total'])} ("
                     + ", ".join(f"{esc(k, 40)} {esc(v)}" for k, v in sorted((rt.get('by_verdict') or {}).items()))
                     + ")")
    items.append(f"Tool calls: {esc(tools.get('total', 0))} ({esc(tools.get('failed', 0))} failed)")
    items.append(f"Model calls: {esc(usage.get('llm_calls', 0))}; tokens in {esc(usage.get('input_tokens', 0))}, "
                 f"out {esc(usage.get('output_tokens', 0))}; cost ${float(usage.get('cost_usd') or 0):.4f}")
    if outcome.get("cost_per_confirmed_finding_usd") is not None:
        items.append(f"Cost per confirmed finding: ${float(outcome['cost_per_confirmed_finding_usd']):.4f}")
    if outcome.get("specialists"):
        items.append("Specialists: " + ", ".join(esc(s, 60) for s in outcome["specialists"]))
    body += ["<h2>Outcome</h2>"] + _li(items)
    goals = outcome.get("goals") or []
    if goals:
        body += ["<h3>Goals</h3>"] + _table(["Goal", "Status"], ([g.get("title"), g.get("status")] for g in goals))

    body.append("<h2>Findings</h2>")
    if not findings:
        body.append("<p>This run filed or retested no findings.</p>")
    else:
        body += _table(
            ["#", "Title", "Severity", "Status", "Verification", "PoE", "Proof packet", "Evidence"],
            ([f"#{x['id']}", x["title"], x["severity"], x["status"], x["verification_level"],
              x["poe_level"],
              ("complete" if x["proof_packet"]["complete"] else "incomplete") if x["proof_packet"] else None,
              f"{x['evidence']['count']} bound, {'intact' if x['evidence']['intact'] else 'HASH MISMATCH'}"]
             for x in findings))
        if findings_total and findings_total > len(findings):
            body.append(f"<p class=\"muted\">Only the first {len(findings)} of {esc(findings_total)} "
                        "findings are listed.</p>")
        for x in findings:
            sev_name = x["severity"] if x["severity"] in ("critical", "high", "medium", "low", "info") else "info"
            body.append(f"<h3>#{esc(x['id'])} {esc(x['title'], 200)}</h3>")
            items = [f"Severity: <span class=\"sev-{sev_name}\">{esc(x['severity'])}</span>; "
                     f"status: {esc(x['status'])}; {'confirmed' if x['confirmed'] else 'not confirmed'}"
                     + ("" if x["created_here"] else " (retested by this run)")]
            if x.get("asset") or x.get("affected_component"):
                items.append(f"Asset: {esc(x.get('asset'))}"
                             + (f"; component: {esc(x['affected_component'])}" if x.get("affected_component") else ""))
            items.append(f"Verification level: {esc(x['verification_level'] or 'none')}; "
                         f"proof-of-exploit level: {esc(x['poe_level'] if x['poe_level'] is not None else 'none')}"
                         + (f"; last validation: {esc(x['validation'])}" if x.get("validation") else ""))
            ev = x["evidence"]
            roles = ", ".join(esc(r, 30) for r in ev["roles"] if r) or "no roles"
            hashes = "<span class=\"ok\">intact</span>" if ev["intact"] else "<span class=\"bad\">DO NOT MATCH</span>"
            items.append(f"Evidence: {esc(ev['count'])} bound ({roles}); hashes {hashes}; "
                         f"indicators found {esc(ev['indicators_found'])}, not found {esc(ev['indicators_missing'])}")
            if x["proof_packet"]:
                missing = x["proof_packet"]["missing"]
                items.append("Proof packet: " + ("complete" if x["proof_packet"]["complete"] else
                                                 "incomplete" + (" (missing: " + ", ".join(esc(m, 60) for m in missing) + ")"
                                                                 if missing else "")))
            else:
                items.append("Proof packet: not recorded")
            for r in x["retests"]:
                items.append(f"Retest: {esc(r.get('verdict'))}" + (f" ({esc(r.get('basis'))})" if r.get("basis") else ""))
            body += _li(items)
            for label, key in (("Steps to reproduce", "steps_to_reproduce"),
                               ("Proof of concept", "proof_of_concept"), ("Impact", "impact")):
                if x.get(key):
                    body += [f"<p><strong>{label}</strong></p>", esc_block(x[key])]
            accepted = x.get("accepted_report")
            if accepted:
                by = f" (reviewed by {esc(accepted['reviewed_by'], 120)})" if accepted.get("reviewed_by") else ""
                body.append(f"<p><strong>Accepted report</strong>{by}</p>")
                if accepted.get("stale"):
                    body.append("<p class=\"bad\">Out of date: the finding's evidence changed after "
                                "this report was written.</p>")
                # Shown as escaped text: no Markdown or HTML from the draft is rendered.
                body.append(esc_block(accepted["markdown"], MAX_REPORT_CHARS + 200))

    body.append("<h2>Coverage</h2>")
    total, tested = frontier.get("total", 0), frontier.get("tested", 0)
    untested = frontier.get("untested") or []
    waived = frontier.get("waived") or []
    items = [f"In-scope assets: {esc(total)}; tested {esc(tested)}; waived {len(waived)}; untested {len(untested)}"]
    if coverage is None:
        items.append("Coverage map: none saved for this run")
    else:
        items.append(f"Coverage cells: {esc(coverage['total'])}; open {esc(coverage['open'])}")
        by_vector = coverage.get("by_vector") or {}
        if by_vector:
            items.append("By vector: " + ", ".join(f"{esc(k, 30)} {esc(v['open'])}/{esc(v['total'])} open"
                                                   for k, v in sorted(by_vector.items())))
    body += _li(items)

    body.append("<h2>Gaps</h2>")
    gaps = 0
    if untested:
        gaps += 1
        rows = [(("#" + esc(a["asset_id"]) + " ") if a.get("asset_id") else "(run) ") + esc(a.get("value") or a.get("host"))
                for a in untested[:MAX_LIST]]
        if len(untested) > MAX_LIST:
            rows.append(f"… and {len(untested) - MAX_LIST} more")
        body += ["<h3>Untested in-scope assets</h3>"] + _li(rows)
    if waived:
        body += ["<h3>Waived assets</h3>"] + _li(
            f"#{esc(a.get('asset_id'))} {esc(a.get('value'))}: {esc(a.get('reason'))}" for a in waived[:MAX_LIST])
    if coverage and coverage["open_cells"]:
        gaps += 1
        body.append("<h3>Open coverage cells</h3>")
        body += _table(["Method", "Path", "Parameter", "Test", "Status", "Reason"],
                       ([c.get("method"), c.get("path"), c.get("parameter"), c.get("test_type"),
                         c.get("status"), c.get("reason")] for c in coverage["open_cells"]))
        if coverage["open"] > len(coverage["open_cells"]):
            body.append(f"<p class=\"muted\">… and {coverage['open'] - len(coverage['open_cells'])} more open cells</p>")
    if outcome.get("planner_failures"):
        gaps += 1
        body.append(f"<p>The hunt planner failed {esc(outcome['planner_failures'])} time(s) after retries; "
                    "a stop there does not mean nothing was left to test.</p>")
    misses = outcome.get("skill_misses") or {}
    if misses.get("items"):
        gaps += 1
        body += ["<h3>Skills requested but not found</h3>"] + _li(
            f"{esc(m['name'], 80)} ({esc(m['count'])}×)" for m in misses["items"][:MAX_LIST])
    if not gaps:
        body.append("<p>No coverage gaps recorded.</p>")

    return ("<!DOCTYPE html>\n<html lang=\"en\"><head><meta charset=\"utf-8\">"
            f"<meta http-equiv=\"Content-Security-Policy\" content=\"{CSP}\">"
            "<meta name=\"referrer\" content=\"no-referrer\">"
            "<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">"
            f"<title>Run report: {title}</title><style>{STYLE}</style></head><body>\n"
            + "\n".join(body) + "\n</body></html>\n")


def render_data(data: Dict[str, Any], *, generated_at: Optional[datetime] = None) -> str:
    """HTML from ``run_report.collect`` output."""
    return render_html(data["outcome"], data["findings"], data["frontier"], data["coverage"],
                       generated_at=generated_at, findings_total=data["findings_total"])


class PdfUnavailable(RuntimeError):
    """The PDF renderer is not installed (or its system libraries are missing)."""


def _refusing_fetcher():
    """A WeasyPrint URL fetcher that fetches nothing (the document needs no resource)."""
    try:
        from weasyprint.urls import URLFetcher  # WeasyPrint >= 66

        return URLFetcher(allowed_protocols=())
    except ImportError:
        def refuse(url: str, *args: Any, **kwargs: Any):
            raise ValueError("external resources are disabled for run reports")

        return refuse


def html_to_pdf(document: str) -> bytes:
    """Render the report HTML to PDF bytes; raises ``PdfUnavailable`` without WeasyPrint."""
    try:
        from weasyprint import HTML
    except (ImportError, OSError) as exc:  # OSError: pango/cairo libraries missing
        raise PdfUnavailable(f"PDF export needs WeasyPrint on the server ({type(exc).__name__})") from None
    return HTML(string=document, url_fetcher=_refusing_fetcher()).write_pdf()


__all__ = ["CSP", "CSP_HEADER", "PdfUnavailable", "esc", "esc_block", "html_to_pdf", "render_data",
           "render_html"]
