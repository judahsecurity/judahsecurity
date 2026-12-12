"""Which findings a run published and which were already open, decided in code.

On ginandjuice.shop the report called finding #635000 "filed" although it
existed before the run, and was silent about the known catalog SQL injection
that the first pass skips. The report model gets this ledger with the final
report prompt and must use its labels.
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional

_VERDICT_TEXT = {
    "reproduced": "still reproduces (recorded proof replayed this run)",
    "fixed": "no longer reproduces; the baseline control still works",
    "inconclusive": "recheck inconclusive",
}


def findings_ledger(state: Dict[str, Any], run_id: Optional[str] = None) -> str:
    from app.services.agent.prior_findings import prior_rows
    from app.services.agent.run_outcome import peek_findings

    brain = state.get("engagement_brain") or {}
    prior: Dict[int, str] = {}
    for row in prior_rows(brain):
        try:
            prior.setdefault(int(row.get("finding_id")), str(row.get("title") or ""))
        except (TypeError, ValueError):
            continue
    rechecks: Dict[int, Dict[str, Any]] = {}
    for item in brain.get("recon_observations") or []:
        if isinstance(item, dict) and item.get("kind") == "prior_recheck":
            for row in item.get("findings") or []:
                if isinstance(row, dict) and row.get("finding_id") is not None:
                    rechecks[int(row["finding_id"])] = row
                    prior.setdefault(int(row["finding_id"]), str(row.get("title") or ""))
    published: List[Dict[str, Any]] = []
    for row in peek_findings(run_id):
        try:
            published.append({**row, "id": int(row.get("id"))})
        except (TypeError, ValueError):
            continue
    new = [row for row in published if row["id"] not in prior]
    reconfirmed = {row["id"] for row in published if row["id"] in prior}
    if not prior and not published:
        return ""
    lines = ["", "## Findings ledger (decided in code; use these labels exactly)"]
    if new:
        lines.append("Published in this run (the only findings you may call new or filed):")
        lines += [f"- #{row['id']} ({row.get('severity') or 'unknown'})" for row in new]
    else:
        lines.append("Published in this run: none. Do not describe any finding as filed in this run.")
    if prior:
        lines.append("Already open before this run (label each as pre-existing, with its id; "
                     "never as filed or new):")
        for finding_id, title in list(prior.items())[:30]:
            recheck = rechecks.get(finding_id)
            status = (_VERDICT_TEXT.get(str(recheck.get("verdict")), "recheck inconclusive")
                      + (f": {recheck['reason']}" if recheck.get("reason")
                         and recheck.get("verdict") != "reproduced" else "")
                      if recheck else "not rechecked in this run")
            if finding_id in reconfirmed:
                status += "; this run's evidence was added to it"
            lines.append(f"- #{finding_id} {title[:120]}: {status}")
    return "\n".join(lines) + "\n"
