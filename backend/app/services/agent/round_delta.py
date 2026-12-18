"""What changed since the commander's last planning round.

After ARTEX's planner input: the planner's system prompt stays the same across
rounds, and each round's user turn opens with the concrete change that woke it
(which worker finished, which finding arrived). Joshua's system prompt already
splits static from per-step state; this adds the opening "since your last
round" block to the per-round user turn, built from data, not from the model.

``round_marks`` takes a small snapshot at each planning call;
``format_round_delta`` compares the next round's state against it.
``AGENT_ROUND_DELTA`` (default on) turns the block off.
"""
from __future__ import annotations

from typing import Any, Dict, Iterable, List, Mapping, Optional

_MAX_LINES = 8


def _hypotheses(brain: Any) -> Dict[str, Dict[str, str]]:
    out: Dict[str, Dict[str, str]] = {}
    if not isinstance(brain, Mapping):
        return out
    for h in brain.get("hypotheses") or []:
        if isinstance(h, Mapping) and h.get("id"):
            out[str(h["id"])] = {
                "status": str(h.get("status") or "open"),
                "title": str(h.get("title") or h["id"])[:90],
            }
    return out


def _candidate_keys(brain: Any) -> List[str]:
    if not isinstance(brain, Mapping):
        return []
    keys = []
    for c in brain.get("candidates") or []:
        if isinstance(c, Mapping):
            keys.append(str(c.get("id") or c.get("candidate_id") or c.get("title") or "")[:120])
    return [k for k in keys if k]


def round_marks(trace: Iterable[Any], brain: Any, signals: Any = None) -> Dict[str, Any]:
    """Snapshot of what the commander can see at a planning call.

    ``signals`` is the session's PassiveSignalBoard (passive_signals.py), or None.
    """
    hyps = _hypotheses(brain)
    findings = list((brain or {}).get("confirmed_findings") or []) if isinstance(brain, Mapping) else []
    marks = {
        "trace_len": sum(1 for _ in trace or []),
        "hypotheses": {hid: h["status"] for hid, h in hyps.items()},
        "findings": [str(f)[:160] for f in findings][-200:],
        "candidates": _candidate_keys(brain)[-200:],
    }
    if signals is not None:
        marks["signals"] = signals.ranks()
    return marks


def _step_line(step: Mapping[str, Any]) -> str:
    name = str(step.get("tool_name") or "?")
    ok = step.get("success")
    mark = "ok" if ok else ("failed" if ok is False else "done")
    detail = str(step.get("error_message") or step.get("tool_output") or "").strip()
    detail = " ".join(detail.split())[:110]
    return f"- {name} [{mark}]" + (f": {detail}" if detail else "")


def format_round_delta(prev: Optional[Mapping[str, Any]], trace: List[Any], brain: Any,
                       signals: Any = None) -> str:
    """The "since your last round" block, or "" on the first round.

    With a PassiveSignalBoard, high/medium traffic leads that are new or more
    severe since the last round are listed too, framed as untrusted data.
    """
    if not isinstance(prev, Mapping) or "trace_len" not in prev:
        return ""
    steps = [s for s in list(trace or [])[int(prev.get("trace_len") or 0):] if isinstance(s, Mapping)]
    lines: List[str] = []
    if steps:
        shown = steps[-_MAX_LINES:]
        lines.append(f"Tool results ({len(steps)}):")
        if len(steps) > len(shown):
            lines.append(f"- … {len(steps) - len(shown)} earlier")
        lines.extend(_step_line(s) for s in shown)

    before = dict(prev.get("hypotheses") or {})
    now = _hypotheses(brain)
    new_cards = [h["title"] for hid, h in now.items() if hid not in before]
    moved = [
        f"{h['title']}: {before[hid]} → {h['status']}"
        for hid, h in now.items()
        if hid in before and before[hid] != h["status"]
    ]
    if new_cards:
        lines.append(f"New hypothesis cards ({len(new_cards)}): " + "; ".join(new_cards[:5])
                     + (" …" if len(new_cards) > 5 else ""))
    if moved:
        lines.append("Card status changes: " + "; ".join(moved[:6]) + (" …" if len(moved) > 6 else ""))

    old_findings = set(prev.get("findings") or [])
    findings = list((brain or {}).get("confirmed_findings") or []) if isinstance(brain, Mapping) else []
    new_findings = [str(f)[:160] for f in findings if str(f)[:160] not in old_findings]
    if new_findings:
        lines.append("New confirmed findings: " + "; ".join(new_findings[:4]))
    old_candidates = set(prev.get("candidates") or [])
    new_candidates = [c for c in _candidate_keys(brain) if c not in old_candidates]
    if new_candidates:
        lines.append(f"New finding candidates awaiting verification: {len(new_candidates)}")

    if signals is not None:
        from app.services.agent.passive_signals import format_leads, new_leads

        leads_text = format_leads(new_leads(signals, prev.get("signals")))
        if leads_text:
            try:
                from app.services.agent.content_shield import frame_untrusted

                leads_text = frame_untrusted(leads_text)
            except Exception:
                pass
            lines.append(leads_text)

    if not lines:
        return (
            "## Since your last round\nNothing changed. Dispatch only a direction that no "
            "running or finished work covers; otherwise wait for running work or complete."
        )
    return "## Since your last round\n" + "\n".join(lines)
