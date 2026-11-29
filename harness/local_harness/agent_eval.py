"""Offline eval of the in-product swarm's *observe* step.

Does not invoke an LLM. Scores whether page assessment + specialist selection
match a ground-truth "how a human would start" list — the missing harness
target for Joshua / fireteam (not Vanguard CLI).
"""

from __future__ import annotations

from typing import Any, Dict, Iterable, List, Optional, Sequence

TERMINAL_RUN_STATES = {"completed", "partial", "timeout", "cancelled", "error", "interrupted"}


def score_start_here(
    predicted: Sequence[str],
    expected: Sequence[str],
    *,
    forbidden: Iterable[str] = ("coverage",),
) -> Dict[str, Any]:
    """Recall of expected specialists in the predicted auto-dispatch list."""
    pred = [str(x) for x in predicted if x]
    exp = [str(x) for x in expected if x]
    hit = [e for e in exp if e in pred]
    bad = [f for f in forbidden if pred and pred[0] == f]
    recall = (len(hit) / len(exp)) if exp else 1.0
    return {
        "recall": round(recall, 3),
        "hit": hit,
        "missed": [e for e in exp if e not in pred],
        "predicted": pred,
        "nuclei_first": bool(bad),
        "pass": recall >= 0.6 and not bad,
    }


def eval_capability_map(cmap: Any, expected: Dict[str, Any]) -> Dict[str, Any]:
    from app.services.agent.capability_map import select_specialists_for_map

    assessment = getattr(cmap, "assessment", None) or (
        cmap.get("assessment") if isinstance(cmap, dict) else {}
    ) or {}
    predicted = select_specialists_for_map(cmap)
    start = [r.get("specialist") for r in (assessment.get("start_here") or [])]
    return {
        "app_kind": assessment.get("app_kind"),
        "start_here": start,
        "dispatch": predicted,
        "start_score": score_start_here(start, expected.get("start_here") or []),
        "dispatch_score": score_start_here(predicted, expected.get("dispatch") or expected.get("start_here") or []),
    }


def summarize_run_ledgers(runs: Sequence[dict]) -> Dict[str, Any]:
    """Summarize work and telemetry quality across all turns of one assessment."""
    valid = [run for run in runs if isinstance(run, dict) and run.get("run_id")]
    actions = [action for run in valid for action in (run.get("actions") or [])]
    coverage = [run.get("coverage") or {} for run in valid]
    terminal = all(run.get("status") in TERMINAL_RUN_STATES for run in valid)
    no_open_actions = all(action.get("status") != "running" for action in actions)
    action_count_matches = all(
        (run.get("coverage") or {}).get("actions") == len(run.get("actions") or [])
        for run in valid
    )
    return {
        "runs": len(valid),
        "actions": len(actions),
        "completed_actions": sum(action.get("status") == "completed" for action in actions),
        "failed_actions": sum(action.get("status") == "failed" for action in actions),
        "interrupted_actions": sum(action.get("status") == "interrupted" for action in actions),
        "skipped_actions": sum(action.get("status") == "skipped" for action in actions),
        "model_calls": sum(int(row.get("model_calls") or 0) for row in coverage),
        "test_actions": sum(int(row.get("test_actions") or 0) for row in coverage),
        "repeated_tool_target_actions": sum(
            int(row.get("repeated_tool_target_actions") or 0) for row in coverage
        ),
        "fingerprinted_tool_calls": sum(
            int(row.get("fingerprinted_tool_calls") or 0) for row in coverage
        ),
        "exact_repeated_tool_calls": sum(
            int(row.get("exact_repeated_tool_calls") or 0) for row in coverage
        ),
        "published_findings": sum(int(row.get("published_findings") or 0) for row in coverage),
        "duration_seconds": round(sum(float(row.get("duration_seconds") or 0) for row in coverage), 1),
        "timeout_runs": sum(run.get("status") in {"timeout", "interrupted", "stalled"} for run in valid),
        "receipt_complete": bool(valid and actions and terminal and no_open_actions and action_count_matches),
    }


def _parse_time(value: Any):
    from datetime import datetime, timezone

    if not value:
        return None
    try:
        moment = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except ValueError:
        return None
    # Ledger rows are naive UTC; candidate stamps carry an offset.
    return moment if moment.tzinfo else moment.replace(tzinfo=timezone.utc)


def time_to_first(brain: Optional[dict], runs: Sequence[dict], started_at: str) -> Dict[str, Any]:
    """Seconds from assessment start to the first candidate, verdict and finding.

    Candidates come from the engagement brain (created_at, verified_at for a
    confirmed one, published_at once create_finding linked it). A completed
    create_finding ledger action also counts as a publication, which covers
    findings that did not go through a candidate. None means it never happened.
    """
    start = _parse_time(started_at)
    if start is None:
        raise ValueError("started_at must be an ISO timestamp")
    candidates = [row for row in ((brain or {}).get("candidates") or []) if isinstance(row, dict)]

    def first(moments) -> Optional[float]:
        seconds = [(moment - start).total_seconds() for moment in moments if moment is not None]
        seconds = [value for value in seconds if value >= 0]
        return round(min(seconds), 1) if seconds else None

    published = [_parse_time(row.get("published_at")) for row in candidates if row.get("finding_id")]
    published += [
        _parse_time(action.get("ended_at"))
        for run in runs if isinstance(run, dict)
        for action in (run.get("actions") or [])
        if action.get("tool_name") == "create_finding" and action.get("status") == "completed"
    ]
    return {
        "candidate_seconds": first(_parse_time(row.get("created_at")) for row in candidates),
        "verified_seconds": first(
            _parse_time(row.get("verified_at")) for row in candidates
            if row.get("status") == "confirmed"
        ),
        "published_seconds": first(published),
        "candidates": len(candidates),
        "confirmed_candidates": sum(row.get("status") == "confirmed" for row in candidates),
    }


def compare_ledger_assessments(baseline: dict, candidate: dict) -> Dict[str, Any]:
    """Compare equal-budget product assessments; finding quality needs a judge."""
    keys = ("target", "scope", "max_turns", "max_iterations", "price_limit_usd")
    mismatched = [key for key in keys if baseline.get(key) != candidate.get(key)]
    if mismatched:
        raise ValueError("Assessments differ on: " + ", ".join(mismatched))
    old = baseline.get("ledger_metrics") or {}
    new = candidate.get("ledger_metrics") or {}
    if not old.get("receipt_complete") or not new.get("receipt_complete"):
        raise ValueError("Both assessments need complete run receipts")
    metrics = (
        "actions", "test_actions", "repeated_tool_target_actions",
        "fingerprinted_tool_calls", "exact_repeated_tool_calls",
        "timeout_runs", "published_findings", "duration_seconds",
    )
    result = {
        "target": baseline.get("target"),
        "baseline": {key: old.get(key) for key in metrics},
        "candidate": {key: new.get(key) for key in metrics},
        "delta": {key: round(float(new.get(key) or 0) - float(old.get(key) or 0), 2)
                  for key in metrics},
    }
    old_first = baseline.get("time_to_first") or {}
    new_first = candidate.get("time_to_first") or {}
    if old_first or new_first:
        keys = ("candidate_seconds", "verified_seconds", "published_seconds")
        result["time_to_first"] = {
            "baseline": {key: old_first.get(key) for key in keys},
            "candidate": {key: new_first.get(key) for key in keys},
            # Only a time both runs reached has a meaningful delta.
            "delta": {
                key: (round(new_first[key] - old_first[key], 1)
                      if old_first.get(key) is not None and new_first.get(key) is not None
                      else None)
                for key in keys
            },
        }
    return result
