"""
Auto-prompter — rewrite a failed hunter instead of looping the same prompt.

D-CIPHER-style: when an executor returns retry/inconclusive, soliloquizes
(no tools), or exhausts iterations, rewrite the operation directive / skill
suffix once and re-dispatch. Never retry proven/killed. Max one rewrite per
node per wave (graph.attempts vs max_attempts).
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Optional

from app.services.agent.penetration_task_graph import (
    ExecutorSummary,
    NODE_RETRY,
    PenetrationTaskGraph,
)


SOLILOQUY = "soliloquy"
TOOLS_FAILED = "tools_failed"
EMPTY_VERDICT = "empty_verdict"
EXHAUSTED = "exhausted"
INCONCLUSIVE = "inconclusive"
LLM_ERROR = "llm_error"

# Injection/auth retries need the full loop to write a custom probe from the
# defense body. Shrinking them to 4 turns is how we miss login SQLi.
KEEP_ITERATION_SPECIALISTS = frozenset({
    "sqli",
    "injection",
    "auth_logic",
    "xss",
    "ssrf",
})


@dataclass
class Rewrite:
    specialist: str
    failure: str
    note: str
    rewritten_test: str


def classify_failure(summary: ExecutorSummary, report: Any) -> Optional[str]:
    """Return a failure class to rewrite, or None if the run should stand."""
    if summary.verdict in ("proven", "killed"):
        return None
    if getattr(report, "environment_block", None) or (summary.rewrite_hint or "").startswith("environment:"):
        # A rewritten prompt cannot fix a missing tool, key or proxy; the
        # operator has to (fireteam_service.environment_failure).
        return None
    if getattr(report, "error", None):
        return LLM_ERROR
    if summary.soliloquy or not summary.tools_run:
        return SOLILOQUY
    if getattr(summary, "stop_reason", "") == "exhausted":
        return EXHAUSTED
    text = (summary.summary or "").lower()
    if "exhausted" in text or "without concluding" in text:
        return EXHAUSTED
    successful = [
        t
        for t in (getattr(report, "tool_calls", None) or [])
        if getattr(t, "success", False)
    ]
    if summary.tools_run and not successful:
        return TOOLS_FAILED
    if summary.verdict in ("retry", "inconclusive", "blocked") and not (summary.evidence or "").strip():
        return EMPTY_VERDICT
    if summary.verdict in ("retry", "inconclusive"):
        return INCONCLUSIVE
    return None


def rewrite_note(failure: str, summary: ExecutorSummary, directive: Any = None) -> str:
    """Concrete instruction appended to the specialist's next prompt."""
    hint = (summary.rewrite_hint or "").strip()
    goal = getattr(directive, "test", "") or getattr(directive, "goal", "") or ""
    base = {
        SOLILOQUY: (
            "AUTO-PROMPTER: previous turn invented output (no tool calls). "
            "You MUST call an allowlisted tool before any claim. "
            "status 200 is not a finding. If the first tool fails, finish with "
            "verdict=inconclusive and evidence=the tool error — do not narrate success."
        ),
        TOOLS_FAILED: (
            "AUTO-PROMPTER: every tool call failed. Change approach: smaller args, "
            "different path from the executor slice, or mark the card inconclusive with the error. "
            "Do not repeat the identical tool+args. If the target blocked you (WAF, 403, "
            "timeout), read the defense body and call compare_requests or run_custom_probe "
            "with one mutation that avoids the blocked pattern — then prove or kill. "
            "Do not re-run sqlmap/nuclei with the same flags."
        ),
        EMPTY_VERDICT: (
            "AUTO-PROMPTER: you returned no evidence. Execute ONE differential or "
            "procedure step from the directive, then verdict=proven|killed with "
            "tool-backed evidence. Inconclusive without a tool result is a failure. "
            "Silence is not a kill."
        ),
        INCONCLUSIVE: (
            "AUTO-PROMPTER: last verdict was inconclusive. Pick the next procedure "
            "step you have not tried. Do not re-run the same technique. If a scanner "
            "was blocked, rewrite the probe (compare_requests / run_custom_probe) "
            "instead of stopping."
        ),
        EXHAUSTED: (
            "AUTO-PROMPTER: the previous attempt ran out of budget before it "
            "concluded. Continue from where it stopped; do not repeat steps it "
            "already completed. Finish with done=true and a tool-backed verdict "
            "for the single hypothesis id."
        ),
        LLM_ERROR: (
            "AUTO-PROMPTER: prior LLM error. Shorter JSON only: one tool_calls array "
            "or done=true. No prose outside JSON."
        ),
    }.get(failure, "AUTO-PROMPTER: try a different test than last turn.")
    extra = []
    spec = (getattr(summary, "specialist", "") or "").strip().lower()
    if spec in KEEP_ITERATION_SPECIALISTS and failure in (
        TOOLS_FAILED, INCONCLUSIVE, EMPTY_VERDICT
    ):
        extra.append(
            "REQUIRED this turn: compare_requests or run_custom_probe using the "
            "defense/error body — then prove or kill. Keep the full iteration budget."
        )
    if failure == EXHAUSTED:
        progress = (getattr(summary, "progress", "") or "").strip()
        if progress:
            extra.append(f"Previous progress: {progress[:600]}")
        if summary.tools_run:
            extra.append(f"Already run: {', '.join(summary.tools_run[:12])}.")
    if hint:
        extra.insert(0, f"Defense/error to adapt to: {hint[:600]}")
    if goal:
        extra.append(f"Stay on this test: {goal[:400]}")
    if extra:
        return base + " " + " ".join(extra)
    return base


def should_rewrite(
    graph: PenetrationTaskGraph,
    summary: ExecutorSummary,
    report: Any,
) -> Optional[Rewrite]:
    failure = classify_failure(summary, report)
    if not failure:
        return None
    nodes = [
        n
        for n in graph.nodes.values()
        if n.specialist == summary.specialist and n.status in (NODE_RETRY, "running", "ready")
    ]
    if not nodes:
        nodes = [n for n in graph.nodes.values() if n.specialist == summary.specialist]
    if nodes and all(n.attempts >= n.max_attempts for n in nodes):
        return None
    note = rewrite_note(failure, summary)
    test = (nodes[0].rewritten_test if nodes else "") or note
    return Rewrite(
        specialist=summary.specialist,
        failure=failure,
        note=note,
        rewritten_test=test,
    )


def apply_rewrite_to_directive(directive: Any, rewrite: Rewrite) -> Any:
    """Mutate an OperationDirective with the rewrite note + narrowed test."""
    if directive is None:
        return None
    if rewrite.rewritten_test:
        current = getattr(directive, "test", "") or ""
        if rewrite.note not in current:
            directive.test = f"{current}\n{rewrite.note}".strip() if current else rewrite.note
    if hasattr(directive, "rewrite_note"):
        directive.rewrite_note = rewrite.note
    spec = (
        rewrite.specialist
        or getattr(directive, "specialist", "")
        or ""
    )
    _maybe_shrink_iterations(directive, spec, rewrite.failure)
    return directive


def apply_rewrite_to_profile(profile: Any, rewrite: Rewrite) -> Any:
    """Clone-ish: append rewrite to system_prompt_suffix (caller may pass a copy)."""
    suffix = getattr(profile, "system_prompt_suffix", "") or ""
    if rewrite.note not in suffix:
        profile.system_prompt_suffix = (suffix + "\n\n" + rewrite.note).strip()
    spec = rewrite.specialist or getattr(profile, "name", "") or ""
    _maybe_shrink_iterations(profile, spec, rewrite.failure)
    return profile


# A run that ran out of budget needs room to continue, and a provider error
# says nothing about the hypothesis: neither retry should get a smaller loop.
_KEEP_ITERATION_FAILURES = frozenset({EXHAUSTED, LLM_ERROR})


def _maybe_shrink_iterations(obj: Any, specialist: str, failure: str = "") -> None:
    """Cap retry loops except injection/auth lanes that need a custom-probe turn."""
    if not hasattr(obj, "max_iterations"):
        return
    if failure in _KEEP_ITERATION_FAILURES:
        return
    if (specialist or "").strip().lower() in KEEP_ITERATION_SPECIALISTS:
        return
    try:
        obj.max_iterations = min(int(obj.max_iterations or 6), 4)
    except (TypeError, ValueError):
        obj.max_iterations = 4


def record_failure_approach(brain: Any, summary: ExecutorSummary, failure: str) -> None:
    try:
        from app.services.agent.engagement_brain import log_approach
    except Exception:
        return
    log_approach(
        brain,
        technique=f"auto_prompter:{failure}:{summary.specialist}",
        target=summary.hypothesis_ids[0] if summary.hypothesis_ids else summary.specialist,
        result="failed",
        detail=(summary.rewrite_hint or summary.summary or failure)[:500],
    )
