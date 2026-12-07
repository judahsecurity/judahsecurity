"""Assessment depth: how much room the model gets to explore.

Every operator run is deep: specialists, hunters and the main loop get large
budgets and each specialist is seeded with shared context. After the surface
is mapped the model chooses what to test next (see
model_led.pipeline_step_due). A model with a dozen tool calls can confirm a
suspected bug but rarely finds a subtle one.

Scheduled autonomy runs keep their own caps, so they use the fixed BOUNDED
profile instead.

Depth never changes scope enforcement, Lictor/Censor checks, method and
credential gates, the proof policy, independent verification or publication
invariants.
"""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class AssessmentDepth:
    name: str
    # Multiplies limits.SPECIALIST_TURN_MULTIPLIER; the product is clamped to
    # [0.5, specialist_turn_cap].
    specialist_turn_factor: float
    specialist_turn_cap: float
    # Specialists run concurrently in one fireteam wave.
    max_parallel_specialists: int
    # Main-loop iteration floor when the caller did not pass an explicit cap.
    main_iterations: int
    # Multiplies hunter (never verifier) scoped HTTP budgets.
    hunter_budget_factor: int
    # Per-tool ceiling for fireteam_dispatch, which must fit a whole wave.
    fireteam_timeout_seconds: int
    # Seed each specialist with shared engagement context instead of "Begin."
    seed_specialist_context: bool


# Scheduled autonomy runs: short, fixed budgets under the operator's caps.
BOUNDED = AssessmentDepth(
    name="bounded",
    specialist_turn_factor=1.0,
    specialist_turn_cap=4.0,
    max_parallel_specialists=4,
    main_iterations=0,
    hunter_budget_factor=1,
    fireteam_timeout_seconds=0,
    seed_specialist_context=False,
)

DEEP = AssessmentDepth(
    name="deep",
    specialist_turn_factor=5.0,
    specialist_turn_cap=10.0,
    max_parallel_specialists=8,
    main_iterations=300,
    hunter_budget_factor=4,
    fireteam_timeout_seconds=1800,
    seed_specialist_context=True,
)



def assessment_depth() -> AssessmentDepth:
    """The depth for this run: deep, or bounded for scheduled autonomy runs."""
    from app.services.agent.autonomy_limits import current_autonomy_limits

    if current_autonomy_limits.get() is not None:
        return BOUNDED
    return DEEP


def hunter_budget(base: int) -> int:
    """Scale a hunter request budget for the current depth."""
    return int(base) * max(1, assessment_depth().hunter_budget_factor)


def fireteam_dispatch_cap(default_cap: float) -> float:
    """Per-call ceiling for fireteam_dispatch; deep waves get longer."""
    return max(float(default_cap), float(assessment_depth().fireteam_timeout_seconds or 0))

