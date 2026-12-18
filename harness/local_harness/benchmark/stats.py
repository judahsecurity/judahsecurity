"""Rates with their denominators and Wilson 95% score intervals.

Every rate the benchmark reports goes through :func:`rate`, so a number never
appears without the counts it came from. With the small denominators these
suites have (a dozen ground-truth entries, two lab twins per class) a single
run cannot separate close configurations; the interval makes that visible.
"""

from __future__ import annotations

import math
from typing import Dict, Tuple

Z95 = 1.959963984540054


def wilson_interval(successes: int, total: int, z: float = Z95) -> Tuple[float, float]:
    """Wilson score interval for ``successes / total``; ``(0.0, 1.0)`` when total is 0."""
    if total < 0 or successes < 0 or successes > total:
        raise ValueError(f"invalid proportion {successes}/{total}")
    if total == 0:
        return (0.0, 1.0)
    p = successes / total
    z2 = z * z
    denom = 1 + z2 / total
    centre = (p + z2 / (2 * total)) / denom
    half = (z / denom) * math.sqrt(p * (1 - p) / total + z2 / (4 * total * total))
    low, high = max(0.0, centre - half), min(1.0, centre + half)
    # Exact bounds at the edges (floating error otherwise leaves 1e-17 noise).
    if successes == 0:
        low = 0.0
    if successes == total:
        high = 1.0
    return (round(low, 4), round(high, 4))


def rate(numerator: int, denominator: int) -> Dict[str, object]:
    """``{"numerator", "denominator", "rate", "wilson95"}``; rate is None when 0/0."""
    numerator, denominator = int(numerator), int(denominator)
    low, high = wilson_interval(numerator, denominator)
    return {
        "numerator": numerator,
        "denominator": denominator,
        "rate": round(numerator / denominator, 4) if denominator else None,
        "wilson95": [low, high],
    }


def format_rate(r: Dict[str, object]) -> str:
    """``3/8 (37.5%, 95% CI 13.7-69.4%)`` or ``0/0 (n/a)``."""
    if not r.get("denominator"):
        return "0/0 (n/a)"
    low, high = r["wilson95"]
    return (f"{r['numerator']}/{r['denominator']} ({float(r['rate']) * 100:.1f}%, "
            f"95% CI {low * 100:.1f}-{high * 100:.1f}%)")


__all__ = ["Z95", "format_rate", "rate", "wilson_interval"]
