"""Periodic memory report for long agent runs.

A Gin & Juice run was killed by the kernel's out-of-memory killer after
about 150 minutes with no record of what had grown. This logs the backend's
resident memory with the sizes of the things a run accumulates (evidence
records and their bodies, the engagement brain, candidates, the capability
map), at most every five minutes, so the next run shows the trend.
"""

from __future__ import annotations

import json
import logging
import time
from typing import Any, Dict

logger = logging.getLogger("prowl.memory")

REPORT_EVERY_SECONDS = 300.0


def resident_mb() -> float:
    try:
        with open("/proc/self/status", encoding="ascii") as handle:
            for line in handle:
                if line.startswith("VmRSS:"):
                    return round(int(line.split()[1]) / 1024, 1)
    except (OSError, ValueError, IndexError):
        pass
    return 0.0


def _json_mb(value: Any) -> float:
    try:
        return round(len(json.dumps(value, default=str)) / 1_048_576, 2)
    except (TypeError, ValueError):
        return 0.0


def snapshot(manager: Any) -> Dict[str, Any]:
    from app.services.agent.evidence_store import evidence_store

    report: Dict[str, Any] = {"rss_mb": resident_mb()}
    try:
        store = evidence_store(manager)
        records = getattr(store, "_records", {}) or {}
        report["evidence_records"] = len(records)
        report["evidence_mb"] = round(float(getattr(store, "total_bytes", 0) or 0) / 1_048_576, 2)
    except Exception:
        pass
    brain = getattr(manager, "_engagement_brain", None) or {}
    if isinstance(brain, dict):
        report["brain_mb"] = _json_mb(brain)
        report["candidates"] = len(brain.get("candidates") or [])
        report["coverage_cells"] = len(brain.get("coverage_cells") or [])
    report["map_mb"] = _json_mb(getattr(manager, "_capability_map", None) or {})
    return report


def maybe_report(manager: Any, session_id: str = "") -> None:
    """Log one memory report per manager every REPORT_EVERY_SECONDS. Never raises."""
    try:
        now = time.monotonic()
        if now - float(getattr(manager, "_memory_reported_at", 0.0) or 0.0) < REPORT_EVERY_SECONDS:
            return
        manager._memory_reported_at = now
        logger.warning("memory session=%s %s", session_id or "-", json.dumps(snapshot(manager)))
    except Exception:
        logger.debug("memory report failed", exc_info=True)
