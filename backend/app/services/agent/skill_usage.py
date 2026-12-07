"""Process-local counters for on-demand skill loads.

Indexing a skill instead of inlining it only works if the agent actually loads
it. These counters (loaded vs unknown names) make that measurable in
benchmarks and logs; a skill that is never loaded, or a name the agent keeps
asking for that does not exist, is a skill gap.
"""

from __future__ import annotations

import logging
import threading
from collections import Counter
from typing import Dict

logger = logging.getLogger(__name__)

_LOCK = threading.Lock()
_LOADED: Counter = Counter()
_MISSES: Counter = Counter()


def record_skill_load(name: str, *, found: bool) -> None:
    with _LOCK:
        (_LOADED if found else _MISSES)[str(name)[:80]] += 1
    logger.info("skill load %s: %s", "hit" if found else "miss", str(name)[:80])


def skill_usage() -> Dict[str, Dict[str, int]]:
    with _LOCK:
        return {"loaded": dict(_LOADED), "misses": dict(_MISSES)}


def reset_skill_usage() -> None:
    with _LOCK:
        _LOADED.clear()
        _MISSES.clear()
