"""The application source attached to the running assessment, if any.

Set by the worker for one agent turn (``durable_hunt.process_claimed``) and
read by the source tools. A ContextVar is copied into every task the turn
spawns, so specialists see the same checkout and other sessions never do.
"""

from __future__ import annotations

from contextvars import ContextVar
from dataclasses import dataclass, field
from typing import Any, Optional


@dataclass(frozen=True)
class SourceContext:
    root: str
    base_url: str
    changed_files: tuple[str, ...] = ()
    leads: tuple[dict[str, Any], ...] = field(default_factory=tuple)


current_source: ContextVar[Optional[SourceContext]] = ContextVar("current_source", default=None)


def get_source() -> Optional[SourceContext]:
    return current_source.get()
