"""Minimal environments for third-party subprocesses (q1).

A child process started with ``dict(os.environ)`` inherits ``SECRET_KEY``,
``DATABASE_URL``, model provider keys and OTLP headers. Tools the platform
shells out to get only what they need: ``PATH`` and ``HOME``, plus the names
a call site passes on purpose.
"""

from __future__ import annotations

import os
from typing import Dict, Iterable, Optional

DEFAULT_PATH = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"


def minimal_env(extra: Optional[Dict[str, Optional[str]]] = None, *,
                inherit: Iterable[str] = ()) -> Dict[str, str]:
    """``PATH`` and ``HOME``, the ``inherit`` names copied from this process when
    set, and ``extra`` (a ``None`` or empty value is left out)."""
    env = {"PATH": os.environ.get("PATH") or DEFAULT_PATH,
           "HOME": os.environ.get("HOME") or "/tmp"}
    for name in inherit:
        value = os.environ.get(name)
        if value:
            env[name] = value
    for name, value in (extra or {}).items():
        if value:
            env[str(name)] = str(value)
    return env


__all__ = ["DEFAULT_PATH", "minimal_env"]
