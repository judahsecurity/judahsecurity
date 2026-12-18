"""Synchronous subprocess helpers for scanner CLIs."""

from __future__ import annotations

import logging
import os
import shutil
import subprocess
from dataclasses import dataclass
from typing import Callable, Dict, List, Mapping, Optional, Sequence

logger = logging.getLogger(__name__)

# Variables a scanner CLI may need from the host process: paths, locale, temp
# dir, egress proxy and CA bundles, and its runtime's own paths (Python, Java
# for ZAP). Nothing else of the host's environment (the platform's
# SECRET_KEY, DATABASE_URL, model and cloud keys) reaches a scanner (q5).
SAFE_ENV_NAMES = (
    "PATH", "HOME", "LANG", "LC_ALL", "LC_CTYPE", "LANGUAGE", "TZ", "TMPDIR", "USER", "LOGNAME",
    "XDG_CONFIG_HOME", "XDG_CACHE_HOME", "XDG_DATA_HOME",
    "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY",
    "http_proxy", "https_proxy", "all_proxy", "no_proxy",
    "SSL_CERT_FILE", "SSL_CERT_DIR", "REQUESTS_CA_BUNDLE", "CURL_CA_BUNDLE",
    "PYTHONPATH", "VIRTUAL_ENV", "JAVA_HOME",
)


def safe_env(extra: Optional[Mapping[str, object]] = None) -> Dict[str, str]:
    """The host's safe variables plus ``extra`` (credentials a caller hands
    to this one scan on purpose, such as the target cloud account's keys)."""
    env = {name: os.environ[name] for name in SAFE_ENV_NAMES if os.environ.get(name)}
    env.setdefault("PATH", "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin")
    env.setdefault("HOME", "/tmp")
    for key, value in (extra or {}).items():
        if value is not None and str(value) != "":
            env[str(key)] = str(value)
    return env


# A host application may hold launches to its own egress policy (the platform
# sets ``app.services.cli_egress.apply_env``, r2): called with the argv and the
# environment, it returns the environment to use or raises to refuse the run.
_launch_hook: Optional[Callable[[List[str], Dict[str, str]], Dict[str, str]]] = None


def set_launch_hook(hook: Optional[Callable[[List[str], Dict[str, str]], Dict[str, str]]]) -> None:
    global _launch_hook
    _launch_hook = hook


@dataclass
class CommandResult:
    exit_code: int
    stdout: str
    stderr: str


def which(name: str) -> Optional[str]:
    return shutil.which(name)


def run_command(
    cmd: Sequence[str],
    *,
    timeout: int = 600,
    cwd: Optional[str] = None,
    env: Optional[dict] = None,
) -> CommandResult:
    """Run a command; capture stdout/stderr (UTF-8, replace errors).

    ``env`` defaults to :func:`safe_env` (q5); it is never the host's full
    environment."""
    if env is None:
        env = safe_env()
    if _launch_hook is not None:
        try:
            env = _launch_hook(list(cmd), dict(env))
        except Exception as exc:  # refused by the host's egress policy
            logger.warning("Refused %s: %s", cmd[0] if cmd else "", exc)
            return CommandResult(exit_code=-1, stdout="", stderr=f"refused: {exc}")
    logger.info("Running: %s", " ".join(cmd))
    try:
        proc = subprocess.run(
            list(cmd),
            capture_output=True,
            text=True,
            timeout=timeout,
            cwd=cwd,
            env=env,
            errors="replace",
        )
        return CommandResult(
            exit_code=proc.returncode,
            stdout=proc.stdout or "",
            stderr=proc.stderr or "",
        )
    except subprocess.TimeoutExpired:
        logger.warning("Command timed out after %ss: %s", timeout, cmd[0])
        return CommandResult(exit_code=-1, stdout="", stderr=f"timeout after {timeout}s")
    except FileNotFoundError:
        return CommandResult(exit_code=-1, stdout="", stderr=f"not found: {cmd[0]}")
