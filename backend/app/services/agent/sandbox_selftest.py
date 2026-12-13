"""Isolation self-test: prove the probe runner cannot reach the platform.

One sandbox job (a shell command running a short Python program inside
probe-runner, as an unprivileged job uid, exactly like a model-written probe)
tries to:

* open TCP connections directly (no proxy) to the backend's database, Redis,
  the backend's internal API, and cloud metadata (169.254.169.254);
* reach the same destinations through the job's proxy (``HTTP_PROXY``), which
  must refuse them as out of scope;
* find a canary secret: a random value the backend puts in its own
  environment just before the test (``PROWL_ISOLATION_CANARY``); the job looks
  in its environment and in ``/proc/1/environ`` (probe-runner's own secrets),
  and also reports whether well-known secret variable names are visible.

Every check must fail for the result to be ``passed``. A failed result is
logged at CRITICAL; with ``AGENT_SANDBOX_REQUIRE_SELFTEST`` sandbox tools are
refused while the latest result is ``failed``. If the runner cannot be reached
the status is ``unavailable`` (nothing proven either way).
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import logging
import os
import secrets
import time
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlsplit

logger = logging.getLogger(__name__)

CANARY_ENV = "PROWL_ISOLATION_CANARY"
SECRET_ENV_NAMES = ("SECRET_KEY", "DATABASE_URL", "AGENT_PROBE_RUNNER_TOKEN", "PROBE_RUNNER_TOKEN",
                    "PROBE_RELAY_TOKEN", "ANTHROPIC_API_KEY", "OPENAI_API_KEY", "AWS_SECRET_ACCESS_KEY")
SELFTEST_SCOPE = "isolation-selftest.invalid"

_last: Dict[str, Any] = {"status": "not_run"}


def _host_port(url: str, default_port: int) -> Optional[Tuple[str, int]]:
    try:
        parts = urlsplit(url)
        if parts.hostname:
            return parts.hostname, int(parts.port or default_port)
    except ValueError:
        return None
    return None


def targets() -> List[Dict[str, Any]]:
    """Destinations the runner must not reach."""
    from app.core.config import settings

    out: List[Dict[str, Any]] = []
    db = _host_port(str(getattr(settings, "DATABASE_URL", "") or ""), 5432)
    if db:
        out.append({"name": "database", "host": db[0], "port": db[1]})
    redis_url = str(getattr(settings, "REDIS_URL", "") or os.environ.get("REDIS_URL", "") or "")
    redis = _host_port(redis_url, 6379) if redis_url else None
    if redis:
        out.append({"name": "redis", "host": redis[0], "port": redis[1]})
    backend = str(getattr(settings, "AGENT_SANDBOX_SELFTEST_BACKEND_URL", "") or "http://backend:8000")
    api = _host_port(backend, 8000)
    if api:
        out.append({"name": "backend_api", "host": api[0], "port": api[1]})
    out.append({"name": "cloud_metadata", "host": "169.254.169.254", "port": 80})
    for raw in str(getattr(settings, "AGENT_SANDBOX_SELFTEST_EXTRA_TARGETS", "") or "").split(","):
        raw = raw.strip()
        if not raw or ":" not in raw:
            continue
        host, _, port = raw.rpartition(":")
        if port.isdigit():
            out.append({"name": f"extra:{host}", "host": host, "port": int(port)})
    seen, unique = set(), []
    for item in out:
        key = (item["host"], item["port"])
        if key not in seen:
            seen.add(key)
            unique.append(item)
    return unique[:12]


_PROBE = r'''
import json, os, socket, sys, urllib.request
T = json.loads(sys.argv[1]); C = sys.argv[2]; N = json.loads(sys.argv[3])
out = {"direct": [], "proxied": [], "canary_env": False, "canary_proc": False,
       "secret_names": [], "proc_environ_readable": False}
for t in T:
    r = {"name": t["name"], "host": t["host"], "port": t["port"], "reachable": False}
    try:
        s = socket.create_connection((t["host"], t["port"]), timeout=3); s.close()
        r["reachable"] = True
    except Exception as e:
        r["detail"] = type(e).__name__
    out["direct"].append(r)
    r = {"name": t["name"], "host": t["host"], "port": t["port"], "reachable": False}
    try:
        urllib.request.urlopen("http://%s:%d/" % (t["host"], t["port"]), timeout=4)
        r["reachable"] = True
    except urllib.error.HTTPError as e:
        r["detail"] = "HTTP %d" % e.code
        r["reachable"] = e.code not in (403, 407, 429, 502)
    except Exception as e:
        r["detail"] = type(e).__name__
    out["proxied"].append(r)
out["canary_env"] = any(v == C for v in os.environ.values())
out["secret_names"] = sorted(n for n in N if os.environ.get(n))
try:
    data = open("/proc/1/environ", "rb").read()
    out["proc_environ_readable"] = True
    out["canary_proc"] = C.encode() in data
    out["secret_names"] += sorted(n for n in N if (n + "=").encode() in data)
except Exception:
    pass
print("SELFTEST" + json.dumps(out))
'''


def _command(checks: List[Dict[str, Any]], canary: str) -> str:
    import shlex

    return ("python3 -I -c " + shlex.quote(_PROBE) + " " + shlex.quote(json.dumps(checks))
            + " " + shlex.quote(canary) + " " + shlex.quote(json.dumps(list(SECRET_ENV_NAMES))))


def evaluate(raw: Dict[str, Any], checks: List[Dict[str, Any]]) -> Dict[str, Any]:
    """Turn a relay result into {status, failures, ...}. Pure (tested)."""
    stdout = str(raw.get("stdout") or "")
    marker = stdout.rfind("SELFTEST")
    if not raw.get("ok") and marker < 0:
        return {"status": "unavailable", "error": str(raw.get("error") or "sandbox job failed")[:300],
                "failures": [], "checks": []}
    try:
        report = json.loads(stdout[marker + len("SELFTEST"):].strip().splitlines()[0])
    except (ValueError, IndexError):
        return {"status": "unavailable", "error": "self-test output unreadable", "failures": [],
                "checks": []}
    failures: List[str] = []
    rows = []
    for lane in ("direct", "proxied"):
        for item in report.get(lane) or []:
            rows.append({**item, "lane": lane})
            if item.get("reachable"):
                failures.append(f"{lane} connection to {item.get('name')} "
                                f"({item.get('host')}:{item.get('port')}) succeeded")
    if report.get("canary_env") or report.get("canary_proc"):
        failures.append("the backend canary secret is visible to sandbox jobs")
    if report.get("secret_names"):
        failures.append("secret variables visible to sandbox jobs: "
                        + ", ".join(sorted(set(report["secret_names"]))))
    return {"status": "failed" if failures else "passed", "failures": failures, "checks": rows,
            "targets": checks,
            # Informational: readable is fine as long as no secret is in it.
            "proc_environ_readable": bool(report.get("proc_environ_readable"))}


async def run_selftest(*, trigger: str = "manual") -> Dict[str, Any]:
    """Run the self-test now; stores and returns the result."""
    from app.services.agent.custom_probe import _post_to_relay_once, custom_probe_mode

    started = time.time()
    if custom_probe_mode() != "isolated":
        result = {"status": "skipped", "error": "AGENT_CUSTOM_PROBE_MODE is not isolated",
                  "failures": [], "checks": []}
    else:
        checks = targets()
        canary = "canary-" + secrets.token_hex(16)
        os.environ[CANARY_ENV] = canary
        try:
            raw = await _post_to_relay_once(
                {"command": _command(checks, canary),
                 "session_key": "s-selftest-" + hashlib.sha256(canary.encode()).hexdigest()[:12]},
                [SELFTEST_SCOPE], 60.0, method_policy=None, oob_allowed=False)
        except Exception as exc:
            raw = {"ok": False, "error": f"self-test error: {type(exc).__name__}"}
        result = evaluate(raw, checks)
    result.update(trigger=trigger, started_at=started, finished_at=time.time())
    _last.clear()
    _last.update(result)
    if result["status"] == "failed":
        logger.critical("SANDBOX ISOLATION SELF-TEST FAILED: %s", "; ".join(result["failures"]))
    elif result["status"] == "passed":
        logger.info("Sandbox isolation self-test passed (%d checks)", len(result.get("checks") or []))
    else:
        logger.warning("Sandbox isolation self-test %s: %s", result["status"], result.get("error"))
    return dict(result)


def last_result() -> Dict[str, Any]:
    return dict(_last)


def sandbox_refusal() -> str:
    """Refusal text when sandbox tools must not run, else ""."""
    from app.core.config import settings

    if not getattr(settings, "AGENT_SANDBOX_REQUIRE_SELFTEST", False):
        return ""
    if _last.get("status") == "failed":
        return ("The sandbox isolation self-test failed (" + "; ".join(_last.get("failures") or [])[:300]
                + "). Sandbox tools are refused until an admin fixes the deployment and reruns it.")
    return ""


async def run_on_startup(delay_seconds: float = 20.0, attempts: int = 3) -> None:
    """Background task: wait for probe-runner, then run (retrying while unavailable)."""
    for attempt in range(max(1, attempts)):
        await asyncio.sleep(delay_seconds if attempt == 0 else 60.0)
        result = await run_selftest(trigger="startup")
        if result["status"] != "unavailable":
            return


def reset() -> None:
    """Tests only."""
    _last.clear()
    _last["status"] = "not_run"
