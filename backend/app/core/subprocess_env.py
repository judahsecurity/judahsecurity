"""Minimal environments for third-party subprocesses (q1, q5).

A child process started with ``dict(os.environ)`` (or with no ``env`` at all,
which inherits the whole environment) receives ``SECRET_KEY``,
``DATABASE_URL``, model provider keys and OTLP headers. Tools the platform
shells out to get only what they need: ``PATH`` and ``HOME``, plus the names
a call site passes on purpose.

``scanner_env(tool)`` (q5) is the default for scanner binaries. Inside a
scoped job (r2, ``services/cli_egress``) it also points network CLIs at the
job's pinning proxy and refuses launches that cannot be held to the scope, so
pass the full argv, not only the tool name: ``PATH``,
``HOME``, locale, temp dir, proxy and CA-bundle settings, and the variables
that one tool documents and needs (its own API key, its runtime's paths).
Names on :data:`NEVER_PASS` are dropped even when a tool lists them.
"""

from __future__ import annotations

import os
from typing import Dict, Iterable, Mapping, Optional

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


# -- scanners -------------------------------------------------------------------

#: Locale, time zone, temp dir and per-user config locations every tool may use.
BASE_VARS = ("LANG", "LC_ALL", "LC_CTYPE", "LANGUAGE", "TZ", "TMPDIR", "USER", "LOGNAME",
             "XDG_CONFIG_HOME", "XDG_CACHE_HOME", "XDG_DATA_HOME")
#: Egress proxy settings of the deployment (scanners kept these before q5,
#: when they inherited everything) and the CA bundles that go with them.
PROXY_VARS = ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY",
              "http_proxy", "https_proxy", "all_proxy", "no_proxy")
CA_VARS = ("SSL_CERT_FILE", "SSL_CERT_DIR", "REQUESTS_CA_BUNDLE", "CURL_CA_BUNDLE",
           "NODE_EXTRA_CA_CERTS")
PYTHON_VARS = ("PYTHONPATH", "VIRTUAL_ENV", "PYTHONUNBUFFERED", "PYTHONDONTWRITEBYTECODE",
               "PYTHONIOENCODING")
RUBY_VARS = ("GEM_HOME", "GEM_PATH", "BUNDLE_GEMFILE", "BUNDLE_PATH", "RUBYLIB")
NODE_VARS = ("NODE_PATH",)
JAVA_VARS = ("JAVA_HOME", "JAVA_OPTS", "_JAVA_OPTIONS")
BROWSER_VARS = ("CHROME_BIN", "CHROMEDRIVER_PATH", "PLAYWRIGHT_BROWSERS_PATH",
                "PUPPETEER_EXECUTABLE_PATH", "DISPLAY", "XAUTHORITY")

#: Per tool: the variables it documents and needs, beyond the base set. A
#: tool missing here gets the base set only. Audited against each wrapper's
#: ``os.environ`` reads and the tool's documented variables (q5).
TOOL_VARS: Dict[str, tuple] = {
    # ProjectDiscovery tools read their provider keys from ~/.config files
    # (HOME is passed); chaos and vulnx take the cloud key from the env.
    "chaos": ("PDCP_API_KEY",),
    "vulnx": ("PDCP_API_KEY",),
    # uncover's engines read their keys from the environment.
    "uncover": ("SHODAN_API_KEY", "CENSYS_API_ID", "CENSYS_API_SECRET", "FOFA_EMAIL", "FOFA_KEY",
                "QUAKE_TOKEN", "HUNTER_API_KEY", "ZOOMEYE_API_KEY", "NETLAS_API_KEY",
                "CRIMINALIP_API_KEY", "PUBLICWWW_API_KEY", "HUNTERHOW_API_KEY", "ODIN_API_KEY",
                "BINARYEDGE_API_KEY", "ONYPHE_API_KEY", "GOOGLE_API_KEY", "GOOGLE_API_CX"),
    "wpscan": RUBY_VARS + ("WPSCAN_API_TOKEN",),
    "whatweb": RUBY_VARS,
    "katana": BROWSER_VARS,
    "eyewitness": PYTHON_VARS + BROWSER_VARS + ("EYEWITNESS_USE_XVFB",),
    "python": PYTHON_VARS,
    "python3": PYTHON_VARS,
    "garak": PYTHON_VARS,
    "xsstrike": PYTHON_VARS,
    "sqlmap": PYTHON_VARS,
    "arjun": PYTHON_VARS,
    "wafw00f": PYTHON_VARS,
    "sslyze": PYTHON_VARS,
    "paramspider": PYTHON_VARS,
    "graphql-cop": PYTHON_VARS,
    "knockpy": PYTHON_VARS,
    "commix": PYTHON_VARS,
    "cmseek": PYTHON_VARS,
    "jwt_tool": PYTHON_VARS,
    "semgrep": PYTHON_VARS,
    "schemathesis": PYTHON_VARS,
    "prowler": PYTHON_VARS,
    "zap-baseline.py": PYTHON_VARS + JAVA_VARS,
    "zap-full-scan.py": PYTHON_VARS + JAVA_VARS,
    "zap.sh": JAVA_VARS,
    "java": JAVA_VARS,
    "retire": NODE_VARS,
    "node": NODE_VARS,
    "trivy": ("TRIVY_CACHE_DIR",),
}

#: Never handed to a scanner, whatever a tool entry or a caller asks for.
NEVER_PASS = frozenset({
    "SECRET_KEY", "SECRET_KEY_PREVIOUS", "DATABASE_URL", "REDIS_URL", "CELERY_BROKER_URL",
    "ANTHROPIC_API_KEY", "OPENAI_API_KEY", "DEEPSEEK_API_KEY", "GROQ_API_KEY", "KIMI_API_KEY",
    "MOONSHOT_API_KEY", "GEMINI_API_KEY", "GOOGLE_GENAI_API_KEY", "MISTRAL_API_KEY",
    "AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN",
    "OTEL_EXPORTER_OTLP_HEADERS", "AGENT_PROBE_RUNNER_TOKEN", "PROBE_RUNNER_TOKEN",
    "PROWL_ADMIN_TOKEN", "PROWL_INGEST_KEY",
})


def tool_name(command: object) -> str:
    """The tool key for an argv list or a binary path (``/opt/x/httpx`` -> ``httpx``)."""
    if isinstance(command, (list, tuple)):
        command = command[0] if command else ""
    return os.path.basename(str(command or "")).strip().lower()


def scanner_env(tool: object = "", extra: Optional[Mapping[str, Optional[str]]] = None, *,
                inherit: Iterable[str] = ()) -> Dict[str, str]:
    """The environment for one scanner subprocess.

    ``tool`` is a name, a path or an argv list. ``extra`` sets values (an API
    key handed over on purpose); ``inherit`` copies more names from this
    process. Neither can pass a name on :data:`NEVER_PASS`."""
    names = list(BASE_VARS) + list(PROXY_VARS) + list(CA_VARS)
    names += list(TOOL_VARS.get(tool_name(tool), ()))
    names += list(inherit)
    env = minimal_env(inherit=[n for n in dict.fromkeys(names) if n not in NEVER_PASS])
    env.setdefault("LANG", "C.UTF-8")
    for name, value in (extra or {}).items():
        if value and name not in NEVER_PASS:
            env[str(name)] = str(value)
    # r2: inside a scoped job, a network CLI gets the job's pinning proxy (and
    # is refused when its wiring is missing); outside a job nothing changes.
    from app.services.cli_egress import apply_env

    return apply_env(tool, env)


__all__ = ["BASE_VARS", "CA_VARS", "DEFAULT_PATH", "NEVER_PASS", "PROXY_VARS", "TOOL_VARS",
           "minimal_env", "scanner_env", "tool_name"]
