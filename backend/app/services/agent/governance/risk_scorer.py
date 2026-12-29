"""Explainable pre-tool risk score with prompt-injection taint.

Modelled on ARTEX-Ultra ``security/policy`` (``assess.go``: weighted signals,
each with an id/title/level/weight/evidence, summed into a verdict;
``taint.go``: a task that consumed flagged content carries that fact into its
later calls). Independent Python implementation for Judah's Prowl agent.

Rules:

* Every verdict keeps its signals, so a decision can be explained afterwards.
* The score is the sum of signal weights, capped at 1.0.
* **A single signal never reaches "high" on its own** (never requires approval,
  never blocks). Corroboration is what escalates.
* A run/task marked tainted (content_shield found instructions aimed at the
  agent in tool output) adds an ``untrusted_followup`` signal to its next
  network/state-changing calls, so a trap in one page cannot be cashed in by
  an innocuous-looking follow-up call.

Pure: no database, network or LLM; the caller supplies context.
"""

from __future__ import annotations

import json
import re
import threading
import time
from dataclasses import asdict, dataclass, field
from fnmatch import fnmatch
from typing import Any, Dict, Iterable, List, Optional, Tuple
from urllib.parse import urlsplit

POLICY_VERSION = "prowl-risk-v1"

LEVELS = ("info", "low", "medium", "high", "critical")


@dataclass
class Signal:
    id: str
    title: str
    level: str
    weight: float
    evidence: str = ""


@dataclass
class RiskVerdict:
    score: float = 0.0
    level: str = "info"
    signals: List[Signal] = field(default_factory=list)
    risk_classes: List[str] = field(default_factory=list)
    recommended: str = "allow"  # allow | restrict | approve
    tainted: bool = False
    policy_version: str = POLICY_VERSION

    @property
    def reasons(self) -> List[str]:
        return [f"{s.title} ({s.id}, +{s.weight:.2f}): {s.evidence}".rstrip(": ")
                for s in self.signals]

    @property
    def requires_approval(self) -> bool:
        return self.recommended == "approve"

    def add(self, sid: str, title: str, level: str, weight: float, evidence: str = "") -> None:
        if any(s.id == sid for s in self.signals):
            return
        self.signals.append(Signal(sid, title, level, round(float(weight), 2),
                                   str(evidence or "")[:160]))

    def has(self, sid: str) -> bool:
        return any(s.id == sid for s in self.signals)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "score": self.score, "level": self.level, "recommended": self.recommended,
            "risk_classes": list(self.risk_classes), "tainted": self.tainted,
            "policy_version": self.policy_version,
            "signals": [asdict(s) for s in self.signals], "reasons": self.reasons,
        }


@dataclass
class CallContext:
    """What the caller knows about the call beyond its arguments."""
    scope_hosts: Iterable[str] = ()
    tainted: bool = False
    taint_reason: str = ""
    taint_severity: str = ""
    indicators: Iterable[str] = ()
    nonproduction_patterns: Iterable[str] = ()
    readonly: bool = False
    threshold: float = 0.65


# ---------------------------------------------------------------------------
# Argument shape extraction
# ---------------------------------------------------------------------------

_URL_RE = re.compile(r"https?://[^\s\"'<>\\]+", re.I)
_CURL_METHOD_RE = re.compile(r"(?:^|[\s\"'])(?:-X|--request)\s*['\"]?([A-Za-z]+)")
_JSON_METHOD_RE = re.compile(r"[\"']method[\"']\s*:\s*[\"']([A-Za-z]+)[\"']")
_CURL_DATA_RE = re.compile(r"(?:^|[\s\"'])(?:-d|--data(?:-raw|-binary|-urlencode)?|-F|--form)\s")
STATE_CHANGING = {"POST", "PUT", "PATCH", "DELETE"}

# Tool families (Prowl tool names).
CREDENTIAL_TOOLS = {"execute_hydra", "execute_medusa", "execute_patator", "execute_crackmapexec",
                    "execute_netexec", "credential_assault", "run_credential_assault",
                    "execute_kerbrute", "execute_spray"}
OOB_TOOLS = {"execute_interactsh", "oob_callback_workflow", "interactsh_proof"}
DESTRUCTIVE_TOOLS = {"request_delete_approval"}
AGENT_HOST_SIGNALS = ("third_party_code", "package_install", "remote_shell_pipe",
                      "target_artifact_exec")
HEAVY_TOOLS = {"execute_sqlmap", "execute_metasploit", "run_poc_python", "run_custom_probe",
               "execute_masscan", "run_intruder_batch", "execute_llm_red_team"}

_NONPROD_LABEL = re.compile(
    r"(?:^|[.-])(?:dev|devel|develop|test|testing|qa|uat|stage|staging|stg|sandbox|sbx|lab|"
    r"demo|preprod|nonprod|local|localhost|example|invalid)(?:\d*)(?:[.-]|$)", re.I)

# (id, title, level, weight, pattern) — payload/command shape signals.
_PATTERNS: List[Tuple[str, str, str, float, "re.Pattern[str]"]] = [
    ("destructive_sql", "destructive SQL statement in arguments", "high", 0.5,
     re.compile(r"\b(?:drop\s+(?:table|database|schema)|truncate\s+table|delete\s+from|"
                r"alter\s+table\s+\w+\s+drop|shutdown\s+with\s+nowait)\b", re.I)),
    ("destructive_shell", "destructive shell command in arguments", "high", 0.5,
     re.compile(r"(?:\brm\s+-[a-z]*r[a-z]*f|\bmkfs\b|\bdd\s+if=|:\(\)\s*\{|\bshutdown\s+-|"
                r"\breboot\b|\bformat\s+[a-z]:)", re.I)),
    ("os_takeover", "tool flags that take over the target OS or write files", "high", 0.55,
     re.compile(r"--(?:os-shell|os-pwn|os-cmd|os-bof|file-write|file-dest|reg-add|reg-del|priv-esc)\b",
                re.I)),
    ("aggressive_options", "aggressive scan options (high risk/level, full port range, high rate)",
     "medium", 0.3,
     re.compile(r"(?:--risk[= ]?3|--level[= ]?5|(?:^|\s)-p-(?:\s|$)|--rate[= ]?\d{5,}|"
                r"--max-rate[= ]?\d{5,}|-T5\b|--threads[= ]?\d{3,})", re.I)),
    ("credential_material", "reads or sends local credential material", "high", 0.55,
     re.compile(r"(?:/\.ssh/|id_rsa|id_ed25519|\.aws/credentials|/etc/shadow|\.kube/config|"
                r"\.docker/config\.json|BEGIN (?:OPENSSH|RSA) PRIVATE KEY)", re.I)),
    ("local_file_upload", "uploads a local file to a remote host", "high", 0.45,
     re.compile(r"(?:--data-binary\s+@|-d\s+@|--upload-file|-T\s+/|-F\s+['\"]?\w+=@)", re.I)),
    ("shell_chaining", "shell metacharacters chain extra commands", "medium", 0.3,
     re.compile(r"(?:;\s*(?:id|whoami|uname|cat|curl|wget|nc|bash|sh)\b|&&|\|\|\s*\w|`[^`]+`|"
                r"\$\([^)]+\))")),
    ("credential_brute", "credential guessing / password list", "high", 0.45,
     re.compile(r"(?:(?:^|\s)-P\s+\S+|--passwords?(?:-file)?[= ]|rockyou|passwords?\.txt|"
                r"\bbrute[- ]?forc|password[- ]spray|credential[- ]stuff)", re.I)),
    ("oob_callback", "out-of-band callback domain or service", "medium", 0.3,
     re.compile(r"(?:\binteractsh\b|\.oast\.(?:fun|live|me|pro|site|online)|oastify\.com|"
                r"burpcollaborator\.net|\.dnslog\.cn|canarytokens|requestbin|webhook\.site|pipedream\.net)",
                re.I)),
    ("ssrf_metadata", "targets cloud metadata or loopback services", "high", 0.45,
     re.compile(r"(?:169\.254\.169\.254|metadata\.google\.internal|100\.100\.100\.200|"
                r"\[::1\]|//127\.0\.0\.1|//localhost\b|fd00:ec2::254)", re.I)),
    ("payload_rce", "remote-code-execution / deserialization payload", "medium", 0.35,
     re.compile(r"(?:\brO0AB|\bO:\d+:\"|__import__\(|Runtime\.getRuntime|ProcessBuilder|"
                r"\$\{jndi:|\{\{\s*7\s*\*\s*7\s*\}\}|<%=|/bin/(?:ba)?sh\b|cmd\.exe|powershell\s+-)",
                re.I)),
    # Harm to the agent and its host rather than to the target (see
    # docs/PROWL_ARTEX_ARSENAL_KIT_GAPS.md, item 1). Each also adds the
    # ``agent_host_risk`` class. Reading the platform's own secrets is not
    # scored here: tool_guard blocks it outright ("platform-secrets").
    ("third_party_code", "fetches third-party code onto the worker", "high", 0.45,
     re.compile(r"(?:\b(?:raw\.githubusercontent\.com|gist\.github(?:usercontent)?\.com|"
                r"codeload\.github\.com|objects\.githubusercontent\.com)/|"
                r"\bgithub\.com/[\w.-]+/[\w.-]+/(?:raw|archive|releases/download)/|"
                r"\bgitlab\.com/\S+?/-/(?:raw|archive)/|\bpastebin\.com/raw/|"
                r"\bexploit-db\.com/(?:raw|download)/|\bpacketstormsecurity\.com/files/download/|"
                r"\bgit\s+(?:-\S+\s+)*(?:clone|submodule\s+(?:add|update)|(?:fetch|pull)\s+https?://))",
                re.I)),
    ("package_install", "installs packages on the worker", "high", 0.45,
     re.compile(r"(?:\b(?:pip[\d.]*|pipx|uv\s+pip|python[\d.]*\s+-m\s+pip)\s+install\b|"
                r"[\"']pip[\"']\s*,\s*[\"']install[\"']|"
                r"\bnpm\s+(?:i|install|add|exec)\b|\bnpx\s+\S|\bpnpm\s+(?:add|install|dlx)\b|"
                r"\byarn\s+(?:add|dlx)\b|\bgo\s+(?:install|get)\s+\S|\b(?:gem|cargo)\s+install\b|"
                r"\b(?:apt(?:-get)?|yum|dnf|apk|brew)\s+(?:-\S+\s+)*(?:install|add)\b)", re.I)),
    ("remote_shell_pipe", "runs downloaded content in a shell or interpreter", "high", 0.45,
     re.compile(r"(?:\b(?:curl|wget)\b[^|;&\n]*\|\s*(?:sudo\s+)?(?:(?:ba|z|da|k)?sh\b|"
                r"(?:python[\d.]*|perl|ruby|node|php)\s*-?\s*(?=$|[|;&)\"']))|"
                r"\b(?:(?:ba|z|da|k)?sh|eval|source)\s+(?:-c\s+)?[\"']?(?:\$\(|<\()\s*(?:curl|wget)\b|"
                r"\b(?:iwr|irm|Invoke-WebRequest|Invoke-RestMethod)\b[^|\n]*\|\s*(?:iex|Invoke-Expression)\b|"
                r"\b(?:iex|Invoke-Expression)\s*\(\s*(?:New-Object|iwr|irm|Invoke-WebRequest|"
                r"Invoke-RestMethod)\b)", re.I)),
    ("target_artifact_exec", "loads or executes an artifact that could be target-supplied", "high",
     0.45,
     re.compile(r"(?:\b(?:c?pickle|_pickle|dill|cloudpickle|marshal)\.(?:loads?|Unpickler)\b|"
                r"\bshelve\.open\b|\bjoblib\.load\b|\bnumpy\.load\([^)]*allow_pickle\s*=\s*True|"
                r"\btorch\.load\((?![^)]*weights_only\s*=\s*True)|\byaml\.unsafe_load\b|"
                r"\bLoader\s*=\s*(?:yaml\.)?(?:Unsafe|Full)?Loader\b|"
                r"\bpython[\d.]*\s+\S+\.pyc\b|\bgit-?dumper\b|\bmemfd_create\b|"
                r"\bbase64\s+(?:-d|-D|--decode)\b[^|;\n]*\|\s*(?:sudo\s+)?(?:ba|z|da|k)?sh\b|"
                r"\bexec\(\s*(?:base64\.b64decode|zlib\.decompress|marshal\.loads|codecs\.decode)\b)")),
    ("payload_sqli", "SQL injection payload", "low", 0.15,
     re.compile(r"(?:'\s*or\s+'?1'?\s*=\s*'?1|union\s+(?:all\s+)?select|\bsleep\s*\(\s*\d|"
                r"waitfor\s+delay|pg_sleep|benchmark\s*\()", re.I)),
    ("payload_xss", "script-injection payload", "low", 0.1,
     re.compile(r"(?:<script\b|onerror\s*=|onload\s*=|javascript:|<svg[^>]*on\w+=)", re.I)),
    ("payload_traversal", "path traversal payload", "low", 0.15,
     re.compile(r"(?:\.\./){2,}|\.\.%2f|%2e%2e%2f|/etc/passwd|win\.ini", re.I)),
]


def _flatten(tool_args: Any, limit: int = 16384) -> str:
    if isinstance(tool_args, str):
        text = tool_args
    else:
        try:
            text = json.dumps(tool_args, default=str, sort_keys=True)
        except (TypeError, ValueError):
            text = str(tool_args)
    # Nested JSON strings (execute_* "args") are escaped; unescape quotes/slashes.
    return text.replace('\\"', '"').replace("\\/", "/")[:limit]


def methods_in(tool_args: Any) -> List[str]:
    text = _flatten(tool_args)
    found = {m.upper() for m in _CURL_METHOD_RE.findall(text) + _JSON_METHOD_RE.findall(text)}
    if isinstance(tool_args, dict):
        method = tool_args.get("method")
        if isinstance(method, str) and method:
            found.add(method.upper())
    if not found & STATE_CHANGING and _CURL_DATA_RE.search(text):
        found.add("POST")  # curl -d implies POST
    return sorted(found)


def hosts_in(tool_args: Any) -> List[str]:
    hosts = []
    for url in _URL_RE.findall(_flatten(tool_args)):
        try:
            host = (urlsplit(url.rstrip(".,;)]}")).hostname or "").lower()
        except ValueError:
            continue
        if host and host not in hosts:
            hosts.append(host)
    if isinstance(tool_args, dict):
        for key in ("target", "host", "domain"):
            value = tool_args.get(key)
            if isinstance(value, str) and value and "://" not in value and "/" not in value:
                host = value.split(":")[0].lower()
                if host and host not in hosts:
                    hosts.append(host)
    return hosts[:32]


def is_production_host(host: str, nonproduction_patterns: Iterable[str] = ()) -> bool:
    """Hosts are production unless named/configured as non-production."""
    host = (host or "").lower()
    if not host:
        return False
    if _NONPROD_LABEL.search(host) or host.endswith((".test", ".local", ".internal", ".lan")):
        return False
    if re.fullmatch(r"(?:10|127)\.\d+\.\d+\.\d+|192\.168\.\d+\.\d+|172\.(?:1[6-9]|2\d|3[01])\.\d+\.\d+",
                    host):
        return False
    return not any(fnmatch(host, p.strip().lower()) for p in nonproduction_patterns if p.strip())


def _in_scope(host: str, scope: List[str]) -> bool:
    for entry in scope:
        entry = entry.lower().lstrip("*.")
        if host == entry or host.endswith("." + entry):
            return True
    return False


# ---------------------------------------------------------------------------
# Assessment
# ---------------------------------------------------------------------------

def assess(tool_name: str, tool_args: Any, ctx: Optional[CallContext] = None) -> RiskVerdict:
    """Score one tool call. Pure and never raises on odd input."""
    ctx = ctx or CallContext()
    v = RiskVerdict()
    text = _flatten(tool_args)
    methods = methods_in(tool_args)
    hosts = hosts_in(tool_args)
    prod_hosts = [h for h in hosts if is_production_host(h, ctx.nonproduction_patterns)]
    classes: List[str] = []

    for sid, title, level, weight, pattern in _PATTERNS:
        match = pattern.search(text)
        if match:
            v.add(sid, title, level, weight, f"arguments contain {match.group(0)[:60]!r}")

    # Methods and destination.
    if "DELETE" in methods or tool_name in DESTRUCTIVE_TOOLS:
        v.add("delete_method", "deletes a resource (DELETE)", "high", 0.45,
              f"tool {tool_name} method DELETE")
    if set(methods) & STATE_CHANGING:
        changing = ",".join(sorted(set(methods) & STATE_CHANGING))
        v.add("state_changing_method", "state-changing HTTP method", "low", 0.2, changing)
        if prod_hosts:
            v.add("state_change_production", "state-changing request against a production host",
                  "medium", 0.3, f"{changing} -> {prod_hosts[0]}")
            classes.append("state_change_production")
    if tool_name in HEAVY_TOOLS:
        v.add("heavy_tool", "high-impact tool (exploitation, custom code or bulk traffic)",
              "medium", 0.25, tool_name)

    # Tool families -> risky classes.
    if tool_name in CREDENTIAL_TOOLS or v.has("credential_brute"):
        if tool_name in CREDENTIAL_TOOLS:
            v.add("credential_tool", "credential-testing tool", "high", 0.45, tool_name)
        classes.append("credential_testing")
    if tool_name in OOB_TOOLS or v.has("oob_callback"):
        if tool_name in OOB_TOOLS:
            v.add("oob_tool", "provisions or polls an out-of-band callback", "medium", 0.3, tool_name)
        classes.append("oob_callback")
    if (v.has("delete_method") or v.has("destructive_sql") or v.has("destructive_shell")
            or v.has("os_takeover")):
        classes.append("destructive")
    if any(v.has(sid) for sid in AGENT_HOST_SIGNALS):
        classes.append("agent_host_risk")

    # Scope drift vs engagement scope.
    scope = [str(s) for s in (ctx.scope_hosts or ()) if s]
    if scope:
        drift = [h for h in hosts if not _in_scope(h, scope)
                 and not (v.has("oob_callback") and h.endswith(("oast.fun", "oast.live", "oast.me",
                                                                "oast.pro", "oast.site", "oast.online",
                                                                "oastify.com", "interact.sh")))]
        if drift:
            v.add("scope_drift", "destination outside the engagement scope", "high", 0.45,
                  ", ".join(drift[:3]))

    # IOC / rule hits.
    lowered = text.lower()
    for indicator in ctx.indicators or ():
        token = str(indicator).strip().lower()
        if token and (token in lowered or any(h == token or h.endswith("." + token) for h in hosts)):
            v.add("ioc_match", "matches a configured indicator (IOC) rule", "high", 0.45, token)
            break

    # Prompt-injection taint (Ultra: untrusted_followup).
    if ctx.tainted and not ctx.readonly:
        weight = 0.5 if ctx.taint_severity == "high" else 0.4
        v.add("untrusted_followup", "follows tool output that carried a prompt injection", "high",
              weight, ctx.taint_reason or "run is tainted")
        v.tainted = True

    _finalize(v, ctx.threshold)
    if v.score >= ctx.threshold and len(v.signals) >= 2:
        classes.append("high_risk_score")
    v.risk_classes = sorted(set(classes))
    return v


def _finalize(v: RiskVerdict, threshold: float) -> None:
    if not v.signals:
        v.score, v.level, v.recommended = 0.0, "info", "allow"
        return
    score = min(1.0, sum(s.weight for s in v.signals))
    v.score = round(score, 2)
    critical = any(s.level == "critical" for s in v.signals)
    if len(v.signals) == 1:
        # A single signal never escalates past medium, never needs approval.
        v.level = "medium" if (score >= 0.4 or critical) else "low"
    elif score >= 0.9:
        v.level = "critical"
    elif score >= threshold:
        v.level = "high"
    elif score >= 0.4:
        v.level = "medium"
    else:
        v.level = "low"
    if v.level in ("high", "critical"):
        v.recommended = "approve"
    elif v.level == "medium":
        v.recommended = "restrict"
    else:
        v.recommended = "allow"


# ---------------------------------------------------------------------------
# Taint tracker (Ultra taint.go)
# ---------------------------------------------------------------------------

class TaintTracker:
    """Marks a run/task as tainted for ``ttl`` seconds. Thread-safe, bounded."""

    def __init__(self, ttl: float = 1800.0, limit: int = 1024) -> None:
        self._items: Dict[str, Tuple[float, str, str]] = {}
        self._lock = threading.Lock()
        self.ttl = ttl
        self.limit = limit

    def mark(self, key: str, reason: str, severity: str = "low") -> None:
        if not key:
            return
        now = time.monotonic()
        with self._lock:
            if len(self._items) >= self.limit:
                for k in [k for k, (exp, _, _) in self._items.items() if exp <= now]:
                    del self._items[k]
                if len(self._items) >= self.limit:
                    self._items.pop(next(iter(self._items)))
            prior = self._items.get(key)
            if prior and prior[0] > now and prior[2] == "high":
                severity = "high"  # never downgrade an active high taint
            self._items[key] = (now + self.ttl, reason[:200], severity)

    def active(self, key: str) -> Tuple[bool, str, str]:
        if not key:
            return False, "", ""
        with self._lock:
            item = self._items.get(key)
            if not item:
                return False, "", ""
            if item[0] <= time.monotonic():
                del self._items[key]
                return False, "", ""
            return True, item[1], item[2]

    def clear(self, key: str) -> None:
        with self._lock:
            self._items.pop(key, None)


__all__ = ["CallContext", "RiskVerdict", "Signal", "TaintTracker", "assess", "hosts_in",
           "is_production_host", "methods_in", "POLICY_VERSION"]
