"""Source-aware assessment: a source checkout next to the live target.

Static analysis results are leads, never findings. Each lead becomes a
hypothesis for the specialist that can prove it on the running application,
carrying the file, line and (when it can be read from the code) the HTTP route
that reaches the sink. Publication still needs the live proof and independent
verification; a source-only finding stays capped at medium by finding_gate.

Checkouts are only read from under AGENT_SOURCE_ROOT, a directory the operator
controls. A run names a checkout by its path relative to that root, so a model
or an API caller can never point the scanner at arbitrary host files.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import subprocess
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Sequence
from urllib.parse import urljoin
from app.core.subprocess_env import scanner_env

MAX_LEADS = 60
MAX_READ_LINES = 200
# x3: a checkout file larger than this is never loaded whole (read/grep/route hint).
MAX_SOURCE_FILE_BYTES = 2_000_000
_SKIP_DIRS = {".git", "node_modules", "vendor", "__pycache__", ".venv", "venv", "dist", "build"}
_TEXT_SUFFIXES = {
    ".py", ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".go", ".rb", ".java", ".kt",
    ".php", ".cs", ".rs", ".scala", ".swift", ".vue", ".svelte", ".html", ".erb",
    ".yml", ".yaml", ".json", ".toml", ".ini", ".cfg", ".conf", ".env", ".xml", ".sql",
}

# CWE → (vulnerability class, specialist that can prove it live).
_CWE_CLASS = {
    "89": ("sqli", "sqli"),
    "564": ("sqli", "sqli"),
    "943": ("nosql", "server_injection"),
    "78": ("command_injection", "server_injection"),
    "77": ("command_injection", "server_injection"),
    "94": ("code_injection", "server_injection"),
    "1336": ("ssti", "server_injection"),
    "22": ("path_traversal", "server_injection"),
    "23": ("path_traversal", "server_injection"),
    "79": ("xss", "xss"),
    "918": ("ssrf", "ssrf"),
    "611": ("xxe", "server_injection"),
    # v4: deserialization is a server-side sink (deepen, the server_injection
    # role); a server-side redirect is the open_redirect class, whose cells
    # go to injection (scoped_response_probe_assigned). A client-side
    # redirect sink is dom_open_redirect for spa_client (lead_class).
    "502": ("deserialization", "server_injection"),
    "601": ("open_redirect", "injection"),
    "352": ("csrf", "auth_logic"),
    "639": ("idor", "api_authz"),
    "284": ("access_control", "api_authz"),
    "285": ("access_control", "api_authz"),
    "862": ("access_control", "api_authz"),
    "863": ("access_control", "api_authz"),
    "287": ("authentication", "auth_logic"),
    "306": ("authentication", "auth_logic"),
    "347": ("jwt", "auth_logic"),
    "798": ("hardcoded_secret", "secrets_hunter"),
    "259": ("hardcoded_secret", "secrets_hunter"),
    "321": ("hardcoded_secret", "secrets_hunter"),
}
_KEYWORD_CLASS = (
    (r"nosql|mongo", ("nosql", "server_injection")),
    (r"sql|sqli", ("sqli", "sqli")),
    (r"command|exec|shell|subprocess|os-system", ("command_injection", "server_injection")),
    (r"template|ssti|jinja|render_template_string", ("ssti", "server_injection")),
    (r"xss|innerhtml|mark_safe|dangerouslyset|html_safe|direct-response-write", ("xss", "xss")),
    (r"path-traversal|traversal|directory", ("path_traversal", "server_injection")),
    (r"ssrf|request-forgery|urlopen", ("ssrf", "ssrf")),
    (r"xxe|xml", ("xxe", "server_injection")),
    (r"pickle|deserial|yaml\.load|marshal", ("deserialization", "server_injection")),
    (r"redirect", ("open_redirect", "injection")),
    (r"csrf", ("csrf", "auth_logic")),
    (r"jwt|signature", ("jwt", "auth_logic")),
    (r"auth|permission|authoriz|idor|owner", ("access_control", "api_authz")),
    (r"secret|password|token|credential|api-key|apikey", ("hardcoded_secret", "secrets_hunter")),
)

# Route declarations, searched upward from the sink to find the HTTP path
# that reaches it: Flask/FastAPI/Django/Express/Spring/Go/Rails.
_ROUTE_PATTERNS = (
    re.compile(r"""@\w+(?:\.\w+)*\.(?:route|get|post|put|patch|delete|api_route)\(\s*['"]([^'"]+)['"]"""),
    re.compile(r"""\b(?:app|router|api|server)\.(?:get|post|put|patch|delete|all|use)\(\s*['"`]([^'"`]+)['"`]"""),
    re.compile(r"""@(?:Get|Post|Put|Patch|Delete|Request)Mapping\(\s*(?:value\s*=\s*|path\s*=\s*)?['"]([^'"]+)['"]"""),
    re.compile(r"""\bpath\(\s*['"]([^'"]*)['"]"""),
    re.compile(r"""\.(?:HandleFunc|Handle|GET|POST|PUT|PATCH|DELETE)\(\s*"([^"]+)\""""),
    re.compile(r"""^\s*(?:get|post|put|patch|delete)\s+['"]([^'"]+)['"]"""),
)

_SEVERITY = {"ERROR": "high", "WARNING": "medium", "INFO": "low"}


class SourceAccessError(ValueError):
    pass


def source_root() -> Optional[Path]:
    from app.core.config import settings

    root = str(getattr(settings, "AGENT_SOURCE_ROOT", "") or "").strip()
    return Path(root).resolve() if root else None


def resolve_source_dir(ref: str, *, root: Optional[Path] = None) -> str:
    """Return the absolute checkout for ``ref``, which must sit under the root."""
    root = root if root is not None else source_root()
    if root is None:
        raise SourceAccessError("Source-aware runs are disabled: AGENT_SOURCE_ROOT is not set")
    ref = (ref or "").strip()
    if not ref or os.path.isabs(ref) or "\x00" in ref:
        raise SourceAccessError("source_ref must be a path relative to AGENT_SOURCE_ROOT")
    path = (root / ref).resolve()
    if path != root and root not in path.parents:
        raise SourceAccessError("source_ref escapes AGENT_SOURCE_ROOT")
    if not path.is_dir():
        raise SourceAccessError(f"source checkout {ref!r} not found under AGENT_SOURCE_ROOT")
    return str(path)


def _inside(source_dir: str, relative: str) -> Path:
    base = Path(source_dir).resolve()
    rel = (relative or "").strip().lstrip("/")
    path = (base / rel).resolve()
    if path != base and base not in path.parents:
        raise SourceAccessError("path escapes the source checkout")
    return path


def _relative(source_dir: str, path: str) -> str:
    base = Path(source_dir).resolve()
    try:
        return str(Path(path).resolve().relative_to(base))
    except ValueError:
        return str(path)


# ---------------------------------------------------------------------------
# Scanning
# ---------------------------------------------------------------------------

def semgrep_available() -> bool:
    return shutil.which("semgrep") is not None


def run_semgrep(
    source_dir: str,
    paths: Optional[Sequence[str]] = None,
    *,
    config: str = "",
    timeout: int = 300,
) -> Dict[str, Any]:
    """Run semgrep over the checkout (or only ``paths`` inside it)."""
    if not semgrep_available():
        return {"error": "semgrep is not installed", "results": []}
    if not config:
        from app.core.config import settings

        config = str(getattr(settings, "AGENT_SOURCE_SEMGREP_CONFIG", "") or "p/default")
    targets = [str(_inside(source_dir, p)) for p in (paths or [])] or [source_dir]
    targets = [t for t in targets if os.path.exists(t)]
    if not targets:
        return {"results": [], "note": "no changed files exist in the checkout"}
    cmd = [
        "semgrep", "scan", "--json", "--metrics=off", "--disable-version-check",
        "--timeout", "30", "--config", config, *targets,
    ]
    try:
        proc = subprocess.run(
            cmd, env=scanner_env(cmd), cwd=source_dir, capture_output=True, text=True, timeout=timeout, check=False,
        )
    except subprocess.TimeoutExpired:
        return {"error": f"semgrep timed out after {timeout}s", "results": []}
    try:
        data = json.loads(proc.stdout or "{}")
    except ValueError:
        return {"error": (proc.stderr or "semgrep returned no JSON")[:500], "results": []}
    if proc.returncode not in (0, 1) and not data.get("results"):
        reasons = [str(e.get("message") or "") for e in data.get("errors") or [] if isinstance(e, dict)]
        tail = (proc.stderr or "").strip().splitlines()[-1:] or [f"semgrep exit {proc.returncode}"]
        return {"error": ("; ".join(r for r in reasons if r) or tail[0])[:500], "results": []}
    return data


def parse_semgrep(data: Dict[str, Any], source_dir: str) -> List[Dict[str, Any]]:
    leads: List[Dict[str, Any]] = []
    for row in (data or {}).get("results") or []:
        if not isinstance(row, dict):
            continue
        extra = row.get("extra") or {}
        meta = extra.get("metadata") or {}
        cwes = meta.get("cwe") or []
        if isinstance(cwes, str):
            cwes = [cwes]
        cwe_ids = sorted({m for c in cwes for m in re.findall(r"CWE-(\d+)", str(c))})
        lead = {
            "rule_id": str(row.get("check_id") or "semgrep"),
            "path": _relative(source_dir, str(row.get("path") or "")),
            "line": int(((row.get("start") or {}).get("line")) or 0),
            "end_line": int(((row.get("end") or {}).get("line")) or 0),
            "message": " ".join(str(extra.get("message") or "").split())[:500],
            "severity": _SEVERITY.get(str(extra.get("severity") or "").upper(), "medium"),
            "snippet": str(extra.get("lines") or "")[:400],
            "cwe_ids": cwe_ids,
            "owasp": ", ".join(meta.get("owasp") or [])[:120] if isinstance(meta.get("owasp"), list) else str(meta.get("owasp") or "")[:120],
            "tool": "semgrep",
        }
        lead["vulnerability_class"], lead["specialist"] = lead_class(lead)
        leads.append(lead)
    return leads


# A redirect sink in client code (location assignment, window.open, a DOM
# rule) is the client-side class, which spa_client proves in a browser.
_CLIENT_REDIRECT = re.compile(
    r"\bdom\b|dom[-_]|window\.location|location\.(?:href|assign|replace)|window\.open"
    r"|client[-_]side|\.(?:jsx|tsx|vue|svelte|html?)\b")


def lead_class(lead: Dict[str, Any]) -> tuple[str, str]:
    mapped: tuple[str, str] | None = None
    for cwe in lead.get("cwe_ids") or []:
        if str(cwe) in _CWE_CLASS:
            mapped = _CWE_CLASS[str(cwe)]
            break
    blob = f"{lead.get('rule_id', '')} {lead.get('message', '')}".lower()
    if mapped is None:
        mapped = next((route for pattern, route in _KEYWORD_CLASS if re.search(pattern, blob)),
                      ("unclassified", "vuln_triage"))
    if mapped[0] == "open_redirect" and _CLIENT_REDIRECT.search(
            f"{blob} {lead.get('path', '')} {lead.get('snippet', '')}".lower()):
        return "dom_open_redirect", "spa_client"
    return mapped


def route_hint(source_dir: str, path: str, line: int, *, window: int = 80) -> str:
    """Nearest route declaration at or above ``line`` in the same file."""
    try:
        file_path = _inside(source_dir, path)
        if not file_path.is_file() or file_path.stat().st_size > MAX_SOURCE_FILE_BYTES:
            return ""
        lines = file_path.read_text(errors="replace").splitlines()
    except (OSError, SourceAccessError):
        return ""
    start = max(0, min(line, len(lines)) - 1)
    for index in range(start, max(-1, start - window), -1):
        for pattern in _ROUTE_PATTERNS:
            match = pattern.search(lines[index])
            if match:
                return "/" + match.group(1).lstrip("^").rstrip("$").lstrip("/")
    return ""


def changed_files(source_dir: str, base: str, *, head: str = "HEAD") -> List[str]:
    """Files added or modified between ``base`` and ``head`` (merge-base diff)."""
    proc = subprocess.run(
        ["git", "-C", source_dir, "diff", "--name-only", "--diff-filter=ACMR", f"{base}...{head}"], env=scanner_env("git"),
        capture_output=True, text=True, check=False, timeout=60,
    )
    if proc.returncode != 0:
        raise RuntimeError((proc.stderr or "git diff failed").strip()[:300])
    return [line.strip() for line in proc.stdout.splitlines() if line.strip()]


def changed_lines(source_dir: str, base: str, *, head: str = "HEAD") -> Dict[str, List[tuple]]:
    """Added or modified line ranges per file between ``base`` and ``head``."""
    proc = subprocess.run(
        ["git", "-C", source_dir, "diff", "-U0", "--no-color", "--diff-filter=ACMR", f"{base}...{head}"], env=scanner_env("git"),
        capture_output=True, text=True, check=False, timeout=60,
    )
    if proc.returncode != 0:
        raise RuntimeError((proc.stderr or "git diff failed").strip()[:300])
    ranges: Dict[str, List[tuple]] = {}
    current = ""
    for line in proc.stdout.splitlines():
        if line.startswith("+++ "):
            current = line[6:] if line.startswith("+++ b/") else ""
        elif line.startswith("@@") and current:
            match = re.search(r"\+(\d+)(?:,(\d+))?", line)
            if match:
                start, count = int(match.group(1)), int(match.group(2) or 1)
                if count:
                    ranges.setdefault(current, []).append((start, start + count - 1))
    return ranges


def in_changed_lines(lead: Dict[str, Any], ranges: Dict[str, List[tuple]]) -> bool:
    start = int(lead.get("line") or 0)
    end = int(lead.get("end_line") or start)
    return any(start <= hi and end >= lo for lo, hi in ranges.get(str(lead.get("path")), []))


def scan_source(
    source_dir: str,
    paths: Optional[Sequence[str]] = None,
    *,
    config: str = "",
    timeout: int = 300,
) -> Dict[str, Any]:
    data = run_semgrep(source_dir, paths, config=config, timeout=timeout)
    leads = parse_semgrep(data, source_dir)
    for lead in leads:
        lead["route"] = route_hint(source_dir, lead["path"], lead["line"])
    order = {"high": 0, "medium": 1, "low": 2}
    leads.sort(key=lambda r: (order.get(r["severity"], 3), r["path"], r["line"]))
    return {"leads": leads, "error": data.get("error", ""), "scanned": list(paths or []) or ["."]}


# ---------------------------------------------------------------------------
# Leads → hypotheses
# ---------------------------------------------------------------------------

def lead_id(lead: Dict[str, Any]) -> str:
    blob = f"{lead.get('rule_id')}|{lead.get('path')}|{lead.get('line')}"
    return "src-" + hashlib.sha256(blob.encode()).hexdigest()[:12]


def ingest_source_leads(
    brain: Any,
    leads: Iterable[Dict[str, Any]],
    *,
    base_url: str,
    limit: int = MAX_LEADS,
) -> List[str]:
    """Add one open hypothesis per new lead; return the new hypothesis ids."""
    from app.services.agent.engagement_brain import Hypothesis

    known = {h.id for h in brain.hypotheses}
    added: List[str] = []
    for lead in leads:
        if len(added) >= limit:
            break
        hid = lead_id(lead)
        if hid in known:
            continue
        cls = lead.get("vulnerability_class") or "unclassified"
        route = lead.get("route") or ""
        target = urljoin(base_url.rstrip("/") + "/", route.lstrip("/")) if (base_url and route) else base_url
        location = f"{lead.get('path')}:{lead.get('line')}"
        where = f" reached via {route}" if route else ""
        brain.hypotheses.append(Hypothesis(
            id=hid,
            title=f"Source lead: {cls} at {location}{where}"[:200],
            assumption=(
                f"Static analysis ({lead.get('rule_id')}) flags {location}: "
                f"{lead.get('message') or cls}. The code may be reachable from the live app."
            )[:600],
            test=(
                "Read the code with read_source_file to find the handler, its inputs and any "
                "guard, then exercise that input on the live target"
                + (f" at {route}" if route else "")
                + " with a class-specific proof."
            ),
            pass_criteria=f"A live request through the flagged code demonstrates {cls}",
            kill_criteria=(
                "The code is unreachable, input is sanitized or guarded before the sink, "
                "or the live endpoint does not exhibit the behavior"
            ),
            specialist=str(lead.get("specialist") or "vuln_triage"),
            status="open",
            priority={"high": "high", "medium": "medium"}.get(str(lead.get("severity")), "low"),
            target=target,
            evidence=f"source:{location} {lead.get('rule_id')} {lead.get('snippet', '')}"[:600],
            source="source",
            observation_id=hid,
            cwe_ids=[f"CWE-{c}" for c in (lead.get("cwe_ids") or [])],
            owasp=str(lead.get("owasp") or ""),
        ))
        known.add(hid)
        added.append(hid)
    return added


# ---------------------------------------------------------------------------
# Reading the checkout (for specialists tracing a lead)
# ---------------------------------------------------------------------------

def read_source_file(source_dir: str, path: str, start_line: int = 1, lines: int = 80) -> Dict[str, Any]:
    file_path = _inside(source_dir, path)
    if not file_path.is_file():
        return {"error": f"{path} is not a file in the checkout"}
    if file_path.suffix.lower() not in _TEXT_SUFFIXES and file_path.name not in ("Dockerfile", "Makefile"):
        return {"error": f"{path} is not a recognized source file"}
    if file_path.stat().st_size > MAX_SOURCE_FILE_BYTES:
        return {"error": f"{path} is larger than {MAX_SOURCE_FILE_BYTES} bytes; use grep_source"}
    text = file_path.read_text(errors="replace").splitlines()
    start = max(1, int(start_line or 1))
    count = max(1, min(int(lines or 80), MAX_READ_LINES))
    chunk = text[start - 1:start - 1 + count]
    return {
        "path": _relative(source_dir, str(file_path)),
        "start_line": start,
        "end_line": start + len(chunk) - 1,
        "total_lines": len(text),
        "content": "\n".join(f"{start + i:>5}  {line}" for i, line in enumerate(chunk)),
    }


def grep_source(source_dir: str, pattern: str, *, max_results: int = 40) -> Dict[str, Any]:
    try:
        regex = re.compile(pattern or "", re.IGNORECASE)
    except re.error as exc:
        return {"error": f"invalid regex: {exc}"}
    base = Path(source_dir).resolve()
    matches: List[Dict[str, Any]] = []
    limit = max(1, min(int(max_results or 40), 200))
    for dirpath, dirnames, filenames in os.walk(base):
        dirnames[:] = sorted(d for d in dirnames if d not in _SKIP_DIRS)
        for name in sorted(filenames):
            path = Path(dirpath) / name
            if path.suffix.lower() not in _TEXT_SUFFIXES:
                continue
            try:
                # x3: a symlinked file may point outside the checkout; never
                # follow it (os.walk already skips symlinked directories).
                if path.is_symlink():
                    continue
                real = path.resolve()
                if real != base and base not in real.parents:
                    continue
                if path.stat().st_size > 1_000_000:
                    continue
                for number, line in enumerate(path.read_text(errors="replace").splitlines(), 1):
                    if regex.search(line):
                        matches.append({
                            "path": str(path.relative_to(base)), "line": number,
                            "text": line.strip()[:240],
                        })
                        if len(matches) >= limit:
                            return {"matches": matches, "truncated": True}
            except OSError:
                continue
    return {"matches": matches, "truncated": False}


# ---------------------------------------------------------------------------
# SARIF for headless / CI use
# ---------------------------------------------------------------------------

_LEVEL = {"critical": "error", "high": "error", "medium": "warning", "low": "note", "info": "note"}


def leads_to_sarif(leads: Sequence[Dict[str, Any]], *, tool_version: str = "0.1.0") -> Dict[str, Any]:
    rules: Dict[str, Dict[str, Any]] = {}
    results: List[Dict[str, Any]] = []
    for lead in leads:
        rid = str(lead.get("rule_id") or "prowl-source")
        if rid not in rules:
            rule: Dict[str, Any] = {
                "id": rid,
                "shortDescription": {"text": (lead.get("message") or rid)[:200]},
                "properties": {"vulnerability_class": lead.get("vulnerability_class", "")},
            }
            if lead.get("cwe_ids"):
                rule["properties"]["tags"] = [f"CWE-{c}" for c in lead["cwe_ids"]]
            rules[rid] = rule
        region: Dict[str, Any] = {"startLine": max(1, int(lead.get("line") or 1))}
        if lead.get("end_line"):
            region["endLine"] = max(region["startLine"], int(lead["end_line"]))
        result: Dict[str, Any] = {
            "ruleId": rid,
            "level": _LEVEL.get(str(lead.get("severity") or "").lower(), "warning"),
            "message": {"text": (lead.get("message") or rid)
                        + (f" (reachable via {lead['route']})" if lead.get("route") else "")},
            "locations": [{"physicalLocation": {
                "artifactLocation": {"uri": str(lead.get("path") or "")},
                "region": region,
            }}],
            "partialFingerprints": {"prowlLead/v1": lead_id(lead)},
            "properties": {k: lead[k] for k in ("severity", "route", "verified", "specialist")
                           if lead.get(k)},
        }
        results.append(result)
    return {
        "version": "2.1.0",
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "runs": [{
            "tool": {"driver": {
                "name": "Prowl",
                "version": tool_version,
                "informationUri": "https://github.com/judahsecurity/judahsecurity",
                "rules": list(rules.values()),
            }},
            "results": results,
        }],
    }
