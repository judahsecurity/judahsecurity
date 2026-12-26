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

MAX_LEADS = 60
MAX_READ_LINES = 200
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
    "611": ("xxe", "injection"),
    "502": ("deserialization", "injection"),
    "601": ("open_redirect", "spa_client"),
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
    (r"xxe|xml", ("xxe", "injection")),
    (r"pickle|deserial|yaml\.load|marshal", ("deserialization", "injection")),
    (r"redirect", ("open_redirect", "spa_client")),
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
            cmd, cwd=source_dir, capture_output=True, text=True, timeout=timeout, check=False,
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


def lead_class(lead: Dict[str, Any]) -> tuple[str, str]:
    for cwe in lead.get("cwe_ids") or []:
        if str(cwe) in _CWE_CLASS:
            return _CWE_CLASS[str(cwe)]
    blob = f"{lead.get('rule_id', '')} {lead.get('message', '')}".lower()
    for pattern, mapped in _KEYWORD_CLASS:
        if re.search(pattern, blob):
            return mapped
    return "unclassified", "vuln_triage"


def route_hint(source_dir: str, path: str, line: int, *, window: int = 80) -> str:
    """Nearest route declaration at or above ``line`` in the same file."""
    try:
        file_path = _inside(source_dir, path)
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


# -- route inventory -------------------------------------------------------------
# Every route the code declares, with its method and an authentication hint,
# so unauthenticated-looking routes can be tested first (ARTEX
# sourceintel/extract.go). Regex extraction, no execution of the code.
_ROUTE_DECLS = (
    # Flask / FastAPI / Starlette: @app.get("/x"), @router.post("/x"), @app.route("/x", methods=[..])
    (re.compile(r"""@\w+(?:\.\w+)*\.(route|get|post|put|patch|delete|api_route)\(\s*['"]([^'"]+)['"]([^)]*)"""), "py"),
    # Express / Koa / Fastify / Hono: app.get('/x', ...)
    (re.compile(r"""\b(?:app|router|api|server|routes)\.(get|post|put|patch|delete|all)\(\s*['"`]([^'"`]+)['"`]"""), "js"),
    # Spring: @GetMapping("/x"), @RequestMapping(value="/x", method=..)
    (re.compile(r"""@(Get|Post|Put|Patch|Delete|Request)Mapping\(\s*(?:value\s*=\s*|path\s*=\s*)?['"]([^'"]+)['"]"""), "java"),
    # Go net/http, gin, echo, chi: r.GET("/x"), mux.HandleFunc("/x")
    (re.compile(r"""\.(HandleFunc|Handle|GET|POST|PUT|PATCH|DELETE)\(\s*"([^"]+)\""""), "go"),
    # Laravel: Route::get('/x', ...)
    (re.compile(r"""Route::(get|post|put|patch|delete|any|match)\(\s*['"]([^'"]+)['"]"""), "php"),
    # Django: path("x/", view)
    (re.compile(r"""\b(path|re_path)\(\s*r?['"]([^'"]*)['"]"""), "django"),
    # Rails: get "/x", to: ...
    (re.compile(r"""^\s*(get|post|put|patch|delete)\s+['"]([^'"]+)['"]"""), "rb"),
)
_AUTH_MARKERS = re.compile(
    r"""login_required|jwt_required|auth_required|requires_auth|permission_required|"""
    r"""Depends\(\s*(?:get_current_\w*user|require_\w+|verify_\w*token)|@auth\b|authenticate[d]?\(|"""
    r"""isAuthenticated|requireAuth|ensureAuth|passport\.authenticate|verifyToken|"""
    r"""@PreAuthorize|@Secured|@RolesAllowed|\[Authorize|middleware\(\s*['"]auth|"""
    r"""->middleware\(\s*['"]auth|before_action\s*:authenticate""", re.I)
_PUBLIC_MARKERS = re.compile(r"""AllowAnonymous|permitAll|@PermitAll|skip_before_action\s*:authenticate|"""
                             r"""public_route|no_auth|@public\b""", re.I)
_SOURCE_EXT = {".py", ".js", ".ts", ".tsx", ".jsx", ".mjs", ".go", ".java", ".kt", ".php", ".rb"}
_SKIP_DIRS = {"node_modules", "vendor", ".git", "dist", "build", "__pycache__", ".venv", "venv",
              "test", "tests", "spec", "__tests__", "migrations", "target"}
MAX_ROUTE_FILES = 3000
MAX_ROUTES = 2000


def _next_routes(relative: str) -> Optional[str]:
    """Next.js file routes: pages/api/x.ts -> /api/x; app/x/route.ts -> /x."""
    parts = relative.replace("\\", "/").split("/")
    if "pages" in parts and "api" in parts:
        tail = parts[parts.index("pages") + 1:]
        path = "/" + "/".join(tail)
        path = re.sub(r"\.(t|j)sx?$", "", path)
        return re.sub(r"/index$", "", path) or "/"
    if parts and re.match(r"route\.(t|j)s$", parts[-1]) and "app" in parts:
        tail = parts[parts.index("app") + 1:-1]
        tail = [seg for seg in tail if not (seg.startswith("(") and seg.endswith(")"))]
        return "/" + "/".join(tail)
    return None


def extract_routes(source_dir: str) -> List[Dict[str, Any]]:
    """Routes declared in the checkout: method, path, file, line, auth hint
    ("auth" when a guard is near the declaration, "public" when marked
    public, else "unknown")."""
    root = Path(source_dir)
    routes: List[Dict[str, Any]] = []
    files = 0
    for path in sorted(root.rglob("*")):
        if files >= MAX_ROUTE_FILES or len(routes) >= MAX_ROUTES:
            break
        if not path.is_file() or path.suffix not in _SOURCE_EXT:
            continue
        rel_parts = path.relative_to(root).parts
        if any(part in _SKIP_DIRS for part in rel_parts[:-1]):
            continue
        files += 1
        relative = "/".join(rel_parts)
        try:
            lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError:
            continue
        file_text = "\n".join(lines[:4000])
        nxt = _next_routes(relative)
        if nxt is not None:
            methods = re.findall(r"export\s+(?:async\s+)?function\s+(GET|POST|PUT|PATCH|DELETE)",
                                 file_text) or ["ANY"]
            for method in methods:
                routes.append(_route_row(method, nxt, relative, 1, file_text[:2000], file_text))
        last_decl = 0  # a guard above the previous route belongs to that route
        for number, line in enumerate(lines[:4000], start=1):
            for pattern, _lang in _ROUTE_DECLS:
                match = pattern.search(line)
                if not match:
                    continue
                verb, route = match.group(1), match.group(2)
                if not route or route.startswith(("http:", "https:")) or len(route) > 200:
                    continue
                method = verb.upper()
                if method in ("ROUTE", "API_ROUTE", "REQUEST", "HANDLEFUNC", "HANDLE", "ALL",
                              "ANY", "MATCH", "PATH", "RE_PATH"):
                    extra = match.group(3) if match.lastindex and match.lastindex >= 3 else line
                    found = re.findall(r"['\"](GET|POST|PUT|PATCH|DELETE)['\"]", extra or "", re.I)
                    method = found[0].upper() if found else "ANY"
                if not route.startswith("/"):
                    route = "/" + route
                window = "\n".join(lines[max(last_decl, number - 7):number + 2])
                routes.append(_route_row(method, route, relative, number, window, file_text))
                last_decl = number
                break
    seen, unique = set(), []
    for row in routes:
        key = (row["method"], row["path"], row["file"])
        if key not in seen:
            seen.add(key)
            unique.append(row)
    return unique


def _route_row(method: str, route: str, relative: str, line: int, window: str,
               file_text: str) -> Dict[str, Any]:
    if _PUBLIC_MARKERS.search(window):
        auth = "public"
    elif _AUTH_MARKERS.search(window):
        auth = "auth"
    else:
        auth = "unknown"
    params = re.findall(r"[:{<\[]([A-Za-z_][\w]*)", route)
    return {"method": method, "path": route, "file": relative, "line": line, "auth": auth,
            "params": params[:8]}


def rank_routes(routes: Sequence[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Unauthenticated-looking, parameterised and state-changing routes first."""
    def score(row: Dict[str, Any]) -> tuple:
        return (
            {"public": 0, "unknown": 1, "auth": 2}.get(row.get("auth"), 1),
            0 if row.get("params") else 1,
            0 if row.get("method") in ("POST", "PUT", "PATCH", "DELETE") else 1,
            row.get("path", ""),
        )
    return sorted(routes, key=score)


def ingest_route_hypotheses(brain: Any, routes: Sequence[Dict[str, Any]], *, base_url: str,
                            limit: int = 10) -> List[Any]:
    """Open hypotheses for unguarded-looking routes with parameters or writes."""
    from urllib.parse import urljoin

    from app.services.agent.engagement_brain import Hypothesis, _hyp_id, add_hypothesis

    added: List[Any] = []
    existing = {h.id for h in brain.hypotheses}
    for row in rank_routes(routes):
        if len(added) >= limit:
            break
        if row.get("auth") == "auth":
            continue
        if not (row.get("params") or row.get("method") in ("POST", "PUT", "PATCH", "DELETE")):
            continue
        concrete = re.sub(r"[:{<\[][A-Za-z_][\w]*[}>\]]?", "1", row["path"])
        target = urljoin(base_url.rstrip("/") + "/", concrete.lstrip("/")) if base_url else concrete
        hid = _hyp_id(brain.target, "source_route", row["method"], row["path"], row["file"])
        hyp = Hypothesis(
            id=hid,
            title=f"{row['method']} {row['path']} declares no visible auth guard ({row['auth']})",
            assumption=(f"Route declared at {row['file']}:{row['line']} has no authentication "
                        "decorator or middleware next to it; it may be reachable without a "
                        "session or by another user."),
            test=("Request it anonymously and as a second identity; compare with the owner's "
                  "response. Read the handler with read_source_file for guards applied elsewhere."),
            pass_criteria="Another identity or no session reaches data or actions it should not.",
            kill_criteria="Every unauthorised request is refused (401/403) or returns no protected data.",
            specialist="api_authz", priority="high" if row["auth"] == "public" else "medium",
            target=target, evidence=f"source {row['file']}:{row['line']}", source="source_route",
            parameter=",".join(row.get("params") or []),
        )
        if hid in existing:
            continue
        existing.add(hid)
        if add_hypothesis(brain, hyp):
            added.append(hyp)
    return added


def changed_files(source_dir: str, base: str, *, head: str = "HEAD") -> List[str]:
    """Files added or modified between ``base`` and ``head`` (merge-base diff)."""
    proc = subprocess.run(
        ["git", "-C", source_dir, "diff", "--name-only", "--diff-filter=ACMR", f"{base}...{head}"],
        capture_output=True, text=True, check=False, timeout=60,
    )
    if proc.returncode != 0:
        raise RuntimeError((proc.stderr or "git diff failed").strip()[:300])
    return [line.strip() for line in proc.stdout.splitlines() if line.strip()]


def changed_lines(source_dir: str, base: str, *, head: str = "HEAD") -> Dict[str, List[tuple]]:
    """Added or modified line ranges per file between ``base`` and ``head``."""
    proc = subprocess.run(
        ["git", "-C", source_dir, "diff", "-U0", "--no-color", "--diff-filter=ACMR", f"{base}...{head}"],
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
    from app.services.agent.engagement_brain import Hypothesis, add_hypothesis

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
        admitted = add_hypothesis(brain, Hypothesis(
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
        if admitted:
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
