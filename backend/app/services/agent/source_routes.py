"""Grey-box route inventory from a run's source checkout (E97).

Reads the checkout as text and lists the HTTP routes it declares, with the
method, path template, handler and file:line, then decides per route whether
an authentication guard and a role check apply. Nothing in the checkout is
executed, imported or built: every framework is read with bounded regular
expressions and brace/indent scanning.

Repository content is untrusted. The walk never follows symbolic links (file
or directory), opens files with ``O_NOFOLLOW``, re-checks that every path
stays under the checkout, skips binary and oversized files, and stops at fixed
file, byte and route limits with a truncation note. Names, paths and evidence
strings taken from the code are data: callers frame them before a model sees
them (``source_surface.planner_block``).

Frameworks: Express, Koa (router), Fastify, NestJS, Next.js (pages/api and
app route handlers), Flask, FastAPI, Django (urls.py, DRF routers and
permission classes), Spring MVC / JAX-RS (plus Spring Security matcher
rules), Rails (config/routes.rb and controller callbacks), Laravel
(routes/*.php and controller middleware), Go net/http, gin, echo, chi and
gorilla/mux, ASP.NET Core (attribute routing and minimal APIs).

Auth decisions are hints read from code, never proof; a route flagged
unauthenticated is a test to run, not a finding.
"""

from __future__ import annotations

import hashlib
import os
import posixpath
import re
import stat
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, Iterable, List, Optional, Sequence, Tuple

MAX_FILES = 4000            # candidate source files read
MAX_FILE_BYTES = 512_000    # per file
MAX_TOTAL_BYTES = 48_000_000
MAX_DIRS = 20_000
MAX_DEPTH = 24
MAX_ROUTES = 2500
MAX_PARAMS = 16             # per route
MAX_EVIDENCE = 4            # per route and kind
MAX_BODY_LINES = 160        # handler body scan

_SKIP_DIRS = {
    "node_modules", "vendor", "__pycache__", ".venv", "venv", "env", "dist", "build",
    "target", "bin", "obj", "coverage", ".next", ".nuxt", "out", "site-packages",
    "bower_components", "third_party", "migrations", "storage", "tmp", "log", "logs",
}
_TEST_DIR = re.compile(r"(?:^|/)(?:tests?|spec|specs|__tests__|e2e|cypress|fixtures|examples?)(?:/|$)")
_SUFFIX_LANG = {
    ".py": "python", ".js": "js", ".mjs": "js", ".cjs": "js", ".jsx": "js", ".ts": "js",
    ".tsx": "js", ".java": "java", ".kt": "java", ".rb": "ruby", ".php": "php",
    ".go": "go", ".cs": "csharp",
}
_SETTINGS_NAMES = {"settings.py", "base.py", "production.py", "common.py"}

# Stands in for a mount prefix that is not a literal (settings.API_PREFIX,
# f"{BASE}/x", `${base}/x`): the route path is a suffix of the real one.
_UNRESOLVED = "\x01"

HTTP_METHODS = ("GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS")
_STATE_CHANGING = {"POST", "PUT", "PATCH", "DELETE", "ANY"}


# ---------------------------------------------------------------------------
# Guard vocabulary
# ---------------------------------------------------------------------------

# Markers that make a route explicitly public (checked first).
_PUBLIC = re.compile(
    r"(?i)(?:allow_?any\b|AllowAnonymous|permit_?all|PermitAll|\bpublic\s*\(|@Public\b|"
    r"isPublic|IS_PUBLIC|skip_?auth|no_?auth\b|auth\.optional|optional_?auth|"
    r"skip_before_action\s+:authenticate|without_?auth|anonymous_?allowed|csrf_exempt\b)")
# Something that authenticates the caller.
_AUTH = re.compile(
    r"(?i)(?:auth(?!or\b)|login_?required|LoginRequired|jwt|token_?required|"
    r"require_?(?:user|login|session|signin|signed_?in)|ensure_?(?:logged|auth|signed)|"
    r"is_?authenticated|IsAuthenticated|passport|session_?required|protect(?:ed)?\b|"
    r"\bguard|Guard\b|verify_?(?:user|token|session|jwt)|current_?user|get_?current|"
    r"sanctum|signed_?in|logged_?in|requires?_?login|bearer|api_?key|apikey|"
    r"http_basic|basic_?auth|verified\b|Authorize\b|RequireAuthorization|\[Authorize|"
    r"authenticated\(\)|\.authenticated\b|\brequires?_[a-z]\w*|\bensure_[a-z]\w*|"
    r"\bcheck_(?:auth|user|access|login|token|session)\w*|\bverify_[a-z]\w*|"
    r"\b(?:get_|load_)?(?:current|logged_in|authenticated)_(?:user|account|principal)\b)")
# Something that checks a role, permission or policy.
_ROLE = re.compile(
    r"(?i)(?:admin|\broles?\b|roles?_?required|Roles\(|permissions?[_-]?(?:required|guard|check)|"
    r"PermissionRequired|PermissionsGuard|has_?permission|check_?permission|require_?permission|"
    r"permission:|\bperms?\b|has_?perm|is_?staff|superuser|is_?superuser|"
    r"(?<![\[\w])authori[sz]e(?:[!(\s]|_resource|$)|load_and_authorize|verify_authorized|"
    r"Authorize\(\s*(?:Roles|Policy)|RequireAuthorization\(\s*\"|polic(?:y|ies)|\bscopes?\b|can:|"
    r"\bcan\(|ability|\bacl\b|rbac|privilege|hasRole|hasAnyRole|hasAuthority|"
    r"hasAnyAuthority|PreAuthorize|PostAuthorize|Secured|RolesAllowed|IsAdminUser|"
    r"DjangoModelPermissions|user_passes_test|staff_member_required|require_?role|"
    r"check_?role|access_?control|owner_?only|IsOwner|RolesGuard|\bgate\b|Gate::|"
    r"\b(?:require|requires|has|is)_?(?:analyst|editor|manager|moderator|owner|viewer|member|"
    r"operator|support|staff)\b)")

# In-handler checks (the handler body, not its decorators).
_BODY_AUTH = re.compile(
    r"(?:\bcurrent_user\b|request\.user\b|req\.user\b|ctx\.state\.user|req\.session\.user|"
    r"getServerSession|getSession\(|getToken\(|\bauth\(\)|User\.Identity|HttpContext\.User|"
    r"SecurityContextHolder|Auth::(?:user|check|id)|auth\(\)->|\$request->user\(\)|"
    r"c\.Get\(\"user|is_authenticated|isAuthenticated\(|abort\(\s*401|status\(\s*401|"
    r"HTTP_401|status_code\s*=\s*401|StatusUnauthorized|Unauthorized\(|NotAuthenticated|"
    r"authenticate_user!|ensure_logged_in)")
_BODY_ROLE = re.compile(
    r"(?:is_admin|isAdmin|is_staff|is_superuser|\.role\b|\broles?\s*(?:==|!=|===|\.includes|"
    r"\.include\?|\.contains|\bin\b)|has_perm|has_role|hasRole|IsInRole|\bcan\?|\bcannot\?|"
    r"\bauthorize[!( ]|Gate::|->can\(|->authorize\(|policy\(|abort_unless|abort_if|"
    r"PermissionDenied|StatusForbidden|status\(\s*403|abort\(\s*403|HTTP_403|"
    r"status_code\s*=\s*403|Forbid\(|ForbiddenException|AccessDenied|require_role|check_permission)")
_BODY_OWNER = re.compile(
    r"(?i)(?:owner(?:_id|Id)?\s*(?:==|!=|===|!==|\.equals)|(?:user_?id|userId|created_?by|author_?id)\s*"
    r"(?:==|!=|===|!==)|\.filter\(\s*(?:user|owner|account)\s*=|where\(\s*['\"]?(?:user_?id|owner)|"
    r"current_user\.\w+\.(?:find|get)|request\.user\.\w+_set|\.owned_by|belongs_?to\?|policy_scope)")

_ADMIN_PATH = re.compile(
    r"(?i)(?:^|/)(?:admin\w*|administrat\w*|manage(?:ment|r)?|internal|staff|superuser|sudo|"
    r"backoffice|back-office|console|ops|debug|impersonat\w*|roles?|permissions?|"
    r"privileges?|system|settings/global|config(?:uration)?|actuator|metrics|maintenance)(?:/|$|\{)")
_ADMIN_HANDLER = re.compile(r"(?i)(?:^|[._:#])(?:admin|staff|superuser|sudo|impersonat|"
                            r"set_?role|grant|promote|ban_?user|delete_?user)")
_EXPECTED_PUBLIC = re.compile(
    r"(?i)(?:^|/)(?:login|log-in|signin|sign-in|sign_in|logout|signout|register|signup|"
    r"sign-up|sign_up|health\w*|status|ping|ready|live|version|static|assets|public|"
    r"favicon|robots|sitemap|docs|swagger|openapi|redoc|password[-_/]?(?:reset|forgot)|"
    r"forgot\w*|reset[-_]?password|verify[-_]?email|confirm[-_]?email|callback|oauth|sso|saml|\.well-known|"
    r"csrf|captcha|token|refresh)(?:/|$|\.|\{)|^/$")

_OBJECT_PARAM = re.compile(
    r"(?i)(?:^(?:id|pk|uuid|guid|slug|key|handle|username|user|account|order|invoice|"
    r"document|doc|file|project|team|org|organization|tenant|item|post|comment|message|"
    r"ticket|report|customer|profile|photo|record)$|(?:_|-)(?:id|pk|uuid|guid|key|no|num)$|"
    r"[a-z0-9](?:Id|ID|Uuid|UUID|Key)$)")

_TYPE_SHAPE = {
    "int": "positive_integer", "integer": "positive_integer", "long": "positive_integer",
    "number": "positive_integer", "digits": "positive_integer", "uuid": "uuid",
    "guid": "uuid", "path": "file_path", "float": "decimal", "decimal": "decimal",
    "double": "decimal",
}


# Decorators/attributes that document or route but never enforce anything.
_NEUTRAL = re.compile(
    r"^\s*(?:@\s*(?:Api\w*|HttpCode|Header|Render|Redirect|Version|Summary|Operation|Tags?|"
    r"Schema|Responses?|Produces|Consumes|Deprecated|Override|Transactional|Valid|Validated|"
    r"CrossOrigin|ResponseStatus|ExceptionHandler|Bean|Autowired|Inject|Get|Post|Put|Patch|"
    r"Delete|All|Options|Head|Controller|RestController|RequestMapping|GetMapping|PostMapping|"
    r"PutMapping|PatchMapping|DeleteMapping|Path|Description|Swagger\w*|OpenAPI\w*|Doc\w*|"
    r"extend_schema\w*|swagger_auto_schema|cache\w*|ratelimit|limiter\.\w+|"
    r"[\w.]+\.(?:route|get|post|put|patch|delete|api_route|websocket|head|options))\b|"
    r"\[\s*(?:Http\w+|Route|Produces\w*|Consumes|ApiExplorerSettings|ApiController|"
    r"SwaggerOperation|ProducesResponseType|Tags)\b)")
_AUTH_NEUTRAL = re.compile(r"passport\.(?:initialize|session)\(\)|cookieParser\(|express\.json\(|"
                           r"oauth_?callback|author(?:s|Routes|Router)?\b")


def classify_guard(text: str) -> Tuple[bool, bool, bool]:
    """(authenticates, checks_role, explicitly_public) for a guard expression."""
    text = str(text or "")
    if _NEUTRAL.match(text):
        return False, False, False
    text = _AUTH_NEUTRAL.sub(" ", text)
    public = bool(_PUBLIC.search(text))
    role = bool(_ROLE.search(text))
    auth = bool(_AUTH.search(text)) or role
    return auth and not public, role and not public, public


# ---------------------------------------------------------------------------
# Data model
# ---------------------------------------------------------------------------

@dataclass
class Guard:
    auth: bool
    role: bool
    public: bool
    evidence: str


@dataclass
class Route:
    method: str
    path: str
    file: str
    line: int
    framework: str
    handler: str = ""
    raw_path: str = ""
    params: List[Dict[str, str]] = field(default_factory=list)
    guards: List[Guard] = field(default_factory=list)
    handler_file: str = ""
    handler_line: int = 0
    handler_end: int = 0
    body: str = ""
    group: str = ""          # framework family for global rules
    defaults_guarded: bool = False
    prefix_unresolved: bool = False   # a mount prefix was not a literal

    def add_guard(self, text: str, where: str, *, label: str = "") -> None:
        auth, role, public = classify_guard(text)
        if not (auth or role or public):
            return
        snippet = " ".join(str(label or text).split())[:80]
        self.guards.append(Guard(auth, role, public, f"{where} {snippet}".strip()))


@dataclass
class PathRule:
    """A path-pattern security rule (Spring Security matchers, Next.js middleware)."""
    regex: Any
    method: str
    auth: bool
    role: bool
    public: bool
    evidence: str


@dataclass
class Extraction:
    files: Dict[str, List[str]]
    routes: List[Route] = field(default_factory=list)
    notes: List[str] = field(default_factory=list)
    truncated: bool = False
    rules: Dict[str, List[PathRule]] = field(default_factory=dict)
    global_guards: Dict[str, List[Guard]] = field(default_factory=dict)
    frameworks: set = field(default_factory=set)
    func_index: Dict[str, List[Tuple[str, int]]] = field(default_factory=dict)

    def add(self, route: Route) -> Optional[Route]:
        if len(self.routes) >= MAX_ROUTES:
            if not self.truncated:
                self.notes.append(f"route limit {MAX_ROUTES} reached; later routes were not listed")
            self.truncated = True
            return None
        if _UNRESOLVED in route.path or _UNRESOLVED in route.raw_path:
            route.prefix_unresolved = True
            route.path = route.path.replace(_UNRESOLVED, "")
        if not route.path.startswith("/"):
            route.path = "/" + route.path
        route.path = re.sub(r"/{2,}", "/", route.path)
        if not route.params:
            route.params = path_params(route.path)
        self.routes.append(route)
        self.frameworks.add(route.framework)
        return route

    def add_global(self, group: str, text: str, where: str) -> None:
        auth, role, public = classify_guard(text)
        if auth or role:
            self.global_guards.setdefault(group, []).append(
                Guard(auth, role, False, f"{where} {' '.join(text.split())[:80]}"))


# ---------------------------------------------------------------------------
# Walking the checkout (no symlinks, bounded)
# ---------------------------------------------------------------------------

def _read_bounded(path: str) -> Optional[str]:
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    try:
        fd = os.open(path, flags)
    except OSError:
        return None
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_size > MAX_FILE_BYTES:
            return None
        with os.fdopen(fd, "rb", closefd=True) as handle:
            fd = -1
            data = handle.read(MAX_FILE_BYTES + 1)
    except OSError:
        return None
    finally:
        if fd >= 0:
            os.close(fd)
    if len(data) > MAX_FILE_BYTES or b"\x00" in data[:4096]:
        return None
    return data.decode("utf-8", errors="replace")


def collect_files(source_dir: str, *, include_tests: bool = False) -> Tuple[Dict[str, List[str]], List[str], bool]:
    """Read candidate source files under ``source_dir``; never follows links."""
    base = os.path.realpath(source_dir)
    files: Dict[str, List[str]] = {}
    notes: List[str] = []
    truncated = False
    total = 0
    dirs_seen = 0
    symlinks = 0
    stack: List[Tuple[str, int]] = [("", 0)]
    while stack:
        rel_dir, depth = stack.pop()
        dirs_seen += 1
        if dirs_seen > MAX_DIRS:
            notes.append(f"directory limit {MAX_DIRS} reached")
            truncated = True
            break
        abs_dir = os.path.join(base, rel_dir) if rel_dir else base
        try:
            with os.scandir(abs_dir) as it:
                entries = sorted(it, key=lambda e: e.name)
        except OSError:
            continue
        subdirs: List[str] = []
        for entry in entries:
            name = entry.name
            rel = f"{rel_dir}/{name}" if rel_dir else name
            try:
                if entry.is_symlink():
                    symlinks += 1
                    continue
                if entry.is_dir(follow_symlinks=False):
                    if name in _SKIP_DIRS or name.startswith("."):
                        continue
                    if not include_tests and _TEST_DIR.search(rel + "/"):
                        continue
                    if depth + 1 <= MAX_DEPTH:
                        subdirs.append(rel)
                    continue
                if not entry.is_file(follow_symlinks=False):
                    continue
            except OSError:
                continue
            suffix = os.path.splitext(name)[1].lower()
            if suffix not in _SUFFIX_LANG:
                continue
            if name.endswith((".min.js", ".d.ts", ".spec.ts", ".test.ts", ".spec.js", ".test.js")):
                continue
            if len(files) >= MAX_FILES:
                if not truncated:
                    notes.append(f"file limit {MAX_FILES} reached; remaining files were not read")
                truncated = True
                stack.clear()
                break
            full = os.path.join(base, rel)
            # Defense in depth: the resolved path must stay inside the checkout.
            real = os.path.realpath(full)
            if real != full and not real.startswith(base + os.sep):
                symlinks += 1
                continue
            text = _read_bounded(full)
            if text is None:
                continue
            total += len(text)
            if total > MAX_TOTAL_BYTES:
                notes.append(f"byte limit {MAX_TOTAL_BYTES} reached; remaining files were not read")
                truncated = True
                stack.clear()
                break
            files[rel] = text.splitlines()
        for sub in reversed(subdirs):
            stack.append((sub, depth + 1))
    if symlinks:
        notes.append(f"{symlinks} symbolic link(s) skipped")
    return files, notes, truncated


# ---------------------------------------------------------------------------
# Text helpers
# ---------------------------------------------------------------------------

def _is_comment(line: str) -> bool:
    s = line.lstrip()
    return s.startswith(("//", "#", "/*", "* ", "--")) or s == "*"


def gather(lines: Sequence[str], index: int, col: int = 0, *, open_ch: str = "(",
           close_ch: str = ")", max_lines: int = 40, max_chars: int = 6000) -> Tuple[str, int]:
    """Text from the first ``open_ch`` at or after ``col`` to its match.

    String-aware (quotes and backticks). Returns the inner text and the index
    of the line where it closed; ("", index) when unbalanced within bounds.
    """
    depth = 0
    started = False
    quote = ""
    out: List[str] = []
    chars = 0
    for li in range(index, min(len(lines), index + max_lines)):
        line = lines[li]
        start = col if li == index else 0
        i = start
        while i < len(line):
            ch = line[i]
            if quote:
                if ch == "\\":
                    if started:
                        out.append(line[i:i + 2])
                    i += 2
                    continue
                if ch == quote:
                    quote = ""
            elif ch in "\"'`":
                quote = ch
            elif ch == open_ch:
                depth += 1
                if not started:
                    started = True
                    i += 1
                    continue
            elif ch == close_ch and started:
                depth -= 1
                if depth == 0:
                    return "".join(out), li
            if started:
                out.append(ch)
                chars += 1
                if chars > max_chars:
                    return "", index
            i += 1
        if started:
            out.append("\n")
        quote = "" if quote != "`" else quote
    return "", index


def split_args(text: str) -> List[str]:
    """Top-level comma split, aware of brackets and strings."""
    parts: List[str] = []
    depth = 0
    quote = ""
    cur: List[str] = []
    i = 0
    while i < len(text):
        ch = text[i]
        if quote:
            cur.append(ch)
            if ch == "\\" and i + 1 < len(text):
                cur.append(text[i + 1])
                i += 2
                continue
            if ch == quote:
                quote = ""
        elif ch in "\"'`":
            quote = ch
            cur.append(ch)
        elif ch in "([{":
            depth += 1
            cur.append(ch)
        elif ch in ")]}":
            depth -= 1
            cur.append(ch)
        elif ch == "," and depth == 0:
            parts.append("".join(cur).strip())
            cur = []
        else:
            cur.append(ch)
        i += 1
    tail = "".join(cur).strip()
    if tail:
        parts.append(tail)
    return parts


_STR = re.compile(r"""^\s*(?:[rRbBuUfF@$]{0,2})(['"`])(.*?)\1\s*$""", re.S)


def literal(arg: str) -> Optional[str]:
    match = _STR.match(arg or "")
    return match.group(2) if match else None


def literals(text: str) -> List[str]:
    return [m.group(2) for m in re.finditer(r"""(['"`])((?:\\.|(?!\1).)*)\1""", text or "")]


def brace_body(lines: Sequence[str], index: int, *, max_lines: int = MAX_BODY_LINES) -> int:
    """Index of the line closing the first ``{`` block opened at/after ``index``."""
    depth = 0
    started = False
    quote = ""
    for li in range(index, min(len(lines), index + max_lines)):
        line = lines[li]
        i = 0
        while i < len(line):
            ch = line[i]
            if quote:
                if ch == "\\":
                    i += 2
                    continue
                if ch == quote:
                    quote = ""
            elif ch in "\"'`":
                quote = ch
            elif ch == "/" and line[i:i + 2] == "//":
                break
            elif ch == "{":
                depth += 1
                started = True
            elif ch == "}" and started:
                depth -= 1
                if depth == 0:
                    return li
            i += 1
        if quote != "`":
            quote = ""
    return min(len(lines) - 1, index + max_lines - 1)


def python_body(lines: Sequence[str], def_index: int) -> int:
    """Last line of the Python block whose header is at ``def_index``."""
    header = lines[def_index]
    indent = len(header) - len(header.lstrip())
    last = def_index
    # A multi-line signature ends at the line ending with ':'.
    li = def_index
    while li < len(lines) and not lines[li].rstrip().endswith(":") and li - def_index < 12:
        li += 1
    for j in range(li + 1, min(len(lines), def_index + MAX_BODY_LINES)):
        text = lines[j]
        if not text.strip():
            continue
        if len(text) - len(text.lstrip()) <= indent:
            break
        last = j
    return max(last, li if li < len(lines) else def_index)


def ruby_body(lines: Sequence[str], def_index: int) -> int:
    header = lines[def_index]
    indent = len(header) - len(header.lstrip())
    for j in range(def_index + 1, min(len(lines), def_index + MAX_BODY_LINES)):
        text = lines[j]
        if text.strip() == "end" and len(text) - len(text.lstrip()) <= indent:
            return j
    return min(len(lines) - 1, def_index + MAX_BODY_LINES - 1)


def _join(prefix: str, path: str) -> str:
    prefix = (prefix or "").rstrip("/")
    path = path or ""
    if not path:
        return prefix or "/"
    if not path.startswith("/"):
        path = "/" + path
    return (prefix + path) or "/"


# ---------------------------------------------------------------------------
# Path templates
# ---------------------------------------------------------------------------

def _shape_for(kind: str) -> str:
    return _TYPE_SHAPE.get((kind or "").strip().lower(), "")


def normalize_path(raw: str) -> Tuple[str, List[Dict[str, str]]]:
    """Normalise a framework path template to ``/a/{name}/b``; returns params."""
    params: List[Dict[str, str]] = []
    text = str(raw or "").strip()
    text = text.strip("^").rstrip("$")
    text = re.sub(r"\\/", "/", text)
    counter = [0]

    def add(name: str, kind: str = "") -> str:
        name = re.sub(r"[^\w-]", "", name or "") or f"param{counter[0] + 1}"
        counter[0] += 1
        if not any(p["name"] == name for p in params):
            params.append({"name": name[:60], "location": "path", "type": (kind or "")[:20],
                           "value_shape": _shape_for(kind)})
        return "{" + name + "}"

    # Python named regex groups (?P<pk>\d+)
    def _named(m: "re.Match[str]") -> str:
        body = m.group(2)
        kind = "int" if re.fullmatch(r"\\d\+|\[0-9\]\+|\\d\*|\\d\{\d+(?:,\d*)?\}", body) else ""
        if re.search(r"[0-9a-f]\{8\}|uuid", body, re.I):
            kind = "uuid"
        return add(m.group(1), kind)
    text = re.sub(r"\(\?P<(\w+)>((?:[^()]|\([^()]*\))*)\)", _named, text)
    # Django/Flask converters <int:pk>, <pk>
    text = re.sub(r"<(?:(\w+):)?(\w+)>", lambda m: add(m.group(2), m.group(1) or ""), text)
    # Next.js [id], [...slug], [[...slug]]
    text = re.sub(r"\[\[?\.\.\.(\w+)\]?\]|\[(\w+)\]",
                  lambda m: add(m.group(1) or m.group(2), "path" if m.group(1) else ""), text)

    # {name}, {name:int}, {name:[0-9]+}, {*slug}, {path...}
    out: List[str] = []
    i = 0
    while i < len(text):
        ch = text[i]
        if ch == "{":
            depth, j = 1, i + 1
            while j < len(text) and depth:
                depth += {"{": 1, "}": -1}.get(text[j], 0)
                j += 1
            inner = text[i + 1:j - 1]
            name, _, constraint = inner.partition(":")
            name = name.strip().strip("*?.").rstrip(".")
            kind = ""
            low = constraint.lower()
            if low in ("int", "long", "integer", "number") or re.search(r"\\d|\[0-9\]", constraint):
                kind = "int"
            elif "guid" in low or "uuid" in low:
                kind = "uuid"
            elif low == "path" or inner.endswith("...") or inner.startswith("*"):
                kind = "path"
            out.append(add(name, kind))
            i = j
            continue
        out.append(ch)
        i += 1
    text = "".join(out)
    # Express/Rails/gin :id, :id?, :id(\d+)
    text = re.sub(r"(?<=/):(\w+)(\([^)]*\))?\??",
                  lambda m: add(m.group(1), "int" if m.group(2) and "d" in m.group(2) else ""), text)
    text = re.sub(r"^:(\w+)", lambda m: add(m.group(1)), text)
    # Wildcards */path
    text = re.sub(r"(?<=/)\*(\w+)", lambda m: add(m.group(1), "path"), text)
    # Leftover regex: unnamed groups and quantifiers become params.
    text = re.sub(r"\((?:[^()]|\([^()]*\))*\)", lambda m: add("", "int" if "\\d" in m.group(0) else ""), text)
    text = re.sub(r"[?+*]|\\[dwsDWS]", "", text).replace("\\", "")
    text = re.sub(r"/{2,}", "/", "/" + text.lstrip("/")) if text else "/"
    return text, params[:MAX_PARAMS]


def path_params(path: str) -> List[Dict[str, str]]:
    return [{"name": m.group(1), "location": "path", "type": "", "value_shape": ""}
            for m in re.finditer(r"\{([\w-]+)\}", path or "")][:MAX_PARAMS]


def template_regex(path: str) -> "re.Pattern[str]":
    """Regex that matches concrete paths of a ``/a/{x}/b`` template."""
    parts = re.split(r"(\{[\w-]+\})", path or "/")
    body = "".join("[^/]+" if re.fullmatch(r"\{[\w-]+\}", p) else re.escape(p) for p in parts)
    return re.compile("^" + body.rstrip("/") + "/?$")


def ant_regex(pattern: str) -> "re.Pattern[str]":
    """Spring ant-style / Next.js matcher pattern to a regex."""
    pattern = pattern.strip()
    out = ""
    i = 0
    while i < len(pattern):
        if pattern.startswith("/**", i):
            out += "(?:/.*)?"
            i += 3
        elif pattern.startswith("**", i):
            out += ".*"
            i += 2
        elif pattern[i] == "*":
            out += "[^/]*"
            i += 1
        elif pattern[i] == "{":
            j = pattern.find("}", i)
            j = j if j > 0 else len(pattern) - 1
            out += "[^/]+"
            i = j + 1
        elif pattern[i] == ":" and (i == 0 or pattern[i - 1] == "/"):
            m = re.match(r":\w+(\*|\+)?", pattern[i:])
            out += ".*" if m and m.group(1) else "[^/]+"
            i += len(m.group(0)) if m else 1
        else:
            out += re.escape(pattern[i])
            i += 1
    return re.compile("^" + out + "/?$")


# ---------------------------------------------------------------------------
# Handler body lookup
# ---------------------------------------------------------------------------

_FUNC_DEFS = (
    ("python", re.compile(r"^\s*(?:async\s+)?def\s+(\w+)\s*\(")),
    ("js", re.compile(r"^\s*(?:export\s+)?(?:default\s+)?(?:async\s+)?function\s*\*?\s*(\w+)\s*\(")),
    ("js", re.compile(r"^\s*(?:export\s+)?(?:const|let|var)\s+(\w+)\s*=\s*(?:async\s*)?(?:function\b|\(|\w+\s*=>)")),
    ("js", re.compile(r"^\s*(?:exports|module\.exports)\.(\w+)\s*=")),
    ("js", re.compile(r"^\s+(?:public\s+|private\s+|protected\s+)?(?:static\s+)?(?:async\s+)?(\w+)\s*\([^)]*\)\s*(?::[^{]+)?\{\s*$")),
    ("go", re.compile(r"^func\s+(?:\([^)]*\)\s*)?(\w+)\s*\(")),
    ("ruby", re.compile(r"^\s*def\s+(?:self\.)?(\w+[!?]?)")),
    ("php", re.compile(r"^\s*(?:public|protected|private)?\s*(?:static\s+)?function\s+(\w+)\s*\(")),
    ("java", re.compile(r"^\s*(?:public|protected|private)\s+[\w<>\[\], ?]+\s+(\w+)\s*\(")),
    ("java", re.compile(r"^\s*(?:override\s+)?(?:suspend\s+)?fun\s+(\w+)\s*\(")),
    ("csharp", re.compile(r"^\s*(?:public|protected|private|internal)\s+(?:async\s+)?(?:static\s+)?[\w<>\[\], ?]+\s+(\w+)\s*\(")),
)


def build_func_index(files: Dict[str, List[str]]) -> Dict[str, List[Tuple[str, int]]]:
    index: Dict[str, List[Tuple[str, int]]] = {}
    for rel, lines in files.items():
        lang = _SUFFIX_LANG.get(os.path.splitext(rel)[1].lower(), "")
        pats = [p for l, p in _FUNC_DEFS if l == lang]
        for li, line in enumerate(lines):
            for pat in pats:
                m = pat.match(line)
                if m and m.group(1) not in ("if", "for", "while", "switch", "catch", "return", "function"):
                    bucket = index.setdefault(m.group(1), [])
                    if len(bucket) < 8:
                        bucket.append((rel, li))
                    break
    return index


def body_end(rel: str, lines: Sequence[str], start: int) -> int:
    lang = _SUFFIX_LANG.get(os.path.splitext(rel)[1].lower(), "")
    if lang == "python":
        return python_body(lines, start)
    if lang == "ruby":
        return ruby_body(lines, start)
    return brace_body(lines, start)


def attach_handler(ex: Extraction, route: Route, name: str, *, prefer: str = "",
                   hint_file: str = "") -> None:
    """Locate the handler's body (same file first, then a hinted/unique file)."""
    name = re.sub(r"[^\w!?]", "", (name or "").split(".")[-1].split("#")[-1].split("@")[-1])
    if not name:
        return
    candidates = ex.func_index.get(name) or []
    pick = next((c for c in candidates if c[0] == (prefer or route.file)), None)
    if pick is None and hint_file:
        pick = next((c for c in candidates if c[0] == hint_file), None)
    if pick is None and len(candidates) == 1:
        pick = candidates[0]
    if pick is None:
        return
    rel, start = pick
    lines = ex.files.get(rel) or []
    end = body_end(rel, lines, start)
    route.handler_file, route.handler_line, route.handler_end = rel, start + 1, end + 1
    route.body = "\n".join(lines[start:end + 1])[:20000]


def inline_handler(route: Route, lines: Sequence[str], start: int, end: int) -> None:
    route.handler_file, route.handler_line, route.handler_end = route.file, start + 1, end + 1
    route.body = "\n".join(lines[start:end + 1])[:20000]


def _open_count(text: str, open_ch: str = "(", close_ch: str = ")") -> int:
    """Unclosed ``open_ch`` in ``text`` outside string literals."""
    depth = 0
    quote = ""
    i = 0
    while i < len(text):
        ch = text[i]
        if quote:
            if ch == "\\":
                i += 2
                continue
            if ch == quote:
                quote = ""
        elif ch in "\"'`":
            quote = ch
        elif ch == open_ch:
            depth += 1
        elif ch == close_ch:
            depth -= 1
        i += 1
    return depth


def _where(rel: str, index: int) -> str:
    return f"{rel}:{index + 1}"


# ---------------------------------------------------------------------------
# Parameters from handler bodies
# ---------------------------------------------------------------------------

_PARAM_PATTERNS = (
    ("query", re.compile(r"\breq\.query\.(\w+)|\breq\.query\[['\"](\w+)")),
    ("body_json", re.compile(r"\breq\.body\.(\w+)|\breq\.body\[['\"](\w+)|ctx\.request\.body\.(\w+)")),
    ("query", re.compile(r"ctx\.query\.(\w+)|ctx\.request\.query\.(\w+)|searchParams\.get\(['\"](\w+)")),
    ("query", re.compile(r"request\.args(?:\.get)?\s*[\(\[]\s*['\"](\w+)|request\.GET(?:\.get)?\s*[\(\[]\s*['\"](\w+)")),
    ("body_form", re.compile(r"request\.form(?:\.get)?\s*[\(\[]\s*['\"](\w+)|request\.POST(?:\.get)?\s*[\(\[]\s*['\"](\w+)|request\.values(?:\.get)?\s*[\(\[]\s*['\"](\w+)")),
    ("body_json", re.compile(r"request\.(?:json|get_json\(\)|data)(?:\.get)?\s*[\(\[]\s*['\"](\w+)")),
    ("query", re.compile(r"URL\.Query\(\)\.Get\(\"(\w+)|c\.(?:Query|QueryParam|DefaultQuery)\(\"(\w+)")),
    ("body_form", re.compile(r"\.(?:FormValue|PostFormValue|PostForm|FormParam|DefaultPostForm)\(\"(\w+)")),
    ("body_json", re.compile(r"params\.(?:require|permit)\(:(\w+)")),
    ("query", re.compile(r"params\[:(\w+)\]|params\.fetch\(:(\w+)")),
    ("query", re.compile(r"\$_GET\[['\"](\w+)|\$request->query\(['\"](\w+)")),
    ("body_form", re.compile(r"\$_POST\[['\"](\w+)|\$request->(?:input|get|post)\(['\"](\w+)")),
    ("query", re.compile(r"@RequestParam\((?:value\s*=\s*|name\s*=\s*)?\"(\w+)\"|@RequestParam\s+\w+(?:<[^>]*>)?\s+(\w+)|@QueryParam\(\"(\w+)")),
    ("body_form", re.compile(r"@FormParam\(\"(\w+)")),
    ("query", re.compile(r"\[FromQuery(?:\(Name\s*=\s*\"(\w+)\"\))?\]\s*[\w<>?]+\s+(\w+)")),
    ("body_form", re.compile(r"\[FromForm(?:\(Name\s*=\s*\"(\w+)\"\))?\]\s*[\w<>?]+\s+(\w+)")),
    ("query", re.compile(r"@Query\(['\"](\w+)")),
    ("body_json", re.compile(r"@Body\(['\"](\w+)")),
)


def body_params(text: str) -> List[Dict[str, str]]:
    out: List[Dict[str, str]] = []
    seen = set()
    for location, pattern in _PARAM_PATTERNS:
        for m in pattern.finditer(text or ""):
            name = next((g for g in m.groups() if g), "")
            if not name or (location, name) in seen:
                continue
            seen.add((location, name))
            out.append({"name": name[:60], "location": location, "type": "", "value_shape": ""})
            if len(out) >= MAX_PARAMS:
                return out
    return out


def fastapi_params(signature: str, path: str) -> List[Dict[str, str]]:
    """Non-path scalar parameters of a FastAPI handler signature (query/form/body)."""
    out: List[Dict[str, str]] = []
    path_names = set(re.findall(r"\{(\w+)", path or ""))
    for arg in split_args(signature):
        m = re.match(r"\s*(\w+)\s*:\s*([\w\[\]., |]+?)\s*(?:=\s*(.*))?$", arg, re.S)
        if not m:
            continue
        name, typ, default = m.group(1), m.group(2), (m.group(3) or "")
        if name in ("self", "request", "response", "db", "session", "background_tasks") or name in path_names:
            continue
        if re.search(r"Depends|Security", default):
            continue
        loc = "query"
        if "Form(" in default or "File(" in default:
            loc = "body_form"
        elif "Body(" in default:
            loc = "body_json"
        elif "Header(" in default or "Cookie(" in default:
            continue
        elif typ[:1].isupper() and typ not in ("Optional", "List", "UUID", "Decimal"):
            continue  # a model body; its fields are not listed here
        kind = "int" if re.match(r"(?:Optional\[)?int\b", typ) else ("uuid" if "UUID" in typ else "")
        out.append({"name": name[:60], "location": loc, "type": kind, "value_shape": _shape_for(kind)})
    return out[:MAX_PARAMS]


def path_param_types_from_signature(route: Route, signature: str) -> None:
    for p in route.params:
        if p.get("location") != "path" or p.get("type"):
            continue
        m = re.search(r"\b" + re.escape(p["name"]) + r"\s*:\s*(?:Optional\[)?(int|UUID|uuid\.UUID|str|float)", signature)
        if m:
            kind = {"int": "int", "UUID": "uuid", "uuid.UUID": "uuid", "float": "float"}.get(m.group(1), "")
            p["type"], p["value_shape"] = kind, _shape_for(kind)


# ---------------------------------------------------------------------------
# JavaScript / TypeScript: Express, Koa, Fastify, Hono, NestJS, Next.js
# ---------------------------------------------------------------------------

_JS_SERVER_IMPORT = re.compile(
    r"""(?:require\(\s*|from\s+)['"](?:express|fastify|koa|@koa/router|koa-router|hono|restify|polka|@hapi/hapi|hyper-express)['"]""")
_JS_ROUTER_DECL = re.compile(
    r"""(?:const|let|var)\s+(\w+)\s*(?::\s*[\w.<>]+)?\s*=\s*(?:await\s+)?(?:express\s*\(\s*\)|express\.Router\s*\(|Router\s*\(|"""
    r"""new\s+(?:Koa)?Router\s*\(|new\s+Hono\s*\(|fastify\s*\(|Fastify\s*\(|require\(\s*['"]fastify['"]\s*\)\s*\(|"""
    r"""require\(\s*['"]express['"]\s*\)\s*\(|restify\.createServer\s*\(|polka\s*\()""")
_JS_PLUGIN_PARAM = re.compile(r"(?:function\s*\w*|=>|^\s*(?:export\s+)?(?:default\s+)?(?:async\s+)?)\s*\(\s*(fastify|app|router|server|instance)\b")
_JS_ROUTE = re.compile(r"\b(\w+)\.(get|post|put|patch|delete|del|all|options|head)\s*\(\s*(['\"`])((?:\\.|(?!\3).)*)\3")
_JS_USE = re.compile(r"\b(\w+)\.(use|register)\s*\(")
_JS_ROUTE_CHAIN = re.compile(r"\b(\w+)\.route\s*\(\s*(['\"`])([^'\"`]+)\2\s*\)")
_JS_ROUTE_OBJ = re.compile(r"\b(\w+)\.route\s*\(\s*\{")
_JS_ADDHOOK = re.compile(r"\b(\w+)\.addHook\s*\(\s*['\"](onRequest|preHandler|preValidation|preParsing)['\"]")
_JS_IMPORT = re.compile(
    r"""(?:(?:const|let|var)\s+(\w+)\s*=\s*require\(\s*['"](\.{1,2}/[^'"]+)['"]\s*\)|import\s+(\w+)\s+from\s+['"](\.{1,2}/[^'"]+)['"]|"""
    r"""import\s*\{([^}]+)\}\s*from\s+['"](\.{1,2}/[^'"]+)['"])""")


def _resolve_js(files: Dict[str, List[str]], rel: str, spec: str) -> str:
    base = posixpath.normpath(posixpath.join(posixpath.dirname(rel), spec))
    for cand in (base, *(base + ext for ext in (".js", ".ts", ".mjs", ".cjs", ".jsx", ".tsx")),
                 *(base + "/index" + ext for ext in (".js", ".ts", ".mjs"))):
        if cand in files:
            return cand
    return ""


@dataclass
class _Mount:
    prefix: str
    guards: List[Tuple[str, str]]   # (text, where)
    src: str = ""                   # the file that declared the mount


def _js_imports(files: Dict[str, List[str]], rel: str, text: str) -> Dict[str, str]:
    imports: Dict[str, str] = {}
    for m in _JS_IMPORT.finditer(text):
        if m.group(1):
            imports[m.group(1)] = _resolve_js(files, rel, m.group(2))
        elif m.group(3):
            imports[m.group(3)] = _resolve_js(files, rel, m.group(4))
        elif m.group(5):
            target = _resolve_js(files, rel, m.group(6))
            for name in m.group(5).split(","):
                name = name.split(" as ")[-1].strip()
                if name:
                    imports[name] = target
    return imports


_JS_ROUTER_PREFIX = re.compile(r"(?:Router|KoaRouter)\s*\(\s*\{[^}]*prefix\s*:\s*['\"`]([^'\"`]+)")


def _extract_js(ex: Extraction) -> None:
    files = ex.files
    js_files = [rel for rel in files if _SUFFIX_LANG.get(os.path.splitext(rel)[1].lower()) == "js"]
    # Pass 1: mounts across files (app.use('/x', mw, importedRouter),
    # fastify.register(plugin, {prefix})).
    mounts: Dict[str, List[_Mount]] = {}
    for rel in js_files:
        lines = files[rel]
        text = "\n".join(lines)
        if not (_JS_SERVER_IMPORT.search(text) or _JS_ROUTER_DECL.search(text)):
            continue
        imports = _js_imports(files, rel, text)
        for li, line in enumerate(lines):
            if _is_comment(line):
                continue
            for m in _JS_USE.finditer(line):
                inner, _ = gather(lines, li, m.end() - 1)
                args = split_args(inner)
                if not args:
                    continue
                prefix = ""
                first = literal(args[0])
                rest = args
                if first is not None:
                    prefix, rest = re.sub(r"\$\{[^}]*\}", _UNRESOLVED, first), args[1:]
                elif args[-1].lstrip().startswith("{") and m.group(2) == "register":
                    opt = re.search(r"prefix\s*:\s*['\"`]([^'\"`]+)", args[-1])
                    prefix = opt.group(1) if opt else ""
                    rest = args[:-1]
                if not rest:
                    continue
                target_expr = rest[-1].strip()
                tm = re.match(r"(?:require\(\s*['\"](\.{1,2}/[^'\"]+)['\"]\s*\)|(\w+))(?:\.routes\(\))?", target_expr)
                target = ""
                if tm and tm.group(1):
                    target = _resolve_js(files, rel, tm.group(1))
                elif tm and tm.group(2):
                    target = imports.get(tm.group(2), "")
                if target and target != rel:
                    guards = [(g, _where(rel, li)) for g in rest[:-1]]
                    bucket = mounts.setdefault(target, [])
                    if len(bucket) < 4:
                        bucket.append(_Mount(prefix, guards, rel))
    nest_globals = _nest_globals(ex, js_files)
    for rel in js_files:
        lines = files[rel]
        text = "\n".join(lines)
        if "@Controller" in text:
            _extract_nest(ex, rel, lines, nest_globals)
            continue
        if _next_route(ex, rel, lines):
            continue
        server = _JS_SERVER_IMPORT.search(text) or _JS_ROUTER_DECL.search(text)
        file_mounts = _chain_mounts(mounts, rel)
        if not server and not mounts.get(rel):
            continue
        routers = {m.group(1) for m in _JS_ROUTER_DECL.finditer(text)}
        routers |= {m.group(1) for m in _JS_PLUGIN_PARAM.finditer(text)}
        if server:
            routers |= {"app", "router", "server", "api", "fastify", "r", "routes"}
        prefixes = {}
        for m in _JS_ROUTER_DECL.finditer(text):
            pm = _JS_ROUTER_PREFIX.search(text, m.start(), m.start() + 400)
            if pm and text.find("\n", m.start()) > pm.start() - 200:
                prefixes[m.group(1)] = pm.group(1)
        _js_file_routes(ex, rel, lines, routers, file_mounts, _js_imports(files, rel, text), prefixes)


def _chain_mounts(mounts: Dict[str, List[_Mount]], rel: str, depth: int = 0,
                  seen: Optional[set] = None) -> List[_Mount]:
    """Every (prefix, guards) path from a root file down to ``rel``."""
    seen = set(seen or ()) | {rel}
    rows = mounts.get(rel) or []
    if not rows:
        return [_Mount("", [], "")]
    out: List[_Mount] = []
    for row in rows[:4]:
        if depth >= 5 or row.src in seen:
            out.append(row)
            continue
        for parent in _chain_mounts(mounts, row.src, depth + 1, seen):
            out.append(_Mount(_join(parent.prefix, row.prefix) if (parent.prefix or row.prefix) else "",
                              parent.guards + row.guards, row.src))
    return out[:4]


def _js_file_routes(ex: Extraction, rel: str, lines: List[str], routers: set,
                    file_mounts: List[_Mount], imports: Dict[str, str],
                    prefixes: Dict[str, str]) -> None:
    # Router-level middleware in order: (var, line, path_prefix, text).
    uses: List[Tuple[str, int, str, str]] = []
    hooks: List[Tuple[str, int, str]] = []
    for li, line in enumerate(lines):
        if _is_comment(line):
            continue
        for m in _JS_USE.finditer(line):
            if m.group(1) not in routers or m.group(2) != "use":
                continue
            inner, _ = gather(lines, li, m.end() - 1)
            args = split_args(inner)
            if not args:
                continue
            first = literal(args[0])
            mws = args[1:] if first is not None else args
            for mw in mws:
                # A mounted router is not a guard for this file's own routes.
                name = re.match(r"\s*(\w+)", mw)
                if (name and name.group(1) in imports) or "require(" in mw or mw.strip().endswith(".routes()"):
                    continue
                uses.append((m.group(1), li, first or "", mw))
        for m in _JS_ADDHOOK.finditer(line):
            if m.group(1) in routers:
                inner, _ = gather(lines, li, m.start(0) + line[m.start(0):].find("("))
                hooks.append((m.group(1), li, inner))
    for li, line in enumerate(lines):
        if _is_comment(line):
            continue
        for m in _JS_ROUTE.finditer(line):
            var, verb, raw = m.group(1), m.group(2).upper(), m.group(4)
            if var not in routers:
                continue
            raw = re.sub(r"\$\{[^}]*\}", _UNRESOLVED, raw)
            if raw and not raw.startswith(("/", _UNRESOLVED)) and raw != "*":
                continue
            inner, end = gather(lines, li, m.start(0) + line[m.start(0):].find("("))
            args = split_args(inner)[1:]
            _js_emit(ex, rel, lines, li, end, var, "ANY" if verb == "ALL" else
                     ("DELETE" if verb == "DEL" else verb), _join(prefixes.get(var, ""), raw) if prefixes.get(var) else raw,
                     args, uses, hooks, file_mounts, framework="express")
        for m in _JS_ROUTE_CHAIN.finditer(line):
            if m.group(1) not in routers:
                continue
            chain = " ".join(lines[li:li + 12])
            chain = chain[chain.find(m.group(0)) + len(m.group(0)):].split(";")[0]
            for vm in re.finditer(r"^\s*\.(get|post|put|patch|delete|all)\s*\(|\)\s*\.(get|post|put|patch|delete|all)\s*\(", chain):
                verb = (vm.group(1) or vm.group(2)).upper()
                inner, _ = gather([chain], 0, vm.end() - 1)
                _js_emit(ex, rel, lines, li, min(len(lines) - 1, li + 11), m.group(1),
                         "ANY" if verb == "ALL" else verb, m.group(3), split_args(inner) and
                         ["_", *split_args(inner)][1:], uses, hooks, file_mounts, framework="express")
        for m in _JS_ROUTE_OBJ.finditer(line):
            if m.group(1) not in routers:
                continue
            obj, end = gather(lines, li, m.end() - 1, open_ch="{", close_ch="}")
            url = re.search(r"\b(?:url|path)\s*:\s*['\"`]([^'\"`]+)", obj)
            if not url:
                continue
            methods = re.search(r"\bmethod\s*:\s*(\[[^\]]*\]|['\"`]\w+['\"`])", obj)
            verbs = [v.upper() for v in literals(methods.group(1))] if methods else ["GET"]
            guards = [g.group(0) for g in re.finditer(
                r"\b(?:preHandler|onRequest|preValidation|preParsing)\s*:\s*(\[[^\]]*\]|[\w.()]+)", obj)]
            handler = re.search(r"\bhandler\s*:\s*([\w.]+)", obj)
            for verb in verbs[:4]:
                _js_emit(ex, rel, lines, li, end, m.group(1), verb, url.group(1),
                         [*guards, handler.group(1) if handler else obj], uses, hooks,
                         file_mounts, framework="fastify")


def _js_emit(ex: Extraction, rel: str, lines: List[str], li: int, end: int, var: str,
             verb: str, raw: str, args: List[str], uses, hooks, file_mounts: List[_Mount],
             *, framework: str) -> None:
    text = "\n".join(lines)
    fw = framework
    if "fastify" in text.lower() and fw == "express":
        fw = "fastify"
    elif re.search(r"['\"](?:koa|@koa/router|koa-router)['\"]", text):
        fw = "koa"
    elif re.search(r"['\"]hono['\"]", text):
        fw = "hono"
    handler_arg = args[-1] if args else ""
    middle = args[:-1]
    for mount in file_mounts[:4]:
        path, params = normalize_path(_join(mount.prefix, raw))
        route = Route(method=verb, path=path, raw_path=raw, file=rel, line=li + 1,
                      framework=fw, params=params, group="js")
        for g, where in mount.guards:
            route.add_guard(g, where)
        for (uvar, uli, uprefix, utext) in uses:
            if uvar == var and uli < li and (not uprefix or raw.startswith(uprefix.rstrip("/") or "/")):
                route.add_guard(utext, _where(rel, uli))
        for (hvar, hli, htext) in hooks:
            if hvar == var:
                route.add_guard(htext, _where(rel, hli), label="addHook " + htext)
        for g in middle:
            if g.lstrip().startswith("{"):
                for opt in re.finditer(r"\b(?:preHandler|onRequest|preValidation|preParsing)\s*:\s*(\[[^\]]*\]|[\w.()]+)", g):
                    route.add_guard(opt.group(0), _where(rel, li))
            else:
                route.add_guard(g, _where(rel, li))
        hname = handler_arg.strip()
        if re.match(r"^[\w.]+$", hname):
            route.handler = hname[:120]
            attach_handler(ex, route, hname)
        else:
            route.handler = f"inline@{rel}:{li + 1}"
            inline_handler(route, lines, li, end)
        route.params = params + body_params(route.body)
        ex.add(route)


def _next_route(ex: Extraction, rel: str, lines: List[str]) -> bool:
    """Next.js file-system API routes."""
    m = re.match(r"^(?:src/)?pages/(api/.+)\.(?:js|ts|jsx|tsx)$", rel)
    app = re.match(r"^(?:src/)?app/(.*?)/?route\.(?:js|ts)$", rel)
    if not m and not app:
        return False
    if m:
        raw = "/" + re.sub(r"/index$", "", m.group(1))
        text = "\n".join(lines)
        verbs = sorted(set(re.findall(r"req\.method\s*===?\s*['\"](\w+)['\"]", text))) or ["ANY"]
    else:
        raw = "/" + re.sub(r"\([^)]*\)/?", "", app.group(1))   # (group) folders
        text = "\n".join(lines)
        verbs = sorted(set(re.findall(
            r"export\s+(?:async\s+)?(?:function\s+|const\s+)(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\b", text))) or ["ANY"]
    path, params = normalize_path(raw)
    for verb in verbs:
        route = Route(method=verb.upper(), path=path, raw_path=raw, file=rel, line=1,
                      framework="nextjs", params=params, group="nextjs",
                      handler=f"{verb.upper()} handler" if app else "default handler")
        inline_handler(route, lines, 0, len(lines) - 1)
        for wrap in re.finditer(r"\b(with\w*Auth\w*|withApiAuthRequired|withRole\w*|withAdmin\w*)\s*\(", text):
            route.add_guard(wrap.group(1), f"{rel}", label=wrap.group(1))
        route.params = params + body_params(route.body)
        ex.add(route)
    return True


def _nextjs_middleware(ex: Extraction) -> None:
    for rel in ("middleware.ts", "middleware.js", "src/middleware.ts", "src/middleware.js"):
        lines = ex.files.get(rel)
        if not lines:
            continue
        text = "\n".join(lines)
        auth, role, _ = classify_guard(text)
        if not auth:
            continue
        m = re.search(r"matcher\s*:\s*(\[[^\]]*\]|['\"][^'\"]+['\"])", text)
        patterns = literals(m.group(1)) if m else ["/:path*"]
        for pat in patterns[:20]:
            if "(" in pat:
                continue  # negative-lookahead matchers: too ambiguous to apply
            ex.rules.setdefault("nextjs", []).append(PathRule(
                ant_regex(pat), "", True, role, False, f"{rel} matcher {pat[:60]}"))


def _nest_globals(ex: Extraction, js_files: Iterable[str]) -> Dict[str, Any]:
    out = {"guard": [], "prefix": ""}
    for rel in js_files:
        lines = ex.files[rel]
        for li, line in enumerate(lines):
            if "useGlobalGuards" in line or "APP_GUARD" in line:
                ctx = " ".join(lines[li:li + 3])
                out["guard"].append((ctx, _where(rel, li)))
            m = re.search(r"setGlobalPrefix\(\s*['\"`]([^'\"`]+)", line)
            if m:
                out["prefix"] = m.group(1)
    return out


_NEST_VERB = re.compile(r"^\s*@(Get|Post|Put|Patch|Delete|All|Options|Head)\s*\(\s*(?:(['\"`])([^'\"`]*)\2)?")
_NEST_SIG = re.compile(r"^\s*(?:public\s+|private\s+|protected\s+)?(?:async\s+)?(\w+)\s*\(")


def _extract_nest(ex: Extraction, rel: str, lines: List[str], globals_: Dict[str, Any]) -> None:
    class_prefix = ""
    class_guards: List[Tuple[str, str]] = []
    pending: List[Tuple[str, int]] = []
    for li, line in enumerate(lines):
        stripped = line.strip()
        cm = re.match(r"@Controller\s*\(\s*(?:(['\"`])([^'\"`]*)\1|\{[^}]*path\s*:\s*['\"`]([^'\"`]*))?", stripped)
        if cm:
            class_prefix = cm.group(2) or cm.group(3) or ""
            class_guards = [(t, w) for t, w in ((p, _where(rel, pl)) for p, pl in pending)]
            pending = []
            continue
        if re.match(r"(?:export\s+)?(?:default\s+)?class\s+\w+", stripped):
            class_guards += [(p, _where(rel, pl)) for p, pl in pending]
            pending = []
            continue
        if pending and _open_count(pending[-1][0]) > 0:
            pending[-1] = (pending[-1][0] + " " + stripped, pending[-1][1])
            continue
        if stripped.startswith("@") and not _NEST_VERB.match(line):
            pending.append((stripped, li))
            continue
        vm = _NEST_VERB.match(line)
        if vm:
            # Method decorators sit above and below the verb decorator.
            decos = [(p, pl) for p, pl in pending]
            pending = []
            j = li + 1
            while j < len(lines) and j < li + 16:
                nxt = lines[j].strip()
                if decos and _open_count(decos[-1][0]) > 0:
                    decos[-1] = (decos[-1][0] + " " + nxt, decos[-1][1])
                elif nxt.startswith("@"):
                    decos.append((nxt, j))
                else:
                    break
                j += 1
            sig_line = j
            sm = _NEST_SIG.match(lines[sig_line]) if sig_line < len(lines) else None
            raw = vm.group(3) or ""
            full = _join(_join(globals_.get("prefix", ""), class_prefix), raw)
            path, params = normalize_path(full)
            route = Route(method="ANY" if vm.group(1) == "All" else vm.group(1).upper(), path=path,
                          raw_path=raw, file=rel, line=li + 1, framework="nestjs",
                          params=params, group="nestjs")
            for text, where in globals_.get("guard", []):
                route.add_guard(text, where, label="global " + text)
            for text, where in class_guards:
                route.add_guard(text, where)
            for text, pl in decos:
                route.add_guard(text, _where(rel, pl))
            if sm:
                route.handler = sm.group(1)
                end = brace_body(lines, sig_line)
                inline_handler(route, lines, sig_line, end)
                sig, _ = gather(lines, sig_line, lines[sig_line].find("("))
                route.params = params + body_params(sig) + body_params(route.body)
                for p in route.params:
                    if p["location"] == "path" and re.search(
                            r"@Param\(\s*['\"]" + re.escape(p["name"]) + r"['\"][^)]*ParseIntPipe", sig):
                        p["type"], p["value_shape"] = "int", "positive_integer"
                    if p["location"] == "path" and re.search(
                            r"@Param\(\s*['\"]" + re.escape(p["name"]) + r"['\"][^)]*ParseUUIDPipe", sig):
                        p["type"], p["value_shape"] = "uuid", "uuid"
            ex.add(route)
            continue
        if stripped and not stripped.startswith(("//", "*", "/*")):
            pending = []


# ---------------------------------------------------------------------------
# Python: Flask, FastAPI, Django
# ---------------------------------------------------------------------------

_PY_ROUTE = re.compile(
    r"^\s*@\s*([\w.]+)\.(route|get|post|put|patch|delete|api_route|websocket|head|options)\s*\(")
_PY_DEF = re.compile(r"^\s*(?:async\s+)?def\s+(\w+)\s*\(")
_PY_ROUTER_DECL = re.compile(
    r"^\s*(\w+)\s*(?::\s*[\w.]+)?\s*=\s*(?:[\w.]*\.)?(Blueprint|APIRouter|FastAPI|Flask|Sanic|Quart)\s*\(")
_PY_IMPORT = re.compile(r"^\s*from\s+([\w.]+)\s+import\s+(.+)$|^\s*import\s+([\w.]+)(?:\s+as\s+(\w+))?")


def _py_module_file(files: Dict[str, List[str]], rel: str, module: str) -> str:
    """Map a (possibly relative) Python module to a checkout file."""
    if module.startswith("."):
        dots = len(module) - len(module.lstrip("."))
        base = posixpath.dirname(rel)
        for _ in range(dots - 1):
            base = posixpath.dirname(base)
        parts = [p for p in module.lstrip(".").split(".") if p]
        candidate = posixpath.join(base, *parts) if parts else base
        for cand in (candidate + ".py", candidate + "/__init__.py"):
            if cand in files:
                return cand
        return ""
    tail = module.replace(".", "/")
    for cand in (tail + ".py", tail + "/__init__.py"):
        hits = [f for f in files if f == cand or f.endswith("/" + cand)]
        if len(hits) == 1:
            return hits[0]
        if hits:
            return sorted(hits, key=len)[0]
    return ""


def _py_imports(files: Dict[str, List[str]], rel: str) -> Dict[str, Tuple[str, str]]:
    """Local name -> (file, attribute) for ``from x import y`` and ``import x``."""
    out: Dict[str, Tuple[str, str]] = {}
    for line in files[rel]:
        m = _PY_IMPORT.match(line)
        if not m:
            continue
        if m.group(1):
            module, names = m.group(1), m.group(2).strip().strip("()")
            for item in names.split(","):
                item = item.strip()
                if not item or item == "*":
                    continue
                name, _, alias = item.partition(" as ")
                name, alias = name.strip(), (alias.strip() or name.strip())
                sub = _py_module_file(files, rel, f"{module}.{name}" if not module.endswith(".") else module + name)
                if sub:
                    out[alias] = (sub, "")
                else:
                    target = _py_module_file(files, rel, module)
                    if target:
                        out[alias] = (target, name)
        elif m.group(3):
            target = _py_module_file(files, rel, m.group(3))
            if target:
                out[m.group(4) or m.group(3).split(".")[-1]] = (target, "")
    return out


def _py_prefix(call_args: str) -> str:
    """The ``prefix=``/``url_prefix=`` literal; non-literal parts become a marker."""
    m = re.search(r"\b(?:url_prefix|prefix)\s*=\s*([fF]?)(['\"])((?:(?!\2).)*)\2", call_args)
    if m:
        value = m.group(3)
        return re.sub(r"\{[^}]*\}", _UNRESOLVED, value) if m.group(1) else value
    if re.search(r"\b(?:url_prefix|prefix)\s*=", call_args):
        return _UNRESOLVED
    return ""


def _decorator_stack(lines: List[str], index: int) -> Tuple[List[Tuple[str, int]], int]:
    """Decorators around line ``index`` and the index of the ``def`` they wrap."""
    decos: List[Tuple[str, int]] = []
    base_indent = len(lines[index]) - len(lines[index].lstrip())
    j = index - 1
    while j >= 0 and index - j <= 30:
        text = lines[j]
        stripped = text.strip()
        if stripped.startswith("@"):
            decos.append((stripped, j))
        elif not (stripped and (len(text) - len(text.lstrip()) > base_indent
                                or stripped.startswith((")", "]")))):
            break
        j -= 1
    j = index
    while j < len(lines) and j < index + 20:
        if _PY_DEF.match(lines[j]):
            return decos, j
        if lines[j].strip().startswith("@") and j != index:
            decos.append((lines[j].strip(), j))
        j += 1
    return decos, -1


def _extract_python(ex: Extraction) -> None:
    files = ex.files
    py_files = [rel for rel in files if rel.endswith(".py")]
    # Router objects: (file, var) -> {prefix, guards}
    routers: Dict[Tuple[str, str], Dict[str, Any]] = {}
    for rel in py_files:
        lines = files[rel]
        for li, line in enumerate(lines):
            m = _PY_ROUTER_DECL.match(line)
            if not m:
                continue
            inner, _ = gather(lines, li, line.find("(", m.end(2) - 1))
            info = routers.setdefault((rel, m.group(1)), {"prefix": "", "guards": [], "kind": m.group(2),
                                                          "mounts": []})
            info["prefix"] = _py_prefix(inner)
            deps = re.search(r"dependencies\s*=\s*(\[.*\])", inner, re.S)
            if deps:
                info["guards"].append((deps.group(1), _where(rel, li)))
    # Mounts: register_blueprint / include_router
    for rel in py_files:
        lines = files[rel]
        imports = None
        for li, line in enumerate(lines):
            m = re.search(r"\b(\w+)\.(register_blueprint|include_router)\s*\(", line)
            if not m:
                continue
            if imports is None:
                imports = _py_imports(files, rel)
            inner, _ = gather(lines, li, m.end() - 1)
            args = split_args(inner)
            if not args:
                continue
            expr = args[0].strip()
            target = None
            if "." in expr:
                mod, _, attr = expr.rpartition(".")
                src = imports.get(mod.split(".")[0])
                if src:
                    target = (src[0], attr)
            elif expr in imports:
                src = imports[expr]
                target = (src[0], src[1] or expr)
            elif (rel, expr) in routers:
                target = (rel, expr)
            if not target or target not in routers:
                continue
            deps = re.search(r"dependencies\s*=\s*(\[.*\])", inner, re.S)
            parent = routers.get((rel, m.group(1)))
            routers[target]["mounts"].append({
                "prefix": _py_prefix(inner),
                "guards": [(deps.group(1), _where(rel, li))] if deps else [],
                "parent": (rel, m.group(1)) if parent else None,
            })
    # before_request hooks guard the blueprint (or the whole app).
    hooks: Dict[Tuple[str, str], List[Tuple[str, str]]] = {}
    for rel in py_files:
        lines = files[rel]
        for li, line in enumerate(lines):
            m = re.match(r"^\s*@(\w+)\.before(?:_app)?_request\b", line)
            if not m:
                continue
            _, def_i = _decorator_stack(lines, li)
            if def_i < 0:
                continue
            end = python_body(lines, def_i)
            body = "\n".join(lines[def_i:end + 1])
            if _BODY_AUTH.search(body) or _AUTH.search(body):
                key = (rel, m.group(1))
                label = "before_request " + ("role check" if _BODY_ROLE.search(body) else "auth check")
                hooks.setdefault(key, []).append((label, _where(rel, def_i)))

    def prefixes_for(key: Tuple[str, str], depth: int = 0) -> List[Tuple[str, List[Tuple[str, str]]]]:
        info = routers.get(key)
        if not info:
            return [("", [])]
        own = [(info["prefix"], list(info["guards"]) + hooks.get(key, []))]
        if not info["mounts"] or depth > 4:
            return own
        out = []
        for mount in info["mounts"][:4]:
            parents = prefixes_for(mount["parent"], depth + 1) if mount.get("parent") else [("", [])]
            for pprefix, pguards in parents:
                out.append((_join(_join(pprefix, mount["prefix"]), info["prefix"]),
                            pguards + mount["guards"] + list(info["guards"]) + hooks.get(key, [])))
        return out or own

    app_guards: List[Tuple[str, str]] = []
    for key, info in routers.items():
        if info["kind"] in ("FastAPI", "Flask", "Sanic", "Quart"):
            app_guards += list(info["guards"]) + hooks.get(key, [])

    for rel in py_files:
        lines = files[rel]
        for li, line in enumerate(lines):
            m = _PY_ROUTE.match(line)
            if not m:
                continue
            var, verb = m.group(1), m.group(2)
            inner, _ = gather(lines, li, line.find("(", m.end(2)))
            args = split_args(inner)
            raw = literal(args[0]) if args else None
            if raw is None:
                kw = re.search(r"\b(?:rule|path)\s*=\s*['\"]([^'\"]*)", inner)
                raw = kw.group(1) if kw else None
            if raw is None:
                continue
            if verb == "route" or verb == "api_route":
                ms = re.search(r"methods\s*=\s*[\[(]([^\])]*)", inner)
                verbs = [v.upper() for v in literals(ms.group(1))] if ms else ["GET"]
            elif verb == "websocket":
                verbs = ["GET"]
            else:
                verbs = [verb.upper()]
            decos, def_i = _decorator_stack(lines, li)
            key = (rel, var.split(".")[-1])
            if key not in routers:
                src = _py_imports(files, rel).get(var.split(".")[0])
                if src and (src[0], src[1] or var.split(".")[-1]) in routers:
                    key = (src[0], src[1] or var.split(".")[-1])
            info = routers.get(key)
            framework = "fastapi" if (info and info["kind"] in ("APIRouter", "FastAPI")) or "Depends(" in "\n".join(lines[li:li + 30]) or "fastapi" in "\n".join(lines[:40]) else "flask"
            for prefix, guards in prefixes_for(key):
                full = _join(prefix, raw)
                path, params = normalize_path(full)
                for v in verbs[:6]:
                    route = Route(method=v, path=path, raw_path=raw, file=rel, line=li + 1,
                                  framework=framework, params=[dict(p) for p in params], group="python")
                    for text, where in guards:
                        route.add_guard(text, where)
                    if not info or info["kind"] not in ("FastAPI", "Flask", "Sanic", "Quart"):
                        for text, where in app_guards:
                            route.add_guard(text, where, label="app-level " + text)
                    for text, dl in decos:
                        if dl != li:
                            route.add_guard(text, _where(rel, dl))
                    deps = re.search(r"dependencies\s*=\s*(\[.*\])", inner, re.S)
                    if deps:
                        route.add_guard(deps.group(1), _where(rel, li))
                    if def_i >= 0:
                        dm = _PY_DEF.match(lines[def_i])
                        route.handler = dm.group(1) if dm else ""
                        end = python_body(lines, def_i)
                        inline_handler(route, lines, def_i, end)
                        sig, _ = gather(lines, def_i, lines[def_i].find("("))
                        for dep in re.finditer(r"(?:Depends|Security)\(\s*([\w.]+)", sig):
                            route.add_guard(dep.group(0), _where(rel, def_i))
                        path_param_types_from_signature(route, sig)
                        extra = fastapi_params(sig, path) if framework == "fastapi" else []
                        route.params = route.params + extra + body_params(route.body)
                    ex.add(route)
    _extract_django(ex, py_files)


_DJ_PATH = re.compile(r"\b(path|re_path|url)\s*\(")


def _extract_django(ex: Extraction, py_files: List[str]) -> None:
    files = ex.files
    url_files = [rel for rel in py_files if "urlpatterns" in "\n".join(files[rel])]
    if not url_files:
        return
    drf_default_auth: List[Tuple[str, str]] = []
    global_mw: List[Tuple[str, str]] = []
    for rel in py_files:
        if posixpath.basename(rel) not in _SETTINGS_NAMES and "settings" not in rel:
            continue
        text = "\n".join(files[rel])
        m = re.search(r"['\"]DEFAULT_PERMISSION_CLASSES['\"]\s*:\s*[\[(]([^\])]*)", text)
        if m and re.search(r"IsAuthenticated|IsAdminUser|DjangoModelPermissions", m.group(1)) \
                and "AllowAny" not in m.group(1):
            drf_default_auth.append((m.group(1), f"{rel} DEFAULT_PERMISSION_CLASSES"))
        if re.search(r"LoginRequiredMiddleware", text):
            global_mw.append(("LoginRequiredMiddleware", f"{rel} MIDDLEWARE"))
    # Prefix of each urls module: includes from other urls modules.
    included: Dict[str, List[str]] = {}
    for rel in url_files:
        lines = files[rel]
        for li, line in enumerate(lines):
            for m in _DJ_PATH.finditer(line):
                inner, _ = gather(lines, li, m.end() - 1)
                args = split_args(inner)
                if len(args) < 2 or "include(" not in args[1]:
                    continue
                raw = literal(args[0])
                mod = re.search(r"include\(\s*(?:\(\s*)?['\"]([\w.]+)['\"]", args[1])
                if raw is None or not mod:
                    continue
                target = _py_module_file(files, rel, mod.group(1))
                if target:
                    prefix = raw if m.group(1) == "path" else normalize_path(raw)[0]
                    included.setdefault(target, []).append(rel + "\x00" + prefix)

    def prefixes(rel: str, depth: int = 0) -> List[str]:
        rows = included.get(rel)
        if not rows or depth > 5:
            return [""]
        out = []
        for row in rows[:4]:
            parent, _, prefix = row.partition("\x00")
            for pp in prefixes(parent, depth + 1):
                out.append(_join(pp, prefix))
        return out

    for rel in url_files:
        lines = files[rel]
        imports = _py_imports(files, rel)
        routers: Dict[str, List[Tuple[str, str, int]]] = {}
        for li, line in enumerate(lines):
            rm = re.search(r"\b(\w+)\.register\(\s*r?['\"]([^'\"]*)['\"]\s*,\s*([\w.]+)", line)
            if rm:
                routers.setdefault(rm.group(1), []).append((rm.group(2), rm.group(3), li))
        for li, line in enumerate(lines):
            if _is_comment(line):
                continue
            for m in _DJ_PATH.finditer(line):
                inner, _ = gather(lines, li, m.end() - 1)
                args = split_args(inner)
                if len(args) < 2:
                    continue
                raw = literal(args[0])
                if raw is None:
                    continue
                view = args[1].strip()
                for prefix in prefixes(rel):
                    rinc = re.match(r"include\(\s*(\w+)\.urls", view)
                    if rinc and rinc.group(1) in routers:
                        for reg, viewset, rli in routers[rinc.group(1)]:
                            _django_viewset(ex, rel, lines, rli, _join(_join(prefix, raw), reg),
                                            viewset, imports, drf_default_auth, global_mw)
                        continue
                    if "include(" in view:
                        continue
                    if "admin.site.urls" in view:
                        path, params = normalize_path(_join(prefix, raw) + "{admin_path}")
                        route = Route(method="ANY", path=path, raw_path=raw, file=rel, line=li + 1,
                                      framework="django", params=params, group="django",
                                      handler="django.contrib.admin")
                        route.add_guard("staff_member_required", _where(rel, li), label="Django admin site")
                        ex.add(route)
                        continue
                    _django_view(ex, rel, lines, li, _join(prefix, raw) if m.group(1) == "path"
                                 else _join(prefix, raw.lstrip("^").rstrip("$")), raw, view, imports,
                                 drf_default_auth, global_mw)


def _resolve_py_symbol(ex: Extraction, rel: str, imports: Dict[str, Tuple[str, str]],
                       expr: str) -> Tuple[str, str]:
    expr = re.sub(r"\.as_view\(.*$", "", expr.strip(), flags=re.S)
    if "." in expr:
        mod, _, name = expr.rpartition(".")
        src = imports.get(mod.split(".")[-1]) or imports.get(mod)
        if src:
            return (src[0] if not src[1] else _py_module_file(ex.files, src[0], "." + src[1]) or src[0]), name
        return "", name
    if expr in imports:
        return imports[expr][0], imports[expr][1] or expr
    return rel, expr


def _py_symbol(ex: Extraction, file: str, name: str) -> Tuple[int, str]:
    """Line index and kind ('def'/'class') of ``name`` in ``file``."""
    lines = ex.files.get(file) or []
    for li, line in enumerate(lines):
        if re.match(r"^\s*(?:async\s+)?def\s+" + re.escape(name) + r"\s*\(", line):
            return li, "def"
        if re.match(r"^\s*class\s+" + re.escape(name) + r"\b", line):
            return li, "class"
    return -1, ""


def _django_view(ex: Extraction, rel: str, lines: List[str], li: int, full: str, raw: str,
                 view: str, imports, drf_default_auth, global_mw) -> None:
    inline_guards = re.findall(r"\b(login_required|permission_required|staff_member_required|"
                               r"user_passes_test|csrf_exempt|\w*auth\w*)\s*\(", view)
    target = view
    for _ in range(3):
        wm = re.match(r"\s*\w+\((.*)\)\s*$", target, re.S)
        if wm and not re.search(r"\.as_view\(", target.split("(")[0]):
            inner = split_args(wm.group(1))
            target = inner[0] if inner else target
        else:
            break
    file, name = _resolve_py_symbol(ex, rel, imports, target)
    path, params = normalize_path(full)
    sym_line, kind = _py_symbol(ex, file, name) if file else (-1, "")
    methods = ["ANY"]
    body = ""
    guards: List[Tuple[str, str]] = []
    drf = False
    if sym_line >= 0:
        flines = ex.files[file]
        decos, _ = _decorator_stack(flines, sym_line)
        guards += [(d, _where(file, dl)) for d, dl in decos]
        end = python_body(flines, sym_line)
        body = "\n".join(flines[sym_line:end + 1])
        header = flines[sym_line]
        if kind == "class":
            bases = header[header.find("(") + 1:header.rfind(")")] if "(" in header else ""
            guards.append((bases, _where(file, sym_line)))
            pc = re.search(r"^\s*(permission_classes|authentication_classes)\s*=\s*(.+)$", body, re.M)
            if pc:
                guards.append((pc.group(0).strip(), _where(file, sym_line)))
            drf = bool(re.search(r"APIView|ViewSet|GenericAPIView|ListAPIView|RetrieveAPIView|"
                                 r"CreateAPIView|UpdateAPIView|DestroyAPIView", bases))
            for md in re.finditer(r"@method_decorator\(([^)]*)", body):
                guards.append((md.group(1), _where(file, sym_line)))
            verbs = re.findall(r"^\s+(?:async\s+)?def\s+(get|post|put|patch|delete)\s*\(", body, re.M)
            if verbs:
                methods = sorted({v.upper() for v in verbs})
        else:
            drf = any("api_view" in d for d, _ in decos)
            av = next((d for d, _ in decos if "api_view" in d), "")
            verbs = literals(av)
            if verbs:
                methods = [v.upper() for v in verbs]
            rm = next((d for d, _ in decos if re.search(r"require_(?:http_methods|GET|POST|safe)", d)), "")
            if rm:
                methods = [v.upper() for v in literals(rm)] or (["GET"] if "GET" in rm or "safe" in rm
                                                                 else ["POST"])
    for verb in methods[:6]:
        route = Route(method=verb, path=path, raw_path=raw, file=rel, line=li + 1,
                      framework="django", params=[dict(p) for p in params], group="django",
                      handler=f"{name}" if name else view[:80])
        for g in inline_guards:
            route.add_guard(g, _where(rel, li))
        for text, where in guards:
            route.add_guard(text, where)
        if drf and not any("permission_classes" in t for t, _ in guards):
            for text, where in drf_default_auth:
                route.add_guard(text, where, label="DRF default " + text)
        for text, where in global_mw:
            route.add_guard(text, where, label="global " + text)
        if sym_line >= 0:
            end = python_body(ex.files[file], sym_line)
            route.handler_file, route.handler_line, route.handler_end = file, sym_line + 1, end + 1
            route.body = body[:20000]
        route.params = route.params + body_params(body)
        ex.add(route)


_VIEWSET_ACTIONS = (("list", "GET", False), ("create", "POST", False), ("retrieve", "GET", True),
                    ("update", "PUT", True), ("partial_update", "PATCH", True), ("destroy", "DELETE", True))


def _django_viewset(ex: Extraction, rel: str, lines: List[str], li: int, base: str, viewset: str,
                    imports, drf_default_auth, global_mw) -> None:
    file, name = _resolve_py_symbol(ex, rel, imports, viewset)
    sym_line, _ = _py_symbol(ex, file, name) if file else (-1, "")
    body = ""
    guards: List[Tuple[str, str]] = []
    allowed = {a for a, _, _ in _VIEWSET_ACTIONS}
    if sym_line >= 0:
        flines = ex.files[file]
        end = python_body(flines, sym_line)
        body = "\n".join(flines[sym_line:end + 1])
        header = flines[sym_line]
        bases = header[header.find("(") + 1:header.rfind(")")] if "(" in header else ""
        if "ReadOnlyModelViewSet" in bases:
            allowed = {"list", "retrieve"}
        elif "ModelViewSet" not in bases:
            defined = set(re.findall(r"^\s+def\s+(\w+)\s*\(", body, re.M))
            allowed = {a for a in allowed if a in defined} or allowed
        pc = re.search(r"^\s*(permission_classes)\s*=\s*(.+)$", body, re.M)
        if pc:
            guards.append((pc.group(0).strip(), _where(file, sym_line)))
    for action, verb, detail in _VIEWSET_ACTIONS:
        if action not in allowed:
            continue
        raw = _join(base, "{pk}/" if detail else "")
        if not raw.endswith("/"):
            raw += "/"
        path, params = normalize_path(raw)
        route = Route(method=verb, path=path, raw_path=raw, file=rel, line=li + 1,
                      framework="django", params=params, group="django", handler=f"{name}.{action}")
        for text, where in guards:
            route.add_guard(text, where)
        if not guards:
            for text, where in drf_default_auth:
                route.add_guard(text, where, label="DRF default " + text)
        for text, where in global_mw:
            route.add_guard(text, where, label="global " + text)
        if sym_line >= 0:
            fl = ex.files[file]
            route.handler_file, route.handler_line = file, sym_line + 1
            route.handler_end = python_body(fl, sym_line) + 1
            route.body = body[:20000]
        route.params = params + body_params(body)
        ex.add(route)


# ---------------------------------------------------------------------------
# Java / Kotlin: Spring MVC, JAX-RS, Spring Security rules
# ---------------------------------------------------------------------------

_SPRING_MAP = re.compile(r"@(Get|Post|Put|Patch|Delete|Request)Mapping\b")
_JAXRS_VERB = re.compile(r"^\s*@(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\b")


def _annotation_args(lines: List[str], li: int, col: int) -> str:
    line = lines[li]
    rest = line[col:]
    if not rest.lstrip().startswith("("):
        return ""
    inner, _ = gather(lines, li, col + rest.find("("))
    return inner


def _mapping_paths(args: str) -> List[str]:
    if not args.strip():
        return [""]
    m = re.search(r"(?:value|path)\s*=\s*(\{[^}]*\}|\"[^\"]*\")", args)
    if m:
        return literals(m.group(1)) or [""]
    first = split_args(args)[0] if split_args(args) else ""
    if first.strip().startswith(("{", "\"")):
        return literals(first) or [""]
    return [""]


def _extract_java(ex: Extraction) -> None:
    for rel, lines in ex.files.items():
        if not rel.endswith((".java", ".kt")):
            continue
        text = "\n".join(lines)
        if re.search(r"requestMatchers|antMatchers|mvcMatchers|authorizeHttpRequests|authorizeRequests|"
                     r"pathMatchers|authorizeExchange", text):
            _spring_rules(ex, rel, lines)
        if not (_SPRING_MAP.search(text) or re.search(r"@Path\s*\(", text)):
            continue
        class_prefix = ""
        class_guards: List[Tuple[str, str]] = []
        pending: List[Tuple[str, int]] = []
        seen_class = False
        for li, line in enumerate(lines):
            s = line.strip()
            if re.match(r"(?:public\s+|open\s+|abstract\s+|final\s+|internal\s+)*(?:class|interface)\s+\w+", s) \
                    and not seen_class:
                seen_class = True
                for ann, al in pending:
                    if _SPRING_MAP.match(ann) or ann.startswith("@Path"):
                        paths = _mapping_paths(_annotation_args(ex.files[rel], al, ex.files[rel][al].find("@")
                                                                + len(ann.split("(")[0])))
                        class_prefix = paths[0] if paths else ""
                    else:
                        class_guards.append((ann, _where(rel, al)))
                pending = []
                continue
            if pending and _open_count(pending[-1][0]) > 0:
                pending[-1] = (pending[-1][0] + " " + s, pending[-1][1])
                continue
            if s.startswith("@"):
                pending.append((s, li))
                continue
            sig = re.match(r"^\s*(?:public|protected|private)?\s*(?:static\s+)?(?:suspend\s+)?(?:fun\s+(\w+)|[\w<>\[\], ?.]+\s+(\w+))\s*\(", line)
            if sig and pending and seen_class:
                name = sig.group(1) or sig.group(2)
                verbs: List[str] = []
                paths: List[str] = []
                for ann, al in pending:
                    mm = _SPRING_MAP.match(ann)
                    if mm:
                        args = _annotation_args(lines, al, lines[al].find("@") + len("@" + mm.group(1) + "Mapping"))
                        paths = _mapping_paths(args)
                        if mm.group(1) == "Request":
                            verbs = re.findall(r"RequestMethod\.(\w+)", args) or ["ANY"]
                        else:
                            verbs = [mm.group(1).upper()]
                    jm = _JAXRS_VERB.match(ann)
                    if jm:
                        verbs = [jm.group(1)]
                    pm = re.match(r"@Path\s*\(\s*\"([^\"]*)\"", ann)
                    if pm:
                        paths = [pm.group(1)]
                if verbs:
                    end = brace_body(lines, li)
                    sig_text, _ = gather(lines, li, line.find("("))
                    for raw in (paths or [""])[:4]:
                        full = _join(class_prefix, raw)
                        path, params = normalize_path(full)
                        for verb in verbs[:4]:
                            route = Route(method=verb, path=path, raw_path=raw, file=rel, line=li + 1,
                                          framework="spring" if _SPRING_MAP.search(text) else "jaxrs",
                                          params=[dict(p) for p in params], group="java", handler=name)
                            for gtext, where in class_guards:
                                route.add_guard(gtext, where)
                            for ann, al in pending:
                                if not (_SPRING_MAP.match(ann) or _JAXRS_VERB.match(ann) or ann.startswith("@Path")):
                                    route.add_guard(ann, _where(rel, al))
                            inline_handler(route, lines, li, end)
                            for p in route.params:
                                tm = re.search(r"@PathVariable(?:\([^)]*\))?\s+(?:final\s+)?(\w+)\s+" + re.escape(p["name"]) + r"\b", sig_text) \
                                    or re.search(r"@PathParam\(\"" + re.escape(p["name"]) + r"\"\)\s+(\w+)", sig_text)
                                if tm:
                                    kind = {"Long": "int", "long": "int", "Integer": "int", "int": "int",
                                            "UUID": "uuid"}.get(tm.group(1), "")
                                    p["type"], p["value_shape"] = kind, _shape_for(kind)
                            route.params = route.params + body_params(sig_text)
                            ex.add(route)
                pending = []
                continue
            if s and not s.startswith(("//", "*", "/*")):
                pending = []


def _spring_rules(ex: Extraction, rel: str, lines: List[str]) -> None:
    text = "\n".join(lines)
    rules = ex.rules.setdefault("java", [])
    for m in re.finditer(
            r"\.(?:requestMatchers|antMatchers|mvcMatchers|regexMatchers|pathMatchers)\s*\(([^)]*)\)\s*\.\s*"
            r"(permitAll|authenticated|hasRole|hasAnyRole|hasAuthority|hasAnyAuthority|denyAll|access|fullyAuthenticated)",
            text):
        args, action = m.group(1), m.group(2)
        verb = (re.search(r"HttpMethod\.(\w+)", args) or [None, ""])[1]
        line_no = text[:m.start()].count("\n")
        for pat in literals(args)[:20]:
            rules.append(PathRule(ant_regex(pat), verb.upper() if verb else "",
                                  action != "permitAll", action.startswith(("has", "access", "deny")),
                                  action == "permitAll", f"{_where(rel, line_no)} {pat[:60]} {action}"))
    for m in re.finditer(r"\.anyRequest\(\)\s*\.\s*(permitAll|authenticated|hasRole|hasAnyRole|hasAuthority|denyAll|fullyAuthenticated)", text):
        line_no = text[:m.start()].count("\n")
        rules.append(PathRule(re.compile(".*"), "", m.group(1) != "permitAll",
                              m.group(1).startswith(("has", "deny")), m.group(1) == "permitAll",
                              f"{_where(rel, line_no)} anyRequest {m.group(1)}"))


# ---------------------------------------------------------------------------
# Ruby on Rails
# ---------------------------------------------------------------------------

_RESOURCE_ACTIONS = (("index", "GET", ""), ("create", "POST", ""), ("new", "GET", "/new"),
                     ("edit", "GET", "/{id}/edit"), ("show", "GET", "/{id}"),
                     ("update", "PATCH", "/{id}"), ("update", "PUT", "/{id}"),
                     ("destroy", "DELETE", "/{id}"))
_SINGULAR_ACTIONS = (("show", "GET", ""), ("create", "POST", ""), ("new", "GET", "/new"),
                     ("edit", "GET", "/edit"), ("update", "PATCH", ""), ("update", "PUT", ""),
                     ("destroy", "DELETE", ""))


def _ruby_list(text: str) -> List[str]:
    return [a or b for a, b in re.findall(r":(\w+)|['\"](\w+)['\"]", text or "")]


def _rails_filter(opts: str, actions: Sequence[str]) -> Callable[[str], bool]:
    only = re.search(r"only:\s*(\[[^\]]*\]|:\w+|['\"]\w+['\"])", opts or "")
    except_ = re.search(r"except:\s*(\[[^\]]*\]|:\w+|['\"]\w+['\"])", opts or "")
    only_set = set(_ruby_list(only.group(1))) if only else None
    except_set = set(_ruby_list(except_.group(1))) if except_ else set()
    return lambda a: (only_set is None or a in only_set) and a not in except_set


def _extract_rails(ex: Extraction) -> None:
    routes_rel = next((r for r in ex.files if r.endswith("config/routes.rb")), "")
    if not routes_rel:
        return
    lines = ex.files[routes_rel]
    stack: List[Dict[str, str]] = []

    def cur_prefix() -> str:
        parts: List[str] = []
        for st in stack:
            kind = st.get("kind", "")
            if kind == "member" and parts:
                parts[-1] = re.sub(r"\{\w+\}$", "{id}", parts[-1])
            elif kind == "collection" and parts:
                parts[-1] = re.sub(r"/\{\w+\}$", "", parts[-1])
            else:
                parts.append(st.get("path", ""))
        return "".join(parts)

    def cur_module() -> str:
        return "/".join(s["module"] for s in stack if s.get("module"))

    def emit(verb: str, raw: str, controller: str, action: str, li: int) -> None:
        full = _join(cur_prefix(), raw)
        path, params = normalize_path(full)
        module = cur_module()
        ctrl = f"{module}/{controller}" if module and controller and "/" not in controller else controller
        route = Route(method=verb, path=path, raw_path=raw, file=routes_rel, line=li + 1,
                      framework="rails", params=params, group="rails",
                      handler=f"{ctrl}#{action}" if ctrl else action)
        _rails_controller_guards(ex, route, ctrl, action)
        ex.add(route)

    for li, line in enumerate(lines):
        s = line.split("#")[0].strip() if not line.strip().startswith("#") else ""
        if not s:
            continue
        opens = bool(re.search(r"\bdo\b(\s*\|[^|]*\|)?\s*$", s))
        if s == "end" or s.startswith("end "):
            if stack:
                stack.pop()
            continue
        m = re.match(r"namespace\s+:(\w+)", s)
        if m:
            stack.append({"path": "/" + m.group(1), "module": m.group(1)})
            continue
        m = re.match(r"scope\s*\(?\s*(?:['\"]([^'\"]*)['\"]|path:\s*['\"]([^'\"]*)['\"])?(?:.*module:\s*[:'\"]?(\w+))?", s)
        if m and s.startswith("scope"):
            stack.append({"path": _join("", m.group(1) or m.group(2) or "") if (m.group(1) or m.group(2)) else "",
                          "module": m.group(3) or ""})
            continue
        m = re.match(r"(resources|resource)\s+:(\w+)(.*)$", s)
        if m:
            plural = m.group(1) == "resources"
            name, opts = m.group(2), m.group(3)
            controller = re.search(r"controller:\s*['\":]?([\w/]+)", opts)
            ctrl = controller.group(1) if controller else (name if plural else name + "s")
            keep = _rails_filter(opts, [])
            for action, verb, suffix in (_RESOURCE_ACTIONS if plural else _SINGULAR_ACTIONS):
                if keep(action):
                    emit(verb, f"/{name}{suffix}", ctrl, action, li)
            if opens:
                singular = name[:-1] if name.endswith("s") else name
                stack.append({"path": f"/{name}/{{{singular}_id}}" if plural else f"/{name}",
                              "module": "", "resource": ctrl})
            continue
        m = re.match(r"(member|collection)\s+do", s)
        if m:
            parent = stack[-1] if stack else {}
            stack.append({"path": "", "module": "", "kind": m.group(1),
                          "resource": parent.get("resource", "")})
            continue
        m = re.match(r"(get|post|put|patch|delete|match)\s*\(?\s*['\":]([^'\",\s]+)['\"]?(.*)$", s)
        if m:
            verb, raw, opts = m.group(1).upper(), m.group(2), m.group(3)
            to = re.search(r"(?:to:|=>)\s*['\"]([\w/]+)#(\w+)['\"]", opts)
            via = re.search(r"via:\s*(\[[^\]]*\]|:\w+)", opts)
            verbs = [v.upper() for v in _ruby_list(via.group(1))] if (verb == "MATCH" and via) else [verb]
            resource = next((st.get("resource") for st in reversed(stack) if st.get("resource")), "")
            controller, action = (to.group(1), to.group(2)) if to else (resource, raw.strip("/").split("/")[-1])
            if verb == "MATCH" and not via:
                verbs = ["ANY"]
            for v in verbs[:4]:
                emit("ANY" if v == "ALL" else v, raw if raw.startswith("/") else "/" + raw, controller, action, li)
            if opens:
                stack.append({"path": "", "module": ""})
            continue
        m = re.match(r"root\s*(?:\(|\s)\s*(?:to:\s*)?['\"]([\w/]+)#(\w+)['\"]", s)
        if m:
            emit("GET", "/", m.group(1), m.group(2), li)
            continue
        if opens:
            stack.append({"path": "", "module": ""})


def _snake(name: str) -> str:
    return re.sub(r"(?<=[a-z0-9])(?=[A-Z])", "_", name).lower()


def _rails_controller_file(ex: Extraction, controller_path: str) -> str:
    """app/controllers/<path>_controller.rb for ``admin/users`` style paths."""
    want = f"app/controllers/{controller_path}_controller.rb"
    return next((r for r in ex.files if r == want or r.endswith("/" + want)), "")


def _rails_parent_file(ex: Extraction, rel: str, parent: str) -> str:
    if not parent or parent in ("ActionController::Base", "ActionController::API"):
        return ""
    parts = parent.split("::")
    path = "/".join(_snake(p) for p in parts)
    path = re.sub(r"_controller$", "", path)
    direct = _rails_controller_file(ex, path)
    if direct:
        return direct
    # Unqualified parent: same directory first, then the controllers root.
    same_dir = posixpath.join(posixpath.dirname(rel), _snake(parts[-1]) + ".rb")
    if same_dir in ex.files:
        return same_dir
    return _rails_controller_file(ex, re.sub(r"_controller$", "", _snake(parts[-1])))


def _rails_controller_guards(ex: Extraction, route: Route, controller: str, action: str) -> None:
    if not controller:
        return
    chain: List[Tuple[str, int]] = []
    rel = _rails_controller_file(ex, controller)
    seen = set()
    while rel and rel not in seen and len(chain) < 6:
        seen.add(rel)
        lines = ex.files[rel]
        li = next((i for i, line in enumerate(lines)
                   if re.match(r"^\s*class\s+[\w:]+Controller\b", line)), -1)
        if li < 0:
            break
        chain.append((rel, li))
        parent = re.search(r"<\s*([\w:]+)", lines[li])
        rel = _rails_parent_file(ex, rel, parent.group(1) if parent else "")
    # Parent first so a child's skip_before_action can cancel it.
    active: Dict[str, Tuple[str, str]] = {}
    for rel, li in reversed(chain):
        lines = ex.files[rel]
        end = ruby_body(lines, li)
        for j in range(li, end + 1):
            s = lines[j].strip()
            m = re.match(r"(before_action|before_filter|prepend_before_action|skip_before_action|"
                         r"skip_before_filter|http_basic_authenticate_with|load_and_authorize_resource|"
                         r"authorize_resource|verify_authorized|after_action\s+:verify_authorized)\b(.*)$", s)
            if not m:
                continue
            kind, rest = m.group(1), m.group(2)
            names = re.findall(r":(\w+[!?]?)", rest.split("only:")[0].split("except:")[0]) or [kind]
            if not _rails_filter(rest, [])(action):
                continue
            for n in names:
                if kind.startswith("skip_"):
                    active.pop(n, None)
                else:
                    active[n] = (f"{kind} {n}" if n != kind else kind, _where(rel, j))
        if rel == route.file:
            continue
    for label, where in active.values():
        route.add_guard(label, where)
    if chain:
        rel, li = chain[0]
        lines = ex.files[rel]
        end = ruby_body(lines, li)
        for j in range(li, end + 1):
            if re.match(r"^\s*def\s+" + re.escape(action) + r"\b", lines[j]):
                bend = ruby_body(lines, j)
                route.handler_file, route.handler_line, route.handler_end = rel, j + 1, bend + 1
                route.body = "\n".join(lines[j:bend + 1])[:20000]
                route.params = route.params + body_params(route.body)
                break


# ---------------------------------------------------------------------------
# PHP: Laravel
# ---------------------------------------------------------------------------

_LARAVEL_RESOURCE = (("index", "GET", ""), ("create", "GET", "/create"), ("store", "POST", ""),
                     ("show", "GET", "/{id}"), ("edit", "GET", "/{id}/edit"),
                     ("update", "PUT", "/{id}"), ("update", "PATCH", "/{id}"),
                     ("destroy", "DELETE", "/{id}"))


def _brace_delta(line: str) -> int:
    depth = 0
    quote = ""
    i = 0
    while i < len(line):
        ch = line[i]
        if quote:
            if ch == "\\":
                i += 2
                continue
            if ch == quote:
                quote = ""
        elif ch in "\"'":
            quote = ch
        elif ch == "/" and line[i:i + 2] == "//":
            break
        elif ch == "#":
            break
        elif ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
        i += 1
    return depth


def _laravel_mw(chain: str) -> List[str]:
    out = []
    for m in re.finditer(r"->middleware\(\s*(\[[^\]]*\]|['\"][^'\"]*['\"])", chain or ""):
        out += literals(m.group(1))
    for m in re.finditer(r"Route::middleware\(\s*(\[[^\]]*\]|['\"][^'\"]*['\"])", chain or ""):
        out += literals(m.group(1))
    return out


def _extract_laravel(ex: Extraction) -> None:
    route_files = [r for r in ex.files if re.search(r"(?:^|/)routes/[\w-]+\.php$", r)]
    for rel in route_files:
        lines = ex.files[rel]
        base = "/api" if rel.endswith("routes/api.php") else ""
        stack: List[Tuple[int, str, List[str]]] = []   # (depth at open, prefix, middleware)
        depth = 0
        li = 0
        while li < len(lines):
            line = lines[li]
            s = line.strip()
            if not s or s.startswith(("//", "#", "*", "/*")):
                li += 1
                continue
            # Gather a full statement (until ';' or a group opening '{').
            stmt, j = s, li
            while not re.search(r";\s*$|\{\s*$", stmt) and j - li < 12 and j + 1 < len(lines):
                j += 1
                stmt += " " + lines[j].strip()
            prefix = "".join(p for _, p, _ in stack)
            mws = [m for _, _, ms in stack for m in ms]
            if ("->group(" in stmt and re.match(r"Route::", stmt)) or re.match(r"Route::group\s*\(\s*\[", stmt):
                gp = re.search(r"(?:->|::)prefix\(\s*['\"]([^'\"]*)['\"]", stmt) or \
                    re.search(r"['\"]prefix['\"]\s*=>\s*['\"]([^'\"]*)['\"]", stmt)
                gm = _laravel_mw(stmt)
                old = re.search(r"['\"]middleware['\"]\s*=>\s*(\[[^\]]*\]|['\"][^'\"]*['\"])", stmt)
                if old:
                    gm += literals(old.group(1))
                depth += _brace_delta(stmt)
                stack.append((depth, _join("", gp.group(1)) if gp else "", gm))
                li = j + 1
                continue
            rm = re.match(r"Route::(?:middleware\([^)]*\)->)?(?:prefix\([^)]*\)->)?"
                          r"(get|post|put|patch|delete|any|match|options|resource|apiResource)\s*\(", stmt)
            if rm:
                inner, _ = gather([stmt], 0, rm.end() - 1)
                args = split_args(inner)
                kind = rm.group(1)
                own_mw = _laravel_mw(stmt)
                if kind in ("resource", "apiResource") and args:
                    name = literal(args[0]) or ""
                    ctrl = re.sub(r"::class$", "", args[1].strip()) if len(args) > 1 else ""
                    keep = lambda a, _s=stmt: _laravel_keep(_s, a)
                    for action, verb, suffix in _LARAVEL_RESOURCE:
                        if kind == "apiResource" and action in ("create", "edit"):
                            continue
                        if keep(action):
                            seg = name.split(".")[-1]
                            single = seg[:-1] if seg.endswith("s") else seg
                            raw = f"/{name.replace('.', '/')}" + suffix.replace("{id}", "{" + single + "}")
                            _laravel_emit(ex, rel, li, verb, _join(base + prefix, raw), raw,
                                          f"{ctrl}@{action}", mws + own_mw)
                elif args:
                    verbs = [kind.upper()]
                    raw_i = 0
                    if kind == "match":
                        verbs = [v.upper() for v in literals(args[0])]
                        raw_i = 1
                    if kind == "any":
                        verbs = ["ANY"]
                    raw = literal(args[raw_i]) if len(args) > raw_i else None
                    if raw is not None:
                        handler = args[raw_i + 1] if len(args) > raw_i + 1 else ""
                        hm = re.search(r"\[\s*([\w\\]+)::class\s*,\s*['\"](\w+)['\"]", handler) or \
                            re.search(r"['\"]([\w\\]+)@(\w+)['\"]", handler)
                        hname = f"{hm.group(1).split(chr(92))[-1]}@{hm.group(2)}" if hm else "closure"
                        for v in verbs[:4]:
                            route = _laravel_emit(ex, rel, li, v, _join(base + prefix, raw), raw, hname,
                                                  mws + own_mw)
                            if route is not None and not hm:
                                end = brace_body(lines, li)
                                inline_handler(route, lines, li, end)
                                route.params = route.params + body_params(route.body)
            depth += _brace_delta(stmt)
            while stack and depth < stack[-1][0]:
                stack.pop()
            li = j + 1


def _laravel_keep(stmt: str, action: str) -> bool:
    only = re.search(r"->only\(\s*(\[[^\]]*\]|['\"]\w+['\"])", stmt)
    exc = re.search(r"->except\(\s*(\[[^\]]*\]|['\"]\w+['\"])", stmt)
    if only and action not in literals(only.group(1)):
        return False
    if exc and action in literals(exc.group(1)):
        return False
    return True


def _laravel_emit(ex: Extraction, rel: str, li: int, verb: str, full: str, raw: str,
                  handler: str, mws: List[str]) -> Optional[Route]:
    path, params = normalize_path(full)
    route = Route(method=verb, path=path, raw_path=raw, file=rel, line=li + 1,
                  framework="laravel", params=params, group="laravel", handler=handler)
    for mw in mws:
        route.add_guard(f"middleware {mw}", _where(rel, li), label=f"middleware('{mw}')")
    ctrl, _, action = handler.partition("@")
    if ctrl and action:
        _laravel_controller(ex, route, ctrl, action)
    return ex.add(route)


def _laravel_controller(ex: Extraction, route: Route, ctrl: str, action: str) -> None:
    rel = next((r for r in ex.files if r.endswith("/" + ctrl + ".php") or r == ctrl + ".php"), "")
    if not rel:
        return
    lines = ex.files[rel]
    for li, line in enumerate(lines):
        m = re.search(r"\$this->middleware\(\s*(\[[^\]]*\]|['\"][^'\"]*['\"])\s*\)(.*)$", line)
        if m:
            tail = m.group(2)
            only = re.search(r"->only\(\s*(\[[^\]]*\]|['\"]\w+['\"])", tail)
            exc = re.search(r"->except\(\s*(\[[^\]]*\]|['\"]\w+['\"])", tail)
            if only and action not in literals(only.group(1)):
                continue
            if exc and action in literals(exc.group(1)):
                continue
            for mw in literals(m.group(1)):
                route.add_guard(f"middleware {mw}", _where(rel, li), label=f"controller middleware('{mw}')")
        if re.match(r"^\s*public\s+function\s+" + re.escape(action) + r"\s*\(", line):
            end = brace_body(lines, li)
            route.handler_file, route.handler_line, route.handler_end = rel, li + 1, end + 1
            route.body = "\n".join(lines[li:end + 1])[:20000]
            route.params = route.params + body_params(route.body)
            for dm in re.finditer(r"\$this->authorize\(|Gate::|->can\(", route.body):
                route.add_guard("authorize", _where(rel, li), label="in-action authorize")
                break


# ---------------------------------------------------------------------------
# Go: net/http, gin, echo, chi, gorilla/mux
# ---------------------------------------------------------------------------

_GO_VERB = {"GET": "GET", "POST": "POST", "PUT": "PUT", "PATCH": "PATCH", "DELETE": "DELETE",
            "Get": "GET", "Post": "POST", "Put": "PUT", "Patch": "PATCH", "Delete": "DELETE",
            "Any": "ANY", "Handle": "ANY", "HandleFunc": "ANY", "Options": "OPTIONS",
            "OPTIONS": "OPTIONS", "Head": "HEAD", "HEAD": "HEAD", "Method": "ANY", "MethodFunc": "ANY"}
_GO_CALL = re.compile(r"\b(\w+)((?:\.With\([^)]*\))*)\.(GET|POST|PUT|PATCH|DELETE|Get|Post|Put|Patch|Delete|"
                      r"Any|Handle|HandleFunc|Options|OPTIONS|Head|HEAD|Method|MethodFunc)\s*\(")
_GO_GROUP = re.compile(r"\b(\w+)\s*:?=\s*(\w+)(?:\.With\([^)]*\))?\.(Group|PathPrefix)\s*\(\s*\"([^\"]*)\"([^\n]*)")
_GO_SUBROUTER = re.compile(r"\b(\w+)\s*:?=\s*(\w+)\.PathPrefix\(\s*\"([^\"]*)\"\s*\)\.Subrouter\(\)")
_GO_USE = re.compile(r"\b(\w+)\.Use\s*\(")
_GO_BLOCK = re.compile(r"\b(\w+)\.(Route|Group)\s*\(\s*(?:\"([^\"]*)\"\s*,\s*)?func\s*\(\s*(\w+)\s")
_GO_MOUNT = re.compile(r"\b(\w+)\.Mount\s*\(\s*\"([^\"]*)\"\s*,\s*(\w+)\(")


def _extract_go(ex: Extraction) -> None:
    for rel, lines in ex.files.items():
        if not rel.endswith(".go"):
            continue
        text = "\n".join(lines)
        if not re.search(r"net/http|gin-gonic|labstack/echo|go-chi|gorilla/mux|gofiber", text):
            continue
        fw = ("gin" if "gin-gonic" in text else "echo" if "labstack/echo" in text else
              "chi" if "go-chi" in text else "gorilla" if "gorilla/mux" in text else
              "fiber" if "gofiber" in text else "net/http")
        # var -> (prefix, guards)
        scopes: Dict[str, Tuple[str, List[Tuple[str, str]]]] = {}
        blocks: List[Tuple[int, str, str, List[Tuple[str, str]]]] = []  # (end line, var, prefix, guards)
        for li, line in enumerate(lines):
            if _is_comment(line):
                continue
            while blocks and li > blocks[-1][0]:
                blocks.pop()

            def scope_of(var: str) -> Tuple[str, List[Tuple[str, str]]]:
                for end, bvar, bprefix, bguards in reversed(blocks):
                    if bvar == var:
                        return bprefix, bguards
                return scopes.get(var, ("", []))

            sm = _GO_SUBROUTER.search(line)
            if sm:
                pprefix, pguards = scope_of(sm.group(2))
                scopes[sm.group(1)] = (_join(pprefix, sm.group(3)), list(pguards))
                continue
            gm = _GO_GROUP.search(line)
            if gm and gm.group(3) == "Group":
                pprefix, pguards = scope_of(gm.group(2))
                inner, _ = gather(lines, li, line.find("(", gm.start(4) - 2))
                mws = split_args(inner)[1:]
                scopes[gm.group(1)] = (_join(pprefix, gm.group(4)),
                                       list(pguards) + [(mw, _where(rel, li)) for mw in mws])
                continue
            bm = _GO_BLOCK.search(line)
            if bm:
                pprefix, pguards = scope_of(bm.group(1))
                end = brace_body(lines, li, max_lines=2000)
                blocks.append((end, bm.group(4), _join(pprefix, bm.group(3) or ""), list(pguards)))
                continue
            um = _GO_USE.search(line)
            if um:
                inner, _ = gather(lines, li, um.end() - 1)
                var = um.group(1)
                added = [(mw, _where(rel, li)) for mw in split_args(inner)]
                for k in range(len(blocks) - 1, -1, -1):
                    if blocks[k][1] == var:
                        e, v, p, g = blocks[k]
                        blocks[k] = (e, v, p, g + added)
                        break
                else:
                    prefix, guards = scopes.get(var, ("", []))
                    scopes[var] = (prefix, guards + added)
                continue
            for cm in _GO_CALL.finditer(line):
                var, with_chain, verb_name = cm.group(1), cm.group(2) or "", cm.group(3)
                if var == "http" and verb_name not in ("HandleFunc", "Handle"):
                    continue   # the HTTP client, not a router
                inner, end_line = gather(lines, li, cm.end() - 1)
                args = split_args(inner)
                if not args:
                    continue
                verb = _GO_VERB.get(verb_name, "ANY")
                arg0 = args[0]
                if verb_name in ("Method", "MethodFunc"):
                    verb = (literal(arg0) or "ANY").upper()
                    args = args[1:]
                    arg0 = args[0] if args else ""
                raw = literal(arg0)
                if raw is None:
                    continue
                if verb_name in ("Handle", "HandleFunc"):
                    mm = re.match(r"^([A-Z]+)\s+(\S+)$", raw)    # Go 1.22 "GET /x/{id}"
                    if mm:
                        verb, raw = mm.group(1), mm.group(2)
                    meth = re.search(r"\.Methods\(([^)]*)\)", "\n".join(lines[li:end_line + 1]))
                    if meth:
                        verbs = [v.upper() for v in literals(meth.group(1))]
                        verb = verbs[0] if len(verbs) == 1 else (verbs[0] if verbs else verb)
                if not raw.startswith("/"):
                    continue
                prefix, guards = scope_of(var)
                path, params = normalize_path(_join(prefix, raw))
                route = Route(method=verb, path=path, raw_path=raw, file=rel, line=li + 1,
                              framework=fw, params=params, group="go")
                for g, where in guards:
                    route.add_guard(g, where)
                if with_chain:
                    route.add_guard(with_chain, _where(rel, li))
                rest = args[1:]
                for mw in rest[:-1] if len(rest) > 1 else []:
                    route.add_guard(mw, _where(rel, li))
                handler = rest[-1].strip() if rest else ""
                # A wrapped handler: auth(http.HandlerFunc(h)) / middleware.Auth(h)
                wrapped = re.match(r"^([\w.]+)\((.*)\)$", handler, re.S)
                if wrapped and not handler.startswith("func"):
                    route.add_guard(wrapped.group(1), _where(rel, li))
                    inner_h = re.findall(r"[\w.]+", wrapped.group(2))
                    handler = inner_h[-1] if inner_h else handler
                if handler.startswith("func"):
                    route.handler = f"inline@{rel}:{li + 1}"
                    inline_handler(route, lines, li, brace_body(lines, li))
                else:
                    route.handler = handler[:120]
                    attach_handler(ex, route, handler)
                route.params = route.params + body_params(route.body)
                ex.add(route)


# ---------------------------------------------------------------------------
# C#: ASP.NET Core
# ---------------------------------------------------------------------------

_CS_HTTP = re.compile(r"\[\s*Http(Get|Post|Put|Patch|Delete|Head|Options)\s*(?:\(\s*\"([^\"]*)\"[^)]*\))?\s*\]")
_CS_ROUTE = re.compile(r"\[\s*Route\s*\(\s*\"([^\"]*)\"")
_CS_MAP = re.compile(r"\b(\w+)\.Map(Get|Post|Put|Patch|Delete|Methods)\s*\(\s*\"([^\"]*)\"")
_CS_GROUP = re.compile(r"\b(?:var\s+)?(\w+)\s*=\s*(\w+)\.MapGroup\s*\(\s*\"([^\"]*)\"\s*\)([^;]*)")


def _extract_csharp(ex: Extraction) -> None:
    fallback: List[Tuple[str, str]] = []
    for rel, lines in ex.files.items():
        if not rel.endswith(".cs"):
            continue
        text = "\n".join(lines)
        for m in re.finditer(r"FallbackPolicy\s*=|MapControllers\(\)\s*\.RequireAuthorization\(", text):
            fallback.append(("RequireAuthorization global", f"{rel}:{text[:m.start()].count(chr(10)) + 1}"))
    for rel, lines in ex.files.items():
        if not rel.endswith(".cs"):
            continue
        text = "\n".join(lines)
        groups: Dict[str, Tuple[str, List[Tuple[str, str]]]] = {}
        for li, line in enumerate(lines):
            gm = _CS_GROUP.search(line)
            if gm:
                parent = groups.get(gm.group(2), ("", []))
                chain = gm.group(4)
                guards = list(parent[1])
                if "RequireAuthorization" in chain or "AllowAnonymous" in chain:
                    guards.append((chain.strip(), _where(rel, li)))
                groups[gm.group(1)] = (_join(parent[0], gm.group(3)), guards)
            for mm in _CS_MAP.finditer(line):
                var = mm.group(1)
                prefix, guards = groups.get(var, ("", []))
                stmt = ""
                for j in range(li, min(len(lines), li + 30)):
                    stmt += lines[j] + "\n"
                    if lines[j].rstrip().endswith(";"):
                        break
                verbs = [mm.group(2).upper()] if mm.group(2) != "Methods" else \
                    [v.upper() for v in literals(stmt.split(",", 1)[1] if "," in stmt else "")][:4] or ["ANY"]
                path, params = normalize_path(_join(prefix, mm.group(3)))
                for verb in verbs:
                    route = Route(method=verb, path=path, raw_path=mm.group(3), file=rel, line=li + 1,
                                  framework="aspnet", params=[dict(p) for p in params], group="csharp",
                                  handler=f"minimal@{rel}:{li + 1}")
                    for g, where in guards:
                        route.add_guard(g, where)
                    for chain in re.finditer(r"\.(RequireAuthorization\([^)]*\)|AllowAnonymous\(\))", stmt):
                        route.add_guard(chain.group(1), _where(rel, li))
                    inline_handler(route, lines, li, min(len(lines) - 1, li + stmt.count("\n")))
                    route.params = route.params + body_params(route.body)
                    ex.add(route)
        if not re.search(r"\[(?:Api)?Controller\]|:\s*(?:Controller|ControllerBase)\b", text):
            continue
        class_prefix = ""
        class_name = ""
        class_guards: List[Tuple[str, str]] = []
        pending: List[Tuple[str, int]] = []
        for li, line in enumerate(lines):
            s = line.strip()
            cm = re.match(r"(?:public\s+)?(?:sealed\s+|abstract\s+|partial\s+)*class\s+(\w+)", s)
            if cm:
                class_name = cm.group(1)
                for ann, al in pending:
                    rm = _CS_ROUTE.search(ann)
                    if rm:
                        class_prefix = rm.group(1)
                    else:
                        class_guards.append((ann, _where(rel, al)))
                pending = []
                continue
            if pending and _open_count(pending[-1][0], "[", "]") > 0:
                pending[-1] = (pending[-1][0] + " " + s, pending[-1][1])
                continue
            if s.startswith("["):
                pending.append((s, li))
                continue
            sig = re.match(r"^\s*public\s+(?:async\s+)?(?:virtual\s+)?[\w<>\[\], ?.]+\s+(\w+)\s*\(", line)
            if sig and pending and class_name:
                verbs, paths = [], []
                for ann, _al in pending:
                    for hm in _CS_HTTP.finditer(ann):
                        verbs.append(hm.group(1).upper())
                        if hm.group(2) is not None:
                            paths.append(hm.group(2))
                    rm = _CS_ROUTE.search(ann)
                    if rm:
                        paths.append(rm.group(1))
                if verbs or paths:
                    ctrl = re.sub(r"Controller$", "", class_name)
                    end = brace_body(lines, li)
                    sig_text, _ = gather(lines, li, line.find("("))
                    for raw in (paths or [""])[:4]:
                        full = raw if raw.startswith(("/", "~/")) else _join(class_prefix, raw)
                        full = full.lstrip("~")
                        full = re.sub(r"\[controller\]", ctrl.lower(), full, flags=re.I)
                        full = re.sub(r"\[action\]", sig.group(1).lower(), full, flags=re.I)
                        path, params = normalize_path(full)
                        for verb in (verbs or ["ANY"])[:4]:
                            route = Route(method=verb, path=path, raw_path=raw, file=rel, line=li + 1,
                                          framework="aspnet", params=[dict(p) for p in params],
                                          group="csharp", handler=f"{class_name}.{sig.group(1)}")
                            for g, where in fallback:
                                route.add_guard(g, where, label="global " + g)
                            for g, where in class_guards:
                                route.add_guard(g, where)
                            for ann, al in pending:
                                if not (_CS_HTTP.search(ann) or _CS_ROUTE.search(ann)):
                                    route.add_guard(ann, _where(rel, al))
                            inline_handler(route, lines, li, end)
                            route.params = route.params + body_params(sig_text)
                            ex.add(route)
                pending = []
                continue
            if s and not s.startswith(("//", "///")):
                pending = []


# ---------------------------------------------------------------------------
# Entry point and auth verdicts
# ---------------------------------------------------------------------------

_EXTRACTORS = (_extract_js, _extract_python, _extract_java, _extract_rails, _extract_laravel,
               _extract_go, _extract_csharp)


def extract(source_dir: str, *, include_tests: bool = False) -> Dict[str, Any]:
    """Route inventory for ``source_dir`` (bounded, no code execution)."""
    files, notes, truncated = collect_files(source_dir, include_tests=include_tests)
    ex = Extraction(files=files, notes=list(notes), truncated=truncated)
    ex.func_index = build_func_index(files)
    _nextjs_middleware(ex)
    for extractor in _EXTRACTORS:
        try:
            extractor(ex)
        except Exception as exc:    # one framework's parser must not lose the rest
            ex.notes.append(f"{extractor.__name__[9:]} extractor error: {type(exc).__name__}")
    routes = [finalize(ex, r) for r in ex.routes]
    routes = _dedupe(routes)
    return {
        "routes": routes,
        "files_read": len(files),
        "frameworks": sorted(ex.frameworks),
        "truncated": ex.truncated,
        "notes": ex.notes[:20],
    }


def _dedupe(routes: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    seen: Dict[Tuple[str, str], Dict[str, Any]] = {}
    out = []
    for r in routes:
        key = (r["method"], r["path"])
        if key in seen:
            prior = seen[key]
            prior.setdefault("also_declared_at", [])
            if len(prior["also_declared_at"]) < 4:
                prior["also_declared_at"].append(f"{r['file']}:{r['line']}")
            continue
        seen[key] = r
        out.append(r)
    return out


def route_id(method: str, path: str) -> str:
    return "rt-" + hashlib.sha256(f"{method} {path}".encode()).hexdigest()[:12]


def finalize(ex: Extraction, route: Route) -> Dict[str, Any]:
    guards = list(route.guards)
    for rule in ex.rules.get(route.group, []):
        if rule.method and route.method not in (rule.method, "ANY"):
            continue
        if rule.regex.match(route.path):
            guards.append(Guard(rule.auth, rule.role, rule.public, rule.evidence))
            break   # Spring Security: first matching rule wins
    for g in ex.global_guards.get(route.group, []):
        guards.append(g)
    body = route.body or ""
    body_auth = _BODY_AUTH.search(body)
    body_role = _BODY_ROLE.search(body)
    owner = _BODY_OWNER.search(body)
    where = f"{route.handler_file or route.file}:{route.handler_line or route.line}"
    if body_auth:
        guards.append(Guard(True, False, False, f"{where} in-handler {body_auth.group(0)[:40]}"))
    if body_role:
        guards.append(Guard(True, True, False, f"{where} in-handler {body_role.group(0)[:40]}"))
    # The most specific explicit marker wins: a method-level public marker
    # overrides a class/global guard (AllowAnonymous, @Public, permitAll).
    public = [g for g in guards if g.public]
    auth_g = [g for g in guards if g.auth]
    role_g = [g for g in guards if g.role]
    if public and not any("in-handler" in g.evidence for g in auth_g):
        auth = "public"
    elif auth_g:
        auth = "guarded"
    else:
        auth = "none"
    role = "checked" if role_g and auth != "public" else "none"
    admin_like = bool(_ADMIN_PATH.search(route.path) or _ADMIN_HANDLER.search(route.handler or ""))
    params = _dedupe_params(route.params)
    path_names = {p["name"] for p in params if p.get("location") == "path"}
    params = [p for p in params if p.get("location") == "path" or p["name"] not in path_names]
    object_params = [p["name"] for p in params if p.get("location") == "path" and (
        _OBJECT_PARAM.search(p["name"]) or p.get("value_shape") in ("positive_integer", "uuid"))]
    expected_public = bool(_EXPECTED_PUBLIC.search(route.path))
    flags: List[str] = []
    if auth in ("none", "public") and not expected_public:
        flags.append("unauthenticated")
    if admin_like and role == "none":
        flags.append("admin_without_role")
    if auth == "guarded" and role == "none" and (admin_like or route.method in ("PUT", "PATCH", "DELETE")):
        flags.append("role_unchecked")
    return {
        "id": route_id(route.method, route.path),
        "method": route.method,
        "path": route.path,
        "raw_path": (route.raw_path or "")[:200],
        "handler": (route.handler or "")[:160],
        "file": route.file,
        "line": route.line,
        "framework": route.framework,
        "params": params,
        "auth": auth,
        "role": role,
        "auth_evidence": [g.evidence[:160] for g in (public or auth_g)][:MAX_EVIDENCE],
        "role_evidence": ([g.evidence[:160] for g in role_g][:MAX_EVIDENCE] if role == "checked" else []),
        "ownership_hint": (f"{where} {owner.group(0)[:40]}" if owner else ""),
        "admin_like": admin_like,
        "object_params": object_params[:4],
        "expected_public": expected_public,
        "state_changing": route.method in _STATE_CHANGING,
        "flags": flags,
        "prefix_unresolved": route.prefix_unresolved,
        "handler_span": ([route.handler_file, route.handler_line, route.handler_end]
                         if route.handler_file else []),
        "sinks": [],
    }


def _dedupe_params(params: Iterable[Dict[str, str]]) -> List[Dict[str, str]]:
    out: Dict[Tuple[str, str], Dict[str, str]] = {}
    for p in params:
        key = (p.get("location", ""), p.get("name", ""))
        if not key[1]:
            continue
        if key in out:
            if p.get("type") and not out[key].get("type"):
                out[key] = dict(p)
            continue
        out[key] = dict(p)
    return list(out.values())[:MAX_PARAMS]


__all__ = ["extract", "collect_files", "normalize_path", "template_regex", "classify_guard",
           "route_id", "MAX_ROUTES", "MAX_FILES"]
