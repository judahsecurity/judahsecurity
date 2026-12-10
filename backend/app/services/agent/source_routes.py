"""Map HTTP routes from an application's source tree, without running it.

Deterministic and LLM-free. Given a checkout, returns the routes the app
declares, each with its method, path template, handler location, parameters,
and any auth hints visible at the declaration. Prowl uses these to:

* test routes a crawler never reaches (coverage seeding);
* turn a static finding in a handler into a hypothesis about a live URL;
* narrow a pull-request scan to the routes a diff touches.

Supported: FastAPI / Starlette / Flask (Python AST), Django ``urls.py``,
Express (and routers mounted with ``app.use``), Next.js (``pages/api`` and
``app/**/route``), Spring (``@RequestMapping`` family), and OpenAPI / Swagger
documents. Everything is best effort: an unresolvable prefix is recorded,
never guessed.

Source is untrusted input. Files are read with size caps, never imported or
executed, and symlinks are not followed.
"""

from __future__ import annotations

import ast
import json
import os
import re
from dataclasses import asdict, dataclass, field
from pathlib import Path, PurePosixPath
from typing import Any, Iterable, Iterator, Optional

SKIP_DIRS = frozenset({
    ".git", ".hg", ".svn", "node_modules", "vendor", ".venv", "venv", "env", "__pycache__",
    "dist", "build", ".next", "out", "target", ".tox", ".mypy_cache", ".pytest_cache",
    "coverage", "site-packages", ".gradle", ".idea", ".vscode",
    # Tests mount routers under made-up prefixes; they are not the deployed app.
    "tests", "test", "__tests__", "spec", "e2e", "cypress", "fixtures", "testdata",
})
_TEST_FILE = re.compile(r"(^test_.*\.py$|_test\.py$|\.(test|spec)\.[cm]?[jt]sx?$|Tests?\.(java|kt)$)")
MAX_FILES = 20000
MAX_FILE_BYTES = 1_000_000
HTTP_METHODS = ("GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS")
_PY_METHODS = {m.lower() for m in HTTP_METHODS} | {"api_route", "route", "websocket"}
_AUTH_WORDS = re.compile(
    r"(auth|login|jwt|token|session|permission|require|admin|role|scope|guard|protect|current_\w*user|get_\w*user|user_required|verify|api_?key|_key\b|signed|superuser)",
    re.I,
)


@dataclass
class Route:
    method: str
    path: str
    file: str
    line: int
    framework: str
    handler: str = ""
    params: list[str] = field(default_factory=list)
    auth_hints: list[str] = field(default_factory=list)
    prefix_unresolved: bool = False

    def key(self) -> tuple[str, str]:
        return self.method, self.path

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


# ---------------------------------------------------------------------------
# File walking
# ---------------------------------------------------------------------------

def iter_source_files(root: Path, *, suffixes: Optional[set[str]] = None,
                      max_files: int = MAX_FILES) -> Iterator[Path]:
    root = Path(root)
    count = 0
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS and not d.startswith("."))
        for name in sorted(filenames):
            path = Path(dirpath) / name
            if path.is_symlink() or _TEST_FILE.search(name):
                continue
            if suffixes and path.suffix.lower() not in suffixes and name not in suffixes:
                continue
            count += 1
            if count > max_files:
                return
            yield path


def read_text(path: Path) -> Optional[str]:
    try:
        if path.is_symlink() or path.stat().st_size > MAX_FILE_BYTES:
            return None
        return path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None


def _rel(root: Path, path: Path) -> str:
    try:
        return path.relative_to(root).as_posix()
    except ValueError:
        return path.as_posix()


def clean_relpath(value: str) -> str:
    """Repo-relative POSIX path: no leading "./" or "/", no "..". "" if invalid."""
    text = str(value or "").strip().replace("\\", "/")
    while text.startswith("./"):
        text = text[2:]
    text = text.lstrip("/")
    path = PurePosixPath(text)
    if not text or ".." in path.parts or "\x00" in text:
        return ""
    return path.as_posix()


def join_paths(*parts: str) -> str:
    out = "/".join(p.strip("/") for p in parts if p and p.strip("/"))
    return "/" + out if out else "/"


def path_params(path: str) -> list[str]:
    return re.findall(r"\{([A-Za-z_][\w]*)(?::[^}]*)?\}", path)


# ---------------------------------------------------------------------------
# Python: FastAPI / Starlette / Flask
# ---------------------------------------------------------------------------

def _string_constants(root: Path) -> dict[str, str]:
    """Names bound to string literals anywhere (module or class level).

    Lets ``prefix=settings.API_PREFIX`` resolve when ``API_PREFIX: str =
    "/api/v1"`` is declared once. Names bound to different strings in
    different places are dropped as ambiguous.
    """
    seen: dict[str, set[str]] = {}
    for path in iter_source_files(root, suffixes={".py"}):
        text = read_text(path)
        if not text or ("PREFIX" not in text and "prefix" not in text):
            continue
        try:
            tree = ast.parse(text)
        except (SyntaxError, ValueError):
            continue
        for node in ast.walk(tree):
            target, value = None, None
            if isinstance(node, ast.Assign) and len(node.targets) == 1:
                target, value = node.targets[0], node.value
            elif isinstance(node, ast.AnnAssign):
                target, value = node.target, node.value
            if isinstance(target, ast.Name) and isinstance(value, ast.Constant) and isinstance(value.value, str):
                seen.setdefault(target.id, set()).add(value.value)
    return {name: next(iter(values)) for name, values in seen.items() if len(values) == 1}


def _resolve_str(node: Optional[ast.AST], consts: dict[str, str]) -> Optional[str]:
    if node is None:
        return None
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    if isinstance(node, ast.Name):
        return consts.get(node.id)
    if isinstance(node, ast.Attribute):
        return consts.get(node.attr)
    if isinstance(node, ast.JoinedStr):
        parts = []
        for value in node.values:
            if isinstance(value, ast.Constant):
                parts.append(str(value.value))
            elif isinstance(value, ast.FormattedValue):
                resolved = _resolve_str(value.value, consts)
                if resolved is None:
                    return None
                parts.append(resolved)
        return "".join(parts)
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        left, right = _resolve_str(node.left, consts), _resolve_str(node.right, consts)
        return left + right if left is not None and right is not None else None
    return None


def _kw(call: ast.Call, name: str) -> Optional[ast.AST]:
    for keyword in call.keywords:
        if keyword.arg == name:
            return keyword.value
    return None


def _dotted(node: ast.AST) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        base = _dotted(node.value)
        return f"{base}.{node.attr}" if base else node.attr
    if isinstance(node, ast.Call):
        return _dotted(node.func)
    return ""


def _module_name(root: Path, path: Path) -> str:
    rel = path.relative_to(root).with_suffix("")
    parts = list(rel.parts)
    if parts and parts[-1] == "__init__":
        parts = parts[:-1]
    return ".".join(parts)


@dataclass
class _PyModule:
    path: Path
    module: str
    routers: dict[str, str] = field(default_factory=dict)       # var -> own prefix
    imports: dict[str, str] = field(default_factory=dict)       # local name -> module.attr
    mounts: list[tuple[str, str, str, bool]] = field(default_factory=list)  # (parent var, child ref, prefix, unresolved)
    routes: list[tuple[str, Route]] = field(default_factory=list)  # (router var, route)


def _python_auth_hints(func: ast.AST, decorators: list[ast.expr]) -> list[str]:
    hints = []
    for dec in decorators:
        name = _dotted(dec)
        if name and _AUTH_WORDS.search(name) and not name.endswith((".get", ".post", ".route")):
            hints.append(name)
    args = getattr(func, "args", None)
    if args is not None:
        for default in [*args.defaults, *args.kw_defaults]:
            if isinstance(default, ast.Call) and _dotted(default.func).endswith(("Depends", "Security")):
                for arg in default.args:
                    name = _dotted(arg)
                    if name and _AUTH_WORDS.search(name):
                        hints.append(name)
    return sorted(set(hints))


def _python_params(func: ast.AST, path: str) -> list[str]:
    names = []
    args = getattr(func, "args", None)
    if args is None:
        return path_params(path)
    skip = {"self", "cls", "request", "response", "db", "session", "background_tasks"}
    defaults = [None] * (len(args.args) - len(args.defaults)) + list(args.defaults)
    for arg, default in zip(args.args, defaults, strict=True):
        if arg.arg in skip:
            continue
        if isinstance(default, ast.Call) and _dotted(default.func).endswith(("Depends", "Security")):
            continue
        annotation = _dotted(arg.annotation) if arg.annotation is not None else ""
        if annotation in {"Session", "Request", "Response", "BackgroundTasks", "AsyncSession", "WebSocket"}:
            continue
        names.append(arg.arg)
    for kwarg in args.kwonlyargs:
        names.append(kwarg.arg)
    return sorted(set(names) | set(path_params(path)))


def _parse_python_module(root: Path, path: Path, consts: dict[str, str]) -> Optional[_PyModule]:
    text = read_text(path)
    if not text or not re.search(r"\b(APIRouter|FastAPI|Flask|Blueprint|Starlette|\.route\(|include_router|register_blueprint)", text):
        return None
    try:
        tree = ast.parse(text)
    except (SyntaxError, ValueError):
        return None
    mod = _PyModule(path=path, module=_module_name(root, path))
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom) and node.module is not None:
            base = node.module
            if node.level:
                pkg = mod.module.split(".")
                if not path.name == "__init__.py":
                    pkg = pkg[:-1]
                pkg = pkg[: len(pkg) - (node.level - 1)] if node.level > 1 else pkg
                base = ".".join([*pkg, node.module]) if node.module else ".".join(pkg)
            for alias in node.names:
                mod.imports[alias.asname or alias.name] = f"{base}.{alias.name}"
        elif isinstance(node, ast.Import):
            for alias in node.names:
                mod.imports[alias.asname or alias.name.split(".")[0]] = alias.name
        elif isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.value, ast.Call):
            target = node.targets[0]
            ctor = _dotted(node.value.func).split(".")[-1]
            if isinstance(target, ast.Name) and ctor in {"APIRouter", "FastAPI", "Flask", "Starlette"}:
                mod.routers[target.id] = _resolve_str(_kw(node.value, "prefix"), consts) or ""
            elif isinstance(target, ast.Name) and ctor == "Blueprint":
                mod.routers[target.id] = _resolve_str(_kw(node.value, "url_prefix"), consts) or ""
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) \
                and node.func.attr in {"include_router", "register_blueprint", "mount"} and node.args:
            parent = _dotted(node.func.value)
            child = _dotted(node.args[0]) if node.func.attr != "mount" else (
                _dotted(node.args[1]) if len(node.args) > 1 else "")
            if node.func.attr == "mount":
                prefix_node = node.args[0]
            else:
                prefix_node = _kw(node, "prefix") or _kw(node, "url_prefix")
            prefix = _resolve_str(prefix_node, consts)
            mod.mounts.append((parent, child, prefix or "", prefix_node is not None and prefix is None))
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            for dec in node.decorator_list:
                if not (isinstance(dec, ast.Call) and isinstance(dec.func, ast.Attribute)):
                    continue
                attr = dec.func.attr
                if attr not in _PY_METHODS:
                    continue
                router_var = _dotted(dec.func.value)
                raw_path = _resolve_str(dec.args[0] if dec.args else _kw(dec, "path") or _kw(dec, "rule"), consts)
                if raw_path is None:
                    continue
                if attr in {"route", "api_route"}:
                    methods_node = _kw(dec, "methods")
                    methods = [
                        str(e.value).upper() for e in getattr(methods_node, "elts", [])
                        if isinstance(e, ast.Constant)
                    ] or ["GET"]
                elif attr == "websocket":
                    methods = ["GET"]
                else:
                    methods = [attr.upper()]
                flask_path = re.sub(r"<(?:[^:>]+:)?([^>]+)>", r"{\1}", raw_path)
                for method in methods:
                    mod.routes.append((router_var, Route(
                        method=method, path=flask_path, file=_rel(root, path), line=dec.lineno,
                        framework="python", handler=node.name,
                        params=_python_params(node, flask_path),
                        auth_hints=_python_auth_hints(node, node.decorator_list),
                    )))
    return mod


def python_routes(root: Path) -> list[Route]:
    root = Path(root)
    consts = _string_constants(root)
    modules: dict[str, _PyModule] = {}
    for path in iter_source_files(root, suffixes={".py"}):
        parsed = _parse_python_module(root, path, consts)
        if parsed is not None:
            modules[parsed.module] = parsed

    # (module, router var) -> list of (parent module, parent var, prefix, unresolved)
    parents: dict[tuple[str, str], list[tuple[str, str, str, bool]]] = {}

    def resolve_ref(mod: _PyModule, ref: str) -> Optional[tuple[str, str]]:
        head, _, tail = ref.partition(".")
        if not tail:
            if ref in mod.routers:
                return mod.module, ref
            target = mod.imports.get(ref)
            if target:
                module, _, var = target.rpartition(".")
                if module in modules and var in modules[module].routers:
                    return module, var
            return None
        target = mod.imports.get(head)
        if target is None:
            return None
        module = target
        var = tail
        if "." in tail:
            extra, _, var = tail.rpartition(".")
            module = f"{target}.{extra}"
        if module in modules and var in modules[module].routers:
            return module, var
        return None

    for mod in modules.values():
        for parent, child, prefix, unresolved in mod.mounts:
            ref = resolve_ref(mod, child)
            if ref is not None and parent in mod.routers:
                parents.setdefault(ref, []).append((mod.module, parent, prefix, unresolved))

    def full_prefixes(module: str, var: str, depth: int = 0) -> list[tuple[str, bool]]:
        own = modules[module].routers.get(var, "")
        ups = parents.get((module, var))
        if not ups or depth > 8:
            return [(own, False)]
        out = []
        for parent_module, parent_var, mount_prefix, unresolved in ups:
            for above, above_unresolved in full_prefixes(parent_module, parent_var, depth + 1):
                out.append((join_paths(above, mount_prefix, own), unresolved or above_unresolved))
        return out

    routes: list[Route] = []
    for mod in modules.values():
        for router_var, route in mod.routes:
            if router_var not in mod.routers:
                routes.append(route)
                continue
            for prefix, unresolved in full_prefixes(mod.module, router_var):
                copy = Route(**route.to_dict())
                copy.path = join_paths(prefix, route.path)
                copy.prefix_unresolved = unresolved
                routes.append(copy)
    return routes


# ---------------------------------------------------------------------------
# Django
# ---------------------------------------------------------------------------

_DJANGO_CONVERTER = re.compile(r"<(?:[^:>]+:)?([^>]+)>")
_DJANGO_REGEX_GROUP = re.compile(r"\(\?P<([^>]+)>[^)]*\)")


def _django_pattern(raw: str, is_regex: bool) -> str:
    if is_regex:
        raw = raw.lstrip("^").rstrip("$")
        raw = _DJANGO_REGEX_GROUP.sub(r"{\1}", raw)
        raw = re.sub(r"[\\?*+()\[\]]", "", raw)
        return raw
    return _DJANGO_CONVERTER.sub(r"{\1}", raw)


def django_routes(root: Path) -> list[Route]:
    root = Path(root)
    url_files = {}
    for path in iter_source_files(root, suffixes={".py"}):
        if path.name == "urls.py":
            url_files[_module_name(root, path)] = path
    if not url_files:
        return []

    def entries(module: str) -> list[tuple[str, Optional[str], str, int, str]]:
        """(pattern, include_module, view_name, line, file)"""
        text = read_text(url_files[module]) or ""
        try:
            tree = ast.parse(text)
        except (SyntaxError, ValueError):
            return []
        out = []
        for node in ast.walk(tree):
            if not (isinstance(node, ast.Call) and _dotted(node.func).split(".")[-1] in {"path", "re_path", "url"}):
                continue
            if not node.args or not isinstance(node.args[0], ast.Constant):
                continue
            is_regex = _dotted(node.func).split(".")[-1] in {"re_path", "url"}
            pattern = _django_pattern(str(node.args[0].value), is_regex)
            include_mod, view = None, ""
            if len(node.args) > 1:
                target = node.args[1]
                if isinstance(target, ast.Call) and _dotted(target.func).endswith("include") and target.args:
                    first = target.args[0]
                    if isinstance(first, ast.Tuple) and first.elts:
                        first = first.elts[0]
                    if isinstance(first, ast.Constant) and isinstance(first.value, str):
                        include_mod = first.value
                else:
                    view = _dotted(target)
            out.append((pattern, include_mod, view, node.lineno, _rel(root, url_files[module])))
        return out

    included = set()
    for module in url_files:
        for _, include_mod, _, _, _ in entries(module):
            if include_mod:
                included.add(include_mod)
    roots = [m for m in url_files if m not in included and not any(m.endswith("." + i) for i in included)]

    routes: list[Route] = []

    def walk(module: str, prefix: str, depth: int) -> None:
        if depth > 8:
            return
        for pattern, include_mod, view, line, file in entries(module):
            full = join_paths(prefix, pattern)
            if include_mod:
                target = next((m for m in url_files if m == include_mod or m.endswith("." + include_mod)), None)
                if target:
                    walk(target, full, depth + 1)
                continue
            routes.append(Route(
                method="ANY", path=full, file=file, line=line, framework="django",
                handler=view, params=path_params(full),
                auth_hints=[view] if _AUTH_WORDS.search(view or "") else [],
            ))

    for module in roots:
        walk(module, "", 0)
    return routes


# ---------------------------------------------------------------------------
# JavaScript / TypeScript: Express, Next.js
# ---------------------------------------------------------------------------

_JS_SUFFIXES = {".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx"}
_EXPRESS_ROUTE = re.compile(
    r"\b([A-Za-z_$][\w$]*)\s*\.\s*(get|post|put|patch|delete|all|options|head)\s*\(\s*([`'\"])([^`'\"]+)\3"
    r"(?P<rest>[^\n]*)", re.I,
)
_EXPRESS_CHAIN = re.compile(
    r"\b([A-Za-z_$][\w$]*)\s*\.\s*route\s*\(\s*([`'\"])([^`'\"]+)\2\s*\)(?P<chain>(?:\s*\.\s*(?:get|post|put|patch|delete|all)\s*\([^;]*?\))+)",
    re.I | re.S,
)
_EXPRESS_USE = re.compile(r"\b([A-Za-z_$][\w$]*)\s*\.\s*use\s*\(\s*([`'\"])([^`'\"]+)\2\s*,\s*([^)]*)\)")
_JS_REQUIRE = re.compile(r"(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*require\(\s*['\"]([^'\"]+)['\"]\s*\)")
_JS_IMPORT = re.compile(r"import\s+([A-Za-z_$][\w$]*)\s+from\s+['\"]([^'\"]+)['\"]")
_EXPRESS_ROUTER = re.compile(r"(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*(?:express\s*\.\s*Router|Router|express)\s*\(")
_NEXT_HANDLER = re.compile(
    r"export\s+(?:async\s+)?(?:function\s+|const\s+)(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\b")


def _express_param_path(raw: str) -> str:
    return re.sub(r":([A-Za-z_]\w*)\??", r"{\1}", raw)


def _resolve_js_import(from_file: Path, spec: str) -> Optional[Path]:
    if not spec.startswith("."):
        return None
    base = (from_file.parent / spec)
    candidates = [base] + [base.with_name(base.name + s) for s in _JS_SUFFIXES] + \
        [base / f"index{s}" for s in _JS_SUFFIXES]
    for candidate in candidates:
        try:
            if candidate.is_file() and not candidate.is_symlink():
                return candidate.resolve()
        except OSError:
            continue
    return None


def _line_of(text: str, offset: int) -> int:
    return text.count("\n", 0, offset) + 1


def express_routes(root: Path) -> list[Route]:
    root = Path(root)
    files: dict[Path, str] = {}
    for path in iter_source_files(root, suffixes=_JS_SUFFIXES):
        if "/pages/" in path.as_posix() or "/app/" in path.as_posix() and path.stem == "route":
            pass
        text = read_text(path)
        if text and re.search(r"\b(express|Router)\b", text):
            files[path.resolve()] = text
    if not files:
        return []

    # file -> list of (mount prefix, parent file)
    mounted: dict[Path, list[tuple[str, Path]]] = {}
    for path, text in files.items():
        locals_ = {}
        for match in [*_JS_REQUIRE.finditer(text), *_JS_IMPORT.finditer(text)]:
            target = _resolve_js_import(path, match.group(2))
            if target is not None:
                locals_[match.group(1)] = target
        for match in _EXPRESS_USE.finditer(text):
            prefix = match.group(3)
            for name in re.findall(r"[A-Za-z_$][\w$]*", match.group(4)):
                target = locals_.get(name)
                if target is not None and target in files:
                    mounted.setdefault(target, []).append((prefix, path))
                    break
                if name in locals_:
                    continue
                inline = re.search(r"require\(\s*['\"]([^'\"]+)['\"]\s*\)", match.group(4))
                if inline:
                    target = _resolve_js_import(path, inline.group(1))
                    if target is not None and target in files:
                        mounted.setdefault(target, []).append((prefix, path))
                        break

    def prefixes(path: Path, depth: int = 0) -> list[str]:
        ups = mounted.get(path)
        if not ups or depth > 8:
            return [""]
        return [join_paths(above, prefix) for prefix, parent in ups for above in prefixes(parent, depth + 1)]

    routes: list[Route] = []
    for path, text in files.items():
        if not _EXPRESS_ROUTER.search(text) and "express" not in text:
            continue
        found = []
        for match in _EXPRESS_ROUTE.finditer(text):
            if match.group(1) in {"axios", "http", "https", "fetch", "request", "superagent", "$", "client", "api", "res", "req", "map", "cache", "headers", "params", "query"}:
                continue
            raw = match.group(4)
            if not raw.startswith("/") and raw != "*":
                continue
            rest = match.group("rest")
            hints = sorted({w for w in re.findall(r"[A-Za-z_$][\w$]*", rest) if _AUTH_WORDS.search(w)})
            found.append((match.group(2).upper(), raw, _line_of(text, match.start()), hints))
        for match in _EXPRESS_CHAIN.finditer(text):
            for method in re.findall(r"\.\s*(get|post|put|patch|delete|all)\s*\(", match.group("chain"), re.I):
                found.append((method.upper(), match.group(3), _line_of(text, match.start()), []))
        for method, raw, line, hints in found:
            for prefix in prefixes(path):
                full = join_paths(prefix, _express_param_path(raw))
                routes.append(Route(
                    method="ANY" if method == "ALL" else method, path=full,
                    file=_rel(root, path), line=line, framework="express",
                    params=path_params(full), auth_hints=hints,
                ))
    return routes


def _next_segment(segment: str) -> Optional[str]:
    if segment.startswith("(") and segment.endswith(")"):
        return None  # route group, not in the URL
    if segment.startswith("@"):
        return None  # parallel route slot
    match = re.fullmatch(r"\[\[?\.{3}([^\]]+)\]?\]", segment)
    if match:
        return "{" + match.group(1) + "}"
    match = re.fullmatch(r"\[([^\]]+)\]", segment)
    if match:
        return "{" + match.group(1) + "}"
    return segment


def nextjs_routes(root: Path) -> list[Route]:
    root = Path(root)
    routes: list[Route] = []
    for path in iter_source_files(root, suffixes=_JS_SUFFIXES):
        rel = PurePosixPath(_rel(root, path))
        parts = list(rel.parts)
        if "pages" in parts and "api" in parts[parts.index("pages"):]:
            start = parts.index("pages")
            if parts[start + 1:start + 2] != ["api"]:
                continue
            segments = [*parts[start + 1:-1], rel.stem]
            if segments[-1] == "index":
                segments = segments[:-1]
            mapped = [s for s in (_next_segment(seg) for seg in segments) if s]
            full = join_paths(*mapped)
            text = read_text(path) or ""
            methods = sorted(set(re.findall(r"req\.method\s*===?\s*['\"](GET|POST|PUT|PATCH|DELETE)['\"]", text)))
            for method in methods or ["ANY"]:
                routes.append(Route(method=method, path=full, file=rel.as_posix(), line=1,
                                    framework="nextjs", handler="default", params=path_params(full)))
        elif rel.stem == "page" and "app" in parts:
            start = parts.index("app")
            mapped = [s for s in (_next_segment(seg) for seg in parts[start + 1:-1]) if s]
            full = join_paths(*mapped)
            routes.append(Route(method="GET", path=full, file=rel.as_posix(), line=1,
                                framework="nextjs", handler="page", params=path_params(full)))
        elif rel.stem == "route" and "app" in parts:
            start = parts.index("app")
            segments = parts[start + 1:-1]
            mapped = [s for s in (_next_segment(seg) for seg in segments) if s]
            full = join_paths(*mapped)
            text = read_text(path) or ""
            for match in _NEXT_HANDLER.finditer(text):
                routes.append(Route(method=match.group(1), path=full, file=rel.as_posix(),
                                    line=_line_of(text, match.start()), framework="nextjs",
                                    handler=match.group(1), params=path_params(full)))
    return routes


# ---------------------------------------------------------------------------
# Spring
# ---------------------------------------------------------------------------

_ANNOT_ARGS = r"\((?:[^()]|\([^()]*\))*\)"  # one level of nested parentheses
_SPRING_CLASS = re.compile(
    r"@RequestMapping\s*\(\s*(?:value\s*=\s*|path\s*=\s*)?\{?\s*\"([^\"]*)\"[^)]*\)\s*"
    r"(?:@\w+(?:" + _ANNOT_ARGS + r")?\s*)*(?:public\s+)?(?:abstract\s+)?(?:open\s+)?class\b")
_SPRING_METHOD = re.compile(
    r"@(Get|Post|Put|Patch|Delete|Request)Mapping\s*(?:\(\s*(?P<args>(?:[^()]|\([^()]*\))*)\))?\s*"
    r"(?P<between>(?:@\w+(?:" + _ANNOT_ARGS + r")?\s*)*)"
    r"(?:public|private|protected)?\s*(?:fun\s+)?[\w<>\[\],.? ]*?\s*(?P<name>\w+)\s*\((?P<params>(?:[^()]|\([^()]*\))*)\)")


def spring_routes(root: Path) -> list[Route]:
    root = Path(root)
    routes: list[Route] = []
    for path in iter_source_files(root, suffixes={".java", ".kt"}):
        text = read_text(path)
        if not text or "Mapping" not in text:
            continue
        class_match = _SPRING_CLASS.search(text)
        base = class_match.group(1) if class_match else ""
        for match in _SPRING_METHOD.finditer(text):
            if class_match and match.start() < class_match.start() + len(class_match.group(0)) \
                    and match.group(1) == "Request":
                continue
            args = match.group("args") or ""
            sub = re.search(r"\"([^\"]*)\"", args)
            method = match.group(1).upper()
            if method == "REQUEST":
                m = re.search(r"RequestMethod\.(\w+)", args)
                method = m.group(1).upper() if m else "ANY"
            full = join_paths(base, sub.group(1) if sub else "")
            params = re.findall(r"@(?:RequestParam|PathVariable|RequestBody)\s*(?:\([^)]*\))?\s*[\w<>\[\],.? ]+\s+(\w+)",
                                match.group("params"))
            hints = re.findall(r"@(PreAuthorize|Secured|RolesAllowed)\b", match.group("between") or "")
            routes.append(Route(method=method, path=full, file=_rel(root, path),
                                line=_line_of(text, match.start()), framework="spring",
                                handler=match.group("name"),
                                params=sorted(set(params) | set(path_params(full))),
                                auth_hints=hints))
    return routes


# ---------------------------------------------------------------------------
# OpenAPI / Swagger
# ---------------------------------------------------------------------------

_SPEC_NAMES = re.compile(r"(openapi|swagger)[\w.-]*\.(json|ya?ml)$", re.I)


def _load_spec(path: Path) -> Optional[dict]:
    text = read_text(path)
    if not text:
        return None
    try:
        if path.suffix.lower() == ".json":
            data = json.loads(text)
        else:
            import yaml

            data = yaml.safe_load(text)
    except Exception:
        return None
    if isinstance(data, dict) and ("openapi" in data or "swagger" in data) and isinstance(data.get("paths"), dict):
        return data
    return None


def openapi_routes(root: Path) -> list[Route]:
    root = Path(root)
    routes: list[Route] = []
    for path in iter_source_files(root, suffixes={".json", ".yaml", ".yml"}):
        if not _SPEC_NAMES.search(path.name):
            continue
        spec = _load_spec(path)
        if not spec:
            continue
        base = ""
        if spec.get("swagger"):
            base = str(spec.get("basePath") or "")
        else:
            servers = spec.get("servers") or []
            if servers and isinstance(servers[0], dict):
                url = str(servers[0].get("url") or "")
                base = re.sub(r"^[a-z]+://[^/]+", "", url) if "://" in url else url
        for raw_path, item in spec["paths"].items():
            if not isinstance(item, dict):
                continue
            shared = item.get("parameters") or []
            for method, op in item.items():
                if method.upper() not in HTTP_METHODS or not isinstance(op, dict):
                    continue
                full = join_paths(base, raw_path)
                names = {p.get("name") for p in [*shared, *(op.get("parameters") or [])]
                         if isinstance(p, dict) and p.get("name")}
                hints = ["security"] if op.get("security") or spec.get("security") else []
                routes.append(Route(method=method.upper(), path=full, file=_rel(root, path), line=1,
                                    framework="openapi", handler=str(op.get("operationId") or ""),
                                    params=sorted(names | set(path_params(full))), auth_hints=hints))
    return routes


# ---------------------------------------------------------------------------
# Entry points
# ---------------------------------------------------------------------------

MAPPERS = (python_routes, django_routes, express_routes, nextjs_routes, spring_routes, openapi_routes)


def map_routes(root: str | Path) -> list[Route]:
    """All routes found under ``root``, de-duplicated by (method, path, file)."""
    root = Path(root).resolve()
    if not root.is_dir():
        raise ValueError(f"source root is not a directory: {root}")
    seen: dict[tuple[str, str, str], Route] = {}
    for mapper in MAPPERS:
        try:
            found = mapper(root)
        except RecursionError:
            continue
        for route in found:
            seen.setdefault((route.method, route.path, route.file), route)
    return sorted(seen.values(), key=lambda r: (r.path, r.method, r.file))


def routes_for_files(routes: Iterable[Route], changed_files: Iterable[str]) -> list[Route]:
    """Routes declared in any of ``changed_files`` (repo-relative paths)."""
    changed = {clean_relpath(f) for f in changed_files} - {""}
    return [route for route in routes if route.file in changed]


def route_for_location(routes: Iterable[Route], file: str, line: int) -> Optional[Route]:
    """The route whose handler starts closest above ``line`` in ``file``."""
    best = None
    for route in routes:
        if route.file == file and route.line <= line and (best is None or route.line > best.line):
            best = route
    return best


def route_url(base_url: str, route: Route, values: Optional[dict[str, str]] = None) -> str:
    """A concrete URL for a route. Path parameters get a placeholder value."""
    values = values or {}
    path = re.sub(r"\{([^}:]+)(?::[^}]*)?\}", lambda m: str(values.get(m.group(1), "1")), route.path)
    return base_url.rstrip("/") + path
