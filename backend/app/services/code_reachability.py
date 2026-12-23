"""Does the application code use the vulnerable package code? (phase 1)

Deterministic and static, in the order Strix's dependency playbook uses:

1. **Inventory.** ``trivy fs`` lists each lockfile's packages, whether each is
   a direct dependency, and the CVEs that match their pinned versions. No
   language has to be known in advance.
2. **Import check.** Is the package imported by application code (tests,
   vendored and build directories excluded)?
3. **Affected-function check.** When the advisory lists the vulnerable
   functions (Go, RustSec; stored by Oracle in
   ``oracle.cves.affected_packages``), is any of them referenced in a file
   that imports the package?

Verdicts, per CVE and package:

    called          a listed function is referenced in application code
    imported        imported; the advisory lists no functions to look for
    not_reachable   imported; no listed function is referenced
    not_applicable  a direct dependency (as the lockfile marks it) that
                    application code never imports

A verdict is only given where absence can be trusted. Transitive
dependencies get none (their parent package's code is not in the checkout).
Neither do ecosystems where a package can be used without an import the
search would see: Ruby (Bundler requires gems itself), Java (artifact and
package names differ), and Python packages whose import name is not known.
Static search misses dynamic imports and reflection, so a negative verdict
lowers confidence in exploitability; it never proves safety.
"""

from __future__ import annotations

import json
import logging
import os
import re
import shutil
import subprocess
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable

logger = logging.getLogger(__name__)

CALLED, IMPORTED, NOT_REACHABLE, NOT_APPLICABLE = "called", "imported", "not_reachable", "not_applicable"
VERDICT_ORDER = (CALLED, IMPORTED, NOT_REACHABLE, NOT_APPLICABLE)  # strongest evidence of use first
MAX_EVIDENCE = 10
MAX_FILE_BYTES = 2_000_000
TRIVY_TIMEOUT = 1800

_SKIP_DIRS = {".git", "node_modules", "vendor", "third_party", "__pycache__", ".venv", "venv", "env",
              "dist", "build", "target", "out", ".next", ".nuxt", "site-packages", "bower_components"}
_TEST_DIR = re.compile(r"(^|/)(tests?|__tests__|specs?|testdata|e2e|fixtures)(/|$)")
_TEST_FILE = re.compile(r"(_test\.go|\.(test|spec)\.[cm]?[jt]sx?|(^|/)test_[^/]*\.py|_test\.py|conftest\.py)$")

# trivy result Type → (language, file suffixes, can absence be trusted for direct dependencies)
_ECOSYSTEMS = {
    "npm": ("js", (".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".vue", ".svelte"), True),
    "yarn": ("js", (".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".vue", ".svelte"), True),
    "pnpm": ("js", (".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".vue", ".svelte"), True),
    "bun": ("js", (".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".vue", ".svelte"), True),
    "pip": ("py", (".py",), True),
    "pipenv": ("py", (".py",), True),
    "poetry": ("py", (".py",), True),
    "uv": ("py", (".py",), True),
    "gomod": ("go", (".go",), True),
    "cargo": ("rust", (".rs",), True),
    "pom": ("java", (".java", ".kt", ".scala", ".groovy"), False),
    "gradle": ("java", (".java", ".kt", ".scala", ".groovy"), False),
    "bundler": ("ruby", (".rb", ".erb", ".rake"), False),
    "gemspec": ("ruby", (".rb", ".erb", ".rake"), False),
}

# PyPI distribution → import name, where they differ. Absence is only trusted
# for packages whose import name is known: listed here, or identical to the
# distribution name by the rule in _python_import_names.
PYTHON_IMPORT_NAMES = {
    "pyyaml": ["yaml"], "pillow": ["PIL"], "beautifulsoup4": ["bs4"], "scikit-learn": ["sklearn"],
    "python-dateutil": ["dateutil"], "opencv-python": ["cv2"], "opencv-python-headless": ["cv2"],
    "protobuf": ["google.protobuf"], "pyjwt": ["jwt"], "psycopg2-binary": ["psycopg2"],
    "pycryptodome": ["Crypto"], "pycryptodomex": ["Cryptodome"], "python-jose": ["jose"],
    "python-multipart": ["multipart"], "attrs": ["attr", "attrs"], "pyopenssl": ["OpenSSL"],
    "setuptools": ["setuptools", "pkg_resources"], "msgpack-python": ["msgpack"], "pymongo": ["pymongo", "bson", "gridfs"],
    "python-ldap": ["ldap"], "pysaml2": ["saml2"], "python-socketio": ["socketio"], "python-engineio": ["engineio"],
    "djangorestframework": ["rest_framework"], "google-cloud-storage": ["google.cloud.storage"],
    "typing-extensions": ["typing_extensions"], "importlib-metadata": ["importlib_metadata"],
    "pyyaml-include": ["yamlinclude"], "markdown": ["markdown"], "jinja2": ["jinja2"], "werkzeug": ["werkzeug"],
    "requests": ["requests"], "urllib3": ["urllib3"], "flask": ["flask"], "django": ["django"],
    "cryptography": ["cryptography"], "lxml": ["lxml"], "aiohttp": ["aiohttp"], "paramiko": ["paramiko"],
    "sqlalchemy": ["sqlalchemy"], "numpy": ["numpy"], "pandas": ["pandas"], "tornado": ["tornado"],
}


@dataclass
class PackageHit:
    """One vulnerable package in one lockfile, from trivy."""
    target: str
    ecosystem: str
    name: str
    version: str
    direct: bool | None
    cves: dict[str, str | None] = field(default_factory=dict)  # CVE → fixed version
    # For a transitive package: each direct dependency that pulls it in, with
    # the shortest chain, e.g. ("express", ["express@4.17.1", "body-parser@1.19.0", "qs@6.7.0"]).
    introduced_by: list[tuple[str, list[str]]] = field(default_factory=list)


# ── Inventory (trivy) ───────────────────────────────────────────────────────

def trivy_available() -> bool:
    return shutil.which("trivy") is not None


def run_trivy(source_dir: str, *, timeout: int = TRIVY_TIMEOUT) -> dict[str, Any]:
    """trivy fs over the checkout; dev dependencies are left out by trivy's default."""
    cmd = ["trivy", "fs", "--scanners", "vuln", "--list-all-pkgs", "--format", "json", "--quiet", source_dir]
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, check=False)
    if proc.returncode != 0:
        raise RuntimeError(f"trivy failed ({proc.returncode}): {proc.stderr.strip()[-500:]}")
    return json.loads(proc.stdout or "{}")


def introducing_chains(packages: list[dict[str, Any]], target_id: str) -> list[tuple[str, list[str]]]:
    """Direct dependencies whose closure contains ``target_id``, each with its
    shortest chain (breadth-first over trivy's DependsOn graph)."""
    graph = {str(p.get("ID")): [str(d) for d in (p.get("DependsOn") or [])] for p in packages if p.get("ID")}
    names = {str(p.get("ID")): str(p.get("Name")) for p in packages if p.get("ID")}
    out = []
    for p in packages:
        if p.get("Relationship") != "direct" or not p.get("ID"):
            continue
        start = str(p["ID"])
        seen, queue = {start}, [[start]]
        while queue:
            chain = queue.pop(0)
            if chain[-1] == target_id:
                out.append((names.get(start, start), chain))
                break
            for nxt in graph.get(chain[-1], []):
                if nxt not in seen:
                    seen.add(nxt)
                    queue.append(chain + [nxt])
    return sorted(out, key=lambda c: (len(c[1]), c[0]))


def parse_trivy(data: dict[str, Any]) -> list[PackageHit]:
    hits: dict[tuple[str, str, str], PackageHit] = {}
    for result in data.get("Results") or []:
        target, eco = str(result.get("Target") or ""), str(result.get("Type") or "")
        packages = list(result.get("Packages") or [])
        relationship = {(p.get("Name"), p.get("Version")): p.get("Relationship") for p in packages}
        ids = {(p.get("Name"), p.get("Version")): p.get("ID") for p in packages}
        for vuln in result.get("Vulnerabilities") or []:
            cve = str(vuln.get("VulnerabilityID") or "")
            if not cve.startswith("CVE-"):
                continue
            name, version = str(vuln.get("PkgName") or ""), str(vuln.get("InstalledVersion") or "")
            key = (target, name, version)
            if key not in hits:
                rel = relationship.get((name, version))
                hits[key] = PackageHit(target, eco, name, version,
                                       True if rel == "direct" else False if rel == "indirect" else None)
                pkg_id = vuln.get("PkgID") or ids.get((name, version))
                if rel == "indirect" and pkg_id:
                    hits[key].introduced_by = introducing_chains(packages, str(pkg_id))
            hits[key].cves[cve] = vuln.get("FixedVersion") or None
    return list(hits.values())


# ── Source walking ──────────────────────────────────────────────────────────

def _source_files(root: Path, suffixes: tuple[str, ...]) -> Iterable[tuple[str, bool]]:
    """(relative path, is_test) for application source files under root."""
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in _SKIP_DIRS and not d.startswith(".")]
        for name in filenames:
            if not name.endswith(suffixes):
                continue
            path = Path(dirpath) / name
            rel = path.relative_to(root).as_posix()
            try:
                if path.is_symlink() or path.stat().st_size > MAX_FILE_BYTES:
                    continue
            except OSError:
                continue
            yield rel, bool(_TEST_DIR.search(rel) or _TEST_FILE.search(rel))


def _read_lines(root: Path, rel: str) -> list[str]:
    try:
        return (root / rel).read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return []


# ── Import patterns per language ────────────────────────────────────────────

def _python_import_names(name: str) -> tuple[list[str], bool]:
    """(import names, trusted). Unknown names fall back to the normalized
    distribution name but are not trusted for an absence verdict."""
    key = re.sub(r"[-_.]+", "-", name.lower())
    if key in PYTHON_IMPORT_NAMES:
        return PYTHON_IMPORT_NAMES[key], True
    return [key.replace("-", "_")], False


def import_pattern(lang: str, name: str) -> tuple[re.Pattern[str] | None, bool]:
    """(regex matching an import of the package, whether absence is trusted)."""
    if lang == "js":
        n = re.escape(name)
        return re.compile(
            rf"""(require\s*\(\s*|from\s+|import\s*\(\s*|import\s+)['"]{n}(/[^'"]*)?['"]"""), True
    if lang == "py":
        names, trusted = _python_import_names(name)
        alt = "|".join(re.escape(n) for n in names)
        return re.compile(rf"^\s*(import\s+({alt})(\s|\.|,|$)|from\s+({alt})(\s|\.))"), trusted
    if lang == "go":
        return re.compile(rf'"{re.escape(name)}(/[^"]*)?"'), True
    if lang == "rust":
        crate = re.escape(name.replace("-", "_"))
        return re.compile(rf"(\buse\s+(::)?{crate}\b|\bextern\s+crate\s+{crate}\b|\b{crate}::)"), True
    if lang == "java":
        return None, False
    if lang == "ruby":
        return re.compile(rf"""require\s*\(?\s*['"]{re.escape(name)}(/[^'"]*)?['"]"""), False
    return None, False


def find_imports(root: Path, lang: str, suffixes: tuple[str, ...], pattern: re.Pattern[str]
                 ) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """(application imports, test-only imports) as file/line/snippet evidence."""
    app, tests = [], []
    for rel, is_test in _source_files(root, suffixes):
        lines = _read_lines(root, rel)
        for i, line in enumerate(lines, 1):
            if pattern.search(line):
                (tests if is_test else app).append({"file": rel, "line": i, "snippet": line.strip()[:200],
                                                    "kind": "import"})
                break  # one import per file is enough
    return app, tests


def _go_alias(lines: list[str], import_path: str) -> str | None:
    pat = re.compile(rf'^\s*(?:import\s+)?([A-Za-z_][A-Za-z0-9_]*|\.|_)?\s*"{re.escape(import_path)}"')
    for line in lines:
        m = pat.search(line)
        if m:
            return m.group(1) or import_path.rsplit("/", 1)[-1]
    return None


def import_bindings(lang: str, text: str, package: str) -> tuple[set[str], set[str]]:
    """(module aliases, names imported directly) that bind ``package`` in one file.

    ``const _ = require('lodash')`` gives alias ``_``; ``import { template } from
    'lodash'`` and ``from yaml import load`` give names. Only these count, so
    ``json.load`` in a file that also imports yaml is not a call of yaml's load.
    """
    aliases: set[str] = set()
    names: set[str] = set()
    if lang == "js":
        pkg = re.escape(package) + r"(?:/[^'\"]*)?"
        for m in re.finditer(rf"""(?:const|let|var)\s+([\w$]+|\{{[^}}]*\}})\s*=\s*require\(\s*['"]{pkg}['"]\s*\)""", text):
            target = m.group(1)
            if target.startswith("{"):
                names |= {n.split(":")[-1].strip() for n in target.strip("{}").split(",") if n.strip()}
            else:
                aliases.add(target)
        for m in re.finditer(rf"""import\s+(?:([\w$]+)\s*,?\s*)?(?:\*\s+as\s+([\w$]+)\s*)?(?:\{{([^}}]*)\}}\s*)?from\s+['"]{pkg}['"]""", text):
            aliases |= {g for g in (m.group(1), m.group(2)) if g}
            for part in (m.group(3) or "").split(","):
                part = part.strip()
                if part:
                    names.add(part.split(" as ")[-1].strip())
    elif lang == "py":
        modules, _trusted = _python_import_names(package)
        for mod in modules:
            mod_re = re.escape(mod)
            for m in re.finditer(rf"^\s*import\s+({mod_re}(?:\.\w+)*)(?:\s+as\s+(\w+))?", text, re.M):
                aliases.add(m.group(2) or m.group(1))
            for m in re.finditer(rf"^\s*from\s+{mod_re}(?:\.\w+)*\s+import\s+\(?([^)\n]+)", text, re.M):
                for part in m.group(1).split(","):
                    part = part.strip()
                    if part and part != "*":
                        names.add(part.split(" as ")[-1].strip())
    return aliases - {""}, names - {""}


def _qualified_call_patterns(lang: str, text: str, package: str, symbols: list[str]) -> list[re.Pattern[str]]:
    aliases, names = import_bindings(lang, text, package)
    pats = []
    for sym in symbols:
        last = re.split(r"::|\.", sym)[-1]
        if not last:
            continue
        if aliases:
            alt = "|".join(re.escape(a) for a in sorted(aliases, key=len, reverse=True))
            pats.append(re.compile(rf"(?<![\w$.])(?:{alt})\.{re.escape(last)}\s*\("))
        if last in names:
            pats.append(re.compile(rf"(?<![\w$.]){re.escape(last)}\s*\("))
    return pats


def find_calls(root: Path, lang: str, import_files: list[str], symbols: list[dict[str, Any]],
               package: str) -> list[dict[str, Any]]:
    """References to listed vulnerable functions in files that import the package."""
    found: list[dict[str, Any]] = []
    for rel in import_files:
        lines = _read_lines(root, rel)
        for group in symbols:
            path = str(group.get("path") or "")
            names = [str(s) for s in group.get("symbols") or [] if s]
            if lang == "go" and path:
                alias = _go_alias(lines, path)
                if alias is None or alias == "_":
                    continue
                pats = []
                for sym in names:
                    if "." in sym:  # Type.Method: any call of the method on a value
                        pats.append(re.compile(rf"\.{re.escape(sym.rsplit('.', 1)[1])}\s*\("))
                    elif alias == ".":
                        pats.append(re.compile(rf"\b{re.escape(sym)}\s*\("))
                    else:
                        pats.append(re.compile(rf"\b{re.escape(alias)}\.{re.escape(sym)}\b"))
            elif lang in ("js", "py"):
                pats = _qualified_call_patterns(lang, "\n".join(lines), package, names)
            else:
                # Rust paths and plain names: match the last segment as a call or reference.
                pats = [re.compile(rf"\b{re.escape(re.split(r'::|\.', s)[-1])}\s*[\(!]") for s in names]
            for i, line in enumerate(lines, 1):
                if any(p.search(line) for p in pats):
                    found.append({"file": rel, "line": i, "snippet": line.strip()[:200], "kind": "call"})
                    if len(found) >= MAX_EVIDENCE:
                        return found
    return found


# ── Names from Oracle's analysis ───────────────────────────────────────────

_BACKTICK = re.compile(r"`([^`\n]{2,80})`")
_CALL = re.compile(r"\b([A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)*)\(\)")
_IDENT = re.compile(r"^[A-Za-z_$][\w$]*(?:(?:\.|::)[A-Za-z_$][\w$]*)*$")
_NAMED_BEFORE = re.compile(r"\b([A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)*)\s+(?:function|method)s?\b")
_NAMED_AFTER = re.compile(r"\b(?:function|method)\s+([A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)*)\b")
_STOP = {"true", "false", "null", "undefined", "none", "string", "object", "array", "function", "options", "option",
         "the", "a", "an", "this", "that", "these", "any", "each", "vulnerable", "affected", "same", "following",
         "internal", "helper", "callback", "handler", "custom", "user", "main", "public", "private", "static",
         "async", "new", "default", "hash", "is", "in", "of", "to", "by", "via", "and", "or"}


def names_from_text(text: str) -> list[str]:
    """Code names in prose; same rules as Oracle's derived_symbols.go."""
    out: list[str] = []

    def add(name: str, plain_ok: bool = False) -> None:
        name = name.strip().removesuffix("()")
        if not name or name.lower() in _STOP or not _IDENT.match(name) or name in out:
            return
        if not plain_ok and not re.search(r"[._:A-Z]", name):
            return
        out.append(name)

    for m in _BACKTICK.finditer(text or ""):
        add(m.group(1))
    for m in _CALL.finditer(text or ""):
        add(m.group(1), plain_ok=True)
    for rx in (_NAMED_BEFORE, _NAMED_AFTER):
        for m in rx.finditer(text or ""):
            if len(m.group(1)) > 2:
                add(m.group(1), plain_ok=True)
    return out[:20]


def oracle_hints(vulns: Iterable[Any]) -> dict[str, list[dict[str, Any]]]:
    """CVE → names in Oracle's ``affected_component``, as a derived group."""
    out: dict[str, list[dict[str, Any]]] = {}
    for vuln in vulns:
        meta = getattr(vuln, "metadata_", None) or {}
        oracle = meta.get("oracle") if isinstance(meta, dict) else None
        names = names_from_text(str((oracle or {}).get("affected_component") or ""))
        cve = str(getattr(vuln, "cve_id", "") or "").upper()
        if names and cve and cve not in out:
            out[cve] = [{"symbols": names, "source": "oracle_analysis"}]
    return out


# ── Verdict ─────────────────────────────────────────────────────────────────

def symbols_for(affected: list[dict[str, Any]] | None, ecosystem_name: str, package: str) -> list[dict[str, Any]]:
    """Listed vulnerable functions for this package from Oracle's OSV data."""
    out = []
    key = re.sub(r"[^a-z0-9]+", "", package.lower())
    for pkg in affected or []:
        if re.sub(r"[^a-z0-9]+", "", str(pkg.get("name") or "").lower()) != key:
            continue
        out.extend(s for s in (pkg.get("symbols") or []) if isinstance(s, dict) and s.get("symbols"))
    return out


_SOURCE_LABEL = {"advisory_text": "the advisory text", "fix_commit": "the fix commit",
                 "oracle_analysis": "Oracle's analysis of the advisory"}


def _derived_verdict(root: Path, lang: str, app: list[dict[str, Any]], derived: list[dict[str, Any]],
                     hit: PackageHit, base: dict[str, Any]) -> dict[str, Any]:
    """Names taken from prose, a fix commit or Oracle can show a call, never
    rule one out: they may miss entry points or name internal helpers."""
    names = sorted({s for g in derived for s in g["symbols"]})
    sources = sorted({str(g.get("source")) for g in derived})
    labels = " and ".join(_SOURCE_LABEL.get(s, s) for s in sources)
    refs = sorted({str(g["reference"]) for g in derived if g.get("reference")})
    out = {**base, "symbols": names, "symbols_source": sources, "symbols_reference": refs[:3]}
    for group in derived:
        calls = find_calls(root, lang, [e["file"] for e in app], [group], hit.name)
        if calls:
            label = _SOURCE_LABEL.get(str(group.get("source")), str(group.get("source")))
            return {**out, "verdict": CALLED, "evidence": calls,
                    "reason": f"Application code calls a function named in {label}"}
    return {**out, "verdict": IMPORTED, "evidence": app[:MAX_EVIDENCE],
            "reason": f"Imported; no call to the functions named in {labels} ({', '.join(names[:5])}) was found, "
                      "but those names may be incomplete, so this does not rule a call out"}


def analyze_package(root: Path, hit: PackageHit, cve: str, affected: list[dict[str, Any]] | None,
                    hints: list[dict[str, Any]] | None = None) -> dict[str, Any] | None:
    """Verdict for one CVE in one package of one checkout, or None when none can be trusted."""
    lang, suffixes, eco_trusted = _ECOSYSTEMS.get(hit.ecosystem, (None, (), False))
    base = {"cve_id": cve, "package": hit.name, "version": hit.version, "ecosystem": hit.ecosystem,
            "manifest": hit.target, "direct": hit.direct, "fixed_version": hit.cves.get(cve)}
    if lang is None:
        return {**base, "verdict": None, "reason": f"Ecosystem {hit.ecosystem or 'unknown'} is not analyzed yet"}
    pattern, name_trusted = import_pattern(lang, hit.name)
    if pattern is None:
        return {**base, "verdict": None, "reason": "Package names do not map to import names in this ecosystem"}
    if hit.introduced_by:
        base["introduced_by"] = [d for d, _ in hit.introduced_by]
        base["dependency_path"] = " > ".join(hit.introduced_by[0][1])
    app, tests = find_imports(root, lang, suffixes, pattern)
    if not app and hit.direct is False and hit.introduced_by:
        return _transitive_verdict(root, lang, suffixes, eco_trusted, hit, base, tests)
    if not app:
        caveat = "imported only by tests" if tests else None
        if hit.direct is not True:
            # pip freeze output pins transitive packages too; only a lockfile that marks
            # the dependency direct makes "never imported" meaningful.
            return {**base, "verdict": None, "reason": (
                "Transitive dependency: its parent package's code is not in the checkout (phase 2)"
                if hit.direct is False else
                "Not imported, but the lockfile does not say whether it is a direct dependency")}
        if not (eco_trusted and name_trusted):
            return {**base, "verdict": None, "reason": "Not found, but in this ecosystem a package can be used "
                    "without an import this search recognizes", "evidence": tests[:MAX_EVIDENCE]}
        return {**base, "verdict": NOT_APPLICABLE, "evidence": tests[:MAX_EVIDENCE],
                "reason": "Application code never imports it" + (f" ({caveat})" if caveat else "")
                + "; it may still run as a command-line or build tool"}
    groups = symbols_for(affected, hit.ecosystem, hit.name) + list(hints or [])
    curated = [g for g in groups if str(g.get("source") or "osv") == "osv"]
    derived = [g for g in groups if str(g.get("source") or "osv") != "osv"]
    if not curated and derived:
        return _derived_verdict(root, lang, app, derived, hit, base)
    symbols = curated
    if not symbols:
        return {**base, "verdict": IMPORTED, "evidence": app[:MAX_EVIDENCE],
                "reason": "Imported; the advisory lists no affected functions to look for"}
    listed = sorted({s for g in symbols for s in g["symbols"]})
    calls = find_calls(root, lang, [e["file"] for e in app], symbols, hit.name)
    if calls:
        return {**base, "verdict": CALLED, "symbols": listed, "evidence": calls,
                "reason": "Application code references a function the advisory lists"}
    return {**base, "verdict": NOT_REACHABLE, "symbols": listed, "evidence": app[:MAX_EVIDENCE],
            "reason": "Imported, but no listed function is referenced (dynamic calls and reflection are not seen)"}


def _transitive_verdict(root: Path, lang: str, suffixes: tuple[str, ...], eco_trusted: bool, hit: PackageHit,
                        base: dict[str, Any], tests: list[dict[str, Any]]) -> dict[str, Any]:
    """A transitive package only loads through the direct dependencies that pull
    it in. If none of them is imported, neither is it."""
    imported = []
    for direct, _chain in hit.introduced_by:
        pattern, trusted = import_pattern(lang, direct)
        if pattern is None or not (eco_trusted and trusted):
            return {**base, "verdict": None, "reason": f"Pulled in by {direct}, whose use cannot be ruled out "
                    "by an import search in this ecosystem"}
        app, _ = find_imports(root, lang, suffixes, pattern)
        if app:
            imported.append((direct, app[0]))
    if imported:
        direct, ev = imported[0]
        return {**base, "verdict": None, "evidence": [ev],
                "reason": f"Pulled in by {direct}, which application code imports; whether {direct} reaches the "
                          f"vulnerable code in {hit.name} needs a trace through its code (phase 2)"}
    via = ", ".join(d for d, _ in hit.introduced_by)
    return {**base, "verdict": NOT_APPLICABLE, "evidence": tests[:MAX_EVIDENCE],
            "reason": f"Only pulled in by {via}, which application code never imports; it may still run as a "
                      "command-line or build tool"}


def verify_evidence(root: Path, evidence: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Keep only evidence whose snippet is really at that line of that file."""
    kept = []
    for item in evidence or []:
        rel = str(item.get("file") or "")
        if not rel or rel.startswith("/") or ".." in Path(rel).parts:
            continue
        lines = _read_lines(root, rel)
        line = int(item.get("line") or 0)
        if 1 <= line <= len(lines) and lines[line - 1].strip()[:200] == item.get("snippet"):
            kept.append(item)
    return kept


def combine(results: list[dict[str, Any]]) -> dict[str, Any] | None:
    """One verdict per finding across packages and checkouts: the strongest
    evidence of use wins. With no verdict anywhere, keep a result that says
    which direct dependency introduces the package, for remediation."""
    judged = [r for r in results if r.get("verdict") in VERDICT_ORDER]
    if judged:
        return min(judged, key=lambda r: VERDICT_ORDER.index(r["verdict"]))
    return next((r for r in results if r.get("introduced_by")), None)


def analyze_checkout(source_dir: str, trivy_json: dict[str, Any], affected_for: Any,
                     hints_for: Any = None) -> dict[str, list[dict[str, Any]]]:
    """CVE → per-package results for one checkout. ``affected_for(cve)`` returns
    Oracle's OSV packages; ``hints_for(cve)`` extra derived name groups."""
    root = Path(source_dir)
    out: dict[str, list[dict[str, Any]]] = {}
    for hit in parse_trivy(trivy_json):
        for cve in hit.cves:
            result = analyze_package(root, hit, cve, affected_for(cve), hints_for(cve) if hints_for else None)
            if result is None:
                continue
            if result.get("evidence"):
                result["evidence"] = verify_evidence(root, result["evidence"])
            out.setdefault(cve, []).append(result)
    return out


def summary(result: dict[str, Any]) -> str:
    """One line of evidence for Oracle and the analyst view."""
    ev = (result.get("evidence") or [])[:3]
    where = ", ".join(f"{e['file']}:{e['line']}" for e in ev)
    return f"{result.get('package')} {result.get('version')} ({result.get('manifest')}): {result.get('reason')}" + (
        f" [{where}]" if where else "")


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


# ── Run: checkout → findings ────────────────────────────────────────────────

def analyze_repository(db: Any, repo: Any, *, trivy_json: dict[str, Any] | None = None) -> dict[str, Any]:
    """Analyze one linked checkout and update the verdicts of the findings it covers.

    A finding's verdict combines every checkout linked to its asset that
    contains the vulnerable package; the strongest evidence of use wins.
    Findings whose verdict changed go back through Oracle.
    """
    from app.models.asset import Asset
    from app.models.vulnerability import Vulnerability, VulnerabilityStatus
    from app.services.agent.source_leads import resolve_source_dir
    from app.services.fix_status import load_affected

    source_dir = resolve_source_dir(repo.source_ref)
    if trivy_json is None:
        trivy_json = run_trivy(source_dir)
    cache: dict[str, Any] = {}

    def affected_for(cve: str) -> Any:
        if cve not in cache:
            cache[cve] = load_affected(db, cve)
        return cache[cve]

    linked_assets = [a for (a,) in db.query(Asset.id).filter(
        Asset.organization_id == repo.organization_id, Asset.id.in_(list(repo.asset_ids or []) or [-1])).all()]
    hint_vulns = db.query(Vulnerability).filter(
        Vulnerability.asset_id.in_(linked_assets or [-1]), Vulnerability.cve_id.isnot(None)).all()
    hints = oracle_hints(hint_vulns)
    repo.results = analyze_checkout(source_dir, trivy_json, affected_for, lambda cve: hints.get(cve.upper()))
    repo.last_analyzed_at = datetime.utcnow()
    repo.last_status, repo.last_error = "ok", None
    verdicts = [r.get("verdict") or "none" for rs in repo.results.values() for r in rs]
    repo.counts = {v: verdicts.count(v) for v in sorted(set(verdicts))}

    asset_ids = [a for (a,) in db.query(Asset.id).filter(
        Asset.organization_id == repo.organization_id, Asset.id.in_(list(repo.asset_ids or []) or [-1])).all()]
    changed_assets: set[int] = set()
    updated = 0
    if asset_ids:
        from app.models.code_repository import CodeRepository

        siblings = [r for r in db.query(CodeRepository).filter(
            CodeRepository.organization_id == repo.organization_id).all()]
        vulns = db.query(Vulnerability).filter(
            Vulnerability.asset_id.in_(asset_ids), Vulnerability.cve_id.isnot(None),
            Vulnerability.status.in_([VulnerabilityStatus.OPEN, VulnerabilityStatus.IN_PROGRESS]),
        ).all()
        for vuln in vulns:
            cve = str(vuln.cve_id).upper()
            linked = [r for r in siblings if vuln.asset_id in (r.asset_ids or [])]
            per_repo = [(r, res) for r in linked for res in (r.results or {}).get(cve, [])]
            best = combine([res for _, res in per_repo])
            meta = dict(vuln.metadata_ or {})
            old = meta.get("code_reachability") or {}
            if best is None:
                if not old:
                    continue
                meta.pop("code_reachability", None)
            else:
                meta["code_reachability"] = {
                    **best, "analyzed_at": now_iso(),
                    "repositories": sorted({r.name for r, res in per_repo
                                            if res.get("verdict") or res.get("introduced_by")}),
                }
            if (old.get("verdict"), old.get("package")) != ((best or {}).get("verdict"), (best or {}).get("package")):
                changed_assets.add(vuln.asset_id)
            vuln.metadata_ = meta
            updated += 1
    db.commit()

    requeued = 0
    if changed_assets:
        try:
            from app.services.scoring_pipeline import resubmit_for_gate

            requeued = resubmit_for_gate(db, sorted(changed_assets))
        except Exception as exc:  # noqa: BLE001 — the next scoring pass catches up
            logger.warning("Code reachability: re-queue failed for %s: %s", sorted(changed_assets), exc)
    return {"cves": len(repo.results), "findings_updated": updated, "findings_requeued": requeued,
            "counts": repo.counts}
