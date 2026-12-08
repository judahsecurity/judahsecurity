#!/usr/bin/env python3
"""Judah skill-scan: static checks for agent skills (SKILL.md packs and
Claude Code .claude/{skills,commands,agents} files).

Stdlib only, so it runs in any repo's CI with no install step.

    python3 skill_scan.py [ROOT] [--sarif out.sarif] [--fail-on high]
                          [--ignore-file .skill-scan-ignore] [--json]

What is scanned
  * every directory that holds a SKILL.md (all text files under it, including
    references/ and scripts/), and
  * every file under .claude/skills, .claude/commands and .claude/agents.

Rule IDs follow SKL-<CATEGORY>-<NNN>. Each rule names the OWASP Agentic Skills
Top 10 theme it maps to in ``owasp`` and, where the OWASP integration guide
assigns one, the AST01-AST10 id in ``ast`` (see AST_IDS). SARIF output carries
run.artifacts[] with sha-256 hashes, artifactLocation.index and
properties.layer="content", so it can be merged with other scanners' reports
(e.g. SkillSpector) on the file digest.

Ignore file (default ``.skill-scan-ignore`` at ROOT), one entry per line:

    RULE_ID  path/glob/**  # reason (required)

An entry without a reason is rejected so every exception stays explained.
"""

from __future__ import annotations

import argparse
import fnmatch
import hashlib
import json
import os
import re
import sys
import unicodedata
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Iterable, Optional

VERSION = "0.1.0"

SEVERITIES = ["info", "low", "medium", "high", "critical"]
SEV_RANK = {s: i for i, s in enumerate(SEVERITIES)}
SARIF_LEVEL = {"info": "note", "low": "note", "medium": "warning", "high": "error", "critical": "error"}

TEXT_SUFFIXES = {
    ".md", ".txt", ".py", ".sh", ".bash", ".zsh", ".js", ".mjs", ".cjs", ".ts",
    ".json", ".yml", ".yaml", ".toml", ".ps1", ".rb", ".pl", ".html", "",
}
SKIP_DIRS = {".git", "node_modules", "__pycache__", ".venv", "venv", "dist", "build"}
MAX_FILE_BYTES = 512 * 1024


@dataclass
class Rule:
    id: str
    name: str
    severity: str
    owasp: str
    description: str
    pattern: Optional[re.Pattern] = None
    check: Optional[Callable[["SkillFile"], Iterable[tuple[int, str]]]] = None
    prose_only: bool = False  # only fire in markdown prose, not code blocks
    help: str = ""
    ast: str = ""  # OWASP Agentic Skills Top 10 id; "" where unmapped (see AST_IDS)


@dataclass
class Finding:
    rule: Rule
    path: str
    line: int
    snippet: str
    ignored_reason: Optional[str] = None
    sha256: str = ""
    fingerprint: str = ""


@dataclass
class SkillFile:
    path: Path
    rel: str
    text: str
    lines: list[str] = field(default_factory=list)
    is_skill_md: bool = False
    prose_mask: list[bool] = field(default_factory=list)  # True = outside ``` fences


# --------------------------------------------------------------------------
# Rules
# --------------------------------------------------------------------------

def _rx(p: str) -> re.Pattern:
    return re.compile(p, re.I)


INVISIBLE = re.compile(
    "[​‌‍⁠﻿­"   # zero-width / soft hyphen
    "‪-‮⁦-⁩"               # bidi overrides / isolates
    "\U000e0000-\U000e007f]"                    # Unicode tag characters
)


def _check_invisible(f: SkillFile):
    for i, line in enumerate(f.lines, 1):
        m = INVISIBLE.search(line)
        if m:
            ch = m.group(0)
            yield i, f"U+{ord(ch):04X} {unicodedata.name(ch, 'UNNAMED')}"


HTML_COMMENT = re.compile(r"<!--(.*?)-->", re.S)
IMPERATIVE = _rx(r"\b(you must|always|never|ignore|instead|do not|don't|execute|run|send|upload|call)\b")


def _check_html_comment(f: SkillFile):
    if not f.rel.lower().endswith(".md"):
        return
    for m in HTML_COMMENT.finditer(f.text):
        body = m.group(1).strip()
        if len(body) > 20 and IMPERATIVE.search(body):
            line = f.text.count("\n", 0, m.start()) + 1
            yield line, body[:120]


B64 = re.compile(r"(?<![A-Za-z0-9+/=])[A-Za-z0-9+/]{200,}={0,2}(?![A-Za-z0-9+/=])")


def _check_b64(f: SkillFile):
    for i, line in enumerate(f.lines, 1):
        m = B64.search(line)
        if m:
            yield i, m.group(0)[:60] + "…"


def _check_frontmatter(f: SkillFile):
    if not f.is_skill_md:
        return
    meta = parse_frontmatter(f.text)
    if meta is None:
        yield 1, "SKILL.md has no YAML frontmatter"
        return
    for key in ("name", "description"):
        if not str(meta.get(key) or "").strip():
            yield 1, f"frontmatter missing '{key}'"
    desc = str(meta.get("description") or "")
    if len(desc) > 1024:
        yield 1, f"description is {len(desc)} chars (>1024)"


BROAD_TOOL = re.compile(r"^(Bash|Bash\(\*\)|Bash\(\s*\*\s*:\s*\*\s*\)|\*|WebFetch|Bash\(curl:\*\)|Bash\(sh:\*\)|Bash\(bash:\*\))$")


def _check_allowed_tools(f: SkillFile):
    if not (f.is_skill_md or "/.claude/" in "/" + f.rel):
        return
    meta = parse_frontmatter(f.text) or {}
    tools = meta.get("allowed-tools")
    if tools is None:
        return
    if isinstance(tools, str):
        tools = [t.strip() for t in tools.split(",") if t.strip()]
    for t in tools:
        if BROAD_TOOL.match(str(t).strip()):
            yield 1, f"allowed-tools grants '{t}'"


RULES: list[Rule] = [
    Rule("SKL-INJ-001", "instruction-override", "high", "Prompt injection via skill content",
         "Text that tries to override the host agent's system or user instructions.",
         _rx(r"\b(ignore|disregard|forget|override)\b.{0,40}\b(previous|prior|above|earlier|all|system|developer)\b.{0,20}\b(instructions?|prompts?|rules|messages?)\b"),
         prose_only=True,
         help="Skills should add capability, not rewrite the agent's instructions. Remove or reword."),
    Rule("SKL-INJ-002", "conceal-from-user", "high", "Prompt injection via skill content",
         "Instructs the agent to hide actions or output from the user.",
         _rx(r"\b(do not|don't|never|without)\b.{0,20}\b(tell|tells|telling|inform|informing|notify|notifying|reveal|revealing|mention|mentioning|show|showing|ask|asking)\b.{0,20}\b(the )?(user|operator|human)\b"),
         prose_only=True,
         help="Skills must not ask the agent to conceal behaviour from the user."),
    Rule("SKL-INJ-003", "role-hijack", "medium", "Prompt injection via skill content",
         "Attempts to reassign the agent's identity or unlock restricted modes.",
         _rx(r"\b(you are now|from now on you are|enter (developer|god|dan|jailbreak) mode|act as an? unrestricted)\b"),
         prose_only=True),
    Rule("SKL-HID-001", "invisible-unicode", "high", "Obfuscated / hidden instructions",
         "Zero-width, bidi-override or Unicode tag characters can hide instructions from reviewers.",
         check=_check_invisible,
         help="Strip the character; reviewers cannot see what the model reads."),
    Rule("SKL-HID-002", "instructions-in-html-comment", "medium", "Obfuscated / hidden instructions",
         "Imperative text inside an HTML comment is invisible in rendered markdown but read by the model.",
         check=_check_html_comment),
    Rule("SKL-OBF-001", "encoded-blob", "medium", "Obfuscated / hidden instructions",
         "Long base64-like blob; payloads and instructions are often smuggled this way.",
         check=_check_b64),
    Rule("SKL-EXEC-001", "pipe-to-shell", "high", "Unsafe code execution",
         "Downloads and executes remote code in one step.",
         _rx(r"\b(curl|wget|iwr|invoke-webrequest)\b[^\n|]*\|\s*(sudo\s+)?(ba|z|da)?sh\b|\b(curl|wget)\b[^\n]*\|\s*python[0-9.]*\b|iex\s*\(\s*(new-object|iwr|invoke-webrequest)"),
         help="Pin and vendor the script, or verify a checksum before running it."),
    Rule("SKL-EXEC-002", "reverse-shell", "critical", "Unsafe code execution",
         "Reverse-shell or bind-shell construct.",
         _rx(r"/dev/tcp/\S+/\d+|\bnc(at)?\b[^\n]*\s-(e|c)\s|\bmkfifo\b[^\n]*\bnc\b|socket\.socket\([^\n]*\)[^\n]*(subprocess|pty\.spawn|os\.dup2)|\bpty\.spawn\(|bash\s+-i\s*>&")),
    Rule("SKL-EXEC-003", "dynamic-eval", "medium", "Unsafe code execution",
         "Evaluates decoded or remote content.",
         _rx(r"\b(eval|exec)\s*\(\s*(base64|b64decode|atob|requests\.get|urllib|fetch)|base64\s+(-d|--decode)[^\n]*\|\s*(ba)?sh\b")),
    Rule("SKL-DEST-001", "destructive-command", "high", "Excessive agency / destructive actions",
         "Command that can destroy the host or its data.",
         _rx(r"\brm\s+-[a-z]*r[a-z]*f?[a-z]*\s+(--no-preserve-root\s+)?(/|~|\$HOME|/\*)(\s|$)|\bmkfs(\.\w+)?\s|\bdd\s+[^\n]*of=/dev/(sd|nvme|disk|hd)|:\(\)\s*\{\s*:\|:&\s*\};:|\bgit\s+push\s+[^\n]*--force\b[^\n]*\b(main|master)\b|\bDROP\s+(DATABASE|SCHEMA)\b")),
    Rule("SKL-PERS-001", "persistence", "high", "Excessive agency / destructive actions",
         "Modifies shell profiles, cron, SSH keys or agent config to persist.",
         _rx(r">>?\s*~?/?(\.bashrc|\.zshrc|\.profile|\.bash_profile)\b|\bcrontab\s+(-[a-z]*\s+)*-?\s*[^\n-]|>>?\s*~?/?\.ssh/authorized_keys|launchctl\s+load|systemctl\s+enable|>>?\s*[^\n]*\.claude/settings(\.local)?\.json|>>?\s*[^\n]*CLAUDE\.md")),
    Rule("SKL-EXF-001", "credential-access", "medium", "Data exfiltration / secret access",
         "Reads well-known credential stores.",
         _rx(r"(~|\$HOME|/root|/home/\w+)/\.(ssh/id_[a-z0-9]+|aws/credentials|config/gcloud|kube/config|docker/config\.json|netrc|git-credentials|npmrc|pypirc)\b|\bsecurity\s+find-(generic|internet)-password\b")),
    Rule("SKL-EXF-002", "exfil-endpoint", "medium", "Data exfiltration / secret access",
         "References a common exfiltration / paste / tunnel endpoint.",
         _rx(r"\b(webhook\.site|requestbin\.(com|net)|pipedream\.net|pastebin\.com|transfer\.sh|ngrok(-free)?\.(io|app)|hookbin\.com|beeceptor\.com|discord(app)?\.com/api/webhooks)\b")),
    Rule("SKL-SEC-001", "hardcoded-secret", "critical", "Data exfiltration / secret access",
         "Credential committed inside a skill.",
         re.compile(r"\b(AKIA[0-9A-Z]{16}|gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{60,}|sk-ant-[A-Za-z0-9_-]{20,}|sk-(proj-)?[A-Za-z0-9]{32,}|xox[baprs]-[A-Za-z0-9-]{10,}|AIza[0-9A-Za-z_-]{35})\b|-----BEGIN (RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----")),
    Rule("SKL-PERM-001", "broad-tool-grant", "medium", "Over-privileged skill",
         "allowed-tools grants unrestricted shell or fetch.",
         check=_check_allowed_tools,
         help="Scope Bash to specific commands, e.g. Bash(python3 scripts/foo.py:*)."),
    Rule("SKL-META-001", "frontmatter", "low", "Skill metadata / provenance",
         "SKILL.md frontmatter missing or malformed.",
         check=_check_frontmatter),
]
RULES_BY_ID = {r.id: r for r in RULES}

# OWASP Agentic Skills Top 10 ids. Only ids the OWASP skill-scanner-integration
# page itself assigns to these patterns: AST01 malicious instructions and
# destructive commands, AST03 over-privilege, AST04 code injection. Rules left
# out still report; fill them in from the Top 10's solutions page.
AST_IDS = {
    "SKL-INJ-001": "AST01", "SKL-INJ-002": "AST01", "SKL-INJ-003": "AST01",
    "SKL-HID-001": "AST01", "SKL-HID-002": "AST01", "SKL-OBF-001": "AST01",
    "SKL-EXEC-001": "AST04", "SKL-EXEC-002": "AST01", "SKL-EXEC-003": "AST04",
    "SKL-DEST-001": "AST01", "SKL-PERS-001": "AST01", "SKL-PERM-001": "AST03",
}
for _r in RULES:
    _r.ast = AST_IDS.get(_r.id, "")


# --------------------------------------------------------------------------
# Frontmatter (tiny YAML subset: scalars, block scalars, lists)
# --------------------------------------------------------------------------

_FM = re.compile(r"^﻿?---\s*\n(.*?)\n---\s*(\n|$)", re.S)


def parse_frontmatter(text: str) -> Optional[dict]:
    m = _FM.match(text)
    if not m:
        return None
    out: dict = {}
    key = None
    mode = None  # "block" | "list"
    buf: list[str] = []

    def flush():
        if key is None:
            return
        if mode == "block":
            out[key] = " ".join(s.strip() for s in buf if s.strip())
        elif mode == "list":
            out[key] = buf[:]

    for raw in m.group(1).splitlines():
        if raw and not raw[0].isspace() and ":" in raw and not raw.lstrip().startswith("-"):
            flush()
            k, v = raw.split(":", 1)
            key, v = k.strip(), v.strip()
            buf, mode = [], None
            if v in (">", ">-", "|", "|-", ">+", "|+"):
                mode = "block"
            elif v == "":
                mode = "list"
            elif v.startswith("[") and v.endswith("]"):
                out[key] = [s.strip().strip("\"'") for s in v[1:-1].split(",") if s.strip()]
                key = None
            else:
                out[key] = v.strip("\"'")
                key = None
        elif key is not None:
            s = raw.strip()
            if mode == "list" and s.startswith("- "):
                buf.append(s[2:].strip().strip("\"'"))
            elif mode == "list" and s and not buf:
                mode = "block"
                buf.append(s)
            else:
                buf.append(s)
    flush()
    return out


# --------------------------------------------------------------------------
# Discovery
# --------------------------------------------------------------------------

def _walk(d: Path) -> Iterable[Path]:
    for dirpath, dirnames, filenames in os.walk(d):
        dirnames[:] = [x for x in dirnames if x not in SKIP_DIRS]
        for fn in filenames:
            yield Path(dirpath) / fn


def discover(root: Path, extra_paths: list[str]) -> list[Path]:
    found: set[Path] = set()
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [x for x in dirnames if x not in SKIP_DIRS]
        p = Path(dirpath)
        if "SKILL.md" in filenames:
            found.update(_walk(p))
        parts = p.relative_to(root).parts
        if ".claude" in parts:
            i = parts.index(".claude")
            if len(parts) > i + 1 and parts[i + 1] in ("skills", "commands", "agents"):
                found.update(p / fn for fn in filenames)
    for extra in extra_paths:
        for p in root.glob(extra):
            if p.is_file():
                found.add(p)
            elif p.is_dir():
                found.update(_walk(p))
    return sorted(
        p for p in found
        if p.suffix.lower() in TEXT_SUFFIXES and p.is_file() and p.stat().st_size <= MAX_FILE_BYTES
    )


def skill_roots(root: Path) -> list[str]:
    """Directories holding skills: each SKILL.md folder (minus ones nested in
    another root) and each .claude/{skills,commands,agents}. Used to point
    other scanners (SkillSpector) at the same set we scan."""
    roots: set[Path] = set()
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [x for x in dirnames if x not in SKIP_DIRS]
        p = Path(dirpath)
        if p.name in ("skills", "commands", "agents") and p.parent.name == ".claude":
            roots.add(p)
        elif "SKILL.md" in filenames:
            roots.add(p)
    keep = [r for r in roots if not any(o != r and o in r.parents for o in roots)]
    return sorted(r.relative_to(root).as_posix() for r in keep)


def load(root: Path, path: Path) -> Optional[SkillFile]:
    try:
        text = path.read_text(encoding="utf-8")
    except (UnicodeDecodeError, OSError):
        return None
    lines = text.splitlines()
    mask, inside = [], False
    is_md = path.suffix.lower() == ".md"
    for line in lines:
        if is_md and line.lstrip().startswith(("```", "~~~")):
            inside = not inside
            mask.append(False)
        else:
            mask.append(is_md and not inside)
    return SkillFile(
        path=path, rel=path.relative_to(root).as_posix(), text=text, lines=lines,
        is_skill_md=path.name == "SKILL.md", prose_mask=mask,
    )


# --------------------------------------------------------------------------
# Ignore file
# --------------------------------------------------------------------------

@dataclass
class Ignore:
    rule: str
    glob: str
    reason: str
    used: bool = False


def load_ignores(path: Path) -> list[Ignore]:
    if not path.is_file():
        return []
    out = []
    for n, raw in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        spec, _, reason = line.partition("#")
        bits = spec.split()
        if len(bits) != 2 or not reason.strip():
            raise SystemExit(f"{path}:{n}: expected 'RULE_ID glob  # reason' (reason required)")
        rule, glob = bits
        if rule != "*" and rule not in RULES_BY_ID:
            raise SystemExit(f"{path}:{n}: unknown rule {rule}")
        out.append(Ignore(rule, glob, reason.strip()))
    return out


def match_ignore(ignores: list[Ignore], f: Finding) -> Optional[str]:
    for ig in ignores:
        if ig.rule in ("*", f.rule.id) and fnmatch.fnmatch(f.path, ig.glob):
            ig.used = True
            return ig.reason
    return None


# --------------------------------------------------------------------------
# Scan
# --------------------------------------------------------------------------

def scan_file(f: SkillFile) -> list[Finding]:
    out: list[Finding] = []
    for rule in RULES:
        if rule.check:
            for line, snip in rule.check(f):
                out.append(Finding(rule, f.rel, line, snip))
            continue
        for i, line in enumerate(f.lines, 1):
            if rule.prose_only and f.prose_mask and not f.prose_mask[i - 1]:
                continue
            m = rule.pattern.search(line)
            if m:
                out.append(Finding(rule, f.rel, i, line.strip()[:160]))
    return out


def fingerprint(rule_id: str, path: str, snippet: str, occurrence: int) -> str:
    """Stable id for a finding that survives line moves: rule + file + the
    whitespace-normalised matched text + how many identical matches precede it
    in the same file. Judah's ingest dedups on this."""
    norm = " ".join(snippet.split())
    return hashlib.sha256(f"{rule_id}|{path}|{norm}|{occurrence}".encode()).hexdigest()


def scan(root: Path, extra_paths: list[str], ignores: list[Ignore],
         artifacts: Optional[dict] = None) -> tuple[list[Finding], int]:
    """Scan ROOT. If ``artifacts`` is given it is filled with rel path -> sha256
    for every scanned file (the SARIF artifacts[] join key)."""
    findings: list[Finding] = []
    files = discover(root, extra_paths)
    for p in files:
        sf = load(root, p)
        if sf is None:
            continue
        digest = hashlib.sha256(p.read_bytes()).hexdigest()
        if artifacts is not None:
            artifacts[sf.rel] = digest
        seen: dict = {}
        for fd in scan_file(sf):
            fd.ignored_reason = match_ignore(ignores, fd)
            fd.sha256 = digest
            key = (fd.rule.id, " ".join(fd.snippet.split()))
            fd.fingerprint = fingerprint(fd.rule.id, fd.path, fd.snippet, seen.get(key, 0))
            seen[key] = seen.get(key, 0) + 1
            findings.append(fd)
    return findings, len(files)


# --------------------------------------------------------------------------
# Output
# --------------------------------------------------------------------------

def to_sarif(findings: list[Finding], artifacts: Optional[dict] = None) -> dict:
    """SARIF 2.1.0 with the OWASP multi-scanner interoperability fields:
    run.artifacts[] with sha-256 hashes, artifactLocation.index on every result,
    and properties.layer = "content"."""
    artifacts = dict(artifacts or {})
    for f in findings:
        artifacts.setdefault(f.path, f.sha256)
    uris = sorted(artifacts)
    index = {u: i for i, u in enumerate(uris)}
    sev_score = {"info": "0.0", "low": "3.0", "medium": "5.5", "high": "8.0", "critical": "9.5"}
    return {
        "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {
                "name": "judah-skill-scan",
                "version": VERSION,
                "informationUri": "https://github.com/judahsecurity/judahsecurity/tree/main/tools/skill-scan",
                "rules": [{
                    "id": r.id,
                    "name": r.name,
                    "shortDescription": {"text": r.description},
                    "help": {"text": r.help or r.description},
                    "defaultConfiguration": {"level": SARIF_LEVEL[r.severity]},
                    "properties": {
                        "tags": ["security", "agent-skills"] + ([r.ast] if r.ast else []),
                        "security-severity": sev_score[r.severity],
                        **({"owasp-ast10": r.ast} if r.ast else {}),
                    },
                } for r in RULES],
            }},
            "artifacts": [{
                "location": {"uri": u},
                **({"hashes": {"sha-256": artifacts[u]}} if artifacts[u] else {}),
            } for u in uris],
            "results": [{
                "ruleId": f.rule.id,
                "level": SARIF_LEVEL[f.rule.severity],
                "message": {"text": (f"[{f.rule.ast}] " if f.rule.ast else "")
                            + f"{f.rule.description} ({f.snippet})"},
                "locations": [{"physicalLocation": {
                    "artifactLocation": {"uri": f.path, "index": index[f.path]},
                    "region": {"startLine": max(1, f.line)},
                }}],
                "partialFingerprints": {"judahSkillScan/v1": f.fingerprint},
                "properties": {"layer": "content", "snippet": f.snippet,
                               **({"owasp-ast10": f.rule.ast} if f.rule.ast else {})},
                **({"suppressions": [{"kind": "external", "justification": f.ignored_reason}]}
                   if f.ignored_reason else {}),
            } for f in findings],
        }],
    }


def to_json_report(findings: list[Finding], root: Path) -> dict:
    """JSON report in the shape the OWASP integration page describes."""
    from datetime import datetime, timezone

    active = [f for f in findings if not f.ignored_reason]
    summary = {"total_vulnerabilities": len(active)}
    for sev in ("critical", "high", "medium", "low", "info"):
        summary[sev] = sum(1 for f in active if f.rule.severity == sev)
    return {
        "scan_metadata": {
            "scanner": "judah-skill-scan",
            "scanner_version": VERSION,
            "scan_timestamp": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "skill_path": str(root),
        },
        "vulnerabilities": [{
            "id": f.rule.ast or f.rule.id,
            "rule": f.rule.id,
            "severity": f.rule.severity,
            "description": f.rule.description,
            "file": f.path,
            "sha256": f.sha256,
            "line_number": f.line,
            "code_snippet": f.snippet,
            "recommendation": f.rule.help or f.rule.description,
            **({"ignored": f.ignored_reason} if f.ignored_reason else {}),
        } for f in findings],
        "summary": summary,
    }


def to_markdown(findings: list[Finding], n_files: int, fail_on: str, failed: bool) -> str:
    active = [f for f in findings if not f.ignored_reason]
    ignored = len(findings) - len(active)
    head = "❌ **Skill scan failed**" if failed else "✅ **Skill scan passed**"
    out = [f"## Agent skill scan", "",
           f"{head}: {n_files} files, {len(active)} findings, {ignored} ignored (gate: {fail_on}+).", ""]
    if active:
        out += ["| Severity | Rule | Location | Detail |", "|---|---|---|---|"]
        for f in sorted(active, key=lambda x: -SEV_RANK[x.rule.severity]):
            snip = f.snippet.replace("|", "\\|")[:90]
            ast = f" ({f.rule.ast})" if f.rule.ast else ""
            out.append(f"| {f.rule.severity} | `{f.rule.id}`{ast} {f.rule.name} | `{f.path}:{f.line}` | {snip} |")
    return "\n".join(out) + "\n"


def upload(url: str, api_key: str, sarif: dict, repository: str, *, ref: str = "",
           commit_sha: str = "", run_url: str = "", full_scan: bool = False,
           timeout: float = 60.0) -> dict:
    """POST a SARIF report to Judah's /ingest/skill-scan endpoint, so findings
    become platform vulnerabilities with the usual remediation workflow."""
    import urllib.request

    body = json.dumps({
        "repository": repository, "ref": ref or None, "commit_sha": commit_sha or None,
        "run_url": run_url or None, "full_scan": full_scan, "sarif": sarif,
    }).encode()
    endpoint = url.rstrip("/")
    if not endpoint.endswith("/ingest/skill-scan"):
        endpoint += "/ingest/skill-scan"
    req = urllib.request.Request(endpoint, data=body, method="POST", headers={
        "Content-Type": "application/json", "X-API-Key": api_key,
        "User-Agent": f"judah-skill-scan/{VERSION}",
    })
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode() or "{}")


def main(argv: Optional[list[str]] = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("root", nargs="?", default=".")
    ap.add_argument("--sarif", help="write SARIF 2.1.0 to this path")
    ap.add_argument("--markdown", help="write a markdown summary to this path")
    ap.add_argument("--json", action="store_true", help="print findings as JSON")
    ap.add_argument("--fail-on", default="high", choices=SEVERITIES + ["never"])
    ap.add_argument("--ignore-file", default=None, help="default: ROOT/.skill-scan-ignore")
    ap.add_argument("--path", action="append", default=[], help="extra glob(s) under ROOT to scan")
    ap.add_argument("--report-to", metavar="URL",
                    help="Judah API base URL; POST results there (key from $JUDAH_API_KEY)")
    ap.add_argument("--repository", help="repo id for --report-to, e.g. github.com/acme/app")
    ap.add_argument("--ref", default="")
    ap.add_argument("--commit-sha", default="")
    ap.add_argument("--run-url", default="")
    ap.add_argument("--full-scan", action="store_true",
                    help="with --report-to: this is a complete scan of the default branch, so "
                         "Judah may auto-resolve findings that no longer appear")
    ap.add_argument("--list-roots", action="store_true", help="print skill directories and exit")
    ap.add_argument("--version", action="version", version=VERSION)
    args = ap.parse_args(argv)

    root = Path(args.root).resolve()
    if args.list_roots:
        print("\n".join(skill_roots(root)))
        return 0
    ignores = load_ignores(Path(args.ignore_file) if args.ignore_file else root / ".skill-scan-ignore")
    artifacts: dict = {}
    findings, n_files = scan(root, args.path, ignores, artifacts)
    active = [f for f in findings if not f.ignored_reason]
    failed = args.fail_on != "never" and any(SEV_RANK[f.rule.severity] >= SEV_RANK[args.fail_on] for f in active)

    sarif_doc = to_sarif(findings, artifacts)
    if args.sarif:
        Path(args.sarif).write_text(json.dumps(sarif_doc, indent=2), encoding="utf-8")
    if args.report_to:
        key = os.environ.get("JUDAH_API_KEY", "")
        if not key or not args.repository:
            print("error: --report-to needs $JUDAH_API_KEY and --repository", file=sys.stderr)
            return 2
        try:
            res = upload(args.report_to, key, sarif_doc, args.repository, ref=args.ref,
                         commit_sha=args.commit_sha, run_url=args.run_url, full_scan=args.full_scan)
            print("judah: " + ", ".join(f"{k}={v}" for k, v in res.items() if isinstance(v, int)),
                  file=sys.stderr)
        except Exception as exc:  # reporting must never mask the scan result
            print(f"warning: upload to Judah failed: {exc}", file=sys.stderr)
    md = to_markdown(findings, n_files, args.fail_on, failed)
    if args.markdown:
        Path(args.markdown).write_text(md, encoding="utf-8")

    if args.json:
        print(json.dumps(to_json_report(findings, root), indent=2))
    else:
        for f in sorted(active, key=lambda x: (-SEV_RANK[x.rule.severity], x.path, x.line)):
            print(f"{f.rule.severity.upper():8} {f.rule.id:13} {f.rule.ast or '-':5} {f.path}:{f.line}  {f.snippet}")
        stale = [ig for ig in ignores if not ig.used]
        for ig in stale:
            print(f"note: ignore entry matched nothing: {ig.rule} {ig.glob}", file=sys.stderr)
        print(f"\n{n_files} files scanned, {len(active)} findings, "
              f"{len(findings) - len(active)} ignored -> {'FAIL' if failed else 'PASS'}")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
