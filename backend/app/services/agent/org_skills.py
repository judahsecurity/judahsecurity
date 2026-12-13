"""Organization SKILL.md skills: validation, zip import/export, merged loading.

Org skills live in ``agent_org_skills`` (one row per org and name). The loader
here merges them with the bundled packs under ``skill_packs/``:

* a bundled pack wins over an org skill of the same name, unless the org skill
  is marked ``override_bundled`` (an admin decision);
* an org skill is only offered to the agents listed in its ``visibility``
  (``commander``, specialist names, or ``*``).

Zip import accepts a SKILL.md pack (at the archive root or inside one
top-level folder) and refuses anything that is not plain text, any path that
could escape the pack, symlinks, encrypted entries and archives over the size
and file-count caps. Validation never extracts to disk.
"""

from __future__ import annotations

import io
import posixpath
import re
import stat
import threading
import time
import zipfile
from typing import Any, Dict, Iterable, List, Optional, Tuple

NAME_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,63}$")
_AGENT_RE = re.compile(r"^(\*|[a-z0-9_]{1,64})$")
_FRONTMATTER = re.compile(r"^﻿?---\s*\n(.*?)\n---\s*(?:\n(.*))?$", re.S)

MAX_ZIP_BYTES = 2 * 1024 * 1024
MAX_UNCOMPRESSED_BYTES = 4 * 1024 * 1024
MAX_FILE_BYTES = 512 * 1024
MAX_FILES = 64
MAX_BODY_CHARS = 60_000
MAX_DESCRIPTION_CHARS = 1_000
MAX_PATH_CHARS = 200
# Companion files are text only; these extensions are accepted.
TEXT_EXTENSIONS = {
    ".md", ".markdown", ".txt", ".json", ".yaml", ".yml", ".toml", ".ini", ".cfg",
    ".csv", ".tsv", ".xml", ".html", ".htm", ".py", ".sh", ".js", ".ts", ".rb", ".go",
    ".sql", ".graphql", ".har", ".http", ".rst", "",
}
# Prompt budget for org skills injected straight into a specialist prompt.
SPECIALIST_ORG_SKILL_LIMIT = 3
SPECIALIST_ORG_SKILL_CHARS = 12_000
_CACHE_TTL = 15.0


class SkillError(ValueError):
    pass


# ---------------------------------------------------------------------------
# Parsing and validation
# ---------------------------------------------------------------------------


def parse_frontmatter(text: str) -> Tuple[Dict[str, str], str]:
    """(meta, body) of a SKILL.md. Raises SkillError when frontmatter is absent."""
    match = _FRONTMATTER.match((text or "").replace("\r\n", "\n"))
    if not match:
        raise SkillError("SKILL.md must start with YAML frontmatter (--- name/description ---)")
    meta: Dict[str, str] = {}
    for line in match.group(1).splitlines():
        if ":" not in line or line.startswith((" ", "\t", "#")):
            continue
        key, value = line.split(":", 1)
        meta[key.strip().lower()] = value.strip().strip("\"'")
    return meta, (match.group(2) or "").strip()


def render_skill_md(name: str, description: str, body: str) -> str:
    desc = " ".join(str(description or "").split())
    return f"---\nname: {name}\ndescription: {desc}\n---\n\n{(body or '').strip()}\n"


def validate_name(name: Any) -> str:
    name = str(name or "").strip().lower()
    if not NAME_RE.match(name):
        raise SkillError("name: lowercase letters, digits, '-' or '_', at most 64 characters")
    return name


def validate_visibility(values: Any) -> List[str]:
    out: List[str] = []
    if values is None:
        return ["commander"]
    if not isinstance(values, (list, tuple)):
        raise SkillError("visibility must be a list of agent names")
    for item in values:
        item = str(item or "").strip().lower()
        if not _AGENT_RE.match(item):
            raise SkillError(f"not an agent name: {item[:64]}")
        if item not in out:
            out.append(item)
    if len(out) > 64:
        raise SkillError("visibility lists at most 64 agents")
    return out


def safe_relative_path(path: Any) -> str:
    """Normalize a pack-relative path or raise. Refuses anything that could escape."""
    raw = str(path or "")
    if not raw or len(raw) > MAX_PATH_CHARS:
        raise SkillError("file path is empty or too long")
    if "\x00" in raw or "\\" in raw:
        raise SkillError(f"file path not allowed: {raw[:80]}")
    if raw.startswith("/") or re.match(r"^[A-Za-z]:", raw):
        raise SkillError(f"absolute file path not allowed: {raw[:80]}")
    parts = raw.split("/")
    if any(part in ("", ".", "..") for part in parts):
        raise SkillError(f"file path not allowed: {raw[:80]}")
    if any(part.startswith(".") for part in parts):
        raise SkillError(f"hidden files are not allowed: {raw[:80]}")
    if not all(re.match(r"^[A-Za-z0-9._ -]{1,100}$", part) for part in parts):
        raise SkillError(f"file path has unsupported characters: {raw[:80]}")
    ext = posixpath.splitext(parts[-1])[1].lower()
    if ext not in TEXT_EXTENSIONS:
        raise SkillError(f"only text files are allowed: {raw[:80]}")
    return raw


def decode_text(data: bytes, label: str) -> str:
    if b"\x00" in data:
        raise SkillError(f"{label} is not a text file")
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        raise SkillError(f"{label} is not UTF-8 text") from None
    control = sum(1 for ch in text if ord(ch) < 32 and ch not in "\n\r\t\f")
    if control > max(8, len(text) // 200):
        raise SkillError(f"{label} is not a text file")
    return text


def validate_files(files: Any) -> Dict[str, str]:
    if files is None:
        return {}
    if not isinstance(files, dict):
        raise SkillError("files must be an object of path -> text")
    if len(files) > MAX_FILES - 1:
        raise SkillError(f"a skill holds at most {MAX_FILES - 1} companion files")
    out: Dict[str, str] = {}
    total = 0
    for path, content in files.items():
        path = safe_relative_path(path)
        if path.upper() == "SKILL.MD":
            raise SkillError("SKILL.md is the skill body; do not add it as a file")
        text = str(content if content is not None else "")
        size = len(text.encode("utf-8"))
        if size > MAX_FILE_BYTES:
            raise SkillError(f"{path} exceeds {MAX_FILE_BYTES // 1024} KB")
        decode_text(text.encode("utf-8"), path)
        total += size
        out[path] = text
    if total > MAX_UNCOMPRESSED_BYTES:
        raise SkillError("companion files exceed the total size cap")
    return out


def validate_skill(name: Any, description: Any, body: Any, files: Any = None,
                   visibility: Any = None) -> Dict[str, Any]:
    description = " ".join(str(description or "").split())
    if not description:
        raise SkillError("description is required")
    if len(description) > MAX_DESCRIPTION_CHARS:
        raise SkillError(f"description is longer than {MAX_DESCRIPTION_CHARS} characters")
    body = str(body or "").strip()
    if not body:
        raise SkillError("body is required")
    if len(body) > MAX_BODY_CHARS:
        raise SkillError(f"body is longer than {MAX_BODY_CHARS} characters")
    decode_text(body.encode("utf-8"), "body")
    return {
        "name": validate_name(name),
        "description": description,
        "body": body,
        "files": validate_files(files),
        "visibility": validate_visibility(visibility),
    }


# ---------------------------------------------------------------------------
# Zip import / export
# ---------------------------------------------------------------------------


def _is_symlink(info: zipfile.ZipInfo) -> bool:
    mode = (info.external_attr >> 16) & 0xFFFF
    return bool(mode) and stat.S_ISLNK(mode)


def import_zip(data: bytes) -> Dict[str, Any]:
    """Validate a skill zip and return {name, description, body, files}. Never touches disk."""
    if not data:
        raise SkillError("empty upload")
    if len(data) > MAX_ZIP_BYTES:
        raise SkillError(f"zip exceeds {MAX_ZIP_BYTES // (1024 * 1024)} MB")
    try:
        archive = zipfile.ZipFile(io.BytesIO(data))
    except (zipfile.BadZipFile, ValueError):
        raise SkillError("not a valid zip archive") from None
    with archive:
        infos = archive.infolist()
        entries = [i for i in infos if not i.is_dir()]
        if len(entries) > MAX_FILES:
            raise SkillError(f"zip holds more than {MAX_FILES} files")
        declared = 0
        names: List[str] = []
        for info in infos:
            if info.flag_bits & 0x1:
                raise SkillError("encrypted zip entries are not allowed")
            if _is_symlink(info):
                raise SkillError(f"symlinks are not allowed: {info.filename[:80]}")
            if info.compress_type not in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED):
                raise SkillError("only stored or deflated zip entries are allowed")
            if info.is_dir():
                safe_dir = info.filename.rstrip("/")
                if safe_dir:
                    _check_dir(safe_dir)
                continue
            if info.file_size > MAX_FILE_BYTES:
                raise SkillError(f"{info.filename[:80]} exceeds {MAX_FILE_BYTES // 1024} KB")
            declared += info.file_size
            names.append(info.filename)
        if declared > MAX_UNCOMPRESSED_BYTES:
            raise SkillError("zip expands past the total size cap")
        if len(set(names)) != len(names):
            raise SkillError("zip has duplicate entries")
        for name in names:
            if name.startswith("/") or "\\" in name or re.match(r"^[A-Za-z]:", name):
                raise SkillError(f"file path not allowed: {name[:80]}")
            if any(part == ".." for part in name.split("/")):
                raise SkillError(f"file path not allowed: {name[:80]}")
        prefix = _pack_prefix(names)
        files: Dict[str, str] = {}
        skill_text: Optional[str] = None
        total = 0
        for info in entries:
            relative = info.filename[len(prefix):]
            if relative.startswith("__MACOSX/") or info.filename.startswith("__MACOSX/") \
                    or posixpath.basename(relative) == ".DS_Store":
                continue
            relative = safe_relative_path(relative) if relative.upper() != "SKILL.MD" else relative
            raw = _read_bounded(archive, info)
            total += len(raw)
            if total > MAX_UNCOMPRESSED_BYTES:
                raise SkillError("zip expands past the total size cap")
            text = decode_text(raw, relative)
            if relative.upper() == "SKILL.MD":
                skill_text = text
            else:
                files[relative] = text
    if skill_text is None:
        raise SkillError("zip must contain a SKILL.md at its root or in one top-level folder")
    meta, body = parse_frontmatter(skill_text)
    folder = prefix.rstrip("/")
    name = meta.get("name") or folder
    return validate_skill(name, meta.get("description"), body, files,
                          visibility=None) | {"meta": meta}


def _check_dir(path: str) -> None:
    if path.startswith("/") or "\\" in path or any(p in ("..",) for p in path.split("/")):
        raise SkillError(f"file path not allowed: {path[:80]}")


def _pack_prefix(names: Iterable[str]) -> str:
    """"" when SKILL.md is at the root, else "<folder>/" when one folder holds it."""
    names = [n for n in names if not n.startswith("__MACOSX/")]
    if any(n.upper() == "SKILL.MD" for n in names):
        return ""
    tops = {n.split("/", 1)[0] for n in names if "/" in n}
    if len(tops) == 1 and all("/" in n for n in names):
        top = next(iter(tops))
        if any(n.upper() == f"{top}/SKILL.MD".upper() for n in names):
            return top + "/"
    raise SkillError("zip must contain a SKILL.md at its root or in one top-level folder")


def _read_bounded(archive: zipfile.ZipFile, info: zipfile.ZipInfo) -> bytes:
    """Read an entry, refusing one that inflates past its declared size (zip bomb)."""
    with archive.open(info) as handle:
        data = handle.read(MAX_FILE_BYTES + 1)
    if len(data) > MAX_FILE_BYTES or len(data) > info.file_size:
        raise SkillError(f"{info.filename[:80]} exceeds {MAX_FILE_BYTES // 1024} KB")
    return data


def export_zip(name: str, description: str, body: str, files: Optional[Dict[str, str]]) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr(f"{name}/SKILL.md", render_skill_md(name, description, body))
        for path, text in sorted((files or {}).items()):
            archive.writestr(f"{name}/{safe_relative_path(path)}", str(text))
    return buffer.getvalue()


# ---------------------------------------------------------------------------
# Loading (bundled + org)
# ---------------------------------------------------------------------------

_cache: Dict[int, Tuple[float, List[Dict[str, Any]]]] = {}
_cache_lock = threading.Lock()


def enabled() -> bool:
    from app.core.config import settings

    return bool(getattr(settings, "AGENT_ORG_SKILLS_ENABLED", True))


def invalidate(organization_id: Optional[int] = None) -> None:
    with _cache_lock:
        if organization_id is None:
            _cache.clear()
        else:
            _cache.pop(int(organization_id), None)


def _row_dict(row: Any) -> Dict[str, Any]:
    return {
        "id": row.id, "name": row.name, "description": row.description or "",
        "body": row.body or "", "files": dict(row.files or {}), "enabled": bool(row.enabled),
        "override_bundled": bool(row.override_bundled),
        "visibility": list(row.visibility or []),
    }


def org_skills(organization_id: Optional[int]) -> List[Dict[str, Any]]:
    """Enabled org skills (cached briefly). Blocking: call from a thread in async code."""
    if not organization_id or not enabled():
        return []
    now = time.monotonic()
    with _cache_lock:
        hit = _cache.get(int(organization_id))
        if hit and now - hit[0] < _CACHE_TTL:
            return hit[1]
    try:
        from app.db.database import SessionLocal
        from app.models.agent_skill_library import AgentOrgSkill

        with SessionLocal() as db:
            rows = db.query(AgentOrgSkill).filter(
                AgentOrgSkill.organization_id == int(organization_id),
                AgentOrgSkill.enabled.is_(True)).order_by(AgentOrgSkill.name).all()
            skills = [_row_dict(r) for r in rows]
    except Exception:
        skills = []
    with _cache_lock:
        _cache[int(organization_id)] = (now, skills)
    return skills


def visible_to(skill: Dict[str, Any], agent: str) -> bool:
    allowed = [str(v).lower() for v in (skill.get("visibility") or [])]
    agent = (agent or "commander").lower()
    return "*" in allowed or agent in allowed


def resolve_skill(name: str, organization_id: Optional[int] = None,
                  agent: str = "commander") -> Optional[Dict[str, Any]]:
    """The skill an agent gets for ``name``: {name, description, body, references, source}."""
    from app.services.agent.skill_md import load_skill_md

    key = str(name or "").strip().lower()
    if not key:
        return None
    org = next((s for s in org_skills(organization_id) if s["name"] == key), None)
    if org is not None and not visible_to(org, agent):
        org = None
    bundled = load_skill_md(key) if NAME_RE.match(key) else None
    if org is not None and (bundled is None or org["override_bundled"]):
        refs = {path: text[:8000] for path, text in (org.get("files") or {}).items()}
        return {"name": org["name"], "description": org["description"], "body": org["body"],
                "references": refs, "source": "org"}
    if bundled is not None:
        return {**bundled, "source": "bundled"}
    return None


def catalog(organization_id: Optional[int], agent: str = "commander") -> List[Dict[str, str]]:
    """Names and descriptions of every skill this agent can load."""
    from app.services.agent.skill_md import list_skill_packs, load_skill_md

    out: Dict[str, Dict[str, str]] = {}
    for name in list_skill_packs():
        pack = load_skill_md(name) or {}
        out[name] = {"name": name, "description": str(pack.get("description") or "")[:300],
                     "source": "bundled"}
    for skill in org_skills(organization_id):
        if not visible_to(skill, agent):
            continue
        if skill["name"] in out and not skill["override_bundled"]:
            continue
        out[skill["name"]] = {"name": skill["name"], "description": skill["description"][:300],
                              "source": "org"}
    return [out[k] for k in sorted(out)]


def org_index_for_prompt(organization_id: Optional[int], agent: str = "commander") -> str:
    """Prompt lines naming the org skills this agent may load with load_skill."""
    rows = [s for s in org_skills(organization_id) if visible_to(s, agent)]
    if not rows:
        return ""
    lines = ["### Organization skills (load with load_skill(name) before following one)"]
    for skill in rows[:40]:
        lines.append(f"- {skill['name']}: {skill['description'][:200]}")
    return "\n".join(lines)


def specialist_org_bodies(organization_id: Optional[int], specialist: str,
                          already: Iterable[str] = ()) -> List[Tuple[str, str]]:
    """(name, body) of org skills listed for this specialist by name, within budget.

    ``*`` skills are not injected (they would bloat every prompt); specialists
    reach those through load_skill.
    """
    skip = {str(n).lower() for n in already}
    out: List[Tuple[str, str]] = []
    used = 0
    for skill in org_skills(organization_id):
        if skill["name"] in skip:
            continue
        if specialist.lower() not in [str(v).lower() for v in skill.get("visibility") or []]:
            continue
        body = skill["body"].strip()
        if not body or used + len(body) > SPECIALIST_ORG_SKILL_CHARS:
            continue
        out.append((skill["name"], body))
        used += len(body)
        if len(out) >= SPECIALIST_ORG_SKILL_LIMIT:
            break
    return out
