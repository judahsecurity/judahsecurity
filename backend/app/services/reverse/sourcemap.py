"""JavaScript source-map recovery (n7, P52 fallback). Pure Python, no network.

Given a bundle (or a ``.map`` file), find its source map, read the original
sources it embeds (``sourcesContent``) and return them as files:

* ``sourceMappingURL`` comments (``//#``, legacy ``//@``, ``/*# ... */``);
  the last one wins, as in browsers. ``data:`` URLs (base64 or percent
  encoded JSON) are decoded inline; a relative URL is handed to a
  caller-supplied loader (the session workspace); an absolute ``http(s)``
  URL is reported and never fetched.
* Version 3 maps and index maps (``sections``: each section's inline ``map``).
* Source paths are made safe for writing: scheme prefixes (``webpack://``,
  ``file://``, ``ng://``...), ``sourceRoot`` joining, ``..`` / ``.`` / empty
  segments and absolute roots removed, unsafe characters replaced,
  duplicates suffixed. A path can never leave the output directory.
* Caps: bundle 32 MiB, map 64 MiB, 5000 sources, 2 MiB per source, 64 MiB
  total; sources without content are listed as ``missing``.

``recover(text, name, loader=None) -> dict`` (schema ``re_sourcemap.v1``)
with ``files: [{path, content, size, sha256, original}]``.
"""

from __future__ import annotations

import base64
import hashlib
import json
import posixpath
import re
from typing import Any, Callable, Dict, List, Optional
from urllib.parse import unquote

SCHEMA = "re_sourcemap.v1"
MAX_BUNDLE_BYTES = 32 * 1024 * 1024
MAX_MAP_BYTES = 64 * 1024 * 1024
MAX_SOURCES = 5000
MAX_SOURCE_BYTES = 2 * 1024 * 1024
MAX_TOTAL_BYTES = 64 * 1024 * 1024
MAX_SECTIONS = 200

_URL_COMMENT = re.compile(
    r"(?://[#@][ \t]*sourceMappingURL[ \t]*=[ \t]*([^\s'\"]+)[ \t]*$)"
    r"|(?:/\*[#@][ \t]*sourceMappingURL[ \t]*=[ \t]*([^\s*]+)[ \t]*\*/)",
    re.MULTILINE)
_SCHEME = re.compile(r"^[A-Za-z][A-Za-z0-9+.-]*:/*")
_UNSAFE = re.compile(r"[^A-Za-z0-9._@+()\[\]~ -]")


class SourceMapError(ValueError):
    pass


def find_mapping_url(text: str) -> str:
    """The last sourceMappingURL in the bundle, or ""."""
    tail = text[-(4 * 1024 * 1024):]  # comments sit at the end; data URLs can be MBs
    found = ""
    for match in _URL_COMMENT.finditer(tail):
        found = match.group(1) or match.group(2) or found
    return found.strip()


def decode_data_url(url: str) -> str:
    head, sep, payload = url.partition(",")
    if not sep or not head.lower().startswith("data:"):
        raise SourceMapError("malformed data URL")
    if len(payload) > MAX_MAP_BYTES * 4 // 3 + 4:
        raise SourceMapError("inline source map exceeds the size cap")
    if ";base64" in head.lower():
        try:
            raw = base64.b64decode(payload + "=" * (-len(payload) % 4))
        except (ValueError, TypeError):
            raise SourceMapError("inline source map is not valid base64") from None
        return raw.decode("utf-8", "replace")
    return unquote(payload)


def safe_path(source: str, root: str = "") -> str:
    """A relative, normalised path that cannot escape the output directory."""
    raw = str(source or "")
    if root and not _SCHEME.match(raw) and not raw.startswith("/"):
        raw = root.rstrip("/") + "/" + raw
    raw = _SCHEME.sub("", raw).split("?", 1)[0].split("#", 1)[0]
    parts = []
    for part in raw.replace("\\", "/").split("/"):
        if part in ("", ".", ".."):
            continue
        part = _UNSAFE.sub("_", part)[:120].strip(" .") or "_"
        parts.append(part)
    return "/".join(parts[-12:]) or "source"


def _load_map(text: str) -> Dict[str, Any]:
    if len(text.encode("utf-8", "ignore")) > MAX_MAP_BYTES:
        raise SourceMapError("source map exceeds the size cap")
    if text.startswith(")]}'"):
        text = text.split("\n", 1)[1] if "\n" in text else ""
    try:
        doc = json.loads(text)
    except ValueError:
        raise SourceMapError("source map is not JSON") from None
    if not isinstance(doc, dict):
        raise SourceMapError("source map is not an object")
    if doc.get("version") not in (3, "3"):
        raise SourceMapError("only version 3 source maps are supported")
    return doc


def _flatten(doc: Dict[str, Any], notes: List[str], depth: int = 0) -> List[Dict[str, Any]]:
    if "sections" not in doc:
        return [doc]
    if depth > 2:
        notes.append("nested index maps deeper than 2 levels skipped")
        return []
    out = []
    for section in (doc.get("sections") or [])[:MAX_SECTIONS]:
        inner = section.get("map") if isinstance(section, dict) else None
        if isinstance(inner, dict):
            out.extend(_flatten(inner, notes, depth + 1))
        elif isinstance(section, dict) and section.get("url"):
            notes.append(f"section map by URL not followed: {str(section['url'])[:120]}")
    return out


def recover_from_map(map_text: str, notes: Optional[List[str]] = None) -> Dict[str, Any]:
    notes = notes if notes is not None else []
    doc = _load_map(map_text)
    files: List[Dict[str, Any]] = []
    missing: List[str] = []
    used: Dict[str, int] = {}
    total = 0
    count = 0
    for part in _flatten(doc, notes):
        sources = part.get("sources") or []
        contents = part.get("sourcesContent") or []
        root = str(part.get("sourceRoot") or "")
        if not isinstance(sources, list):
            continue
        for index, source in enumerate(sources):
            if count >= MAX_SOURCES:
                notes.append(f"more than {MAX_SOURCES} sources; the rest skipped")
                break
            count += 1
            original = str(source or "")
            content = contents[index] if isinstance(contents, list) and index < len(contents) else None
            if not isinstance(content, str):
                if len(missing) < 500:
                    missing.append(original[:300])
                continue
            data = content.encode("utf-8", "replace")
            if len(data) > MAX_SOURCE_BYTES:
                notes.append(f"{original[:120]}: larger than {MAX_SOURCE_BYTES} bytes, skipped")
                continue
            if total + len(data) > MAX_TOTAL_BYTES:
                notes.append("total recovered size cap reached; the rest skipped")
                break
            path = safe_path(original, root)
            if path in used:
                used[path] += 1
                stem, dot, ext = path.rpartition(".")
                path = f"{stem}~{used[path]}.{ext}" if dot and stem else f"{path}~{used[path]}"
            used.setdefault(path, 0)
            total += len(data)
            files.append({"path": path, "original": original[:300], "content": content,
                          "size": len(data), "sha256": hashlib.sha256(data).hexdigest()})
    return {"files": files, "missing": missing, "total_bytes": total,
            "file_field": str(doc.get("file") or "")[:200]}


def recover(text: str, name: str = "", loader: Optional[Callable[[str], str]] = None) -> Dict[str, Any]:
    """Recover original sources for a bundle (or a source map given directly)."""
    if len(text.encode("utf-8", "ignore")) > max(MAX_BUNDLE_BYTES, MAX_MAP_BYTES):
        raise SourceMapError("input exceeds the size cap")
    notes: List[str] = []
    stripped = text.lstrip()
    out: Dict[str, Any] = {"schema": SCHEMA, "input": {"name": name, "size": len(text),
                                                       "sha256": hashlib.sha256(text.encode("utf-8", "replace")).hexdigest()},
                           "map_source": "", "map_url": ""}
    if (stripped.startswith("{") and '"mappings"' in stripped[:2_000_000]) or name.endswith(".map"):
        map_text = text
        out["map_source"] = "input"
    else:
        url = find_mapping_url(text)
        out["map_url"] = url[:200] if not url.startswith("data:") else "data:..."
        if not url:
            raise SourceMapError("no sourceMappingURL in the bundle")
        if url.lower().startswith("data:"):
            map_text = decode_data_url(url)
            out["map_source"] = "inline"
        elif re.match(r"^[a-z][a-z0-9+.-]*://", url, re.IGNORECASE) or url.startswith("//"):
            raise SourceMapError(f"source map is remote ({url[:200]}); fetch it into the workspace "
                                 "first (no network is used here)")
        else:
            if loader is None:
                raise SourceMapError(f"source map {url[:200]} is a separate file; no loader")
            base = posixpath.dirname(name)
            rel = posixpath.normpath(posixpath.join(base, unquote(url.split("?", 1)[0])))
            if rel.startswith("../") or rel.startswith("/") or rel == "..":
                raise SourceMapError("source map path leaves the workspace")
            map_text = loader(rel)
            out["map_source"] = rel
    recovered = recover_from_map(map_text, notes)
    out.update(recovered)
    out["limits"] = {"notes": notes}
    return out


def summarize(doc: Dict[str, Any], limit: int = 60) -> Dict[str, Any]:
    return {"schema": doc["schema"], "input": doc["input"], "map_source": doc.get("map_source"),
            "map_url": doc.get("map_url"), "files": len(doc.get("files") or []),
            "total_bytes": doc.get("total_bytes", 0),
            "paths": [f["path"] for f in (doc.get("files") or [])[:limit]],
            "missing_content": (doc.get("missing") or [])[:20],
            "missing_count": len(doc.get("missing") or []),
            "limits": doc.get("limits", {})}
