"""
Shared screenshot types and on-disk storage.

Every capture engine (gowitness, Playwright) writes through these helpers so
that what lands in the database is always:

* ``file_path`` / ``source_path`` relative to ``SCREENSHOTS_DIR``
* readable by the API container (files 0644, dirs 0755) even when the scanner
  container that wrote them runs as root
* served with a content type that matches the bytes on disk
"""

from __future__ import annotations

import hashlib
import logging
import os
import secrets
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, Optional, Tuple
from urllib.parse import urlparse

logger = logging.getLogger(__name__)

DEFAULT_SCREENSHOTS_DIR = "/app/data/screenshots"

_MEDIA_TYPES = {
    ".png": "image/png",
    ".jpg": "image/jpeg",
    ".jpeg": "image/jpeg",
    ".webp": "image/webp",
}


@dataclass
class ScreenshotResult:
    """Result from a single screenshot capture (engine-neutral)."""
    url: str
    success: bool
    file_path: Optional[str] = None
    thumbnail_path: Optional[str] = None
    source_path: Optional[str] = None
    http_status: Optional[int] = None
    page_title: Optional[str] = None
    server_header: Optional[str] = None
    response_headers: Optional[Dict[str, str]] = None
    category: Optional[str] = None
    default_creds: Optional[Dict[str, Any]] = None
    error_message: Optional[str] = None
    image_hash: Optional[str] = None
    width: Optional[int] = None
    height: Optional[int] = None
    file_size: Optional[int] = None
    final_url: Optional[str] = None
    technologies: Optional[list] = None
    engine: Optional[str] = None


def screenshots_root() -> str:
    """Absolute screenshots root (read at call time so tests can override it)."""
    return os.path.abspath(os.environ.get("SCREENSHOTS_DIR", DEFAULT_SCREENSHOTS_DIR))


def normalize_capture_url(url_or_host: str) -> str:
    """Return a URL with a scheme; bare hosts default to https."""
    value = (url_or_host or "").strip()
    if value.startswith(("http://", "https://")):
        return value
    return f"https://{value}"


def _make_dir(path: str) -> None:
    Path(path).mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(path, 0o755)
    except OSError:
        pass


def new_session_dir(organization_id: int) -> str:
    """Create ``<root>/<org>/<timestamp>_<rand>`` and return its absolute path.

    The random suffix keeps two runs started in the same second from
    overwriting each other's files.
    """
    root = screenshots_root()
    org_dir = os.path.join(root, str(int(organization_id)))
    for d in (root, org_dir):
        _make_dir(d)
    name = f"{datetime.utcnow().strftime('%Y%m%d_%H%M%S')}_{secrets.token_hex(3)}"
    session = os.path.join(org_dir, name)
    _make_dir(session)
    return session


def make_readable(path: str) -> None:
    """Make a stored file readable by the API container's non-root user."""
    try:
        os.chmod(path, 0o644)
    except OSError:
        pass


def relative_to_root(path: str) -> str:
    return os.path.relpath(os.path.abspath(path), screenshots_root())


def resolve_stored_path(stored: Optional[str]) -> Optional[str]:
    """Absolute path for a stored ``file_path``/``source_path``.

    Accepts paths relative to the root (current format) and absolute paths
    that already sit inside the root (legacy rows). Returns None for anything
    that would escape the screenshots root.
    """
    if not stored:
        return None
    root = screenshots_root()
    candidate = stored if os.path.isabs(stored) else os.path.join(root, stored)
    resolved = os.path.realpath(candidate)
    root_real = os.path.realpath(root)
    if resolved != root_real and not resolved.startswith(root_real + os.sep):
        return None
    return resolved


def media_type_for(path: str) -> str:
    """Content type from the file's magic bytes, falling back to its extension."""
    try:
        with open(path, "rb") as fh:
            head = fh.read(12)
        if head.startswith(b"\x89PNG"):
            return "image/png"
        if head.startswith(b"\xff\xd8\xff"):
            return "image/jpeg"
        if head[:4] == b"RIFF" and head[8:12] == b"WEBP":
            return "image/webp"
    except OSError:
        pass
    return _MEDIA_TYPES.get(os.path.splitext(path)[1].lower(), "application/octet-stream")


def sanitize_filename(url: str) -> str:
    """Filesystem-safe name for a URL (bounded length, unique-ish)."""
    name = url.replace("https://", "https_").replace("http://", "http_")
    name = "".join(c if c.isalnum() or c in "._-" else "_" for c in name)
    if len(name) > 150:
        name = name[:150] + "_" + hashlib.md5(url.encode()).hexdigest()[:8]
    return name


def file_sha256(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(8192), b""):
            h.update(chunk)
    return h.hexdigest()


def image_dimensions(path: str) -> Tuple[Optional[int], Optional[int]]:
    try:
        from PIL import Image
        with Image.open(path) as img:
            return img.size
    except Exception:
        pass
    # PNG header fallback (no Pillow)
    try:
        with open(path, "rb") as f:
            head = f.read(24)
        if head.startswith(b"\x89PNG"):
            return int.from_bytes(head[16:20], "big"), int.from_bytes(head[20:24], "big")
    except OSError:
        pass
    return None, None


def change_percentage(previous_hash: Optional[str], current_hash: Optional[str]) -> Optional[int]:
    """Percent difference between two stored image hashes.

    gowitness stores perceptual hashes (``p:<16 hex>``); those are compared by
    Hamming distance so a clock or rotating banner doesn't count as a full
    change. Anything else (SHA-256, mixed formats) is all-or-nothing.
    """
    if not previous_hash or not current_hash:
        return None
    if previous_hash == current_hash:
        return 0
    if previous_hash.startswith("p:") and current_hash.startswith("p:"):
        try:
            a = int(previous_hash[2:], 16)
            b = int(current_hash[2:], 16)
            bits = max(len(previous_hash) - 2, len(current_hash) - 2) * 4
            return round(bin(a ^ b).count("1") * 100 / bits)
        except ValueError:
            pass
    return 100


# A page is "changed" when its perceptual hash differs by at least this much.
CHANGE_THRESHOLD_PERCENT = 10


def is_changed(previous_hash: Optional[str], current_hash: Optional[str]) -> Tuple[bool, Optional[int]]:
    pct = change_percentage(previous_hash, current_hash)
    if pct is None:
        return False, None
    return pct >= CHANGE_THRESHOLD_PERCENT, pct


def hostname_of(url: str) -> str:
    try:
        return (urlparse(normalize_capture_url(url)).hostname or "").lower()
    except ValueError:
        return ""
