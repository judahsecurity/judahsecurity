"""Per-organization OOB pin, SSRF verification URL and enrichment switch (f6).

Stored in ``agent_integration_settings`` (one row per org):

* ``oob_server`` / ``oob_token`` (T47): the Interactsh-compatible server the
  agent must use for out-of-band callbacks, and its auth token (encrypted
  with ``secret_box``, shown masked). When a server is pinned, a call that
  names a different server or token is refused (:class:`OobPinViolation`);
  a call that names none gets the pinned values. If the setting cannot be
  read while an organization is in context, registration is refused
  (:class:`OobPinUnavailable`) rather than falling back to a public server.
* ``ssrf_verification_url``: an operator-owned HTTP(S) URL used as the SSRF
  verification destination. It is a payload destination: it is validated as
  text and never resolved or fetched when saved.
* ``asset_enrichment``: ``on`` | ``off`` for P41 enrichment of agent-inserted
  assets (also needs ``AGENT_ASSET_ENRICHMENT``).
"""

from __future__ import annotations

import ipaddress
import logging
import re
import sys
import threading
import time
import unicodedata
from datetime import datetime
from typing import Any, Dict, Optional, Tuple
from urllib.parse import urlsplit

logger = logging.getLogger(__name__)

CACHE_TTL = 5.0
ENRICHMENT_MODES = ("on", "off")
_cache: Dict[int, Tuple[float, Dict[str, Any]]] = {}
_lock = threading.Lock()
_LABEL = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")


class OobPinViolation(ValueError):
    """The agent asked for an OOB server or token other than the pinned one."""


class OobPinUnavailable(RuntimeError):
    """The organization's OOB pin could not be read; registration is refused."""


# ── validation ────────────────────────────────────────────────────────────

def _valid_host(host: str) -> bool:
    if not host:
        return False
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        pass
    if len(host) > 253 or "." not in host:
        return False
    return all(_LABEL.match(label) for label in host.split("."))


def _bad_chars(text: str) -> bool:
    return any(ch.isspace() or unicodedata.category(ch) in ("Cc", "Cf") for ch in text)


def normalize_oob_server(raw: Any) -> str:
    """``host[:port]`` or ``https://host[:port]`` (lower case); ValueError if invalid."""
    text = str(raw or "").strip()
    if not text:
        return ""
    if len(text) > 300 or _bad_chars(text) or "," in text or "@" in text or "#" in text:
        raise ValueError("OOB server must be one host name or http(s) URL, without credentials")
    has_scheme = "://" in text
    parts = urlsplit(text if has_scheme else "//" + text)
    scheme = (parts.scheme or "").lower()
    if has_scheme and scheme not in ("http", "https"):
        raise ValueError("OOB server URL must use http or https")
    if parts.path not in ("", "/") or parts.query or parts.fragment:
        raise ValueError("OOB server must not carry a path, query or fragment")
    host = (parts.hostname or "").rstrip(".").lower()
    if not _valid_host(host):
        raise ValueError("OOB server host is not a valid host name or IP address")
    try:
        port = parts.port
    except ValueError as exc:
        raise ValueError("OOB server port is invalid") from exc
    hostport = (f"[{host}]" if ":" in host else host) + (f":{port}" if port else "")
    return f"{scheme}://{hostport}" if has_scheme else hostport


def same_server(a: Any, b: Any) -> bool:
    """Compare two server values ignoring scheme, case and a trailing slash."""
    def key(value: Any) -> str:
        try:
            norm = normalize_oob_server(value)
        except ValueError:
            return str(value or "").strip().lower()
        return norm.split("://", 1)[-1]

    return key(a) == key(b)


def validate_ssrf_url(raw: Any) -> str:
    """One absolute HTTP(S) URL, no credentials/fragment/whitespace; never resolved."""
    text = str(raw or "").strip()
    if not text:
        return ""
    invalid = ValueError("SSRF verification URL must be one absolute http(s) URL without "
                         "credentials, whitespace, control characters or fragment "
                         "(at most 2048 characters)")
    if len(text) > 2048 or _bad_chars(text) or "#" in text or "\\" in text:
        raise invalid
    parts = urlsplit(text)
    if parts.scheme.lower() not in ("http", "https") or parts.username or parts.password \
            or "@" in parts.netloc:
        raise invalid
    host = (parts.hostname or "").rstrip(".").lower()
    if not _valid_host(host):
        raise invalid
    try:
        port = parts.port
    except ValueError as exc:
        raise invalid from exc
    if port is not None and not 1 <= port <= 65535:
        raise invalid
    return text


# ── storage ───────────────────────────────────────────────────────────────

def _row(db: Any, organization_id: int):
    from app.models.asset_scope_rule import AgentIntegrationSettings

    return (db.query(AgentIntegrationSettings)
            .filter(AgentIntegrationSettings.organization_id == int(organization_id)).first())


def _raw(db: Any, organization_id: int) -> Dict[str, Any]:
    from app.services.secret_box import decrypt_text

    row = _row(db, organization_id)
    if row is None:
        return {"oob_server": "", "oob_token": "", "ssrf_verification_url": "",
                "asset_enrichment": "on", "updated_by": None, "updated_at": None}
    return {
        "oob_server": row.oob_server or "",
        "oob_token": decrypt_text(row.oob_token_encrypted or ""),
        "ssrf_verification_url": row.ssrf_verification_url or "",
        "asset_enrichment": (row.asset_enrichment or "on").lower(),
        "updated_by": row.updated_by,
        "updated_at": row.updated_at.isoformat() if row.updated_at else None,
    }


def public_dict(db: Any, organization_id: int) -> Dict[str, Any]:
    from app.core.config import settings
    from app.services.secret_box import mask_secret

    raw = _raw(db, organization_id)
    return {
        "oob_server": raw["oob_server"],
        "oob_token": mask_secret(raw["oob_token"]),
        "has_oob_token": bool(raw["oob_token"]),
        "oob_pinned": bool(raw["oob_server"]),
        "ssrf_verification_url": raw["ssrf_verification_url"],
        "asset_enrichment": raw["asset_enrichment"],
        "asset_enrichment_available": bool(getattr(settings, "AGENT_ASSET_ENRICHMENT", False)),
        "updated_by": raw["updated_by"],
        "updated_at": raw["updated_at"],
    }


def save(db: Any, organization_id: int, data: Dict[str, Any], *, by: str) -> Dict[str, Any]:
    """Apply a partial update. ValueError on invalid input. Returns ``public_dict``."""
    from app.models.asset_scope_rule import AgentIntegrationSettings
    from app.services.secret_box import encrypt_text, is_masked

    row = _row(db, organization_id)
    if row is None:
        row = AgentIntegrationSettings(organization_id=int(organization_id), asset_enrichment="on")
        db.add(row)
    if "oob_server" in data:
        row.oob_server = normalize_oob_server(data.get("oob_server")) or None
    if "oob_token" in data:
        value = data.get("oob_token")
        if not is_masked(value):
            text = str(value or "").strip()
            if len(text) > 500 or _bad_chars(text):
                raise ValueError("OOB token must be one line of at most 500 characters")
            row.oob_token_encrypted = encrypt_text(text) or None
    if not row.oob_server and row.oob_token_encrypted:
        raise ValueError("an OOB token needs a pinned OOB server")
    if "ssrf_verification_url" in data:
        row.ssrf_verification_url = validate_ssrf_url(data.get("ssrf_verification_url")) or None
    if "asset_enrichment" in data:
        mode = str(data.get("asset_enrichment") or "").strip().lower()
        if mode not in ENRICHMENT_MODES:
            raise ValueError("asset_enrichment must be on or off")
        row.asset_enrichment = mode
    row.updated_by = by[:255]
    row.updated_at = datetime.utcnow()
    db.commit()
    invalidate(organization_id)
    return public_dict(db, organization_id)


def invalidate(organization_id: Any = None) -> None:
    with _lock:
        if organization_id is None:
            _cache.clear()
        else:
            _cache.pop(int(organization_id), None)


def load(organization_id: int) -> Dict[str, Any]:
    """Raw settings (token decrypted), cached for a few seconds. Blocking; raises on DB error."""
    org = int(organization_id)
    now = time.monotonic()
    with _lock:
        hit = _cache.get(org)
        if hit and now - hit[0] < CACHE_TTL:
            return dict(hit[1])
    from app.db.database import SessionLocal

    db = SessionLocal()
    try:
        data = _raw(db, org)
    finally:
        db.close()
    with _lock:
        _cache[org] = (now, data)
    return dict(data)


# ── OOB pin ───────────────────────────────────────────────────────────────

def _context_org() -> Optional[int]:
    """Organization of the running agent call, if any (no import of the agent stack)."""
    tools = sys.modules.get("app.services.agent.tools")
    if tools is None:
        return None
    try:
        org = tools.current_organization_id.get()
    except Exception:
        return None
    return int(org) if org else None


def apply_oob_pin(server: Optional[str], token: Optional[str], *,
                  organization_id: Optional[int] = None) -> Tuple[Optional[str], Optional[str]]:
    """Server and token to use. Raises OobPinViolation / OobPinUnavailable."""
    org = organization_id if organization_id is not None else _context_org()
    if not org:
        return server, token
    try:
        cfg = load(org)
    except Exception as exc:
        logger.warning("OOB pin of org %s unavailable (%s); refusing registration",
                       org, type(exc).__name__)
        raise OobPinUnavailable(
            "The organization's OOB server setting could not be read; no OOB session was "
            "registered. Retry later.") from exc
    pinned = cfg.get("oob_server") or ""
    if not pinned:
        return server, token
    if server and not same_server(server, pinned):
        raise OobPinViolation(
            f"This organization pins its OOB server to {pinned}; another server ({server}) "
            "is not allowed. Omit --server to use the pinned one.")
    pinned_token = cfg.get("oob_token") or ""
    if token and token != pinned_token:
        raise OobPinViolation(
            "This organization pins its OOB server and token; a different token is not "
            "allowed. Omit --token to use the pinned one.")
    return pinned, (pinned_token or None)


def ssrf_verification_url(organization_id: Optional[int] = None) -> str:
    org = organization_id if organization_id is not None else _context_org()
    if not org:
        return ""
    try:
        return load(org).get("ssrf_verification_url") or ""
    except Exception:
        return ""


def agent_oob_context(organization_id: Optional[int] = None) -> Dict[str, Any]:
    """What the agent may know: the pinned server and the SSRF URL, never the token."""
    org = organization_id if organization_id is not None else _context_org()
    if not org:
        return {}
    try:
        cfg = load(org)
    except Exception:
        return {"oob_settings": "unavailable (registration is refused until readable)"}
    out: Dict[str, Any] = {"oob_server_pinned": bool(cfg.get("oob_server"))}
    if cfg.get("oob_server"):
        out["oob_server"] = cfg["oob_server"]
        out["oob_note"] = "The organization pins this server; do not pass --server/--token."
    if cfg.get("ssrf_verification_url"):
        out["ssrf_verification_url"] = cfg["ssrf_verification_url"]
        out["ssrf_note"] = ("Use this operator-owned URL as the SSRF verification destination "
                            "when an HTTP callback URL is needed.")
    return out


def enrichment_enabled(organization_id: int) -> bool:
    """Global flag AND org switch; any error means off (fail closed)."""
    from app.core.config import settings

    if not getattr(settings, "AGENT_ASSET_ENRICHMENT", False):
        return False
    try:
        return load(int(organization_id)).get("asset_enrichment", "on") == "on"
    except Exception:
        logger.warning("Enrichment setting of org %s unreadable; enrichment off", organization_id)
        return False


__all__ = [
    "OobPinUnavailable", "OobPinViolation", "agent_oob_context", "apply_oob_pin",
    "enrichment_enabled", "load", "normalize_oob_server", "public_dict", "same_server", "save",
    "ssrf_verification_url", "validate_ssrf_url",
]
