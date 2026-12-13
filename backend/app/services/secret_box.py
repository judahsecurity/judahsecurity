"""Encrypt small JSON configs at rest (channel configs, MCP headers, bot tokens).

Uses the same Fernet key as the API-config store (``API_KEY_ENCRYPTION_KEY``,
falling back to ``SECRET_KEY``), and masks secrets for API responses.
"""

from __future__ import annotations

import json
from typing import Any, Dict, Iterable

MASK = "********"


def _cipher():
    from app.models.api_config import get_cipher

    return get_cipher()


def encrypt_text(value: str) -> str:
    return _cipher().encrypt((value or "").encode()).decode() if value else ""


def decrypt_text(value: str) -> str:
    if not value:
        return ""
    try:
        return _cipher().decrypt(value.encode()).decode()
    except Exception:
        return ""


def encrypt_json(data: Dict[str, Any]) -> str:
    return encrypt_text(json.dumps(data or {}, separators=(",", ":")))


def decrypt_json(value: str) -> Dict[str, Any]:
    raw = decrypt_text(value)
    if not raw:
        return {}
    try:
        data = json.loads(raw)
    except ValueError:
        return {}
    return data if isinstance(data, dict) else {}


def mask_secret(value: str) -> str:
    value = str(value or "")
    if not value:
        return ""
    return MASK + value[-4:] if len(value) > 12 else MASK


def mask_config(config: Dict[str, Any], secret_keys: Iterable[str]) -> Dict[str, Any]:
    secret_keys = set(secret_keys)
    out: Dict[str, Any] = {}
    for key, value in (config or {}).items():
        if key in secret_keys and value:
            out[key] = mask_secret(value) if isinstance(value, str) else {
                k: mask_secret(str(v)) for k, v in value.items()} if isinstance(value, dict) else MASK
        else:
            out[key] = value
    return out


def is_masked(value: Any) -> bool:
    return isinstance(value, str) and value.startswith(MASK)


def merge_secrets(new: Dict[str, Any], old: Dict[str, Any], secret_keys: Iterable[str]) -> Dict[str, Any]:
    """A masked value sent back unchanged keeps the stored secret."""
    merged = dict(new or {})
    for key in secret_keys:
        value = merged.get(key)
        if is_masked(value):
            merged[key] = (old or {}).get(key, "")
        elif isinstance(value, dict):
            stored = (old or {}).get(key) or {}
            merged[key] = {k: (stored.get(k, "") if is_masked(v) else v) for k, v in value.items()}
    return merged
