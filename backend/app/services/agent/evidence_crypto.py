"""Encryption at rest for persisted agent evidence (parity T16).

Each organization gets its own AES-256-GCM key, derived with HKDF-SHA256 from
``SECRET_KEY`` and a per-organization salt; a separate ``info`` label gives
records and the traffic index different keys. The record's namespace and id
are bound as associated data, so a ciphertext copied to another record or
another session's directory does not decrypt.

Record files keep their ``<id>.json`` name and become a small JSON envelope::

    {"prowl_enc": 1, "n": "<nonce b64>", "c": "<ciphertext b64>"}

Readers accept both the envelope and a legacy plaintext record, so evidence
written before encryption was turned on is still read (and the traffic index
migrates itself, see traffic_index.py).

Rotating SECRET_KEY makes previously encrypted evidence unreadable, exactly as
it does for the other secrets the platform encrypts with it.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
from functools import lru_cache
from typing import Any, Optional

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

ENVELOPE_KEY = "prowl_enc"
RECORD_INFO = b"prowl-evidence-record-v1"
INDEX_INFO = b"prowl-traffic-index-v1"
INDEX_PREFIX = "enc1:"


def enabled() -> bool:
    try:
        from app.core.config import settings

        return bool(getattr(settings, "AGENT_EVIDENCE_ENCRYPT_AT_REST", True))
    except Exception:
        return False


def _secret() -> bytes:
    from app.core.config import settings

    return settings.SECRET_KEY.encode()


def org_salt(organization_id: Any) -> bytes:
    return hashlib.sha256(f"prowl-evidence-org-salt:{organization_id}".encode()).digest()


@lru_cache(maxsize=512)
def _derive(secret: bytes, organization_id: str, info: bytes) -> bytes:
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=org_salt(organization_id),
                info=info).derive(secret)


def key_for(organization_id: Any, info: bytes = RECORD_INFO) -> bytes:
    return _derive(_secret(), str(organization_id), info)


def is_envelope(data: Any) -> bool:
    return isinstance(data, dict) and data.get(ENVELOPE_KEY) == 1 and "c" in data and "n" in data


def seal_record(record: dict, *, organization_id: Any, namespace: str) -> dict:
    nonce = os.urandom(12)
    plaintext = json.dumps(record, default=str).encode()
    aad = f"{namespace}:{record['id']}".encode()
    ciphertext = AESGCM(key_for(organization_id)).encrypt(nonce, plaintext, aad)
    return {ENVELOPE_KEY: 1, "n": base64.b64encode(nonce).decode(),
            "c": base64.b64encode(ciphertext).decode()}


def open_record(data: Any, *, organization_id: Any, namespace: str,
                artifact_id: str) -> Optional[dict]:
    """The record inside an envelope (None if it does not decrypt), or a
    legacy plaintext record unchanged."""
    if not is_envelope(data):
        return data if isinstance(data, dict) else None
    try:
        nonce = base64.b64decode(data["n"])
        ciphertext = base64.b64decode(data["c"])
        plaintext = AESGCM(key_for(organization_id)).decrypt(
            nonce, ciphertext, f"{namespace}:{artifact_id}".encode())
        record = json.loads(plaintext)
    except (InvalidTag, ValueError, TypeError, KeyError):
        return None
    return record if isinstance(record, dict) else None


class FieldCipher:
    """Encrypts individual traffic-index fields (deterministic AAD per row)."""

    def __init__(self, organization_id: Any, namespace: str):
        self._aead = AESGCM(key_for(organization_id, INDEX_INFO))
        self._namespace = namespace

    def seal(self, row_id: str, value: str) -> str:
        nonce = os.urandom(12)
        data = self._aead.encrypt(nonce, value.encode("utf-8"),
                                  f"{self._namespace}:{row_id}".encode())
        return INDEX_PREFIX + base64.b64encode(nonce + data).decode()

    def open(self, row_id: str, value: Optional[str]) -> str:
        if not value or not value.startswith(INDEX_PREFIX):
            return value or ""
        try:
            raw = base64.b64decode(value[len(INDEX_PREFIX):])
            return self._aead.decrypt(raw[:12], raw[12:],
                                      f"{self._namespace}:{row_id}".encode()).decode("utf-8")
        except (InvalidTag, ValueError):
            return ""
