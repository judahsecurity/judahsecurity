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

Key rotation: records and index fields are sealed with the current
``SECRET_KEY``; readers also try every key in ``SECRET_KEY_PREVIOUS``
(``app.core.key_ring``). ``scripts/rekey.py`` re-seals what is still on a
previous key (:func:`reseal_record`, :meth:`FieldCipher.reseal`).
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
    from app.core.key_ring import current_secret

    return current_secret().encode()


def _secrets() -> list:
    from app.core.key_ring import secret_keys

    return [s.encode() for s in secret_keys()]


def org_salt(organization_id: Any) -> bytes:
    return hashlib.sha256(f"prowl-evidence-org-salt:{organization_id}".encode()).digest()


@lru_cache(maxsize=512)
def _derive(secret: bytes, organization_id: str, info: bytes) -> bytes:
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=org_salt(organization_id),
                info=info).derive(secret)


def key_for(organization_id: Any, info: bytes = RECORD_INFO) -> bytes:
    return _derive(_secret(), str(organization_id), info)


def keys_for(organization_id: Any, info: bytes = RECORD_INFO) -> list:
    """Current key first, then the keys of SECRET_KEY_PREVIOUS (decrypt only)."""
    return [_derive(secret, str(organization_id), info) for secret in _secrets()]


def _open_any(keys: list, nonce: bytes, data: bytes, aad: bytes) -> tuple:
    """(plaintext, index of the key that opened it); InvalidTag if none."""
    for index, key in enumerate(keys):
        try:
            return AESGCM(key).decrypt(nonce, data, aad), index
        except InvalidTag:
            continue
    raise InvalidTag()


BODY_INFO = b"prowl-evidence-body-v1"


def seal_chunk(data: bytes, *, organization_id: Any, aad: bytes) -> bytes:
    """nonce || AES-GCM(data) for one chunk of a stored full body (d4)."""
    nonce = os.urandom(12)
    return nonce + AESGCM(key_for(organization_id, BODY_INFO)).encrypt(nonce, data, aad)


def open_chunk(data: bytes, *, organization_id: Any, aad: bytes) -> bytes:
    """Open a sealed body chunk with the current or a previous key; ValueError if none."""
    if len(data) < 28:
        raise ValueError("sealed chunk too short")
    try:
        return _open_any(keys_for(organization_id, BODY_INFO), data[:12], data[12:], aad)[0]
    except InvalidTag as exc:
        raise ValueError("stored body does not decrypt") from exc


def is_envelope(data: Any) -> bool:
    return isinstance(data, dict) and data.get(ENVELOPE_KEY) == 1 and "c" in data and "n" in data


def seal_record(record: dict, *, organization_id: Any, namespace: str) -> dict:
    nonce = os.urandom(12)
    plaintext = json.dumps(record, default=str).encode()
    aad = f"{namespace}:{record['id']}".encode()
    ciphertext = AESGCM(key_for(organization_id)).encrypt(nonce, plaintext, aad)
    return {ENVELOPE_KEY: 1, "n": base64.b64encode(nonce).decode(),
            "c": base64.b64encode(ciphertext).decode()}


def _open_envelope(data: Any, organization_id: Any, namespace: str,
                   artifact_id: str) -> tuple:
    """(record or None, index of the key used or None)."""
    try:
        nonce = base64.b64decode(data["n"])
        ciphertext = base64.b64decode(data["c"])
        plaintext, index = _open_any(keys_for(organization_id), nonce, ciphertext,
                                     f"{namespace}:{artifact_id}".encode())
        record = json.loads(plaintext)
    except (InvalidTag, ValueError, TypeError, KeyError):
        return None, None
    return (record, index) if isinstance(record, dict) else (None, None)


def open_record(data: Any, *, organization_id: Any, namespace: str,
                artifact_id: str) -> Optional[dict]:
    """The record inside an envelope (None if it does not decrypt), or a
    legacy plaintext record unchanged."""
    if not is_envelope(data):
        return data if isinstance(data, dict) else None
    return _open_envelope(data, organization_id, namespace, artifact_id)[0]


def reseal_record(data: Any, *, organization_id: Any, namespace: str,
                  artifact_id: str) -> tuple:
    """("current" | "resealed" | "unreadable" | "plaintext", new envelope or None).

    An envelope sealed with a previous key is opened and sealed again with
    the current key (same id and namespace, so the same associated data).
    """
    if not is_envelope(data):
        return "plaintext", None
    record, index = _open_envelope(data, organization_id, namespace, artifact_id)
    if record is None:
        return "unreadable", None
    if index == 0:
        return "current", None
    if str(record.get("id")) != str(artifact_id):
        record = {**record, "id": artifact_id}
    return "resealed", seal_record(record, organization_id=organization_id, namespace=namespace)


class FieldCipher:
    """Encrypts individual traffic-index fields (deterministic AAD per row)."""

    def __init__(self, organization_id: Any, namespace: str):
        self._keys = keys_for(organization_id, INDEX_INFO)
        self._aead = AESGCM(self._keys[0])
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
            return self._open(row_id, value)[0]
        except (InvalidTag, ValueError):
            return ""

    def _open(self, row_id: str, value: str) -> tuple:
        raw = base64.b64decode(value[len(INDEX_PREFIX):])
        plain, index = _open_any(self._keys, raw[:12], raw[12:],
                                 f"{self._namespace}:{row_id}".encode())
        return plain.decode("utf-8"), index

    def reseal(self, row_id: str, value: Optional[str]) -> tuple:
        """("current" | "resealed" | "unreadable" | "plaintext", new value or None)."""
        if not value or not value.startswith(INDEX_PREFIX):
            return "plaintext", None
        try:
            plain, index = self._open(row_id, value)
        except (InvalidTag, ValueError):
            return "unreadable", None
        if index == 0:
            return "current", None
        return "resealed", self.seal(row_id, plain)
