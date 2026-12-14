"""Sealed copy of the exact request behind a finding's proof, for faithful replay.

Evidence snapshots hold the *redacted* request: secrets and personal data in
the body are replaced with markers, so the agent and any exported bundle never
see them. That copy cannot always be replayed exactly (a test email or token in
a JSON body comes back as ``[redacted:email]``).

So when a ``proof`` or ``baseline`` snapshot is bound to a finding, the original
request (method, URL, non-credential headers, body) is also stored, encrypted
with AES-GCM under a key derived from ``SECRET_KEY`` and bound to the
snapshot's hash. It is used only by the replay path. It is never returned to
the model, never included in the evidence API or bundle, and never part of the
snapshot hash. Credential headers (Authorization, Cookie, ...) are not kept at
all: a replay authenticates as the run's named test identity instead.

ARTEX keeps the original bytes of bound traffic for exact replay; this keeps
that ability without giving the model the secrets. Independent implementation.
"""

from __future__ import annotations

import base64
import json
import os
from collections import OrderedDict
from typing import Any, Dict, Mapping, Optional


CREDENTIAL_HEADERS = frozenset({
    "authorization", "cookie", "proxy-authorization", "x-api-key", "x-auth-token",
    "x-aegis-verify",
})
MAX_RAW_REQUESTS = 512
MAX_RAW_BODY = 256 * 1024
_LABEL = b"prowl-finding-replay-v1\0"


def _key() -> bytes:
    from app.core.key_ring import sha256_current

    return sha256_current(_LABEL)


def _keys() -> list:
    from app.core.key_ring import sha256_keys

    return sha256_keys(_LABEL)


def raw_request(method: str, url: str, headers: Optional[Mapping[str, Any]], body: Any) -> Dict[str, Any]:
    """The replayable request without credentials; body bounded."""
    if isinstance(body, (bytes, bytearray)):
        text = bytes(body).decode("utf-8", "replace")
    else:
        text = "" if body is None else str(body)
    return {
        "method": str(method or "GET").upper(),
        "url": str(url or ""),
        "headers": {str(k): str(v) for k, v in (headers or {}).items()
                    if str(k).lower() not in CREDENTIAL_HEADERS},
        "body": text[:MAX_RAW_BODY],
    }


def remember(manager: Any, artifact_id: str, request: Dict[str, Any]) -> None:
    """Keep the raw request next to the run's evidence record (bounded, in memory)."""
    store = getattr(manager, "_raw_requests", None)
    if not isinstance(store, OrderedDict):
        store = OrderedDict()
        manager._raw_requests = store
    store[artifact_id] = request
    while len(store) > MAX_RAW_REQUESTS:
        store.popitem(last=False)


def raw_requests(manager: Any) -> Mapping[str, Dict[str, Any]]:
    store = getattr(manager, "_raw_requests", None)
    return store if isinstance(store, Mapping) else {}


def seal(request: Mapping[str, Any], snapshot_sha256: str) -> Dict[str, Any]:
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    nonce = os.urandom(12)
    data = json.dumps(dict(request), sort_keys=True).encode("utf-8")
    sealed = AESGCM(_key()).encrypt(nonce, data, snapshot_sha256.encode("ascii"))
    return {"v": 1, "n": base64.b64encode(nonce).decode(), "c": base64.b64encode(sealed).decode()}


def unseal(blob: Any, snapshot_sha256: str) -> Optional[Dict[str, Any]]:
    """Decrypt a sealed request; None if missing, tampered, or the key changed."""
    if not isinstance(blob, Mapping) or blob.get("v") != 1:
        return None
    try:
        from cryptography.exceptions import InvalidTag
        from app.core.key_ring import aesgcm_open

        plain = aesgcm_open(
            _keys(), base64.b64decode(blob["n"]), base64.b64decode(blob["c"]),
            str(snapshot_sha256).encode("ascii"),
        )
        value = json.loads(plain)
    except (InvalidTag, KeyError, ValueError, TypeError):
        return None
    return value if isinstance(value, dict) else None


def reseal(blob: Any, snapshot_sha256: str) -> tuple:
    """("current" | "rekeyed" | "unreadable" | "skipped", new blob or None).

    A blob sealed with a SECRET_KEY_PREVIOUS key is sealed again with the
    current key (``scripts/rekey.py``)."""
    if not isinstance(blob, Mapping) or blob.get("v") != 1:
        return "skipped", None
    from cryptography.exceptions import InvalidTag
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    try:
        nonce, data = base64.b64decode(blob["n"]), base64.b64decode(blob["c"])
        aad = str(snapshot_sha256).encode("ascii")
    except (KeyError, ValueError, TypeError):
        return "unreadable", None
    for index, key in enumerate(_keys()):
        try:
            plain = AESGCM(key).decrypt(nonce, data, aad)
        except InvalidTag:
            continue
        if index == 0:
            return "current", None
        return "rekeyed", seal(json.loads(plain), snapshot_sha256)
    return "unreadable", None


__all__ = ["raw_request", "raw_requests", "remember", "reseal", "seal", "unseal"]
