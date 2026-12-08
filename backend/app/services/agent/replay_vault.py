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
import hashlib
import json
import os
from collections import OrderedDict
from typing import Any, Dict, Mapping, Optional

from app.core.config import settings

CREDENTIAL_HEADERS = frozenset({
    "authorization", "cookie", "proxy-authorization", "x-api-key", "x-auth-token",
    "x-aegis-verify",
})
MAX_RAW_REQUESTS = 512
MAX_RAW_BODY = 256 * 1024
_LABEL = b"prowl-finding-replay-v1\0"


def _key() -> bytes:
    return hashlib.sha256(_LABEL + settings.SECRET_KEY.encode()).digest()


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
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM

        plain = AESGCM(_key()).decrypt(
            base64.b64decode(blob["n"]), base64.b64decode(blob["c"]),
            str(snapshot_sha256).encode("ascii"),
        )
        value = json.loads(plain)
    except (InvalidTag, KeyError, ValueError, TypeError):
        return None
    return value if isinstance(value, dict) else None


__all__ = ["raw_request", "raw_requests", "remember", "seal", "unseal"]
