"""SECRET_KEY rotation: the current key plus the keys it replaced.

Everything the platform derives from ``SECRET_KEY`` (JWTs, the Fernet store of
connector and profile credentials, evidence encryption, session credentials,
replay seals, capture inboxes, archive signing keys, probe receipts) reads its
keys from here:

* **Writers** (encrypt, sign) use :func:`current_secret` only.
* **Readers** (decrypt, verify) try :func:`secret_keys`: the current key first,
  then each key in ``SECRET_KEY_PREVIOUS`` (comma-separated, newest first).

``backend/scripts/rekey.py`` re-encrypts stored data with the current key;
after it reports nothing left on a previous key, that key can be dropped from
``SECRET_KEY_PREVIOUS``. The procedure is in DEPLOYMENT.md ("Key rotation").

The Fernet store has its own key when ``API_KEY_ENCRYPTION_KEY`` is set; its
previous keys are then ``API_KEY_ENCRYPTION_KEY_PREVIOUS`` (see
:func:`fernet_secrets`).
"""

from __future__ import annotations

import os
from typing import List, Optional


def split_keys(raw: Optional[str]) -> List[str]:
    """A comma-separated key list, blanks removed, order kept, no repeats."""
    out: List[str] = []
    for item in str(raw or "").split(","):
        item = item.strip()
        if item and item not in out:
            out.append(item)
    return out


def _setting(name: str) -> str:
    try:
        from app.core.config import settings

        value = getattr(settings, name, None)
    except Exception:  # settings unavailable (offline scripts)
        value = None
    if value in (None, ""):
        value = os.environ.get(name, "")
    return str(value or "")


def current_secret() -> str:
    return _setting("SECRET_KEY")


def previous_secrets() -> List[str]:
    current = current_secret()
    return [k for k in split_keys(_setting("SECRET_KEY_PREVIOUS")) if k != current]


def secret_keys() -> List[str]:
    """Current key first, then previous keys. Use for decrypt / verify only."""
    current = current_secret()
    return ([current] if current else []) + previous_secrets()


def fernet_secrets() -> List[str]:
    """Raw secrets of the Fernet store (``get_cipher``), current first.

    With ``API_KEY_ENCRYPTION_KEY`` set, that key and
    ``API_KEY_ENCRYPTION_KEY_PREVIOUS``; otherwise ``SECRET_KEY`` (read from
    the environment, as the store always did) and ``SECRET_KEY_PREVIOUS``.
    """
    dedicated = os.environ.get("API_KEY_ENCRYPTION_KEY")
    if dedicated:
        previous = split_keys(os.environ.get("API_KEY_ENCRYPTION_KEY_PREVIOUS")
                              or _setting("API_KEY_ENCRYPTION_KEY_PREVIOUS"))
        return [dedicated] + [k for k in previous if k != dedicated]
    current = os.environ.get("SECRET_KEY") or current_secret() or \
        "your-super-secret-key-change-in-production"
    return [current] + [k for k in previous_secrets() if k != current]


def rotation_active() -> bool:
    """True while any previous key is configured."""
    return bool(previous_secrets()) or len(fernet_secrets()) > 1


def sha256_keys(label: bytes) -> List[bytes]:
    """``sha256(label + secret)`` for every key, current first."""
    import hashlib

    return [hashlib.sha256(label + secret.encode()).digest() for secret in secret_keys()]


def sha256_current(label: bytes) -> bytes:
    import hashlib

    return hashlib.sha256(label + current_secret().encode()).digest()


def aesgcm_open(keys: List[bytes], nonce: bytes, data: bytes, aad: Optional[bytes]) -> bytes:
    """Decrypt with the first key that authenticates; ``InvalidTag`` if none does."""
    from cryptography.exceptions import InvalidTag
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    for key in keys:
        try:
            return AESGCM(key).decrypt(nonce, data, aad)
        except InvalidTag:
            continue
    raise InvalidTag()
