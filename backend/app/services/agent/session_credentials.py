"""Persistent test identities for one agent session (T44).

The analyst saves a test account (cookies, auth headers, and/or a username and
password) for a session. Secrets are sealed with AES-GCM under a key derived
from ``SECRET_KEY`` (same construction as the operator-capture inbox and the
private capture store); the row id, organization and session are bound as
associated data, so a blob cannot be moved to another row. The API only ever
returns the ``masked`` view.

When a run starts the active identities are handed to the run's
``IdentityRegistry`` as *pending*: each registers the first time it is used
once its origin is inside the engagement scope, so a saved identity never
widens scope.

The agent can propose one (``propose_test_identity``) but a proposal is stored
as ``pending_approval`` and is never loaded until a person approves it.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import uuid
from datetime import datetime
from typing import Any, Dict, List, Optional
from urllib.parse import urlsplit

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

MAX_PER_SESSION = 25
_MAGIC = b"JUDAH_SESSCRED_1\0"
_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,39}\Z")
_MAX_SECRET_BYTES = 64 * 1024


def _session():
    from app.db.database import SessionLocal

    return SessionLocal()


def _model():
    from app.models.agent_operator_control import AgentSessionCredential

    return AgentSessionCredential


_LABEL = b"judah-session-credentials-v1\0"


def _key() -> bytes:
    from app.core.key_ring import sha256_current

    return sha256_current(_LABEL)


def _keys() -> list:
    from app.core.key_ring import sha256_keys

    return sha256_keys(_LABEL)


def _aad(organization_id: int, session_id: str, row_id: str) -> bytes:
    return f"{int(organization_id)}:{session_id}:{row_id}".encode()


def seal(organization_id: int, session_id: str, row_id: str, secret: Dict[str, Any]) -> bytes:
    payload = json.dumps(secret, separators=(",", ":")).encode()
    if len(payload) > _MAX_SECRET_BYTES:
        raise ValueError("credential material too large")
    nonce = os.urandom(12)
    return _MAGIC + nonce + AESGCM(_key()).encrypt(nonce, payload,
                                                   _aad(organization_id, session_id, row_id))


def unseal(organization_id: int, session_id: str, row_id: str, blob: bytes) -> Dict[str, Any]:
    if not blob or not bytes(blob).startswith(_MAGIC):
        raise ValueError("not a sealed credential")
    blob = bytes(blob)
    nonce = blob[len(_MAGIC):len(_MAGIC) + 12]
    try:
        from app.core.key_ring import aesgcm_open

        plain = aesgcm_open(_keys(), nonce, blob[len(_MAGIC) + 12:],
                            _aad(organization_id, session_id, row_id))
    except InvalidTag as exc:
        raise ValueError("credential cannot be decrypted") from exc
    return json.loads(plain)


# --------------------------------------------------------------------------
# validation and masking
# --------------------------------------------------------------------------


def _normalize_cookies(value: Any) -> List[Dict[str, str]]:
    if not value:
        return []
    if isinstance(value, str):
        rows = []
        for part in value.split(";"):
            if "=" in part:
                name, val = part.split("=", 1)
                rows.append({"name": name.strip(), "value": val.strip()})
        value = rows
    if isinstance(value, dict):
        value = [{"name": k, "value": v} for k, v in value.items()]
    out = []
    for item in value if isinstance(value, list) else []:
        if isinstance(item, dict) and str(item.get("name") or "").strip():
            out.append({"name": str(item["name"]).strip()[:200], "value": str(item.get("value", ""))[:8000]})
    return out[:50]


def _normalize_headers(value: Any) -> Dict[str, str]:
    if not isinstance(value, dict):
        return {}
    out = {}
    for key, val in list(value.items())[:20]:
        name = str(key or "").strip()
        if not name or name.lower() in ("host", "content-length", "cookie"):
            continue
        out[name[:100]] = str(val or "")[:8000]
    return out


def validate(name: str, target: str, secret: Dict[str, Any]) -> Dict[str, Any]:
    if not _NAME.fullmatch(str(name or "")) or name in ("anonymous", "legacy"):
        raise ValueError("name: 1-40 letters, digits, '.', '_' or '-'; not anonymous or legacy")
    parts = urlsplit(str(target or ""))
    if parts.scheme not in ("http", "https") or not parts.hostname:
        raise ValueError("target must be an absolute http(s) origin")
    if parts.username or parts.password:
        raise ValueError("target must not embed credentials")
    clean = {
        "username": str(secret.get("username") or "")[:200],
        "password": str(secret.get("password") or "")[:500],
        "cookies": _normalize_cookies(secret.get("cookies")),
        "headers": _normalize_headers(secret.get("headers")),
    }
    if not (clean["username"] or clean["password"] or clean["cookies"] or clean["headers"]):
        raise ValueError("give at least one of username/password, cookies or headers")
    return clean


def _origin(target: str) -> str:
    parts = urlsplit(target)
    return f"{parts.scheme}://{parts.netloc}".lower()


def _mask_value(value: str) -> str:
    return "" if not value else ("•" * 8)


def mask(secret: Dict[str, Any]) -> Dict[str, Any]:
    """The only view of a credential the API returns. No secret characters."""
    user = str(secret.get("username") or "")
    return {
        "username": (user[:1] + "•" * max(3, min(8, len(user) - 1))) if user else "",
        "password": _mask_value(str(secret.get("password") or "")),
        "cookies": [{"name": c["name"], "value": _mask_value(c.get("value", ""))}
                    for c in secret.get("cookies") or []],
        "headers": {k: _mask_value(v) for k, v in (secret.get("headers") or {}).items()},
        "fingerprint": hashlib.sha256(json.dumps(secret, sort_keys=True).encode()).hexdigest()[:8],
    }


def _view(row: Any) -> Dict[str, Any]:
    return {
        "id": row.id,
        "session_id": row.session_id,
        "name": row.name,
        "target": row.target,
        "role": row.role or "",
        "tenant": row.tenant or "",
        "status": row.status,
        "origin": row.origin,
        "version": row.version,
        "masked": row.masked or {},
        "created_by": row.created_by or "",
        "approved_by": row.approved_by or "",
        "created_at": row.created_at.isoformat() if row.created_at else None,
        "updated_at": row.updated_at.isoformat() if row.updated_at else None,
    }


# --------------------------------------------------------------------------
# CRUD
# --------------------------------------------------------------------------


def list_credentials(organization_id: int, session_id: str, db: Any = None) -> List[Dict[str, Any]]:
    model = _model()
    own = db is None
    db = db or _session()
    try:
        rows = (db.query(model)
                .filter(model.organization_id == int(organization_id),
                        model.session_id == str(session_id))
                .order_by(model.created_at, model.id).all())
        return [_view(r) for r in rows]
    finally:
        if own:
            db.close()


def add_credential(organization_id: int, session_id: str, *, name: str, target: str,
                   secret: Dict[str, Any], role: str = "", tenant: str = "",
                   origin: str = "human", created_by: str = "", db: Any = None) -> Dict[str, Any]:
    clean = validate(name, target, secret)
    origin = "agent" if origin == "agent" else "human"
    model = _model()
    own = db is None
    db = db or _session()
    try:
        rows = (db.query(model)
                .filter(model.organization_id == int(organization_id),
                        model.session_id == str(session_id)).all())
        if any(r.name == name for r in rows):
            raise ValueError(f"an identity named {name!r} already exists; rotate it instead")
        if len(rows) >= MAX_PER_SESSION:
            raise ValueError(f"at most {MAX_PER_SESSION} identities per session")
        row_id = uuid.uuid4().hex
        now = datetime.utcnow()
        row = model(
            id=row_id, organization_id=int(organization_id), session_id=str(session_id),
            name=name, target=_origin(target), role=(role or "")[:100], tenant=(tenant or "")[:100],
            # An identity the agent proposes waits for a person; never active on its own.
            status="pending_approval" if origin == "agent" else "active",
            origin=origin, version=1,
            secret_blob=seal(organization_id, session_id, row_id, clean),
            masked=mask(clean), created_by=(created_by or "")[:200],
            approved_by=(created_by or "")[:200] if origin == "human" else None,
            created_at=now, updated_at=now,
        )
        db.add(row)
        db.commit()
        db.refresh(row)
        return _view(row)
    finally:
        if own:
            db.close()


def _row(db: Any, organization_id: int, session_id: str, cred_id: str) -> Any:
    model = _model()
    return (db.query(model)
            .filter(model.id == str(cred_id), model.organization_id == int(organization_id),
                    model.session_id == str(session_id))
            .first())


def rotate_credential(organization_id: int, session_id: str, cred_id: str, *,
                      secret: Dict[str, Any], by: str = "", db: Any = None) -> Optional[Dict[str, Any]]:
    """Replace the secret material; name, target and status stay. New nonce, version + 1."""
    own = db is None
    db = db or _session()
    try:
        row = _row(db, organization_id, session_id, cred_id)
        if row is None:
            return None
        clean = validate(row.name, row.target, secret)
        row.secret_blob = seal(organization_id, session_id, row.id, clean)
        row.masked = mask(clean)
        row.version = int(row.version or 1) + 1
        row.updated_at = datetime.utcnow()
        db.commit()
        db.refresh(row)
        return _view(row)
    finally:
        if own:
            db.close()


def approve_credential(organization_id: int, session_id: str, cred_id: str, *, by: str,
                       db: Any = None) -> Optional[Dict[str, Any]]:
    own = db is None
    db = db or _session()
    try:
        row = _row(db, organization_id, session_id, cred_id)
        if row is None:
            return None
        row.status = "active"
        row.approved_by = (by or "")[:200]
        row.updated_at = datetime.utcnow()
        db.commit()
        db.refresh(row)
        return _view(row)
    finally:
        if own:
            db.close()


def delete_credential(organization_id: int, session_id: str, cred_id: str, db: Any = None) -> bool:
    own = db is None
    db = db or _session()
    try:
        row = _row(db, organization_id, session_id, cred_id)
        if row is None:
            return False
        db.delete(row)
        db.commit()
        return True
    finally:
        if own:
            db.close()


def active_identities(organization_id: Optional[int], session_id: Optional[str],
                      db: Any = None) -> List[Dict[str, Any]]:
    """Decrypted active identities for a run (blocking; call via ``asyncio.to_thread``)."""
    if not organization_id or not session_id:
        return []
    model = _model()
    own = db is None
    db = db or _session()
    try:
        rows = (db.query(model)
                .filter(model.organization_id == int(organization_id),
                        model.session_id == str(session_id), model.status == "active")
                .all())
        out = []
        for row in rows:
            try:
                secret = unseal(organization_id, session_id, row.id, row.secret_blob)
            except ValueError:
                continue
            out.append({"name": row.name, "target": row.target, "role": row.role or "",
                        "tenant": row.tenant or "", **secret})
        return out
    finally:
        if own:
            db.close()


def load_into_registry(manager: Any, identities: List[Dict[str, Any]]) -> int:
    """Hand saved identities to the run's registry as pending. Returns the count."""
    from app.services.agent.assessment_sessions import identity_registry

    registry = identity_registry(manager)
    count = 0
    for item in identities:
        name = item.get("name")
        if not name or name in registry.identities:
            continue
        registry.add_pending(name, item)
        count += 1
    return count
