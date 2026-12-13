"""Per-run test identities (ARTEX task credentials, our implementation).

An identity is a named session on one in-scope target: cookies, headers
or a browser storage state, plus a role and tenant label. The operator
declares them through the API, or a worker registers one it obtained (for
example after signing up a test account) with ``register_test_identity``.

They are stored per run, encrypted with the platform cipher, and loaded
into the run's tool manager each time the run starts or resumes, so they
survive restarts and context rollover. Workers see only names, targets,
roles and tenants (in the task brief and ``list_test_identities``); the
session material is never shown to a model or returned by a read API,
and it is redacted from the recorded activity of the registering call.
"""

from __future__ import annotations

import json
import logging
import re
from typing import Any, Dict, List, Optional, Tuple

from sqlalchemy.orm import Session

from app.models.david_exploration import DavidCredential

logger = logging.getLogger(__name__)

NAME_RE = re.compile(r"^[A-Za-z0-9_.-]{1,80}$")
SECRET_FIELDS = ("cookies", "headers", "storage_state")


def _cipher() -> Any:
    from app.models.api_config import get_cipher

    return get_cipher()


def _in_scope(db: Session, run_id: str, target: str) -> bool:
    from app.services.agent.david import coverage

    from app.services.agent.david.lessons import scope_host

    return bool(target) and scope_host(target) in coverage.scope_hosts(db, run_id)


def save(db: Session, run_id: str, *, name: str, target: str, cookies: Any = None, headers: Any = None,
         storage_state: Any = None, role: str = "", tenant: str = "", origin: str = "operator") -> Tuple[bool, str]:
    """Store (or replace) one identity. Returns (ok, message)."""
    name = (name or "").strip()
    if not NAME_RE.match(name):
        return False, "identity name must be 1-80 letters, digits, '.', '_' or '-'"
    if not _in_scope(db, run_id, target):
        return False, "identity target must be on an in-scope host"
    material = {k: v for k, v in (("cookies", cookies), ("headers", headers), ("storage_state", storage_state))
                if v not in (None, "", [], {})}
    if not material:
        return False, "identity needs cookies, headers or a storage state"
    secret = _cipher().encrypt(json.dumps(material, default=str).encode()).decode()
    row = db.get(DavidCredential, (run_id, name))
    if row is None:
        row = DavidCredential(run_id=run_id, name=name)
        db.add(row)
    row.target, row.role, row.tenant = target[:500], (role or "")[:80], (tenant or "")[:80]
    row.origin, row.secret = origin if origin in ("operator", "agent") else "operator", secret
    db.commit()
    return True, f"identity {name!r} saved for {target}"


def describe(db: Session, run_id: str) -> List[Dict[str, Any]]:
    rows = db.query(DavidCredential).filter(DavidCredential.run_id == run_id).order_by(DavidCredential.name).all()
    return [{"name": r.name, "target": r.target, "role": r.role, "tenant": r.tenant, "origin": r.origin}
            for r in rows]


def _material(row: DavidCredential) -> Optional[Dict[str, Any]]:
    try:
        return json.loads(_cipher().decrypt(row.secret.encode()).decode())
    except Exception:
        logger.warning("david: identity %r could not be decrypted", row.name)
        return None


async def load_into(db: Session, run_id: str, tools_manager: Any) -> int:
    """Register every stored identity on the run's tool manager. Returns count."""
    register = getattr(tools_manager, "register_test_identity", None)
    if register is None:
        return 0
    loaded = 0
    for row in db.query(DavidCredential).filter(DavidCredential.run_id == run_id).all():
        material = _material(row)
        if material is None:
            continue
        try:
            await register(row.name, row.target, cookies=material.get("cookies"),
                           headers=material.get("headers"), storage_state=material.get("storage_state"),
                           role=row.role, tenant=row.tenant)
            loaded += 1
        except Exception:
            logger.warning("david: identity %r could not be registered", row.name, exc_info=True)
    return loaded


def redact_args(tool: str, args: Dict[str, Any]) -> Dict[str, Any]:
    """The args to record for a call: identity session material is never stored."""
    if tool != "register_test_identity":
        return args
    return {k: ("[redacted]" if k in SECRET_FIELDS and v not in (None, "", [], {}) else v)
            for k, v in args.items()}


def save_from_call(db: Session, run_id: str, args: Dict[str, Any], ok: bool) -> str:
    """Persist an identity a worker registered, so a resume keeps it."""
    if not ok:
        return ""
    saved, msg = save(
        db, run_id, name=str(args.get("name") or ""), target=str(args.get("target") or ""),
        cookies=args.get("cookies"), headers=args.get("headers"), storage_state=args.get("storage_state"),
        role=str(args.get("role") or ""), tenant=str(args.get("tenant") or ""), origin="agent",
    )
    return msg if saved else f"identity not kept for later: {msg}"
