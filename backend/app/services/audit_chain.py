"""Tamper-evident governance audit: an append-only SHA-256 hash chain per org.

Modelled on ARTEX-Ultra's ``security/audit`` (``hash.go``: the hash covers the
meaningful fields, not storage ids, with a deterministic canonical form). This
is an independent Python implementation for Judah's Prowl agent.

Each record stores ``prev_hash`` (the previous record's ``hash`` in the same
organization's chain, ``""`` for the first) and::

    hash = SHA-256(canonical_json({...record fields..., "prev_hash": prev_hash}))

Canonical JSON: sorted keys, no whitespace, UTF-8, timestamps as ISO-8601 with
microseconds (the precision the database stores, so re-verification from the
database hashes identically). ``detail`` is redacted and JSON-normalised
before hashing for the same reason.

What is recorded: agent run start/finish, tool calls with a risky class or a
non-trivial risk verdict, approvals and denials, finding publication, and every
``platform_audit.record`` row (settings/scope changes, logins, exports): the
platform log mirrors into this chain, so this module does not duplicate it.

``append`` never raises (an audit failure must not break the caller).
``verify_chain`` walks one org's chain and reports the first break.
"""

from __future__ import annotations

import hashlib
import json
import logging
import threading
from datetime import datetime
from typing import Any, Dict, Iterator, List, Optional

logger = logging.getLogger(__name__)

MAX_DETAIL_BYTES = 8192
HASHED_FIELDS = ("chain_org", "seq", "created_at", "event_type", "actor", "user_id", "run_id",
                 "session_id", "target", "outcome", "risk_class", "detail", "platform_audit_id")

_local_lock = threading.Lock()


def enabled() -> bool:
    try:
        from app.core.config import settings

        return bool(getattr(settings, "AUDIT_HASH_CHAIN", True))
    except Exception:  # pragma: no cover
        return True


def _ts(value: Any) -> str:
    if isinstance(value, datetime):
        return value.replace(tzinfo=None).isoformat(timespec="microseconds")
    return str(value or "")


def canonical_json(payload: Dict[str, Any]) -> str:
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False,
                      default=str)


def record_payload(row: Any) -> Dict[str, Any]:
    """The hashed view of a record (a model row or a dict)."""
    get = (row.get if isinstance(row, dict) else lambda k, d=None: getattr(row, k, d))
    payload = {name: get(name) for name in HASHED_FIELDS}
    payload["created_at"] = _ts(payload["created_at"])
    payload["detail"] = payload["detail"] or {}
    for name in ("actor", "run_id", "session_id", "target", "outcome", "risk_class"):
        payload[name] = payload[name] or ""
    payload["chain_org"] = int(payload["chain_org"] or 0)
    return payload


def compute_hash(row: Any, prev_hash: str) -> str:
    payload = record_payload(row)
    payload["prev_hash"] = prev_hash or ""
    return hashlib.sha256(canonical_json(payload).encode("utf-8")).hexdigest()


def _safe_detail(detail: Optional[Dict[str, Any]]) -> Dict[str, Any]:
    if not detail:
        return {}
    try:
        from app.services.agent.observability import redact_value

        detail = redact_value(detail)
    except Exception:
        pass
    encoded = json.dumps(detail, default=str, sort_keys=True)
    if len(encoded) > MAX_DETAIL_BYTES:
        return {"truncated": True, "preview": encoded[:MAX_DETAIL_BYTES - 200]}
    return json.loads(encoded)


def _lock_chain(db: Any, chain_org: int) -> None:
    """Serialise appends to one org's chain across processes (PostgreSQL)."""
    try:
        if db.bind is not None and db.bind.dialect.name == "postgresql":
            from sqlalchemy import text

            db.execute(text("SELECT pg_advisory_xact_lock(:k1, :k2)"),
                       {"k1": 0x4A55, "k2": int(chain_org)})
    except Exception:
        logger.debug("advisory lock unavailable", exc_info=True)


def append_in_session(db: Any, event_type: str, *, organization_id: Optional[int] = None,
                      actor: str = "", user_id: Optional[int] = None, run_id: str = "",
                      session_id: str = "", target: str = "", outcome: str = "success",
                      risk_class: str = "", detail: Optional[Dict[str, Any]] = None,
                      platform_audit_id: Optional[int] = None) -> Any:
    """Add one chained record to ``db`` (caller commits). Raises on DB errors."""
    from app.models.governance_audit import GovernanceAuditRecord as Rec

    chain_org = int(organization_id or 0)
    _lock_chain(db, chain_org)
    last = (db.query(Rec).filter(Rec.chain_org == chain_org)
            .order_by(Rec.seq.desc()).first())
    row = Rec(
        chain_org=chain_org,
        seq=(last.seq + 1) if last else 1,
        created_at=datetime.utcnow(),
        event_type=str(event_type)[:64],
        actor=str(actor or "")[:255],
        user_id=user_id,
        run_id=str(run_id or "")[:64],
        session_id=str(session_id or "")[:64],
        target=str(target or "")[:512],
        outcome=str(outcome or "success")[:16],
        risk_class=str(risk_class or "")[:128],
        detail=_safe_detail(detail),
        platform_audit_id=platform_audit_id,
        prev_hash=last.hash if last else "",
    )
    row.hash = compute_hash(row, row.prev_hash)
    db.add(row)
    db.flush()
    return row


def append(event_type: str, *, db_factory=None, **fields: Any) -> Optional[str]:
    """Append one record in its own transaction. Returns its hash; never raises."""
    if not enabled():
        return None
    try:
        if db_factory is None:
            from app.db.database import SessionLocal as db_factory  # noqa: N813
        from sqlalchemy.exc import IntegrityError

        for _attempt in range(3):
            with _local_lock, db_factory() as db:
                try:
                    row = append_in_session(db, event_type, **fields)
                    digest = row.hash
                    db.commit()
                    return digest
                except IntegrityError:  # another process took this seq; retry
                    db.rollback()
        logger.error("Audit chain append gave up after seq conflicts: %s", event_type)
    except Exception:
        logger.exception("Audit chain append failed for %s", event_type)
    return None


def _iter_chain(db: Any, chain_org: int, batch: int = 1000) -> Iterator[Any]:
    from app.models.governance_audit import GovernanceAuditRecord as Rec

    last_seq = 0
    while True:
        rows = (db.query(Rec).filter(Rec.chain_org == chain_org, Rec.seq > last_seq)
                .order_by(Rec.seq.asc()).limit(batch).all())
        if not rows:
            return
        for row in rows:
            yield row
        last_seq = rows[-1].seq


def verify_chain(organization_id: Optional[int], *, db_factory=None) -> Dict[str, Any]:
    """Walk one org's chain in order; report the first break.

    Detects edited records (hash mismatch), deleted or reordered records
    (seq gap / prev_hash mismatch) and a removed head (first seq != 1).
    """
    if db_factory is None:
        from app.db.database import SessionLocal as db_factory  # noqa: N813
    chain_org = int(organization_id or 0)
    checked = 0
    prev_hash = ""
    expected_seq = 1
    with db_factory() as db:
        for row in _iter_chain(db, chain_org):
            problem = ""
            if row.seq != expected_seq:
                problem = f"sequence gap: expected seq {expected_seq}, found {row.seq}"
            elif (row.prev_hash or "") != prev_hash:
                problem = "prev_hash does not match the previous record's hash"
            elif compute_hash(row, row.prev_hash) != row.hash:
                problem = "record contents do not match its hash (edited)"
            if problem:
                return {"organization_id": chain_org, "ok": False, "checked": checked,
                        "first_break": {"id": row.id, "seq": row.seq, "reason": problem,
                                        "event_type": row.event_type,
                                        "created_at": _ts(row.created_at)}}
            checked += 1
            prev_hash = row.hash
            expected_seq += 1
    return {"organization_id": chain_org, "ok": True, "checked": checked,
            "head_hash": prev_hash, "first_break": None}


def to_dict(row: Any) -> Dict[str, Any]:
    out = record_payload(row)
    out.update({"id": row.id, "prev_hash": row.prev_hash or "", "hash": row.hash})
    return out


def export_chain(organization_id: Optional[int], *, db_factory=None) -> Iterator[str]:
    """JSON Lines export of one org's chain, oldest first (verifiable offline)."""
    if db_factory is None:
        from app.db.database import SessionLocal as db_factory  # noqa: N813
    with db_factory() as db:
        for row in _iter_chain(db, int(organization_id or 0)):
            yield canonical_json(to_dict(row)) + "\n"


def verify_export(lines: List[str]) -> Dict[str, Any]:
    """Verify an exported JSON Lines chain without database access."""
    prev_hash = ""
    checked = 0
    for line in lines:
        if not line.strip():
            continue
        row = json.loads(line)
        if (row.get("seq") != checked + 1 or row.get("prev_hash", "") != prev_hash
                or compute_hash(row, prev_hash) != row.get("hash")):
            return {"ok": False, "checked": checked, "first_break": {"seq": row.get("seq")}}
        prev_hash = row["hash"]
        checked += 1
    return {"ok": True, "checked": checked, "head_hash": prev_hash}
