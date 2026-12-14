"""Re-encrypt stored secrets and evidence with the current SECRET_KEY.

After a rotation (``SECRET_KEY`` = new key, ``SECRET_KEY_PREVIOUS`` = old
keys, see ``app.core.key_ring``) everything still reads, because readers try
the previous keys. This module moves the data itself onto the current key so
the previous keys can be removed. ``scripts/rekey.py`` is the CLI; the
superuser route ``POST /admin/key-rotation/rekey`` runs the same code.

Targets (each reports scanned / current / rekeyed / unreadable / skipped):

* ``fernet_columns``: every ``*_encrypted`` column of every table (connector
  credentials, LLM profile keys and headers, notification channel configs,
  MCP headers, custom tool secrets, proxy passwords, search keys, ...).
* ``pentest_auth``: ``*_encrypted`` fields inside ``pentest_sessions.auth_config``.
* ``session_credentials``: sealed operator credentials (``secret_blob``).
* ``finding_replay``: sealed replay requests in finding evidence bindings.
* ``evidence``: persisted evidence records (``AEGIS_EVIDENCE_DIR``), the
  encrypted URLs of each session's traffic index, private browser captures
  and undelivered operator capture batches.
* ``archives`` (only with ``resign_archives``): run archive packages signed
  with a previous key get a new ``manifest.sig.json`` (the manifest and data
  are unchanged, the package digest is updated on the row).

Rows already on the current key are skipped, so a run can be interrupted and
started again. A ``state`` dict (the CLI keeps it in a JSON file) records the
last primary key done per table so a resumed run does not rescan. ``dry_run``
counts what would change and writes nothing.

Data that no configured key opens is reported as ``unreadable`` and left
unchanged; it was written under a key that is no longer in the key ring.
"""

from __future__ import annotations

import importlib
import json
import logging
import os
import pkgutil
import sqlite3
from pathlib import Path
from typing import Any, Callable, Dict, Iterable, List, Optional

logger = logging.getLogger(__name__)

TARGETS = ("fernet_columns", "pentest_auth", "session_credentials", "finding_replay",
           "evidence", "archives")
DEFAULT_TARGETS = tuple(t for t in TARGETS if t != "archives")
DEFAULT_BATCH = 200


def _counter() -> Dict[str, int]:
    return {"scanned": 0, "current": 0, "rekeyed": 0, "unreadable": 0, "skipped": 0}


class Report:
    def __init__(self, dry_run: bool):
        self.dry_run = dry_run
        self.targets: Dict[str, Dict[str, Any]] = {}
        self.unreadable: List[str] = []
        self.errors: List[str] = []

    def bucket(self, target: str, part: str = "") -> Dict[str, int]:
        entry = self.targets.setdefault(target, {})
        key = part or "_"
        if key not in entry:
            entry[key] = _counter()
        return entry[key]

    def note_unreadable(self, where: str) -> None:
        if len(self.unreadable) < 200:
            self.unreadable.append(where)

    def totals(self) -> Dict[str, int]:
        total = _counter()
        for parts in self.targets.values():
            for counts in parts.values():
                for name, value in counts.items():
                    total[name] += value
        return total

    def to_dict(self) -> Dict[str, Any]:
        from app.core.key_ring import previous_secrets

        totals = self.totals()
        return {
            "dry_run": self.dry_run,
            "targets": self.targets,
            "totals": totals,
            "unreadable_examples": self.unreadable,
            "errors": self.errors,
            "previous_keys_configured": len(previous_secrets()),
            # Safe to drop SECRET_KEY_PREVIOUS once nothing is left on it.
            "done": (not self.dry_run and totals["unreadable"] == 0 and not self.errors),
            "remaining_on_previous_keys": totals["rekeyed"] if self.dry_run else 0,
        }


# ---------------------------------------------------------------------------
# Database helpers
# ---------------------------------------------------------------------------


def import_all_models() -> None:
    """Register every model module so ``Base.metadata`` lists every table."""
    import app.models as package

    for module in pkgutil.iter_modules(package.__path__):
        try:
            importlib.import_module(f"app.models.{module.name}")
        except Exception:  # pragma: no cover - optional model deps
            logger.debug("model %s not importable", module.name, exc_info=True)


def encrypted_columns() -> Dict[str, List[str]]:
    """{table name: [*_encrypted text columns]} for tables with a one-column key."""
    from sqlalchemy import String

    from app.db.database import Base

    import_all_models()
    out: Dict[str, List[str]] = {}
    for table in Base.metadata.sorted_tables:
        names = [c.name for c in table.columns
                 if c.name.endswith("_encrypted") and isinstance(c.type, String)]
        if names and len(list(table.primary_key.columns)) == 1:
            out[table.name] = sorted(set(names))
    return out


def _table_exists(db, name: str) -> bool:
    from sqlalchemy import inspect

    try:
        return inspect(db.get_bind()).has_table(name)
    except Exception:
        return False


def _batches(db, table, columns, *, batch: int, cursor: Any, where=None):
    from sqlalchemy import select

    pk = list(table.primary_key.columns)[0]
    while True:
        query = select(pk, *columns).order_by(pk).limit(batch)
        if cursor is not None:
            query = query.where(pk > cursor)
        if where is not None:
            query = query.where(where)
        rows = db.execute(query).fetchall()
        if not rows:
            return
        yield pk, rows
        cursor = rows[-1][0]


def _fernet_status(token: str, current, ring) -> tuple:
    from cryptography.fernet import InvalidToken

    try:
        current.decrypt(token.encode())
        return "current", None
    except (InvalidToken, ValueError, TypeError):
        pass
    try:
        return "rekeyed", ring.rotate(token.encode()).decode()
    except (InvalidToken, ValueError, TypeError):
        return "unreadable", None


# ---------------------------------------------------------------------------
# Targets
# ---------------------------------------------------------------------------


def rekey_fernet_columns(db, report: Report, state: Dict[str, Any], *, batch: int,
                         tables: Optional[Iterable[str]] = None) -> None:
    from app.db.database import Base
    from app.models.api_config import current_cipher, get_cipher

    current, ring = current_cipher(), get_cipher()
    wanted = set(tables) if tables else None
    for name, columns in encrypted_columns().items():
        if wanted is not None and name not in wanted:
            continue
        if not _table_exists(db, name):
            continue
        table = Base.metadata.tables[name]
        cursor_key = f"fernet:{name}"
        for pk, rows in _batches(db, table, [table.c[c] for c in columns], batch=batch,
                                 cursor=state.get(cursor_key)):
            for row in rows:
                changes = {}
                for index, column in enumerate(columns, start=1):
                    value = row[index]
                    if not value:
                        continue
                    counts = report.bucket("fernet_columns", f"{name}.{column}")
                    counts["scanned"] += 1
                    status, new = _fernet_status(str(value), current, ring)
                    counts[status] += 1
                    if status == "unreadable":
                        report.note_unreadable(f"{name}.{column} id={row[0]}")
                    elif new is not None:
                        changes[column] = new
                if changes and not report.dry_run:
                    db.execute(table.update().where(pk == row[0]).values(**changes))
            if not report.dry_run:
                db.commit()
                state[cursor_key] = rows[-1][0]


def rekey_pentest_auth(db, report: Report, state: Dict[str, Any], *, batch: int) -> None:
    from app.models.api_config import current_cipher, get_cipher
    from app.models.pentest_session import PentestSession

    if not _table_exists(db, PentestSession.__tablename__):
        return
    table = PentestSession.__table__
    current, ring = current_cipher(), get_cipher()
    for pk, rows in _batches(db, table, [table.c.auth_config], batch=batch,
                             cursor=state.get("pentest_auth")):
        for row_id, config in rows:
            if not isinstance(config, dict):
                continue
            new_config = dict(config)
            for key, value in config.items():
                if not key.endswith("_encrypted") or not value:
                    continue
                counts = report.bucket("pentest_auth")
                counts["scanned"] += 1
                status, new = _fernet_status(str(value), current, ring)
                counts[status] += 1
                if status == "unreadable":
                    report.note_unreadable(f"pentest_sessions.auth_config.{key} id={row_id}")
                elif new is not None:
                    new_config[key] = new
            if new_config != config and not report.dry_run:
                db.execute(table.update().where(pk == row_id).values(auth_config=new_config))
        if not report.dry_run:
            db.commit()
            state["pentest_auth"] = rows[-1][0]


def _reseal_blob(blob: bytes, *, magic: bytes, label: bytes, aad: bytes) -> tuple:
    """Re-seal a ``magic + nonce + AES-GCM`` blob keyed by ``sha256(label + secret)``."""
    from cryptography.exceptions import InvalidTag
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    from app.core.key_ring import sha256_keys

    blob = bytes(blob or b"")
    if not blob.startswith(magic) or len(blob) < len(magic) + 12 + 16:
        return "skipped", None
    nonce, data = blob[len(magic):len(magic) + 12], blob[len(magic) + 12:]
    keys = sha256_keys(label)
    for index, key in enumerate(keys):
        try:
            plain = AESGCM(key).decrypt(nonce, data, aad)
        except InvalidTag:
            continue
        if index == 0:
            return "current", None
        fresh = os.urandom(12)
        return "rekeyed", magic + fresh + AESGCM(keys[0]).encrypt(fresh, plain, aad)
    return "unreadable", None


def rekey_session_credentials(db, report: Report, state: Dict[str, Any], *, batch: int) -> None:
    from app.models.agent_operator_control import AgentSessionCredential
    from app.services.agent import session_credentials as sc

    if not _table_exists(db, AgentSessionCredential.__tablename__):
        return
    table = AgentSessionCredential.__table__
    for pk, rows in _batches(db, table, [table.c.organization_id, table.c.session_id,
                                         table.c.secret_blob], batch=batch,
                             cursor=state.get("session_credentials")):
        for row_id, org, session_id, blob in rows:
            counts = report.bucket("session_credentials")
            counts["scanned"] += 1
            status, new = _reseal_blob(blob, magic=sc._MAGIC, label=sc._LABEL,
                                       aad=sc._aad(org, session_id, row_id))
            counts[status] += 1
            if status == "unreadable":
                report.note_unreadable(f"agent_session_credentials id={row_id}")
            elif new is not None and not report.dry_run:
                db.execute(table.update().where(pk == row_id).values(secret_blob=new))
        if not report.dry_run:
            db.commit()
            state["session_credentials"] = rows[-1][0]


def rekey_finding_replay(db, report: Report, state: Dict[str, Any], *, batch: int) -> None:
    from sqlalchemy import Text, cast

    from app.models.vulnerability import Vulnerability
    from app.services.agent import replay_vault

    if not _table_exists(db, Vulnerability.__tablename__):
        return
    table = Vulnerability.__table__
    column = table.c.metadata
    for pk, rows in _batches(db, table, [column], batch=batch, cursor=state.get("finding_replay"),
                             where=cast(column, Text).like('%"replay"%')):
        for row_id, meta in rows:
            if not isinstance(meta, dict) or not isinstance(meta.get("evidence"), dict):
                continue
            evidence = dict(meta["evidence"])
            bindings = []
            changed = False
            for binding in evidence.get("bindings") or []:
                if isinstance(binding, dict) and isinstance(binding.get("replay"), dict):
                    counts = report.bucket("finding_replay")
                    counts["scanned"] += 1
                    sha = str((binding.get("snapshot") or {}).get("sha256") or "")
                    status, new = replay_vault.reseal(binding["replay"], sha)
                    counts[status] += 1
                    if status == "unreadable":
                        report.note_unreadable(f"vulnerabilities id={row_id} replay")
                    elif new is not None:
                        binding = {**binding, "replay": new}
                        changed = True
                bindings.append(binding)
            if changed and not report.dry_run:
                evidence["bindings"] = bindings
                db.execute(table.update().where(pk == row_id).values(
                    metadata={**meta, "evidence": evidence}))
        if not report.dry_run:
            db.commit()
            state["finding_replay"] = rows[-1][0]


def _namespace_orgs(db) -> Dict[str, Any]:
    """Evidence namespace -> organization id, from the conversations table."""
    from app.services.agent.evidence_store import session_namespace

    out: Dict[str, Any] = {}
    if db is None:
        return out
    try:
        from app.models.agent_conversation import AgentConversation

        for org, session_id in db.query(AgentConversation.organization_id,
                                        AgentConversation.session_id).all():
            out[session_namespace(org, session_id)] = org
    except Exception:
        logger.debug("namespace map unavailable", exc_info=True)
    return out


def _atomic_write(path: Path, data: bytes) -> None:
    temporary = path.with_name(f".{path.name}.rekey.tmp")
    fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as stream:
        stream.write(data)
        stream.flush()
        os.fsync(stream.fileno())
    os.replace(temporary, path)


def rekey_evidence(db, report: Report, state: Dict[str, Any], *,
                   root: Optional[str] = None) -> None:
    from app.services.agent import evidence_crypto, operator_capture, private_capture_store
    from app.services.agent.evidence_store import OWNER_FILE, namespace_owner
    from app.services.agent.traffic_index import INDEX_FILE

    directory = root or (os.environ.get("AEGIS_EVIDENCE_DIR") or "").strip()
    if not directory or not Path(directory).is_dir():
        return
    base = Path(directory)
    orgs: Optional[Dict[str, Any]] = None
    done = set(state.get("evidence_namespaces") or [])
    for namespace_dir in sorted(p for p in base.iterdir() if p.is_dir() and not p.is_symlink()):
        namespace = namespace_dir.name
        if namespace == "operator_captures" or namespace in done:
            continue
        organization_id = namespace_owner(namespace_dir)
        if organization_id is None:
            if orgs is None:
                orgs = _namespace_orgs(db)
            organization_id = orgs.get(namespace)
        for path in sorted(namespace_dir.glob("*.json")):
            if path.name == OWNER_FILE or path.is_symlink():
                continue
            counts = report.bucket("evidence", "records")
            counts["scanned"] += 1
            try:
                data = json.loads(path.read_text(encoding="utf-8"))
            except (OSError, ValueError):
                counts["skipped"] += 1
                continue
            if organization_id is None and evidence_crypto.is_envelope(data):
                counts["unreadable"] += 1
                report.note_unreadable(f"evidence {namespace}/{path.name} (owner unknown)")
                continue
            status, envelope = evidence_crypto.reseal_record(
                data, organization_id=organization_id, namespace=namespace, artifact_id=path.stem)
            key = {"plaintext": "skipped", "resealed": "rekeyed"}.get(status, status)
            counts[key] += 1
            if status == "unreadable":
                report.note_unreadable(f"evidence {namespace}/{path.name}")
            elif envelope is not None and not report.dry_run:
                _atomic_write(path, json.dumps(envelope).encode())
        index_path = namespace_dir / INDEX_FILE
        if index_path.is_file() and organization_id is not None:
            _rekey_index(index_path, organization_id, namespace, report)
        for path in sorted(namespace_dir.glob("*.capture")):
            counts = report.bucket("evidence", "private_captures")
            counts["scanned"] += 1
            try:
                blob = path.read_bytes()
            except OSError:
                counts["skipped"] += 1
                continue
            status, new = _reseal_blob(blob, magic=private_capture_store._MAGIC,
                                       label=private_capture_store._LABEL,
                                       aad=f"{namespace}:{path.stem}".encode())
            counts[status] += 1
            if status == "unreadable":
                report.note_unreadable(f"capture {namespace}/{path.name}")
            elif new is not None and not report.dry_run:
                _atomic_write(path, new)
        if not report.dry_run:
            done.add(namespace)
            state["evidence_namespaces"] = sorted(done)
    inbox_root = base / "operator_captures"
    if inbox_root.is_dir():
        for path in sorted(inbox_root.glob("*/*.capture")):
            counts = report.bucket("evidence", "operator_inbox")
            counts["scanned"] += 1
            try:
                blob = path.read_bytes()
            except OSError:
                counts["skipped"] += 1
                continue
            status, new = _reseal_blob(blob, magic=operator_capture._MAGIC,
                                       label=operator_capture._BOX_LABEL, aad=path.stem.encode())
            counts[status] += 1
            if new is not None and not report.dry_run:
                _atomic_write(path, new)


def _rekey_index(path: Path, organization_id: Any, namespace: str, report: Report) -> None:
    from app.services.agent.evidence_crypto import FieldCipher

    cipher = FieldCipher(organization_id, namespace)
    counts = report.bucket("evidence", "traffic_index")
    try:
        db = sqlite3.connect(str(path), isolation_level=None)
    except sqlite3.Error:
        counts["skipped"] += 1
        return
    try:
        rows = db.execute("SELECT id, url FROM exchanges WHERE url LIKE 'enc1:%'").fetchall()
        updates = []
        for row_id, url in rows:
            counts["scanned"] += 1
            status, new = cipher.reseal(row_id, url)
            key = {"plaintext": "skipped", "resealed": "rekeyed"}.get(status, status)
            counts[key] += 1
            if status == "unreadable":
                report.note_unreadable(f"traffic index {namespace} row {row_id}")
            elif new is not None:
                updates.append((new, row_id))
        if updates and not report.dry_run:
            db.execute("BEGIN")
            try:
                db.executemany("UPDATE exchanges SET url=? WHERE id=?", updates)
                db.execute("COMMIT")
            except Exception:
                db.execute("ROLLBACK")
                raise
    except sqlite3.Error as exc:
        report.errors.append(f"traffic index {namespace}: {type(exc).__name__}")
    finally:
        db.close()


def resign_archives(db, report: Report, state: Dict[str, Any], *, batch: int) -> None:
    """Re-sign archive packages whose signature uses a previous key."""
    from app.models.agent_run_objects import AgentRunArchive
    from app.services.agent import run_archive
    from app.services.agent.run_archive_package import (
        ArchiveError, resign_package, sha256_bytes, verify_package,
    )

    if not _table_exists(db, AgentRunArchive.__tablename__):
        return
    current = run_archive.signing_keys()
    kwargs = run_archive._verify_kwargs()
    cursor = state.get("archives")
    while True:
        query = db.query(AgentRunArchive).filter(AgentRunArchive.status == "verified")
        if cursor is not None:
            query = query.filter(AgentRunArchive.id > cursor)
        rows = query.order_by(AgentRunArchive.id).limit(batch).all()
        if not rows:
            return
        for row in rows:
            counts = report.bucket("archives")
            signature = (row.manifest or {}).get("signature") or {}
            if not signature:
                continue
            counts["scanned"] += 1
            if signature.get("hmac_key_id") == current["hmac_key_id"]:
                counts["current"] += 1
                continue
            try:
                store = run_archive.get_store(row.storage)
                path, temporary = store.fetch(row.location)
                try:
                    result = verify_package(path, expect_sha256=row.sha256,
                                            expect_manifest_sha256=(row.manifest or {}).get(
                                                "_manifest_sha256"), **kwargs)
                    if "valid" not in (result["signature"]["hmac"], result["signature"]["ed25519"]):
                        counts["unreadable"] += 1
                        report.note_unreadable(f"archive id={row.id} (signed by an unknown key)")
                        continue
                    if report.dry_run:
                        counts["rekeyed"] += 1
                        continue
                    package = resign_package(path, run_archive.signer)
                finally:
                    if temporary:
                        try:
                            os.unlink(path)
                        except OSError:
                            pass
                sha = sha256_bytes(package)
                old_location = row.location
                name = old_location.rsplit("/", 1)[-1] if "/" in old_location else old_location
                name = f"{int(row.organization_id)}/{name.rsplit('.tar.gz', 1)[0]}-r{sha[:8]}.tar.gz"
                location = store.put(name, package)
                check_path, check_temp = store.fetch(location)
                try:
                    verify_package(check_path, expect_sha256=sha,
                                   hmac_key=current["hmac_key"], public_key=current["ed25519_public"],
                                   strict_signature=True)
                finally:
                    if check_temp:
                        try:
                            os.unlink(check_path)
                        except OSError:
                            pass
                manifest = dict(row.manifest or {})
                manifest["signature"] = {"hmac_key_id": current["hmac_key_id"],
                                         "ed25519_key_id": current["ed25519_key_id"]}
                manifest["resigned_from"] = {"sha256": row.sha256,
                                             "hmac_key_id": signature.get("hmac_key_id")}
                row.location, row.sha256, row.size_bytes, row.manifest = (
                    location, sha, len(package), manifest)
                db.commit()
                if location != old_location:
                    store.delete(old_location)
                counts["rekeyed"] += 1
            except (ArchiveError, OSError) as exc:
                db.rollback()
                report.errors.append(f"archive id={row.id}: {exc}"[:300])
        cursor = rows[-1].id
        if not report.dry_run:
            state["archives"] = cursor


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------


def run(db, *, targets: Iterable[str] = DEFAULT_TARGETS, dry_run: bool = True,
        batch: int = DEFAULT_BATCH, state: Optional[Dict[str, Any]] = None,
        evidence_root: Optional[str] = None, resign: bool = False,
        tables: Optional[Iterable[str]] = None,
        on_progress: Optional[Callable[[Dict[str, Any]], None]] = None) -> Dict[str, Any]:
    """Re-key ``targets``; returns the report. ``state`` is updated in place."""
    state = state if state is not None else {}
    report = Report(dry_run)
    targets = list(targets)
    if resign and "archives" not in targets:
        targets.append("archives")
    batch = max(1, min(5000, int(batch)))
    for target in targets:
        if target not in TARGETS:
            raise ValueError(f"unknown target {target!r}; choose from {', '.join(TARGETS)}")
        try:
            if target == "fernet_columns":
                rekey_fernet_columns(db, report, state, batch=batch, tables=tables)
            elif target == "pentest_auth":
                rekey_pentest_auth(db, report, state, batch=batch)
            elif target == "session_credentials":
                rekey_session_credentials(db, report, state, batch=batch)
            elif target == "finding_replay":
                rekey_finding_replay(db, report, state, batch=batch)
            elif target == "evidence":
                rekey_evidence(db, report, state, root=evidence_root)
            elif target == "archives":
                resign_archives(db, report, state, batch=batch)
        except Exception as exc:
            try:
                db.rollback()
            except Exception:
                pass
            report.errors.append(f"{target}: {type(exc).__name__}: {exc}"[:300])
            logger.exception("rekey target %s failed", target)
        if on_progress is not None:
            on_progress(state)
    return report.to_dict()


def status() -> Dict[str, Any]:
    """Key ring summary (no secret material)."""
    from app.core.key_ring import fernet_secrets, previous_secrets
    from app.services.agent import run_archive

    return {
        "previous_keys": len(previous_secrets()),
        "fernet_previous_keys": max(0, len(fernet_secrets()) - 1),
        "archive_keys": [{"current": e["current"], "hmac_key_id": e["hmac_key_id"],
                          "ed25519_key_id": (e["ed25519"] or {}).get("key_id")}
                         for e in run_archive.public_key_history()],
    }
