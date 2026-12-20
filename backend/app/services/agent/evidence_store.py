"""Execution-owned evidence, scoped to one tools manager and verifier run.

The model may cite artifact IDs; it cannot manufacture an execution record.
Redacted artifacts can optionally be persisted under AEGIS_EVIDENCE_DIR.
"""

from __future__ import annotations

import hashlib
import json
import logging
import os
import re
import threading
import time
import uuid
import weakref
from collections import OrderedDict
from collections.abc import Mapping
from contextvars import ContextVar
from copy import deepcopy
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

logger = logging.getLogger(__name__)


@dataclass(frozen=True)
class VerificationRun:
    id: str
    candidate_id: str
    revision: int
    nonce: str


verification_run: ContextVar[VerificationRun | None] = ContextVar(
    "verification_run", default=None
)


def re_full_artifact_id(value: str) -> bool:
    return bool(re.fullmatch(r"[0-9a-f]{32}", value))


def origin(url: str) -> tuple[str, str, int]:
    p = urlsplit(url)
    if p.scheme not in ("http", "https") or not p.hostname or p.username or p.password:
        raise ValueError(
            "An absolute HTTP(S) URL without embedded credentials is required"
        )
    return p.scheme, p.hostname.lower(), p.port or (443 if p.scheme == "https" else 80)


def purge_session_evidence(organization_id: int, session_id: str) -> None:
    """Remove persisted artifacts when the owning conversation is deleted."""
    directory = (os.environ.get("AEGIS_EVIDENCE_DIR") or "").strip()
    if not directory:
        return
    root = Path(directory) / session_namespace(organization_id, session_id)
    if root.is_dir():
        from app.services.agent.traffic_index import INDEX_FILE

        for artifact in (*root.glob("*.json"), *root.glob("*.capture"),
                         *root.glob(f"{INDEX_FILE}*")):
            artifact.unlink(missing_ok=True)
        root.rmdir()


RETENTION_MIN_SECONDS = 3600
RETENTION_MAX_SECONDS = 365 * 86400
OWNER_FILE = "_owner.json"
# d4: full response bodies stored beside their record (``<id>.body``).
BODY_SUFFIX = ".body"
BODY_CHUNK = 1024 * 1024
# Above this many characters, a recorded response body is kept in the record
# only as a prefix when its full body is stored as a blob.
BODY_INLINE_CHARS = 1024 * 1024


def _body_aad(namespace: str, artifact_id: str, size: int, index: int, last: bool) -> bytes:
    return f"{namespace}:{artifact_id}:body:{size}:{index}:{1 if last else 0}".encode()


def evidence_retention_seconds(organization_id: Any = None) -> int:
    """How long persisted evidence is kept.

    The organization's setting (agent_traffic_settings.retention_seconds)
    when one is stored, else AEGIS_EVIDENCE_RETENTION_SECONDS; always within
    one hour and one year. Evidence bound to a finding is never pruned,
    whatever this says (see prune_expired_evidence).
    """
    stored = None
    if organization_id not in (None, ""):
        try:
            from app.services.agent.traffic_shaping_store import org_retention_seconds

            stored = org_retention_seconds(organization_id)
        except Exception:
            stored = None
    return evidence_retention_seconds_from(stored)


def evidence_retention_seconds_from(stored: Any) -> int:
    """Bounded retention from an org's stored value (None: the environment default)."""
    try:
        configured = int(os.environ.get("AEGIS_EVIDENCE_RETENTION_SECONDS", "86400"))
    except ValueError:
        configured = 86400
    if stored:
        configured = int(stored)
    return max(RETENTION_MIN_SECONDS, min(RETENTION_MAX_SECONDS, configured))


def namespace_owner(root: Path) -> Any:
    """The organization id written beside a namespace's evidence, or None (legacy)."""
    try:
        data = json.loads((root / OWNER_FILE).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    return data.get("organization_id") if isinstance(data, dict) else None


def _read_record_file(path: Path, *, organization_id: Any, namespace: str,
                      artifact_id: str) -> Any:
    """A record file's record: decrypted when it is an envelope, legacy plaintext as is."""
    from app.services.agent.evidence_crypto import open_record

    data = json.loads(path.read_text(encoding="utf-8"))
    return open_record(data, organization_id=organization_id, namespace=namespace,
                       artifact_id=artifact_id)


def session_namespace(organization_id: Any, session_id: str) -> str:
    """The evidence namespace of one (organization, session): see evidence_store()."""
    return hashlib.sha256(f"{organization_id}:{session_id}".encode()).hexdigest()[:32]


def prune_expired_evidence(organization_id: Any = None) -> int:
    """Delete expired artifacts from inactive sessions on shared storage.

    With ``organization_id`` only namespaces owned by that org are pruned
    (``POST /agent/traffic/retention/run`` for an org admin)."""
    directory = (os.environ.get("AEGIS_EVIDENCE_DIR") or "").strip()
    if not directory:
        return 0
    root = Path(directory)
    if not root.is_dir():
        return 0
    removed = 0
    bound_cache: dict = {}
    for namespace in root.iterdir():
        if namespace.is_symlink() or not namespace.is_dir():
            continue
        owner = namespace_owner(namespace)
        if organization_id is not None and str(owner) != str(organization_id):
            continue
        cutoff = time.time() - evidence_retention_seconds(owner)
        if owner is not None and owner not in bound_cache:
            bound_cache[owner] = _bound_evidence_ids(owner)
        bound = bound_cache.get(owner) or set()
        for artifact in (*namespace.glob("*.json"), *namespace.glob("*.capture"),
                         *namespace.glob(f"*{BODY_SUFFIX}")):
            if artifact.name == OWNER_FILE or artifact.stem in bound:
                continue  # bound to a finding: kept for good
            try:
                if not artifact.is_symlink() and artifact.stat().st_mtime < cutoff:
                    artifact.unlink(missing_ok=True)
                    removed += 1
            except OSError:
                continue
        if not any(p for p in namespace.glob("*.json") if p.name != OWNER_FILE):
            from app.services.agent.traffic_index import INDEX_FILE

            (namespace / OWNER_FILE).unlink(missing_ok=True)
            for suffix in ("", "-wal", "-shm"):
                try:
                    (namespace / f"{INDEX_FILE}{suffix}").unlink(missing_ok=True)
                except OSError:
                    pass
        try:
            namespace.rmdir()
        except OSError:
            pass
    return removed


def _bound_evidence_ids(organization_id: Any) -> set:
    """Evidence ids an organization's findings cite (kept past retention)."""
    try:
        from sqlalchemy import String, cast

        from app.db.database import SessionLocal
        from app.models.asset import Asset
        from app.models.vulnerability import Vulnerability
    except Exception:
        return set()
    ids: set = set()
    db = SessionLocal()
    try:
        rows = (db.query(cast(Vulnerability.metadata_, String))
                .join(Asset, Vulnerability.asset_id == Asset.id)
                .filter(Asset.organization_id == int(organization_id),
                        cast(Vulnerability.metadata_, String).like("%evidence%"))
                .limit(20000).all())
        for (text,) in rows:
            ids.update(re.findall(r"\b[0-9a-f]{32}\b", text or ""))
    except Exception:
        logger.debug("bound evidence lookup failed", exc_info=True)
    finally:
        db.close()
    return ids


def read_persisted_record(organization_id: Any, session_id: str, artifact_id: str) -> dict | None:
    """One persisted, integrity-checked record of a session, read without a live run.

    Used by analyst evidence binding: the record must exist under the
    session's own namespace (so under that tenant), and its payload must still
    match its storage hash. None when persistence is off or it is not there.
    """
    directory = (os.environ.get("AEGIS_EVIDENCE_DIR") or "").strip()
    artifact_id = str(artifact_id or "").strip().lower()
    if not directory or not session_id or not re_full_artifact_id(artifact_id):
        return None
    namespace = session_namespace(organization_id, session_id)
    path = Path(directory) / namespace / f"{artifact_id}.json"
    try:
        if path.is_symlink() or not path.is_file() or path.stat().st_size > 6 * 1024 * 1024:
            return None
        record = _read_record_file(path, organization_id=organization_id, namespace=namespace,
                                   artifact_id=artifact_id)
    except (OSError, ValueError, TypeError):
        return None
    return record if EvidenceStore._valid_record(record, artifact_id) else None


def list_persisted_records(organization_id: Any, session_id: str, *, kind: str = "http_exchange",
                           limit: int = 100) -> list[dict]:
    """Newest persisted records of a session, summarized for a picker (no bodies)."""
    directory = (os.environ.get("AEGIS_EVIDENCE_DIR") or "").strip()
    if not directory or not session_id:
        return []
    root = Path(directory) / session_namespace(organization_id, session_id)
    if not root.is_dir() or root.is_symlink():
        return []
    paths = sorted((p for p in root.glob("*.json") if not p.is_symlink() and p.name != OWNER_FILE),
                   key=lambda p: p.stat().st_mtime, reverse=True)
    rows: list[dict] = []
    for path in paths:
        if len(rows) >= max(1, min(int(limit), 500)):
            break
        record = read_persisted_record(organization_id, session_id, path.stem)
        if not record or (kind and record.get("kind") != kind):
            continue
        payload = record.get("payload") if isinstance(record.get("payload"), dict) else {}
        request = payload.get("request") if isinstance(payload.get("request"), dict) else {}
        response = payload.get("response") if isinstance(payload.get("response"), dict) else {}
        rows.append({
            "evidence_id": record["id"], "kind": record.get("kind"), "target": record.get("target"),
            "identity": record.get("identity"), "created_at": record.get("created_at"),
            "method": request.get("method"), "url": request.get("url"), "status": response.get("status"),
            "length": response.get("length"),
        })
    return rows


class _RecordsView(Mapping):
    """Read-only snapshots; consumers cannot mutate the execution-owned ledger."""

    def __init__(self, store):
        self._store = store

    def __getitem__(self, key):
        record = self._store._get_record(key)
        if record is None:
            raise KeyError(key)
        return deepcopy(record)

    def __iter__(self):
        return iter(self._store._records)

    def __len__(self):
        return len(self._store._records)

    def __contains__(self, key):
        return self._store._get_record(key) is not None


def redact_artifact(value):
    from app.services.agent.observability import redact_value

    if isinstance(value, dict):
        return {
            key: redact_value(redact_artifact(item), key) for key, item in value.items()
        }
    if isinstance(value, list):
        return [redact_artifact(item) for item in value]
    if isinstance(value, str):
        try:
            parsed = json.loads(value)
        except (ValueError, TypeError):
            return redact_value(value)
        if isinstance(parsed, (dict, list)):
            return json.dumps(redact_artifact(parsed), default=str)
    return redact_value(value)


class EvidenceStore:
    def __init__(self, max_records: int = 2000, namespace: str = "", *, preload: bool = True,
                 organization_id: Any = None):
        """``preload=False`` reads persisted records on demand instead of
        loading the whole namespace up front (the analyst traffic API).
        ``organization_id`` selects the at-rest encryption key and retention."""
        self.organization_id = organization_id
        self._records: OrderedDict[str, dict] = OrderedDict()
        self.records = _RecordsView(self)
        self.max_records = max_records
        self.id = uuid.uuid4().hex
        self.namespace = (
            namespace if re.fullmatch(r"[0-9a-z_-]{8,64}", namespace) else self.id
        )
        self.total_bytes = 0
        self.max_bytes = 64 * 1024 * 1024
        self._lock = threading.RLock()
        self._historical_ids: set[str] = set()
        # Evidence a candidate cites: never evicted from memory, so the
        # verifier and replay can always read it (proof receipts).
        self._pinned: set[str] = set()
        self._index = None
        if preload:
            self._load_persisted()

    def _root(self) -> Path | None:
        directory = (os.environ.get("AEGIS_EVIDENCE_DIR") or "").strip()
        return Path(directory) if directory else None

    def index(self):
        """The session's traffic index (traffic_index.py), created on first use."""
        if self._index is None:
            from app.services.agent.traffic_index import INDEX_FILE, TrafficIndex

            root = self._root()
            path = None
            if root:
                (root / self.namespace).mkdir(parents=True, exist_ok=True, mode=0o700)
                path = root / self.namespace / INDEX_FILE
            cipher = None
            if path is not None:
                from app.services.agent import evidence_crypto

                if evidence_crypto.enabled():
                    cipher = evidence_crypto.FieldCipher(self.organization_id, self.namespace)
            try:
                self._index = TrafficIndex(path, cipher=cipher)
            except Exception:
                logger.debug("traffic index open failed; using memory", exc_info=True)
                self._index = TrafficIndex(None)
            self._index.backfill_source = self._persisted_exchanges
        return self._index

    def _persisted_exchanges(self):
        """Every readable persisted http_exchange record, newest first (bounded)."""
        root = self._root()
        directory = root / self.namespace if root else None
        if directory is None or not directory.is_dir():
            with self._lock:
                records = [deepcopy(r) for r in self._records.values()]
            yield from (r for r in records if r.get("kind") == "http_exchange")
            return
        paths = sorted((p for p in directory.glob("*.json")
                        if not p.is_symlink() and p.name != OWNER_FILE),
                       key=lambda p: p.stat().st_mtime, reverse=True)[:5000]
        for path in paths:
            record = self._load_file(path, path.stem)
            if record is not None and record.get("kind") == "http_exchange":
                yield record

    def _persisted_path(self, artifact_id: str) -> Path | None:
        root = self._root()
        return root / self.namespace / f"{artifact_id}.json" if root else None

    @staticmethod
    def _valid_record(record: Any, artifact_id: str) -> bool:
        structurally_valid = bool(
            isinstance(record, dict)
            and record.get("id") == artifact_id
            and isinstance(record.get("payload"), (dict, list, str, int, float, bool, type(None)))
            and isinstance(record.get("created_at"), (int, float))
            and isinstance(record.get("size_bytes"), int)
            and isinstance(record.get("storage_sha256"), str)
        )
        if not structurally_valid:
            return False
        encoded = json.dumps(record["payload"], default=str, sort_keys=True).encode()
        return hashlib.sha256(encoded).hexdigest() == record["storage_sha256"]

    def _load_file(self, path: Path, artifact_id: str) -> dict | None:
        try:
            if path.is_symlink() or path.stat().st_size > 6 * 1024 * 1024:
                return None
            record = _read_record_file(path, organization_id=self.organization_id,
                                       namespace=self.namespace, artifact_id=artifact_id)
        except (OSError, ValueError, TypeError):
            return None
        return record if self._valid_record(record, artifact_id) else None

    def _remember(self, record: dict, *, historical: bool = False) -> None:
        artifact_id = record["id"]
        previous = self._records.pop(artifact_id, None)
        if previous:
            self.total_bytes -= int(previous.get("size_bytes") or 0)
        self._records[artifact_id] = deepcopy(record)
        self.total_bytes += int(record.get("size_bytes") or 0)
        if historical:
            self._historical_ids.add(artifact_id)
        else:
            self._historical_ids.discard(artifact_id)

    def _get_record(self, artifact_id: str) -> dict | None:
        artifact_id = str(artifact_id or "")
        if not re_full_artifact_id(artifact_id):
            return None
        with self._lock:
            record = self._records.get(artifact_id)
            if record is not None:
                return record
            path = self._persisted_path(artifact_id)
            candidates = [path] if path and path.exists() else []
            for candidate in candidates:
                record = self._load_file(candidate, artifact_id)
                if record is not None:
                    self._remember(record, historical=True)
                    self._evict()
                    return record
        return None

    def peek_record(self, artifact_id: str) -> dict | None:
        """A record without caching it (g1 analyzers scan up to 2000 rows and
        must not evict the run's working set). Same validation as
        ``_get_record``; the result must not be mutated."""
        artifact_id = str(artifact_id or "")
        if not re_full_artifact_id(artifact_id):
            return None
        with self._lock:
            record = self._records.get(artifact_id)
            if record is not None:
                return record
            path = self._persisted_path(artifact_id)
        if path is None or not path.exists():
            return None
        return self._load_file(path, artifact_id)

    def _load_persisted(self) -> None:
        root = self._root()
        if root is None or not root.exists():
            return
        # The constructor can run on the event loop: read the organization's
        # retention from the cache only. When it is not cached yet, load what
        # the default keeps but delete nothing younger than the maximum, so
        # a longer org setting is never undercut (prune_expired_evidence,
        # which runs off the loop, applies the exact setting).
        delete_cutoff = None
        if self.organization_id not in (None, ""):
            try:
                from app.services.agent.traffic_shaping_store import peek_org_retention

                known, stored = peek_org_retention(self.organization_id)
            except Exception:
                known, stored = True, None
            if known:
                retention = evidence_retention_seconds_from(stored)
            else:
                retention = evidence_retention_seconds_from(None)
                delete_cutoff = time.time() - RETENTION_MAX_SECONDS
        else:
            retention = evidence_retention_seconds_from(None)
        cutoff = time.time() - retention
        if delete_cutoff is None:
            delete_cutoff = cutoff
        namespace_root = root / self.namespace
        paths = ([p for p in namespace_root.glob("*.json") if p.name != OWNER_FILE]
                 if namespace_root.exists() else [])
        loaded: list[dict] = []
        for path in paths:
            artifact_id = path.stem
            record = self._load_file(path, artifact_id)
            if record is None:
                continue
            if record["created_at"] < cutoff:
                # Expired: not loaded. A record the run itself bound to a
                # finding stays on disk; prune_expired_evidence also keeps
                # what analysts bound.
                if not record.get("finding_id") and record["created_at"] < delete_cutoff:
                    try:
                        self._delete_persisted(artifact_id)
                    except OSError:
                        pass
                continue
            loaded.append(record)
        index = self.index() if loaded else None
        for record in sorted(loaded, key=lambda item: item["created_at"]):
            self._remember(record, historical=True)
            if index is not None and record.get("kind") == "http_exchange":
                index.add(record)  # idempotent; back-fills an index made before this one
        self._evict()

    def pin(self, ids: Any) -> list[str]:
        """Keep these records in memory for the rest of the run; returns the ids that exist."""
        kept = []
        with self._lock:
            for artifact_id in ids or []:
                artifact_id = str(artifact_id or "")
                if self._get_record(artifact_id) is not None:
                    self._pinned.add(artifact_id)
                    kept.append(artifact_id)
        return kept

    def _evict(self) -> None:
        """Drop the oldest unpinned records from memory only.

        The persisted copy stays on disk (bounded by retention), so an evicted
        id still resolves through _get_record. Deleting it here used to make
        evidence cited by an early candidate disappear before verification.
        """
        while len(self._records) > self.max_records or self.total_bytes > self.max_bytes:
            victim = next((key for key in self._records if key not in self._pinned), None)
            if victim is None:
                break
            removed = self._records.pop(victim)
            self.total_bytes -= int(removed.get("size_bytes") or 0)
            self._historical_ids.discard(victim)

    def _delete_persisted(self, artifact_id: str) -> None:
        path = self._persisted_path(artifact_id)
        if path is not None:
            try:
                path.unlink(missing_ok=True)
                path.with_suffix(BODY_SUFFIX).unlink(missing_ok=True)
            except OSError:
                pass
            from app.services.agent.private_capture_store import delete_capture

            delete_capture(self.namespace, artifact_id)

    # -- d4: deletion and full bodies ------------------------------------------

    def delete_exchanges(self, ids: Any, *, keep: Any = (), keep_finding_records: bool = True) -> dict:
        """Delete http_exchange records (memory, disk, full body, index).

        ``keep``: ids that must survive (evidence bound to a finding). Returns
        ``{"deleted": n, "kept": [...]}``."""
        keep = {str(k) for k in keep or ()}
        wanted = []
        kept = []
        for artifact_id in ids or []:
            artifact_id = str(artifact_id or "")
            if not re_full_artifact_id(artifact_id):
                continue
            (kept if artifact_id in keep else wanted).append(artifact_id)
        from app.services.agent.traffic_index import TrafficIndex

        bodies = {}
        deleted = 0
        with self._lock:
            for artifact_id in wanted:
                record = self._get_record(artifact_id)
                if record is not None and record.get("kind") != "http_exchange":
                    continue
                if record is not None and keep_finding_records and record.get("finding_id"):
                    kept.append(artifact_id)
                    continue
                if record is not None:
                    bodies[artifact_id] = TrafficIndex.indexed_body(record)
                removed = self._records.pop(artifact_id, None)
                if removed:
                    self.total_bytes -= int(removed.get("size_bytes") or 0)
                self._historical_ids.discard(artifact_id)
                self._pinned.discard(artifact_id)
                self._delete_persisted(artifact_id)
                deleted += 1
        try:
            self.index().delete([i for i in wanted if i not in set(kept)], bodies=bodies)
        except Exception:
            logger.debug("traffic index delete failed", exc_info=True)
        return {"deleted": deleted, "kept": kept}

    def exchange_ids(self, *, host: str = "") -> list[str]:
        """Every indexed exchange id of this session (optionally one host)."""
        ids = set(self.index().ids(host=host))
        if not host:
            ids.update(k for k, r in self._records.items() if r.get("kind") == "http_exchange")
        return sorted(ids)

    def _body_path(self, artifact_id: str) -> Path | None:
        path = self._persisted_path(artifact_id)
        return path.with_suffix(BODY_SUFFIX) if path is not None else None

    def store_body(self, artifact_id: str, data: bytes, content_type: str = "") -> bool:
        """Persist a full response body beside its record (chunked, sealed
        with the org's evidence key when encryption at rest is on)."""
        path = self._body_path(artifact_id)
        if path is None or not re_full_artifact_id(artifact_id) or data is None:
            return False
        from app.services.agent import evidence_crypto

        encrypted = evidence_crypto.enabled()
        header = {"v": 1, "enc": encrypted, "size": len(data),
                  "sha256": hashlib.sha256(data).hexdigest(),
                  "content_type": str(content_type or "")[:200], "chunk": BODY_CHUNK}
        path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        temporary = path.parent / f".{artifact_id}.{uuid.uuid4().hex}.tmp"
        fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as stream:
            stream.write(json.dumps(header).encode() + b"\n")
            count = max(1, -(-len(data) // BODY_CHUNK))
            for index in range(count):
                chunk = data[index * BODY_CHUNK:(index + 1) * BODY_CHUNK]
                if encrypted:
                    chunk = evidence_crypto.seal_chunk(
                        chunk, organization_id=self.organization_id,
                        aad=_body_aad(self.namespace, artifact_id, len(data), index,
                                      index == count - 1))
                stream.write(len(chunk).to_bytes(4, "big") + chunk)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
        return True

    def body_info(self, artifact_id: str) -> dict | None:
        """The stored full body's header (size, sha256, content type), or None."""
        path = self._body_path(artifact_id) if re_full_artifact_id(str(artifact_id or "")) else None
        if path is None or path.is_symlink() or not path.is_file():
            return None
        try:
            with open(path, "rb") as stream:
                header = json.loads(stream.readline(4096))
        except (OSError, ValueError):
            return None
        return header if isinstance(header, dict) and header.get("v") == 1 else None

    def iter_body(self, artifact_id: str):
        """Yield the stored full body in chunks; raises ValueError if it does
        not decrypt or is cut short (the caller has already sent headers, so
        a broken stream ends early rather than with wrong bytes)."""
        info = self.body_info(artifact_id)
        if info is None:
            raise FileNotFoundError(artifact_id)
        from app.services.agent import evidence_crypto

        size = int(info.get("size") or 0)
        count = max(1, -(-size // int(info.get("chunk") or BODY_CHUNK)))
        digest = hashlib.sha256()
        with open(self._body_path(artifact_id), "rb") as stream:
            stream.readline(4096)
            for index in range(count):
                raw_length = stream.read(4)
                if len(raw_length) != 4:
                    raise ValueError("stored body is cut short")
                chunk = stream.read(int.from_bytes(raw_length, "big"))
                if info.get("enc"):
                    chunk = evidence_crypto.open_chunk(
                        chunk, organization_id=self.organization_id,
                        aad=_body_aad(self.namespace, artifact_id, size, index, index == count - 1))
                digest.update(chunk)
                yield chunk
        if digest.hexdigest() != info.get("sha256"):
            raise ValueError("stored body does not match its hash")

    def clear(self, *, memory_only: bool = False) -> None:
        """Erase session evidence from memory and configured private persistence."""
        with self._lock:
            for artifact_id in list(self.records):
                if not memory_only:
                    self._delete_persisted(artifact_id)
                removed = self._records.pop(artifact_id, None)
                if removed:
                    self.total_bytes -= int(removed.get("size_bytes") or 0)
            self._historical_ids.clear()
            self._pinned.clear()
            root = self._root()
            if self._index is not None and not memory_only:
                self._index.close()
                self._index = None
                if root:
                    from app.services.agent.traffic_index import INDEX_FILE

                    for suffix in ("", "-wal", "-shm"):
                        (root / self.namespace / f"{INDEX_FILE}{suffix}").unlink(missing_ok=True)
            if root and not memory_only:
                for artifact in (*(root / self.namespace).glob("*.json"),
                                 *(root / self.namespace).glob("*.capture"),
                                 *(root / self.namespace).glob(f"*{BODY_SUFFIX}")):
                    artifact.unlink(missing_ok=True)
                try:
                    (root / self.namespace).rmdir()
                except OSError:
                    pass

    def record(
        self,
        kind: str,
        payload: Any,
        *,
        target: str = "",
        identity: str = "anonymous",
        hypothesis_id: str = "",
        operation_id: str = "",
        coverage_cell_id: str = "",
        tenant: str = "",
        parameter: str = "",
        test_type: str = "",
        capture_id: str = "",
        proof_run_id: str = "",
        proof_escalation_id: str = "",
        verifier_run_id: str = "",
        finding_id: str = "",
        success: bool = True,
    ) -> str:
        run = verification_run.get()
        actor_fp = ""
        traffic_meta: dict = {}
        if kind == "http_exchange" and isinstance(payload, dict):
            # q2: cookie/JWT/login shape and secret kinds, before redaction
            # blanks them (hashes, flags and kinds only; traffic_meta.py).
            from app.services.agent.traffic_meta import safe_compute

            traffic_meta = safe_compute(payload, self.namespace)
            # g1: keyed fingerprint of the credential header values, taken
            # before redaction blanks them, so the traffic analyzers can tell
            # actors apart without ever holding a credential.
            try:
                from app.services.agent.traffic_analyzers import actor_fingerprint

                request = payload.get("request") if isinstance(payload.get("request"), dict) else {}
                actor_fp = actor_fingerprint(request.get("headers"), self.namespace)
            except Exception:
                actor_fp = ""
        clean = redact_artifact(payload)
        encoded = json.dumps(clean, default=str, sort_keys=True)
        truncated = len(encoded.encode()) > 2 * 1024 * 1024
        if truncated:
            clean = {
                "truncated": True,
                "preview": encoded[: 1024 * 1024],
                "note": "Oversized artifact; run a bounded follow-up for confirmation",
            }
        artifact_id = uuid.uuid4().hex
        record = {
            "id": artifact_id,
            "kind": kind,
            "target": target,
            "identity": identity,
            "tenant": tenant,
            "hypothesis_id": hypothesis_id,
            "operation_id": operation_id,
            "coverage_cell_id": coverage_cell_id,
            "parameter": parameter,
            "test_type": test_type,
            "capture_id": capture_id,
            "proof_run_id": proof_run_id,
            "proof_escalation_id": proof_escalation_id,
            "verifier_run_id": verifier_run_id or (run.id if run else ""),
            "finding_id": str(finding_id or ""),
            **({"actor_fp": actor_fp} if actor_fp else {}),
            **({"traffic_meta": traffic_meta} if traffic_meta else {}),
            "success": bool(success),
            "created_at": time.time(),
            "run_id": run.id if run else "",
            "candidate_id": run.candidate_id if run else "",
            "revision": run.revision if run else 0,
            "sha256": hashlib.sha256(encoded.encode()).hexdigest(),
            "payload": clean,
            "truncated": truncated,
            "size_bytes": len(json.dumps(clean, default=str).encode()),
            "storage_sha256": hashlib.sha256(
                json.dumps(clean, default=str, sort_keys=True).encode()
            ).hexdigest(),
        }
        with self._lock:
            self._remember(record)
            self._evict()
            root = self._root()
            if root:
                from app.services.agent.observability import redact_string

                root = root / self.namespace
                root.mkdir(parents=True, exist_ok=True, mode=0o700)
                path = root / f"{artifact_id}.json"
                temporary = root / f".{artifact_id}.{uuid.uuid4().hex}.tmp"
                persisted_record = deepcopy(record)
                if target:
                    try:
                        scheme, host, port = origin(target)
                        persisted_record["target"] = f"{scheme}://{host}:{port}"
                    except ValueError:
                        persisted_record["target"] = redact_string(target)
                persisted_record["identity"] = redact_string(identity)
                from app.services.agent import evidence_crypto

                if evidence_crypto.enabled():
                    persisted_record = evidence_crypto.seal_record(
                        persisted_record, organization_id=self.organization_id,
                        namespace=self.namespace)
                owner = root / OWNER_FILE
                if self.organization_id is not None and not owner.exists():
                    try:
                        owner.write_text(json.dumps({"organization_id": self.organization_id}))
                        os.chmod(owner, 0o600)
                    except OSError:
                        pass
                fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
                with os.fdopen(fd, "w") as stream:
                    json.dump(persisted_record, stream, default=str)
                    stream.flush()
                    os.fsync(stream.fileno())
                os.replace(temporary, path)
        if kind == "http_exchange":
            self.index().add(record)
            from app.services.agent.action_ledger import active_run_id, append_action

            request = clean.get("request", {}) if isinstance(clean, dict) else {}
            response = clean.get("response", {}) if isinstance(clean, dict) else {}
            append_action(
                active_run_id.get(), artifact_id, "completed", "http_exchange",
                target=target,
                detail=(
                    f"{request.get('method', 'HTTP')} status={response.get('status', 'unknown')} "
                    f"bytes={response.get('length', 'unknown')}"
                ),
                evidence_ids=[artifact_id],
            )
            try:
                from app.services.agent.constant_gate import observe_exchange

                observe_exchange(self, clean, evidence_id=artifact_id)
            except Exception:
                logger.debug("constant gate observe failed", exc_info=True)
            try:
                from app.services.agent.mutation_leases import observe_exchange as baseline_seen

                baseline_seen(self, clean)
            except Exception:
                logger.debug("mutation baseline observe failed", exc_info=True)
        return artifact_id

    def search(self, query: str, *, kind: str = "http_exchange", limit: int = 5,
               **filters: Any) -> list[dict]:
        """Matches only (see search_page)."""
        return self.search_page(query, kind=kind, limit=limit, **filters)["matches"]

    def search_page(self, query: str = "", *, kind: str = "http_exchange", limit: int = 5,
                    host: str = "", path: str = "", method: str = "", status: Any = None,
                    page: int = 1) -> dict:
        """Search recorded evidence, newest first.

        HTTP exchanges go through the session's traffic index, so everything
        the run sent is searchable, not only what is still in memory; host,
        path, method and status narrow it. Every term (three or more
        characters) must appear. Each hit has a short excerpt and the offset
        to pass to read() for the full context. Other kinds scan memory.
        """
        terms = [t for t in str(query or "").lower().split() if len(t) >= 3][:6]
        has_filter = any((host, path, method, status not in (None, "")))
        if not terms and not (kind == "http_exchange" and has_filter):
            raise ValueError("search needs a term of three or more characters "
                             "(or, for exchanges, a host/path/method/status filter)")
        limit = max(1, min(int(limit or 5), 10))
        if kind == "http_exchange":
            try:
                code = int(status) if status not in (None, "") else None
            except (TypeError, ValueError):
                code = None
            result = self.index().search(" ".join(terms), host=host, path=path, method=method,
                                         status=code, limit=limit, page=page)
            kept = []
            for hit in result["matches"]:
                record = self._get_record(hit["evidence_id"])
                if record is None:
                    continue  # deleted since it was indexed
                kept.append(hit)
                hit["kind"] = "http_exchange"
                if terms:
                    # The index keeps no copy of bodies: cut the excerpt from
                    # the record. A body match is by words, so fall back to
                    # the term's first word when the exact text differs.
                    text = json.dumps(record.get("payload"), default=str)
                    lower = text.lower()
                    at = lower.find(terms[0])
                    if at < 0:
                        words = re.findall(r"[0-9a-z\u0080-\uffff]+", terms[0])
                        at = lower.find(words[0]) if words else -1
                    start = max(0, at - 160) if at >= 0 else 0
                    hit["offset"] = start
                    hit["excerpt"] = text[start:start + 400]
            return {"total": result["total"], "page": result["page"], "matches": kept}
        with self._lock:
            records = list(self._records.values())
        hits = []
        for record in reversed(records):
            if kind and record.get("kind") != kind:
                continue
            text = json.dumps(record.get("payload"), default=str)
            lower = text.lower()
            if not all(t in lower for t in terms):
                continue
            at = lower.find(terms[0])
            start = max(0, at - 160)
            hits.append({
                "evidence_id": record["id"],
                "kind": record.get("kind"),
                "identity": record.get("identity"),
                "url": str(record.get("target") or "")[:300],
                "excerpt": text[start:start + 400],
                "offset": start,
            })
        first = (max(1, int(page or 1)) - 1) * limit
        return {"total": len(hits), "page": max(1, int(page or 1)),
                "matches": hits[first:first + limit]}

    def read(self, artifact_id: str, offset: int = 0, limit: int = 6000) -> dict:
        record = self.records.get(artifact_id)
        if record is None:
            raise ValueError("Unknown or expired evidence artifact")
        text = json.dumps(record["payload"], default=str)
        offset = max(0, int(offset))
        limit = max(1, min(int(limit), 12000))
        return {
            **{k: v for k, v in record.items() if k != "payload"},
            "content": text[offset : offset + limit],
            "offset": offset,
            "total_chars": len(text),
            "next_offset": offset + limit if offset + limit < len(text) else None,
        }

    def validate(
        self,
        ids: list[str],
        *,
        candidate_id: str,
        revision: int,
        run_id: str,
        target: str,
        max_age: int = 3600,
    ) -> tuple[bool, str]:
        if not ids or not run_id:
            return False, "Fresh verifier execution artifacts are required"
        has_response = False
        has_callback = False
        target_path_seen = False
        for artifact_id in ids:
            if artifact_id in self._historical_ids:
                return False, "Fresh verifier execution artifacts are required"
            row = self.records.get(artifact_id)
            if (
                not row
                or row["candidate_id"] != candidate_id
                or row["revision"] != revision
                or row["run_id"] != run_id
            ):
                return (
                    False,
                    "Evidence belongs to a different candidate, revision, or verifier run",
                )
            if row.get("truncated"):
                return (
                    False,
                    "Oversized evidence cannot confirm a finding; run a bounded follow-up",
                )
            if time.time() - row["created_at"] > max_age:
                return False, "Evidence has expired; rerun verification"
            if row["kind"] in ("oob_register", "oob_poll"):
                has_callback |= bool(
                    row["kind"] == "oob_poll"
                    and row["success"]
                    and row["payload"].get("interactions")
                )
                continue
            if row["kind"] == "browser_xss":
                try:
                    if origin(row["target"]) != origin(target):
                        return False, "Browser evidence left candidate origin"
                except ValueError:
                    return False, "Invalid browser evidence target"
                target_path_seen |= (
                    urlsplit(row["target"]).path == urlsplit(target).path
                )
                has_response |= bool(
                    row["success"] and row["payload"].get("dialog_triggered")
                )
                continue
            if row["kind"] in {
                "scoped_numeric_sqli", "scoped_string_sqli", "scoped_body_sqli_error",
                "scoped_body_sqli_boolean", "scoped_owner_only",
                "scoped_http_get", "scoped_browser_check_xss",
                "scoped_browser_check_form_xss", "scoped_browser_check_xhr_xss",
                "scoped_browser_check_stored_xss",
                "scoped_browser_check_client", "scoped_response_probe",
                "scoped_race_probe", "scoped_injection_probe", "scoped_csrf_probe",
                "scoped_jwt_probe", "upload_exec_probe", "logic_tamper_probe",
                # v3 class verifiers
                "xxe_inband_probe", "graphql_batch_probe", "authz_replay_probe", "cswsh_probe",
                "graphql_transport_probe",
            }:
                try:
                    if origin(row["target"]) != origin(target):
                        return False, "Scoped proof left candidate origin"
                except ValueError:
                    return False, "Invalid scoped proof target"
                target_path_seen |= urlsplit(row["target"]).path == urlsplit(target).path
                payload = row["payload"] if isinstance(row["payload"], dict) else {}
                if row["kind"] == "scoped_http_get":
                    proven = payload.get("status") == 200 and payload.get("directory_index") is True
                elif row["kind"] in {"scoped_browser_check_xss", "scoped_browser_check_form_xss", "scoped_browser_check_xhr_xss", "scoped_browser_check_stored_xss"}:
                    proven = payload.get("executed") is True and (
                        (row["kind"] != "scoped_browser_check_form_xss"
                         or (payload.get("post_submitted") is True
                             and payload.get("post_response_seen") is True))
                        and (row["kind"] != "scoped_browser_check_xhr_xss"
                             or (payload.get("xhr_mutated") is True
                                 and payload.get("xhr_response_seen") is True))
                        and (row["kind"] != "scoped_browser_check_stored_xss"
                             or (payload.get("readback_executed") is True
                                 and payload.get("readback_final_exact") is True
                                 and isinstance(payload.get("readback_status"), int)
                                 and 200 <= payload["readback_status"] < 300
                                 and payload.get("cleanup_success") is True)))
                elif row["kind"] == "scoped_browser_check_client":
                    proven = (payload.get("behavior_observed") is True
                              and (payload.get("observations") or {}).get(
                                  "initial_document_ok") is True)
                else:
                    proven = payload.get("proof_confirmed") is True
                has_response |= bool(row["success"] and proven)
                continue
            if row["kind"] != "http_exchange":
                return (
                    False,
                    "Confirmation requires recorded transport or browser evidence",
                )
            try:
                if origin(row["target"]) != origin(target):
                    return False, "Evidence target does not match the candidate origin"
            except ValueError:
                return False, "Invalid evidence target"
            target_path_seen |= urlsplit(row["target"]).path == urlsplit(target).path
            response = row["payload"].get("response") or {}
            try:
                if origin(response.get("url") or row["target"]) != origin(target):
                    return False, "Redirected evidence left candidate origin"
            except ValueError:
                return False, "Invalid response URL"
            # Errors and empty successes are observations, not demonstrated impact.
            has_response |= bool(
                row["success"]
                and 200 <= response.get("status", 0) < 300
                and response.get("body")
            )
        if urlsplit(target).path not in ("", "/") and not target_path_seen:
            return False, "No evidence for the claimed endpoint"
        return (
            (True, "")
            if has_response or has_callback
            else (False, "No successful response body demonstrates the claimed impact")
        )


def evidence_store(manager: Any) -> EvidenceStore:
    if getattr(manager, "_evidence_store", None) is None:
        from app.services.agent.tools import current_organization_id, current_session_id

        session = current_session_id.get()
        if not session:
            session = getattr(manager, "_evidence_namespace_seed", "") or uuid.uuid4().hex
            manager._evidence_namespace_seed = session
        organization_id = current_organization_id.get()
        namespace = session_namespace(organization_id, session)
        manager._evidence_store = EvidenceStore(namespace=namespace,
                                                organization_id=organization_id)
    store = manager._evidence_store
    if getattr(store, "_manager_ref", None) is None:
        try:
            store._manager_ref = weakref.ref(manager)
        except TypeError:
            store._manager_ref = lambda: manager
    return store


def _purge_hook(ctx) -> None:
    if ctx.organization_id:
        purge_session_evidence(ctx.organization_id, ctx.session_id)


from app.services.agent.session_purge import register as _register_purge  # noqa: E402

_register_purge("evidence", _purge_hook, durable=True)
