"""Search every exchange the run sent, not only what is still in memory.

AntiFox indexes all recorded traffic in SQLite (FTS5) and its workers search
it before sending anything: "check the traffic first, don't curl the same
URL again". Prowl's search_evidence scanned the evidence store's in-memory
records with a substring match, so anything evicted (2000 records, 64 MB)
was invisible and the agent re-sent requests it had already made.

One index per evidence namespace (session): ``_traffic.sqlite`` beside the
persisted evidence when AEGIS_EVIDENCE_DIR is set, otherwise in memory.

* ``exchanges``: id, time, method, url, host, path, status, length,
  identity, source, test type, response body hash.
* ``meta``: FTS5, trigram (any substring of 3+ characters) over the small
  per-exchange text: URL, request body, response headers.
* ``bodies``: FTS5, word tokens, *contentless*, one row per distinct
  response body (sha256). It stores no copy of the text, which stays in the
  evidence store; whole words and phrases match (a canary, "SQL syntax").
  Measured on 1000 HTML responses of ~40 KB: 11 MB, against 128 MB for a
  stored trigram index of the same bodies.

Indexing never raises into the caller: a broken index degrades search, never
recording. Without FTS5 the index still filters by host/path/method/status
and matches URLs, request bodies and headers with LIKE.
"""

from __future__ import annotations

import hashlib
import logging
import re
import sqlite3
import threading
from pathlib import Path
from typing import Any, Callable, Dict, Iterable, List, Optional
from urllib.parse import urlsplit

logger = logging.getLogger(__name__)

INDEX_FILE = "_traffic.sqlite"
MAX_INDEXED_TEXT = 64 * 1024
MAX_PAGE = 10
_WORD = re.compile(r"[0-9A-Za-z\u0080-￿]+")


def _text(value: Any) -> str:
    if isinstance(value, (bytes, bytearray)):
        return value.decode("utf-8", "replace")
    return "" if value is None else str(value)


def _headers(value: Any) -> str:
    if isinstance(value, dict):
        return "\n".join(f"{k}: {v}" for k, v in value.items())
    return _text(value)


def _phrase(words: List[str]) -> str:
    return '"' + " ".join(w.replace('"', '""') for w in words) + '"'


STREAM_TEST_TYPES = frozenset({"websocket", "socks_tcp", "raw_tcp", "raw_udp"})


def exchange_elapsed_ms(record: Dict[str, Any]) -> Optional[int]:
    """Recorded duration of one exchange in milliseconds, or None.

    Backend and sandbox-relay exchanges both record ``response.elapsed_s``
    (time on the wire, after the egress governor's pacing wait). Streams
    (WebSocket, raw TCP) have no single request/response duration and are
    skipped, as are negative or absurd values."""
    if str(record.get("test_type") or "").lower() in STREAM_TEST_TYPES:
        return None
    payload = record.get("payload") if isinstance(record.get("payload"), dict) else {}
    if str(payload.get("source") or "").lower() in STREAM_TEST_TYPES:
        return None
    response = payload.get("response") if isinstance(payload.get("response"), dict) else {}
    value = response.get("elapsed_s")
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    if value < 0 or value > 24 * 3600:
        return None
    return int(round(float(value) * 1000))


class TrafficIndex:
    def __init__(self, path: Optional[Path] = None, cipher: Any = None):
        """``cipher`` (evidence_crypto.FieldCipher) turns on encryption at rest
        for an on-disk index: the file keeps only minimal plaintext metadata
        (id, time, method, host, path, status, length, identity label, source,
        test type, rewritten flag, body hash) and the URL encrypted. The
        full-text tables live in memory and are filled as exchanges are
        recorded, or back-filled from the (encrypted) records the first time a
        text query needs them (``backfill_source``)."""
        self.path = path
        self.cipher = cipher if path else None
        self.backfill_source: Optional[Callable[[], Iterable[Dict[str, Any]]]] = None
        self._backfilled = self.cipher is None
        self._fts_ids: set = set()
        self._lock = threading.RLock()
        self.meta_fts = False
        self.body_fts = False
        self._db = sqlite3.connect(str(path) if path else ":memory:",
                                   check_same_thread=False, isolation_level=None)
        if path:
            try:
                self._db.execute("PRAGMA journal_mode=WAL")
                # One small write per exchange: do not fsync each one.
                self._db.execute("PRAGMA synchronous=NORMAL")
            except sqlite3.DatabaseError:
                pass
        self._db.execute(
            "CREATE TABLE IF NOT EXISTS exchanges (id TEXT PRIMARY KEY, created_at REAL, "
            "method TEXT, url TEXT, host TEXT, path TEXT, status INTEGER, length INTEGER, "
            "identity TEXT, source TEXT, test_type TEXT, body_hash TEXT)")
        columns = {row[1] for row in self._db.execute("PRAGMA table_info(exchanges)")}
        if "rewritten" not in columns:
            self._db.execute("ALTER TABLE exchanges ADD COLUMN rewritten INTEGER DEFAULT 0")
        if "elapsed_ms" not in columns:
            # g1: recorded duration (ms) of a request/response exchange, the
            # transport's own timing after egress pacing; NULL when not timed
            # (streams, legacy rows).
            self._db.execute("ALTER TABLE exchanges ADD COLUMN elapsed_ms INTEGER")
        self._db.execute("CREATE INDEX IF NOT EXISTS ix_host_path ON exchanges(host, path)")
        self._db.execute("CREATE INDEX IF NOT EXISTS ix_body ON exchanges(body_hash)")
        schema = ""
        if self.cipher is not None:
            self._migrate_plaintext()
            self._db.execute("ATTACH DATABASE ':memory:' AS fts")
            schema = "fts."
        self._db.execute(f"CREATE TABLE IF NOT EXISTS {schema}body_rows "
                         "(rowid INTEGER PRIMARY KEY, hash TEXT UNIQUE)")
        try:
            self._db.execute(f"CREATE VIRTUAL TABLE IF NOT EXISTS {schema}meta USING fts5("
                             "id UNINDEXED, content, tokenize='trigram')")
            self.meta_fts = True
        except sqlite3.OperationalError:
            self._db.execute(f"CREATE TABLE IF NOT EXISTS {schema}meta "
                             "(id TEXT PRIMARY KEY, content TEXT)")
        try:
            self._db.execute(f"CREATE VIRTUAL TABLE IF NOT EXISTS {schema}bodies USING fts5("
                             "content, content='', tokenize='unicode61')")
            self.body_fts = True
        except sqlite3.OperationalError:
            pass

    def _migrate_plaintext(self) -> None:
        """A legacy plaintext index: drop its full-text tables and encrypt URLs."""
        tables = {row[0] for row in self._db.execute(
            "SELECT name FROM sqlite_master WHERE type IN ('table')")}
        legacy = [t for t in ("meta", "bodies", "body_rows") if t in tables]
        rows = self._db.execute(
            "SELECT id, url FROM exchanges WHERE url IS NOT NULL AND url NOT LIKE 'enc1:%'"
        ).fetchall()
        if not legacy and not rows:
            return
        self._db.execute("BEGIN")
        try:
            for table in legacy:
                self._db.execute(f"DROP TABLE IF EXISTS {table}")
            for row_id, url in rows:
                self._db.execute("UPDATE exchanges SET url=? WHERE id=?",
                                 (self.cipher.seal(row_id, url or ""), row_id))
            self._db.execute("COMMIT")
        except Exception:
            self._db.execute("ROLLBACK")
            raise
        try:
            self._db.execute("VACUUM")  # do not leave the plaintext in free pages
        except sqlite3.DatabaseError:
            pass

    def _url_out(self, row_id: str, value: Optional[str]) -> str:
        return self.cipher.open(row_id, value) if self.cipher is not None else (value or "")

    def ensure_fulltext(self) -> None:
        """Back-fill the in-memory full-text tables from the records (once)."""
        if self._backfilled:
            return
        self._backfilled = True
        source = self.backfill_source
        if source is None:
            return
        try:
            for record in source():
                self.add(record)
        except Exception:
            logger.debug("traffic index back-fill failed", exc_info=True)

    # -- writes ---------------------------------------------------------------

    def add(self, record: Dict[str, Any]) -> None:
        """Index one http_exchange evidence record (idempotent)."""
        try:
            payload = record.get("payload") if isinstance(record.get("payload"), dict) else {}
            request = payload.get("request") if isinstance(payload.get("request"), dict) else {}
            response = payload.get("response") if isinstance(payload.get("response"), dict) else {}
            url = _text(request.get("url") or record.get("target"))
            try:
                parts = urlsplit(url)
                host, path = (parts.hostname or "").lower(), parts.path or "/"
            except ValueError:
                host, path = "", ""
            status = response.get("status")
            body = _text(response.get("body") or response.get("body_preview"))[:MAX_INDEXED_TEXT]
            body_hash = hashlib.sha256(body.encode("utf-8", "replace")).hexdigest() if body else ""
            meta = "\n".join([url, _text(request.get("body"))[:MAX_INDEXED_TEXT],
                              _headers(response.get("headers"))[:8000]])
            rewritten = 1 if (payload.get("rewritten_by") or payload.get("signed_by")) else 0
            elapsed_ms = exchange_elapsed_ms(record)
            row_id = record["id"]
            with self._lock:
                exists = bool(self._db.execute("SELECT 1 FROM exchanges WHERE id=?",
                                               (row_id,)).fetchone())
                if exists and (self.cipher is None or row_id in self._fts_ids):
                    return
                self._db.execute("BEGIN")
                try:
                    if not exists:
                        stored_url = (self.cipher.seal(row_id, url[:4000]) if self.cipher
                                      else url[:4000])
                        self._db.execute(
                            "INSERT INTO exchanges (id, created_at, method, url, host, path, "
                            "status, length, identity, source, test_type, body_hash, rewritten, "
                            "elapsed_ms) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                            (row_id, float(record.get("created_at") or 0),
                             _text(request.get("method") or "GET").upper(), stored_url, host,
                             path[:2000], status if isinstance(status, int) else None,
                             int(response.get("length") or len(body)),
                             _text(record.get("identity")), _text(payload.get("source")),
                             _text(record.get("test_type")), body_hash, rewritten,
                             elapsed_ms))
                    self._db.execute("INSERT INTO meta (id, content) VALUES (?, ?)",
                                     (row_id, meta))
                    if body_hash and self.body_fts and not self._db.execute(
                            "SELECT 1 FROM body_rows WHERE hash=?", (body_hash,)).fetchone():
                        rowid = self._db.execute("INSERT INTO body_rows (hash) VALUES (?)",
                                                 (body_hash,)).lastrowid
                        self._db.execute("INSERT INTO bodies (rowid, content) VALUES (?, ?)",
                                         (rowid, body))
                    self._db.execute("COMMIT")
                except Exception:
                    self._db.execute("ROLLBACK")
                    raise
                if self.cipher is not None:
                    self._fts_ids.add(row_id)
        except Exception:
            logger.debug("traffic index add failed", exc_info=True)

    def ids(self, *, host: str = "") -> List[str]:
        """Exchange ids, all or for one host (d4: traffic deletion)."""
        with self._lock:
            if host:
                rows = self._db.execute("SELECT id FROM exchanges WHERE host=?",
                                        (host.lower().strip().rstrip("."),)).fetchall()
            else:
                rows = self._db.execute("SELECT id FROM exchanges").fetchall()
        return [r[0] for r in rows]

    @staticmethod
    def indexed_body(record: Dict[str, Any]) -> str:
        """The response text ``add`` indexes for a record."""
        payload = record.get("payload") if isinstance(record.get("payload"), dict) else {}
        response = payload.get("response") if isinstance(payload.get("response"), dict) else {}
        return _text(response.get("body") or response.get("body_preview"))[:MAX_INDEXED_TEXT]

    def delete(self, ids: Iterable[str], bodies: Optional[Dict[str, str]] = None) -> int:
        """Remove exchanges and their full-text rows from the index.

        Body full-text rows are shared by hash; one is removed once no
        remaining exchange carries that body. The body FTS table is
        contentless, so its terms can only be deleted with the original
        text: pass ``bodies`` (id -> ``indexed_body(record)``). Without it an
        orphaned body row keeps its terms but maps to no exchange, so it is
        never returned (every query joins on ``exchanges``)."""
        wanted = [str(i) for i in ids or [] if i]
        if not wanted:
            return 0
        bodies = bodies or {}
        removed = 0
        with self._lock:
            hashes = {}
            for start in range(0, len(wanted), 500):
                chunk = wanted[start:start + 500]
                marks = ",".join("?" * len(chunk))
                for row_id, body_hash in self._db.execute(
                        f"SELECT id, body_hash FROM exchanges WHERE id IN ({marks})", chunk):
                    if body_hash:
                        hashes[row_id] = body_hash
            self._db.execute("BEGIN")
            try:
                for start in range(0, len(wanted), 500):
                    chunk = wanted[start:start + 500]
                    marks = ",".join("?" * len(chunk))
                    removed += self._db.execute(
                        f"DELETE FROM exchanges WHERE id IN ({marks})", chunk).rowcount or 0
                    self._db.execute(f"DELETE FROM meta WHERE id IN ({marks})", chunk)
                for row_id, body_hash in hashes.items():
                    if self._db.execute("SELECT 1 FROM exchanges WHERE body_hash=? LIMIT 1",
                                        (body_hash,)).fetchone():
                        continue
                    row = self._db.execute("SELECT rowid FROM body_rows WHERE hash=?",
                                           (body_hash,)).fetchone()
                    text = bodies.get(row_id)
                    if row is None or text is None or not self.body_fts:
                        continue
                    if hashlib.sha256(text.encode("utf-8", "replace")).hexdigest() != body_hash:
                        continue
                    self._db.execute("INSERT INTO bodies (bodies, rowid, content) "
                                     "VALUES ('delete', ?, ?)", (row[0], text))
                    self._db.execute("DELETE FROM body_rows WHERE rowid=?", (row[0],))
                self._db.execute("COMMIT")
            except Exception:
                self._db.execute("ROLLBACK")
                raise
            for row_id in wanted:
                self._fts_ids.discard(row_id)
        return removed

    def count(self) -> int:
        with self._lock:
            return int(self._db.execute("SELECT COUNT(*) FROM exchanges").fetchone()[0])

    def close(self) -> None:
        with self._lock:
            try:
                self._db.close()
            except Exception:
                pass

    # -- reads ----------------------------------------------------------------

    def _term_clause(self, term: str, args: List[Any]) -> str:
        """An exchange matches a term in its URL/request/headers (substring)
        or in its response body (the term's words, as a phrase)."""
        if self.meta_fts and len(term) >= 3:
            meta = "e.id IN (SELECT id FROM meta WHERE meta MATCH ?)"
            args.append('"' + term.replace('"', '""') + '"')
        else:
            meta = "e.id IN (SELECT id FROM meta WHERE content LIKE ? ESCAPE '\\')"
            args.append("%" + term.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%")
        words = _WORD.findall(term)
        if not (self.body_fts and words):
            return f"({meta})"
        args.append(_phrase(words))
        return (f"({meta} OR e.body_hash IN (SELECT r.hash FROM body_rows r "
                "WHERE r.rowid IN (SELECT rowid FROM bodies WHERE bodies MATCH ?)))")

    def search(self, query: str = "", *, host: str = "", path: str = "", method: str = "",
               status: Optional[int] = None, limit: int = 5, page: int = 1) -> Dict[str, Any]:
        """Newest first. Every term must appear (substring of the URL, request
        body or headers; or the term's words in the response body).
        Returns {"total", "page", "matches": [index row]}; callers add excerpts."""
        terms = [t for t in _text(query).split() if len(t) >= 3][:6]
        limit = max(1, min(int(limit or 5), MAX_PAGE))
        page = max(1, int(page or 1))
        where: List[str] = []
        args: List[Any] = []
        if host:
            where.append("e.host = ?")
            args.append(host.lower())
        if path:
            where.append("e.path = ?")
            args.append(path)
        if method:
            where.append("e.method = ?")
            args.append(method.upper())
        if status is not None:
            where.append("e.status = ?")
            args.append(int(status))
        if terms:
            self.ensure_fulltext()
        for term in terms:
            where.append(self._term_clause(term, args))
        clause = ("WHERE " + " AND ".join(where)) if where else ""
        with self._lock:
            total = int(self._db.execute(
                f"SELECT COUNT(*) FROM exchanges e {clause}", args).fetchone()[0])
            rows = self._db.execute(
                "SELECT e.id, e.method, e.url, e.status, e.length, e.identity, e.source "
                f"FROM exchanges e {clause} ORDER BY e.created_at DESC LIMIT ? OFFSET ?",
                [*args, limit, (page - 1) * limit]).fetchall()
        return {"total": total, "page": page, "matches": [
            {"evidence_id": r[0], "method": r[1], "url": self._url_out(r[0], r[2])[:300],
             "status": r[3],
             "length": r[4], "identity": r[5], "source": r[6] or None}
            for r in rows]}

    def exchange_ids(self, *, host: str, path: str, method: str = "", limit: int = 400) -> List[str]:
        """Ids of exchanges to one endpoint, newest first (coverage_from_traffic)."""
        args: List[Any] = [host.lower(), path]
        clause = "host = ? AND path = ?"
        if method:
            clause += " AND method = ?"
            args.append(method.upper())
        with self._lock:
            rows = self._db.execute(
                f"SELECT id FROM exchanges WHERE {clause} ORDER BY created_at DESC LIMIT ?",
                [*args, max(1, int(limit))]).fetchall()
        return [r[0] for r in rows]

    # -- analyst workbench (agent_traffic.py) -----------------------------------

    _BROWSE_COLUMNS = ("e.rowid, e.id, e.created_at, e.method, e.url, e.host, e.path, e.status, "
                       "e.length, e.identity, e.source, e.test_type, e.rewritten")

    def _browse_where(self, *, query: str = "", host: str = "", method: str = "",
                      status: Any = None, path_contains: str = "", identity: str = "",
                      source: str = "", since: Optional[float] = None,
                      until: Optional[float] = None, after_rowid: Optional[int] = None,
                      rewritten: Optional[bool] = None) -> tuple:
        where: List[str] = []
        args: List[Any] = []
        if host:
            where.append("e.host = ?")
            args.append(host.lower())
        if method:
            where.append("e.method = ?")
            args.append(method.upper())
        if isinstance(status, int):
            where.append("e.status = ?")
            args.append(status)
        elif isinstance(status, str) and re.fullmatch(r"[1-5]xx", status):
            base = int(status[0]) * 100
            where.append("e.status >= ? AND e.status < ?")
            args.extend([base, base + 100])
        if path_contains:
            where.append("e.path LIKE ? ESCAPE '\\'")
            args.append("%" + path_contains.replace("\\", "\\\\").replace("%", "\\%")
                        .replace("_", "\\_") + "%")
        if identity:
            where.append("e.identity = ?")
            args.append(identity)
        if source:
            where.append("(e.source = ? OR e.test_type = ?)")
            args.extend([source, source])
        if since is not None:
            where.append("e.created_at >= ?")
            args.append(float(since))
        if until is not None:
            where.append("e.created_at <= ?")
            args.append(float(until))
        if after_rowid is not None:
            where.append("e.rowid > ?")
            args.append(int(after_rowid))
        if rewritten is not None:
            where.append("COALESCE(e.rewritten, 0) = ?")
            args.append(1 if rewritten else 0)
        terms = [t for t in _text(query).split() if len(t) >= 3][:6]
        if terms:
            self.ensure_fulltext()
        for term in terms:
            where.append(self._term_clause(term, args))
        return ("WHERE " + " AND ".join(where)) if where else "", args

    def _browse_row(self, r: tuple) -> Dict[str, Any]:
        return {"cursor": r[0], "evidence_id": r[1], "created_at": r[2], "method": r[3],
                "url": self._url_out(r[1], r[4]), "host": r[5] or "", "path": r[6] or "",
                "status": r[7], "length": r[8], "identity": r[9] or "", "source": r[10] or "",
                "test_type": r[11] or "", "rewritten": bool(r[12])}

    def browse(self, *, limit: int = 50, offset: int = 0, oldest_first: bool = False,
               **filters: Any) -> Dict[str, Any]:
        """Filtered page of exchanges for people (larger pages than search()).

        ``status`` is an exact code or a class such as "4xx"; ``path_contains``
        is a substring of the path; ``since``/``until`` bound ``created_at``;
        ``after_rowid`` returns only rows indexed after that cursor (live tail).
        Each row's ``cursor`` is its insertion order in this index.
        """
        clause, args = self._browse_where(**filters)
        limit = max(1, min(int(limit or 50), 1000))
        order = "e.rowid ASC" if oldest_first else "e.created_at DESC, e.rowid DESC"
        with self._lock:
            total = int(self._db.execute(
                f"SELECT COUNT(*) FROM exchanges e {clause}", args).fetchone()[0])
            rows = self._db.execute(
                f"SELECT {self._BROWSE_COLUMNS} FROM exchanges e {clause} ORDER BY {order} "
                "LIMIT ? OFFSET ?", [*args, limit, max(0, int(offset or 0))]).fetchall()
        return {"total": total, "items": [self._browse_row(r) for r in rows]}

    def latest_cursor(self) -> int:
        with self._lock:
            row = self._db.execute("SELECT MAX(rowid) FROM exchanges").fetchone()
        return int(row[0] or 0)

    def hosts(self, limit: int = 500) -> List[Dict[str, Any]]:
        """Distinct hosts with exchange counts, busiest first."""
        with self._lock:
            rows = self._db.execute(
                "SELECT host, COUNT(*), MAX(created_at) FROM exchanges GROUP BY host "
                "ORDER BY COUNT(*) DESC, host LIMIT ?", (max(1, int(limit)),)).fetchall()
        return [{"host": r[0] or "", "count": int(r[1]), "last_seen": r[2]} for r in rows]

    def identities(self) -> List[str]:
        with self._lock:
            rows = self._db.execute(
                "SELECT DISTINCT identity FROM exchanges WHERE identity != '' "
                "ORDER BY identity LIMIT 100").fetchall()
        return [r[0] for r in rows]

    # -- read-only analyzers (g1) ---------------------------------------------

    def scan(self, host: str = "", *, subdomains: bool = True, oldest_first: bool = False,
             limit: int = 2000) -> Dict[str, Any]:
        """Index rows for one host (and its subdomains), at most ``limit``.

        Used by the read-only traffic analyzers (surface, AI surface, object
        flow). Returns {"rows": [...], "truncated": bool}; each row has id,
        created_at, method, url, host, path, status, identity, source,
        test_type, elapsed_ms."""
        limit = max(1, int(limit or 1))
        args: List[Any] = []
        clause = ""
        name = _text(host).strip().lower().rstrip(".")
        if name:
            if subdomains:
                clause = "WHERE (host = ? OR host LIKE ? ESCAPE '\\')"
                escaped = name.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
                args.extend([name, "%." + escaped])
            else:
                clause = "WHERE host = ?"
                args.append(name)
        order = "created_at ASC, rowid ASC" if oldest_first else "created_at DESC, rowid DESC"
        with self._lock:
            rows = self._db.execute(
                "SELECT id, created_at, method, url, host, path, status, identity, source, "
                f"test_type, elapsed_ms FROM exchanges {clause} ORDER BY {order} LIMIT ?",
                [*args, limit + 1]).fetchall()
        out = [{"id": r[0], "created_at": r[1], "method": r[2] or "GET",
                "url": self._url_out(r[0], r[3]), "host": r[4] or "", "path": r[5] or "",
                "status": r[6], "identity": r[7] or "", "source": r[8] or "",
                "test_type": r[9] or "", "elapsed_ms": r[10]} for r in rows[:limit]]
        return {"rows": out, "truncated": len(rows) > limit}

    def elapsed_ms(self, ids: Iterable[str]) -> Dict[str, Optional[int]]:
        """Recorded duration per exchange id (None when not timed)."""
        wanted = [str(i) for i in ids or [] if i][:500]
        if not wanted:
            return {}
        marks = ",".join("?" * len(wanted))
        with self._lock:
            rows = self._db.execute(
                f"SELECT id, elapsed_ms FROM exchanges WHERE id IN ({marks})", wanted).fetchall()
        return {r[0]: r[1] for r in rows}
