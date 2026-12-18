"""ScopeSentry REST client and read-only asset sync.

ScopeSentry (an open-source ASM scanner) exposes a JSON API where list calls
are ``POST`` requests with ``{search, pageIndex, pageSize, filter}`` bodies and
answers are wrapped as ``{"code": 200, "data": {...}}``. The token goes in the
``Authorization`` header (configurable per connection). Paths used:

=================  =========================
projects           ``POST /api/project/data``
tasks              ``POST /api/task/data``
subdomains         ``POST /api/subdomain/data``
services (assets)  ``POST /api/asset/data``
URLs               ``POST /api/url/data``
=================  =========================

The field names differ between ScopeSentry releases, so every mapping below is
defensive: it accepts the known aliases, ignores what it does not understand
and never fails a whole sync on one odd item.

Security: the base URL passes the same SSRF guard as LLM profiles
(``llm_profiles.check_base_url``; private hosts need
``LLM_PRIVATE_BASE_URL_ALLOWLIST``), redirects are never followed, responses
are capped, and imported hosts pass the org's scope rules
(``import_scope.ImportScope``) before anything is written.
"""

from __future__ import annotations

import json
import logging
from datetime import datetime
from typing import Any, Callable, Dict, Iterable, List, Optional, Tuple

from sqlalchemy.orm import Session

from app.services.asset_import_merge import (
    MergeStats, inert_text, link_technology, upsert_host, upsert_port, upsert_url,
)
from app.services.asset_scope_rules import UNAVAILABLE_MESSAGE, AssetRulesUnavailable
from app.services.import_scope import ImportScope, is_ip, normalize_host

logger = logging.getLogger(__name__)

SOURCE = "scopesentry"
MAX_RESPONSE_BYTES = 16 * 1024 * 1024
TIMEOUT_SECONDS = 30
ENDPOINTS = {
    "projects": "/api/project/data",
    "tasks": "/api/task/data",
    "subdomain": "/api/subdomain/data",
    "asset": "/api/asset/data",
    "url": "/api/url/data",
}
MAX_REPORTED = 200


class ScopeSentryError(RuntimeError):
    pass


Transport = Callable[[str, Dict[str, str], bytes], Tuple[int, bytes]]


def _default_transport(url: str, headers: Dict[str, str], body: bytes,
                       pinner: Any = None) -> Tuple[int, bytes]:
    import httpx

    if pinner is not None:
        # g2: connect to the addresses the base-URL check judged.
        from app.services.pinned_transport import pinned_client

        client = pinned_client(pinner, timeout=TIMEOUT_SECONDS, follow_redirects=False,
                               trust_env=False)
    else:
        client = httpx.Client(timeout=TIMEOUT_SECONDS, follow_redirects=False, trust_env=False)
    with client:
        with client.stream("POST", url, headers=headers, content=body) as resp:
            chunks, size = [], 0
            for chunk in resp.iter_bytes():
                size += len(chunk)
                if size > MAX_RESPONSE_BYTES:
                    raise ScopeSentryError("ScopeSentry response is too large")
                chunks.append(chunk)
            return resp.status_code, b"".join(chunks)


class ScopeSentryClient:
    def __init__(self, base_url: str, api_key: str | None, *, auth_header: str = "Authorization",
                 transport: Optional[Transport] = None, check_url: bool = True):
        from app.services.agent.llm_profiles import (
            BaseUrlRejected, check_base_url, check_base_url_pinned,
        )

        pinner = None
        if check_url:
            try:
                if transport is None:
                    # One lookup: the requests go to the addresses judged here.
                    base_url, pinner = check_base_url_pinned(base_url)
                else:
                    base_url = check_base_url(base_url)
            except BaseUrlRejected as exc:
                raise ScopeSentryError(str(exc)) from None
        self.base_url = base_url.rstrip("/")
        self.api_key = api_key or ""
        self.auth_header = auth_header or "Authorization"
        if transport is None:
            def transport(url: str, headers: Dict[str, str], body: bytes) -> Tuple[int, bytes]:
                return _default_transport(url, headers, body, pinner=pinner)
        self._transport = transport

    def post(self, path: str, payload: Dict[str, Any]) -> Any:
        headers = {"Content-Type": "application/json", "Accept": "application/json",
                   "User-Agent": "asm-platform-scopesentry-sync"}
        if self.api_key:
            headers[self.auth_header] = self.api_key
        status, raw = self._transport(self.base_url + path, headers, json.dumps(payload).encode())
        if status in (301, 302, 303, 307, 308):
            raise ScopeSentryError(f"ScopeSentry answered with a redirect (HTTP {status}); "
                                   "redirects are not followed")
        if status in (401, 403):
            raise ScopeSentryError("ScopeSentry rejected the API key")
        if status >= 400:
            raise ScopeSentryError(f"ScopeSentry HTTP {status}")
        try:
            body = json.loads(raw or b"null")
        except (ValueError, UnicodeDecodeError):
            raise ScopeSentryError("ScopeSentry returned a non-JSON answer") from None
        if isinstance(body, dict) and "code" in body:
            code = body.get("code")
            if code not in (200, 0, "200", "0"):
                message = inert_text(body.get("message") or body.get("msg") or "", 200)
                raise ScopeSentryError(f"ScopeSentry error {code}: {message}".rstrip(": "))
            return body.get("data")
        return body

    def _page(self, path: str, page: int, size: int, search: str = "",
              filt: Optional[Dict[str, Any]] = None) -> Any:
        payload: Dict[str, Any] = {"search": search, "pageIndex": page, "pageSize": size}
        if filt:
            payload["filter"] = filt
        return self.post(path, payload)

    def list_projects(self, search: str = "", page: int = 1, size: int = 50) -> List[Dict[str, Any]]:
        return normalize_projects(self._page(ENDPOINTS["projects"], page, size, search))

    def list_tasks(self, search: str = "", page: int = 1, size: int = 50) -> List[Dict[str, Any]]:
        return normalize_tasks(self._page(ENDPOINTS["tasks"], page, size, search))

    def iter_assets(self, asset_type: str, filt: Dict[str, Any], *, page_size: int,
                    max_items: int, checkpoint: Optional[Callable[[], None]] = None,
                    ) -> Tuple[List[Dict[str, Any]], bool]:
        items: List[Dict[str, Any]] = []
        for page in range(1, 10_000):
            if checkpoint is not None:
                checkpoint()  # q5: a scheduled sync stops once its lease is lost
            data = self._page(ENDPOINTS[asset_type], page, page_size, "", filt)
            batch = extract_list(data)
            if not batch:
                break
            items.extend(i for i in batch if isinstance(i, dict))
            if len(items) >= max_items:
                return items[:max_items], True
            total = data.get("total") if isinstance(data, dict) else None
            if len(batch) < page_size or (isinstance(total, int) and len(items) >= total):
                break
        return items, False


# ── Defensive response mapping ────────────────────────────────────────────

def extract_list(data: Any) -> List[Any]:
    if isinstance(data, list):
        return data
    if isinstance(data, dict):
        for key in ("list", "items", "data", "results", "result"):
            value = data.get(key)
            if isinstance(value, list):
                return value
            if isinstance(value, dict) and key in ("data", "result"):
                nested = extract_list(value)
                if nested:
                    return nested
    return []


def _first(item: Dict[str, Any], *keys: str) -> Any:
    for key in keys:
        value = item.get(key)
        if value not in (None, "", [], {}):
            return value
    return None


def _str_list(value: Any) -> List[str]:
    if value is None:
        return []
    if isinstance(value, str):
        return [v.strip() for v in value.replace(";", ",").split(",") if v.strip()]
    if isinstance(value, list):
        out = []
        for v in value:
            if isinstance(v, str):
                out.append(v.strip())
            elif isinstance(v, dict):
                name = _first(v, "name", "product", "value")
                if isinstance(name, str):
                    out.append(name.strip())
        return [v for v in out if v]
    return []


def normalize_projects(data: Any) -> List[Dict[str, Any]]:
    """Project list: ``{result: {All: [...], <tag>: [...]}}`` or a plain list."""
    rows: List[Any] = []
    if isinstance(data, dict) and isinstance(data.get("result"), dict):
        result = data["result"]
        rows = result.get("All") if isinstance(result.get("All"), list) else [
            p for v in result.values() if isinstance(v, list) for p in v]
    else:
        rows = extract_list(data)
    seen, out = set(), []
    for p in rows:
        if not isinstance(p, dict):
            continue
        pid = str(_first(p, "id", "_id", "project_id") or "")
        if not pid or pid in seen:
            continue
        seen.add(pid)
        out.append({"id": pid, "name": inert_text(_first(p, "name", "project_name") or pid, 200),
                    "asset_count": _first(p, "AssetCount", "assetCount", "asset_count") or 0,
                    "tag": inert_text(p.get("tag"), 64)})
    return out


def normalize_tasks(data: Any) -> List[Dict[str, Any]]:
    out = []
    for t in extract_list(data):
        if not isinstance(t, dict):
            continue
        name = _first(t, "name", "taskName", "task_name")
        if not name:
            continue
        out.append({"id": str(_first(t, "id", "_id") or name), "name": inert_text(name, 200),
                    "status": inert_text(_first(t, "status", "progress"), 32),
                    "created": inert_text(_first(t, "creatTime", "createTime", "time"), 40)})
    return out


def map_subdomain(item: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    host = _first(item, "host", "subdomain", "domain", "value")
    if not isinstance(host, str):
        return None
    host = normalize_host(host)
    if not host:
        return None
    return {"host": host, "ips": [i for i in _str_list(_first(item, "ip", "ips", "ip_list"))
                                  if is_ip(normalize_host(i))]}


def map_service(item: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    url = _first(item, "url", "URL")
    url = url if isinstance(url, str) and url.lower().startswith(("http://", "https://")) else ""
    host = _first(item, "domain", "host", "hostname")
    ip = _first(item, "ip", "IP")
    host_value = normalize_host(host) if isinstance(host, str) else ""
    if not host_value and url:
        host_value = normalize_host(url)
    if not host_value and isinstance(ip, str):
        host_value = normalize_host(ip)
    if not host_value:
        return None
    port = _first(item, "port", "Port")
    try:
        port = int(port) if port is not None else None
    except (TypeError, ValueError):
        port = None
    status = _first(item, "statuscode", "status", "status_code", "StatusCode")
    try:
        status = int(status) if status is not None else None
    except (TypeError, ValueError):
        status = None
    return {
        "host": host_value,
        "ip": normalize_host(ip) if isinstance(ip, str) and is_ip(normalize_host(ip)) else "",
        "port": port,
        "service": inert_text(_first(item, "service", "protocol", "type") or "", 100),
        "url": url,
        "title": inert_text(_first(item, "title", "Title") or "", 500),
        "status": status,
        "technologies": _str_list(_first(item, "products", "technologies", "technology",
                                          "webfinger", "app")),
    }


def map_url(item: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    url = _first(item, "output", "url", "input")
    if not isinstance(url, str) or not url.lower().startswith(("http://", "https://")):
        return None
    host = normalize_host(url)
    if not host:
        return None
    status = _first(item, "status", "statuscode")
    try:
        status = int(status) if status is not None else None
    except (TypeError, ValueError):
        status = None
    return {"host": host, "url": url, "status": status}


MAPPERS = {"subdomain": map_subdomain, "asset": map_service, "url": map_url}


# ── Sync ──────────────────────────────────────────────────────────────────

def build_filter(dimension: str, targets: Iterable[str]) -> Dict[str, Any]:
    values = [str(t).strip() for t in targets if str(t).strip()]
    return {"project": values} if dimension == "project" else {"task": values}


def merge_items(db: Session, organization_id: int, asset_type: str, items: Iterable[Dict[str, Any]],
                scope: ImportScope, stats: MergeStats, report: Dict[str, Any]) -> None:
    mapper = MAPPERS[asset_type]
    for raw in items:
        mapped = mapper(raw)
        if mapped is None:
            report["skipped"] += 1
            continue
        ok, reason = scope.check(mapped["host"])
        if not ok:
            report["out_of_scope_count"] += 1
            if len(report["out_of_scope"]) < MAX_REPORTED:
                report["out_of_scope"].append({"type": asset_type, "host": mapped["host"][:255],
                                               "reason": reason})
            continue
        asset = upsert_host(db, organization_id, mapped["host"], source=SOURCE, stats=stats,
                            reason="Imported from ScopeSentry",
                            ips=mapped.get("ips") or ([mapped["ip"]] if mapped.get("ip") else []))
        if asset is None:
            report["skipped"] += 1
            continue
        if asset_type == "asset":
            if mapped["port"]:
                upsert_port(db, asset, mapped["port"], source=SOURCE, stats=stats,
                            service=mapped["service"])
            if mapped["url"]:
                upsert_url(db, organization_id, mapped["url"], source=SOURCE, stats=stats,
                           parent=asset, status=mapped["status"], title=mapped["title"])
            for tech in mapped["technologies"][:30]:
                link_technology(db, asset, tech, stats=stats)
        elif asset_type == "url":
            upsert_url(db, organization_id, mapped["url"], source=SOURCE, stats=stats,
                       parent=asset, status=mapped["status"])
        report["imported"] += 1


def sync_integration(db: Session, integration: Any, *, client: Optional[ScopeSentryClient] = None,
                     checkpoint: Optional[Callable[[], None]] = None) -> Dict[str, Any]:
    """Pull the configured projects/tasks and merge in-scope assets. Commits.

    ``checkpoint`` (q5, the scheduler's lease check) runs before each page,
    each merge and the commit. When it raises ``LeaseLost`` the session is
    rolled back and the error propagates: nothing is written."""
    from app.services.lease_keeper import LeaseLost

    report: Dict[str, Any] = {"ok": False, "imported": 0, "skipped": 0, "out_of_scope_count": 0,
                              "out_of_scope": [], "fetched": {}, "truncated": [], "error": None}
    stats = MergeStats()
    try:
        targets = list(integration.targets or [])
        if not targets:
            raise ScopeSentryError("Pick at least one project or task to sync")
        client = client or ScopeSentryClient(integration.base_url, integration.get_api_key(),
                                             auth_header=integration.auth_header)
        scope = ImportScope.load(db, integration.organization_id)
        filt = build_filter(integration.dimension, targets)
        size = max(10, min(int(integration.page_size or 100), 500))
        cap = max(100, min(int(integration.max_items_per_type or 10000), 100000))
        for asset_type in integration.asset_types or ["subdomain", "asset"]:
            if asset_type not in MAPPERS:
                continue
            if checkpoint is not None:
                items, truncated = client.iter_assets(asset_type, filt, page_size=size, max_items=cap,
                                                      checkpoint=checkpoint)
            else:
                items, truncated = client.iter_assets(asset_type, filt, page_size=size, max_items=cap)
            report["fetched"][asset_type] = len(items)
            if truncated:
                report["truncated"].append(asset_type)
            if checkpoint is not None:
                checkpoint()
            merge_items(db, integration.organization_id, asset_type, items, scope, stats, report)
        report["ok"] = True
    except LeaseLost:
        db.rollback()
        raise
    except ScopeSentryError as exc:
        db.rollback()
        report["error"] = str(exc)
    except AssetRulesUnavailable:
        db.rollback()
        report["error"] = UNAVAILABLE_MESSAGE
    except Exception as exc:  # never leak a traceback to the API caller
        db.rollback()
        logger.exception("ScopeSentry sync failed for integration %s", getattr(integration, "id", "?"))
        report["error"] = f"Sync failed: {type(exc).__name__}"
    report.update(stats.counts)
    integration.last_sync_at = datetime.utcnow()
    integration.last_sync_ok = report["ok"]
    integration.last_error = report["error"]
    integration.last_sync_stats = {k: v for k, v in report.items() if k != "out_of_scope"}
    if checkpoint is not None:
        try:
            checkpoint()
        except LeaseLost:
            db.rollback()
            raise
    db.commit()
    return report


def test_connection(base_url: str, api_key: str | None, auth_header: str = "Authorization",
                    *, transport: Optional[Transport] = None) -> Dict[str, Any]:
    try:
        client = ScopeSentryClient(base_url, api_key, auth_header=auth_header, transport=transport)
        projects = client.list_projects(size=5)
        return {"ok": True, "message": f"Connected; {len(projects)} project(s) visible on the first page"}
    except ScopeSentryError as exc:
        return {"ok": False, "message": str(exc)}
    except Exception as exc:
        return {"ok": False, "message": f"Connection failed: {type(exc).__name__}"}
