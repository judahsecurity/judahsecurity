"""
Praetorian-style application sitemap persistence.

Store crawls as durable rows: same-origin Sitemap, REST API Endpoints, and
External URLs, with per-path flags (secrets / login / SSO / screenshots / response).

Never raises into callers — ingest helpers catch and log.
"""

from __future__ import annotations

import hashlib
import logging
import re
from datetime import datetime
from typing import Any, Dict, Iterable, List, Optional, Sequence
from urllib.parse import parse_qsl, urlencode, urlparse, urlsplit, urlunparse

from sqlalchemy.orm import Session

from app.models.asset import Asset
from app.models.sitemap_entry import (
    KIND_API,
    KIND_EXTERNAL,
    KIND_SITEMAP,
    SitemapEntry,
)

logger = logging.getLogger(__name__)

API_PATH_RE = re.compile(
    r"(/api/|/v\d+/|/graphql|/gql\b|/rest/|/json\b|/xmlrpc|/rpc/|/soap|/openapi|/swagger)",
    re.I,
)
LOGIN_RE = re.compile(
    r"(login|sign[-_]?in|sign[-_]?up|logon|passwd|password|forgot|reset.?password|"
    r"wp-login|wp-admin|accounts?/login|authn?(/|$)|session/new|users/sign)",
    re.I,
)
SSO_RE = re.compile(
    r"(sso|saml|oauth|oidc|openid|/authorize\b|/callback\b|adfs|okta|onelogin|"
    r"auth0|wsfed|cas/login)",
    re.I,
)
SECRETS_PATH_RE = re.compile(
    r"(\.env|credentials|secret|apikey|api[-_]?key|\.git/|id_rsa|backup|dump|"
    r"wp-config|phpinfo|web\.config)",
    re.I,
)
STATIC_EXT_RE = re.compile(
    r"\.(css|woff2?|ttf|eot|png|jpe?g|gif|svg|ico|webp|mp4|mp3|pdf)$",
    re.I,
)


def path_key(kind: str, host: str, method: str, path: str) -> str:
    raw = f"{kind}|{(host or '').lower()}|{(method or '').upper()}|{path or '/'}"
    return hashlib.sha256(raw.encode("utf-8", errors="replace")).hexdigest()


def templatize_query(query: str) -> str:
    """Collapse query values to EXPR so tokens/PII are not stored and URLs cluster."""
    if not query:
        return ""
    pairs = []
    for key, value in parse_qsl(query, keep_blank_values=True):
        if value:
            pairs.append((key, "EXPR"))
        else:
            pairs.append((key, ""))
    if not pairs:
        return "EXPR" if query else ""
    return urlencode(pairs, doseq=True)


def _normalize_host(host: str) -> str:
    h = (host or "").strip().lower()
    if h.startswith("[") and "]" in h:
        return h
    return h.split(":")[0]


def _asset_host(asset: Asset) -> str:
    live = (getattr(asset, "live_url", None) or "").strip()
    if live.startswith("http"):
        try:
            return _normalize_host(urlparse(live).netloc)
        except Exception:
            pass
    if str(asset.value or "").startswith(("http://", "https://")):
        return _normalize_host(urlparse(asset.value).netloc)
    return _normalize_host(asset.value or "")


def parse_discovered_url(
    raw: str,
    *,
    default_host: str = "",
    default_scheme: str = "https",
) -> Optional[Dict[str, str]]:
    """Parse a URL or path into host/path/url/query_template."""
    text = (raw or "").strip()
    if not text or text.startswith("javascript:") or text.startswith("mailto:"):
        return None
    if text.startswith("//"):
        text = f"{default_scheme}:{text}"
    if not text.startswith(("http://", "https://")):
        if text.startswith("/") and default_host:
            text = f"{default_scheme}://{default_host}{text}"
        elif "/" not in text and "." in text:
            text = f"{default_scheme}://{text}"
        elif default_host:
            text = f"{default_scheme}://{default_host}/{text.lstrip('/')}"
        else:
            return None
    try:
        parsed = urlparse(text)
    except Exception:
        return None
    host = _normalize_host(parsed.netloc)
    if not host:
        return None
    path = parsed.path or "/"
    if path != "/" and path.endswith("/"):
        path = path.rstrip("/")
    if not path.startswith("/"):
        path = "/" + path
    qtmpl = templatize_query(parsed.query)
    display_path = path if not qtmpl else f"{path}?{qtmpl}"
    rebuilt = urlunparse(
        (parsed.scheme or default_scheme, host, path, "", qtmpl, "")
    )
    return {
        "host": host,
        "path": display_path[:2048],
        "url": rebuilt[:2048],
        "query_template": qtmpl[:1024] if qtmpl else "",
        "scheme": parsed.scheme or default_scheme,
    }


def classify_kind(host: str, path: str, asset_host: str, *, force_api: bool = False) -> str:
    if host and asset_host and host != asset_host:
        return KIND_EXTERNAL
    blob = path or ""
    if force_api or API_PATH_RE.search(blob):
        return KIND_API
    return KIND_SITEMAP


def classify_flags(path: str, url: str = "") -> Dict[str, bool]:
    blob = f"{path} {url}"
    return {
        "has_login": bool(LOGIN_RE.search(blob)),
        "has_sso": bool(SSO_RE.search(blob)),
        "has_secrets": bool(SECRETS_PATH_RE.search(blob)),
    }


def _merge_sources(existing: Optional[list], source: Optional[str]) -> list:
    out: List[str] = []
    for s in list(existing or []) + ([source] if source else []):
        if s and s not in out:
            out.append(s)
    return out[:20]


def _merge_params(existing: Optional[list], incoming: Optional[Iterable[str]]) -> list:
    out: List[str] = []
    for p in list(existing or []) + list(incoming or []):
        s = str(p).strip()
        if s and s not in out:
            out.append(s)
    return out[:80]


def find_asset_for_host(db: Session, organization_id: int, host: str) -> Optional[Asset]:
    host = _normalize_host(host)
    if not host:
        return None
    asset = (
        db.query(Asset)
        .filter(Asset.organization_id == organization_id, Asset.value == host)
        .first()
    )
    if asset:
        return asset
    if host.startswith("www."):
        asset = (
            db.query(Asset)
            .filter(Asset.organization_id == organization_id, Asset.value == host[4:])
            .first()
        )
        if asset:
            return asset
    return (
        db.query(Asset)
        .filter(Asset.organization_id == organization_id, Asset.value == f"www.{host}")
        .first()
    )


def _merge_asset_inventory(asset: Asset, cmap: Dict[str, Any]) -> None:
    """Save value-free observations on the asset for its App Structure view."""
    from app.services.agent.parameter_inventory import collect_parameter_inventory
    from app.services.agent.api_fingerprint import fingerprint_from_map

    origin = urlsplit(str(cmap.get("scope") or cmap.get("target") or ""))
    if (origin.scheme not in {"http", "https"} or not origin.hostname or
            origin.username or origin.password):
        return
    authority = origin.netloc.lower()

    def same_origin_path(value: Any) -> str:
        text = str(value or "")
        if not text or len(text) > 2048:
            return ""
        parts = urlsplit(text)
        if parts.scheme or parts.netloc:
            if (parts.scheme, parts.netloc.lower()) != (origin.scheme, authority):
                return ""
        path = parts.path or "/"
        if not path.startswith("/") or path.startswith("//") or len(path) > 512:
            return ""
        return path

    def merge_strings(current: Any, incoming: Iterable[str], limit: int) -> List[str]:
        rows = list(current or [])
        seen = {item for item in rows if isinstance(item, str)}
        for item in incoming:
            if isinstance(item, str) and item and item not in seen and len(rows) < limit:
                rows.append(item)
                seen.add(item)
        return rows

    endpoints: List[str] = []
    for value in (cmap.get("pages_visited") or [])[:120]:
        path = same_origin_path(value)
        if path:
            endpoints.append(path)
    for row in (cmap.get("discovered_links") or [])[:500]:
        if isinstance(row, dict):
            path = same_origin_path(row.get("url"))
            if path:
                endpoints.append(path)
    for value in (cmap.get("js_endpoints") or [])[:160]:
        path = same_origin_path(value)
        if path:
            endpoints.append(path)
    for row in (cmap.get("api_endpoints") or [])[:300]:
        if isinstance(row, str):
            path = same_origin_path(row)
            if path:
                endpoints.append(path)
            continue
        if not isinstance(row, dict):
            continue
        host = str(row.get("host") or authority).lower()
        if host != authority:
            continue
        path = same_origin_path(row.get("path"))
        if path:
            endpoints.append(path)
    for form in (cmap.get("forms") or [])[:80]:
        if isinstance(form, dict):
            path = same_origin_path(form.get("action") or form.get("page"))
            if path:
                endpoints.append(path)
    asset.endpoints = merge_strings(asset.endpoints, endpoints, 1000)

    scripts: List[str] = []
    for value in (cmap.get("js_files") or [])[:160]:
        parts = urlsplit(str(value or ""))
        path = same_origin_path(value)
        if path and (parts.scheme, parts.netloc.lower()) == (origin.scheme, authority):
            scripts.append(f"{origin.scheme}://{authority}{path}")
    asset.js_files = merge_strings(asset.js_files, scripts, 500)
    asset.parameters = merge_strings(
        asset.parameters,
        (row["name"] for row in collect_parameter_inventory(cmap)),
        500,
    )

    if cmap.get("api_endpoints"):
        report = fingerprint_from_map(cmap)
        indicators = [
            {"tech": str(row.get("tech") or "")[:80],
             "confidence": str(row.get("confidence") or "")[:20]}
            for row in (report.get("technology_indicators") or [])[:12]
            if isinstance(row, dict) and row.get("tech")
        ]
        metadata = dict(asset.metadata_ or {})
        metadata["assessment_api_fingerprint"] = {
            "source": report.get("source"),
            "captured_sample_count": report.get("captured_sample_count", 0),
            "observed_api_metadata_count": report.get("observed_api_metadata_count", 0),
            "technology_indicators": indicators,
            "observed_at": datetime.utcnow().isoformat(),
        }
        asset.metadata_ = metadata


def _upsert_rows(
    db: Session,
    *,
    organization_id: int,
    asset: Asset,
    rows: Sequence[Dict[str, Any]],
) -> int:
    """Merge rows onto sitemap_entries for one asset. Caller commits."""
    if not rows:
        return 0
    keys = [r["path_key"] for r in rows if r.get("path_key")]
    existing_map: Dict[str, SitemapEntry] = {}
    if keys:
        found = (
            db.query(SitemapEntry)
            .filter(SitemapEntry.asset_id == asset.id, SitemapEntry.path_key.in_(keys))
            .all()
        )
        existing_map = {e.path_key: e for e in found}

    now = datetime.utcnow()
    created = 0
    for rec in rows:
        key = rec.get("path_key")
        if not key:
            continue
        ent = existing_map.get(key)
        if ent is None:
            ent = SitemapEntry(
                organization_id=organization_id,
                asset_id=asset.id,
                kind=rec["kind"],
                path_key=key,
                host=rec.get("host") or "",
                method=rec.get("method") or "",
                path=rec.get("path") or "/",
                url=rec.get("url") or "",
                query_template=rec.get("query_template") or None,
                has_secrets=bool(rec.get("has_secrets")),
                has_login=bool(rec.get("has_login")),
                has_sso=bool(rec.get("has_sso")),
                screenshot_count=int(rec.get("screenshot_count") or 0),
                screenshot_id=rec.get("screenshot_id"),
                http_status=rec.get("http_status"),
                response_title=(rec.get("response_title") or None),
                source=rec.get("source"),
                sources=_merge_sources([], rec.get("source")),
                parameters=_merge_params([], rec.get("parameters")),
                extra=rec.get("extra") or {},
                first_seen=now,
                last_seen=now,
            )
            db.add(ent)
            existing_map[key] = ent
            created += 1
            continue
        ent.last_seen = now
        ent.has_secrets = bool(ent.has_secrets or rec.get("has_secrets"))
        ent.has_login = bool(ent.has_login or rec.get("has_login"))
        ent.has_sso = bool(ent.has_sso or rec.get("has_sso"))
        if rec.get("http_status"):
            ent.http_status = rec["http_status"]
        if rec.get("response_title"):
            ent.response_title = rec["response_title"][:512]
        if rec.get("screenshot_id"):
            ent.screenshot_id = rec["screenshot_id"]
        if rec.get("screenshot_count"):
            ent.screenshot_count = max(int(ent.screenshot_count or 0), int(rec["screenshot_count"]))
        elif rec.get("screenshot_id"):
            ent.screenshot_count = max(int(ent.screenshot_count or 0), 1)
        if rec.get("query_template") and not ent.query_template:
            ent.query_template = rec["query_template"]
        ent.sources = _merge_sources(ent.sources, rec.get("source"))
        ent.parameters = _merge_params(ent.parameters, rec.get("parameters"))
        if rec.get("source"):
            ent.source = rec["source"]
        if rec.get("url"):
            ent.url = rec["url"]
        if rec.get("extra"):
            merged = dict(ent.extra or {})
            merged.update(rec["extra"])
            ent.extra = merged
    return created


def _record_from_parsed(
    parsed: Dict[str, str],
    *,
    asset_host: str,
    source: str,
    method: str = "",
    force_kind: Optional[str] = None,
    force_api: bool = False,
    has_secrets: bool = False,
    has_login: bool = False,
    has_sso: bool = False,
    http_status: Optional[int] = None,
    response_title: Optional[str] = None,
    screenshot_id: Optional[int] = None,
    screenshot_count: int = 0,
    parameters: Optional[List[str]] = None,
) -> Optional[Dict[str, Any]]:
    kind = force_kind or classify_kind(
        parsed["host"], parsed["path"], asset_host, force_api=force_api
    )
    flags = classify_flags(parsed["path"], parsed["url"])
    method_n = (method or "").upper().strip()
    if kind == KIND_SITEMAP and not method_n:
        method_n = "GET"
    if kind == KIND_EXTERNAL and not method_n:
        method_n = "GET"
    rec = {
        "kind": kind,
        "host": parsed["host"],
        "method": method_n,
        "path": parsed["path"] if kind != KIND_EXTERNAL else parsed["url"],
        "url": parsed["url"],
        "query_template": parsed.get("query_template") or "",
        "has_secrets": bool(has_secrets or flags["has_secrets"]),
        "has_login": bool(has_login or flags["has_login"]),
        "has_sso": bool(has_sso or flags["has_sso"]),
        "http_status": http_status,
        "response_title": response_title,
        "screenshot_id": screenshot_id,
        "screenshot_count": screenshot_count,
        "source": source,
        "parameters": list(parameters or []),
    }
    rec["path_key"] = path_key(kind, rec["host"], rec["method"], rec["path"])
    return rec


def ingest_urls_for_asset(
    db: Session,
    organization_id: int,
    asset: Asset,
    urls: Iterable[Any],
    *,
    source: str,
    methods: Optional[Dict[str, str]] = None,
    force_kind: Optional[str] = None,
    force_api: bool = False,
    has_secrets: bool = False,
    has_login: bool = False,
    has_sso: bool = False,
    http_status: Optional[int] = None,
    response_title: Optional[str] = None,
    screenshot_id: Optional[int] = None,
    asset_host_override: Optional[str] = None,
) -> int:
    """Upsert discovered URLs/paths onto the asset's sitemap. Caller commits."""
    asset_host = _normalize_host(asset_host_override or "") or _asset_host(asset)
    methods = methods or {}
    rows: List[Dict[str, Any]] = []
    seen_keys = set()
    for item in urls:
        method = ""
        raw = item
        item_login = has_login
        item_sso = has_sso
        item_secrets = has_secrets
        item_status = http_status
        item_title = response_title
        item_parameters: List[str] = []
        if isinstance(item, dict):
            raw = item.get("url") or item.get("path") or item.get("value") or ""
            method = (item.get("method") or "").upper()
            item_login = bool(has_login or item.get("has_login") or item.get("login"))
            item_sso = bool(has_sso or item.get("has_sso") or item.get("sso"))
            item_secrets = bool(has_secrets or item.get("has_secrets"))
            if item.get("status") or item.get("http_status"):
                try:
                    item_status = int(item.get("status") or item.get("http_status"))
                except (TypeError, ValueError):
                    pass
            item_title = item.get("title") or item.get("response_title") or response_title
            item_parameters = [
                value[:80] for value in (item.get("parameters") or [])[:80]
                if isinstance(value, str) and re.fullmatch(r"[A-Za-z_/][A-Za-z0-9_./*\[\]-]{0,79}", value)
            ]
        raw_s = str(raw or "").strip()
        if not raw_s:
            continue
        parsed = parse_discovered_url(raw_s, default_host=asset_host)
        if not parsed:
            continue
        if STATIC_EXT_RE.search(parsed["path"]) and not item_secrets:
            continue
        rec = _record_from_parsed(
            parsed,
            asset_host=asset_host,
            source=source,
            method=method or methods.get(raw_s, ""),
            force_kind=force_kind,
            force_api=force_api or bool(API_PATH_RE.search(raw_s)),
            has_secrets=item_secrets,
            has_login=item_login,
            has_sso=item_sso,
            http_status=item_status,
            response_title=item_title,
            screenshot_id=screenshot_id,
            parameters=item_parameters,
        )
        if not rec or rec["path_key"] in seen_keys:
            continue
        seen_keys.add(rec["path_key"])
        rows.append(rec)
        if isinstance(item, dict) and isinstance(item.get("extra"), dict):
            rec["extra"] = dict(item["extra"])
        if parsed.get("query_template"):
            rec["parameters"] = _merge_params(
                rec.get("parameters"),
                [k for k, _ in parse_qsl(parsed["query_template"], keep_blank_values=True)],
            )
    # chunk to keep IN() lists reasonable
    total = 0
    for i in range(0, len(rows), 400):
        total += _upsert_rows(
            db,
            organization_id=organization_id,
            asset=asset,
            rows=rows[i : i + 400],
        )
    try:
        from app.services.rest_inventory_service import (
            fetch_and_store_spec,
            looks_like_spec_url,
            merge_rest_endpoints,
        )

        api_rows = [r for r in rows if r.get("kind") == KIND_API]
        if api_rows:
            merge_rest_endpoints(
                asset,
                [
                    {
                        "method": r.get("method") or "GET",
                        "path": r.get("path") or "/",
                        "url": r.get("url"),
                        "parameters": r.get("parameters") or [],
                        "status": r.get("http_status"),
                    }
                    for r in api_rows
                ],
                source=source if source != "interceptor" else "vespasian",
            )
        # An assessment's addresses are recorded, never fetched from here.
        for r in ([] if source in ("scoped_assessment", "david") else rows):
            url = r.get("url") or r.get("path") or ""
            if looks_like_spec_url(url):
                fetch_and_store_spec(asset, url if str(url).startswith("http") else r.get("url") or url, source="openapi")
    except Exception as e:
        logger.debug("rest inventory merge skipped: %s", e)
    return total


def persist_crawl_urls(
    db: Session,
    organization_id: int,
    asset: Asset,
    *,
    urls: Optional[Iterable[str]] = None,
    endpoints: Optional[Iterable[str]] = None,
    api_urls: Optional[Iterable[str]] = None,
    source: str,
) -> int:
    n = 0
    if urls:
        n += ingest_urls_for_asset(db, organization_id, asset, urls, source=source)
    if endpoints:
        n += ingest_urls_for_asset(db, organization_id, asset, endpoints, source=source)
    if api_urls:
        n += ingest_urls_for_asset(
            db, organization_id, asset, api_urls, source=source, force_api=True
        )
    return n


def persist_capability_map(
    db: Session,
    organization_id: int,
    cmap: Dict[str, Any],
    *,
    source: str = "interceptor",
    asset_id: Optional[int] = None,
    brain: Optional[Dict[str, Any]] = None,
    live_graph: Optional[Dict[str, Any]] = None,
    session_id: str = "",
) -> int:
    """Fold an Application Capability Map into sitemap_entries for the target host,
    and into the asset's application graph (app_graph.py)."""
    if not cmap or not organization_id:
        return 0
    target = str(cmap.get("target") or "").strip()
    parsed_target = parse_discovered_url(target) if target else None
    host = (parsed_target or {}).get("host") or _normalize_host(urlparse(target).netloc if target else "")
    if not host:
        return 0
    if asset_id is not None:
        asset = (
            db.query(Asset)
            .filter(Asset.id == asset_id, Asset.organization_id == organization_id)
            .first()
        )
        if asset is not None:
            stored = str(asset.value or "")
            stored_host = urlparse(stored).hostname if "://" in stored else _normalize_host(stored)
            if stored_host != host:
                logger.warning("sitemap: bound asset %s does not match observed host %s", asset_id, host)
                return 0
    else:
        asset = find_asset_for_host(db, organization_id, host)
    if not asset:
        logger.info("sitemap: no asset for host %s (org %s); skip capability map persist", host, organization_id)
        return 0

    pages = list(cmap.get("pages_visited") or [])
    js_endpoints = list(cmap.get("js_endpoints") or [])
    third = list(cmap.get("third_party") or [])
    assessed_origin = urlsplit(str(cmap.get("scope") or cmap.get("target") or ""))

    def on_assessed_host(value: Any, *, allow_relative: bool = False) -> bool:
        raw = str(value or "").strip()
        if not raw or raw.startswith("//"):
            return False
        parts = urlsplit(raw)
        if parts.scheme or parts.netloc:
            if source == "scoped_assessment":
                return ((parts.scheme, parts.netloc.lower()) ==
                        (assessed_origin.scheme, assessed_origin.netloc.lower()))
            return parts.scheme in {"http", "https"} and _normalize_host(parts.netloc) == host
        return raw.startswith("/") or allow_relative

    api_eps = [
        row for row in (cmap.get("api_endpoints") or [])
        if (
            isinstance(row, dict) and
            _normalize_host(str(row.get("host") or host)) == host and
            on_assessed_host(row.get("path"), allow_relative=True)
        ) or (
            isinstance(row, str) and
            on_assessed_host(row)
        )
    ]
    api_samples = [
        row for row in (cmap.get("api_samples") or [])
        if isinstance(row, dict) and on_assessed_host(row.get("url"))
    ]
    forms = [
        row for row in (cmap.get("forms") or [])
        if isinstance(row, dict) and on_assessed_host(
            row.get("action") or row.get("page"), allow_relative=True,
        )
    ]
    link_rows = [
        row for row in (cmap.get("discovered_links") or [])[:500]
        if isinstance(row, dict) and on_assessed_host(row.get("url"))
    ]
    asset_map = {**cmap, "api_endpoints": api_eps,
                 "api_samples": api_samples, "forms": forms,
                 "discovered_links": link_rows}
    _merge_asset_inventory(asset, asset_map)
    js_files = list(cmap.get("js_files") or [])

    scoped_host = host if source == "scoped_assessment" else None
    n = ingest_urls_for_asset(
        db, organization_id, asset, pages + [
            {"url": row["url"], "method": "GET",
             "parameters": row.get("query_keys") or []}
            for row in link_rows
        ] + js_endpoints + js_files,
        source=source, asset_host_override=scoped_host,
    )

    api_raw: List[Dict[str, Any]] = []
    scheme = urlsplit(str(cmap.get("scope") or cmap.get("target") or "")).scheme or "https"
    for e in api_eps:
        if isinstance(e, dict):
            path = e.get("path") or ""
            ehost = (assessed_origin.netloc if source == "scoped_assessment"
                     else e.get("host") or host)
            method = e.get("method") or "GET"
            url = path if str(path).startswith("http") else f"{scheme}://{ehost}{path if str(path).startswith('/') else '/' + str(path)}"
            api_raw.append({"url": url, "method": method,
                            "status": e.get("status"),
                            "parameters": e.get("query_keys") or []})
        elif e:
            api_raw.append({"url": str(e), "method": "GET"})
    n += ingest_urls_for_asset(
        db, organization_id, asset, api_raw, source=source, force_api=True,
        asset_host_override=scoped_host,
    )

    n += ingest_urls_for_asset(
        db, organization_id, asset, third, source=source, force_kind=KIND_EXTERNAL,
        asset_host_override=scoped_host,
    )

    form_urls = []
    for f in forms:
        if not isinstance(f, dict):
            continue
        action = f.get("action") or f.get("page") or ""
        if action:
            form_urls.append(
                {
                    "url": action,
                    "method": (f.get("method") or "POST").upper(),
                    "has_login": bool(
                        classify_flags(action).get("has_login")
                        or any(
                            LOGIN_RE.search(str(i or ""))
                            for i in (f.get("inputs") or [])
                        )
                    ),
                }
            )
    if form_urls:
        n += ingest_urls_for_asset(
            db, organization_id, asset, form_urls, source=source,
            asset_host_override=scoped_host,
        )
    try:
        from app.services.rest_inventory_service import (
            fetch_and_store_spec,
            looks_like_spec_url,
            merge_rest_endpoints,
            rest_rows_from_capability_map,
        )

        merge_rest_endpoints(
            asset,
            rest_rows_from_capability_map(asset_map),
            source="vespasian" if source in ("interceptor", "deep_crawl") else source,
        )
        spec_candidates = (
            [] if source == "scoped_assessment" else
            list(cmap.get("pages_visited") or []) +
            list(cmap.get("js_endpoints") or []) +
            list(cmap.get("api_endpoints") or [])
        )
        for blob in spec_candidates:
            text = blob.get("path") if isinstance(blob, dict) else blob
            if looks_like_spec_url(str(text or "")):
                url = str(blob.get("url") or text) if isinstance(blob, dict) else str(blob)
                if not url.startswith("http"):
                    url = (asset.live_url or f"https://{asset.value}").rstrip("/") + "/" + url.lstrip("/")
                fetch_and_store_spec(asset, url, source="openapi")
    except Exception as e:
        logger.debug("rest inventory from capability map skipped: %s", e)
    try:
        from app.services.app_graph import sync_asset_graph

        sync_asset_graph(db, organization_id, asset, cmap, brain=brain, live=live_graph,
                         session_id=session_id)
    except Exception as e:
        logger.warning("app graph sync skipped: %s", e)
    return n


def persist_capability_map_safe(
    organization_id: Optional[int],
    cmap: Optional[Dict[str, Any]],
    *,
    source: str = "interceptor",
    db: Optional[Session] = None,
    asset_id: Optional[int] = None,
    brain: Optional[Dict[str, Any]] = None,
    live_graph: Optional[Dict[str, Any]] = None,
    session_id: str = "",
) -> int:
    if not organization_id or not cmap:
        return 0
    own = db is None
    try:
        if own:
            from app.db.database import SessionLocal

            db = SessionLocal()
        n = persist_capability_map(db, int(organization_id), cmap, source=source, asset_id=asset_id,
                                   brain=brain, live_graph=live_graph, session_id=session_id)
        if own:
            db.commit()
        return n
    except Exception as e:
        logger.warning("sitemap capability-map persist failed: %s", e)
        if own and db is not None:
            try:
                db.rollback()
            except Exception:
                pass
        return 0
    finally:
        if own and db is not None:
            try:
                db.close()
            except Exception:
                pass


def persist_js_review_safe(
    organization_id: Optional[int], session_id: Optional[str],
    script_url: str, summary: Dict[str, Any], evidence_id: str,
) -> bool:
    """Attach a value-free JS scan receipt to its scoped asset."""
    if not organization_id or not session_id:
        return False
    parts = urlsplit(str(script_url or ""))
    if (len(str(script_url or "")) > 1024 or
            parts.scheme not in {"http", "https"} or not parts.hostname or
            parts.username or parts.password or parts.query or parts.fragment):
        return False
    from app.db.database import SessionLocal
    from app.models.scoped_assessment_run import ScopedAssessmentRun

    db = None
    try:
        db = SessionLocal()
        binding = db.query(ScopedAssessmentRun).filter_by(
            organization_id=int(organization_id), session_id=session_id,
        ).first()
        if binding is None or binding.allowed_origin != f"{parts.scheme}://{parts.netloc}":
            return False
        asset = db.query(Asset).filter(
            Asset.id == binding.asset_id,
            Asset.organization_id == int(organization_id),
        ).first()
        if asset is None:
            return False
        counts = summary.get("counts") or {}
        safe_counts = {
            key: max(0, min(10_000, int(counts.get(key) or 0)))
            for key in ("gitleaks", "regex", "client_signing")
        }
        status = str(summary.get("status") or "")
        if status not in {"tested_clean", "in_focus", "inconclusive"}:
            return False
        metadata = dict(asset.metadata_ or {})
        reviews = [row for row in (metadata.get("assessment_js_reviews") or [])
                   if isinstance(row, dict) and row.get("url") != script_url]
        reviews.append({
            "url": script_url[:512], "status": status,
            "counts": safe_counts, "evidence_id": str(evidence_id or "")[:64],
            "observed_at": datetime.utcnow().isoformat(),
        })
        metadata["assessment_js_reviews"] = reviews[-160:]
        asset.metadata_ = metadata
        if script_url not in (asset.js_files or []):
            asset.js_files = (list(asset.js_files or []) + [script_url])[:500]
        db.commit()
        return True
    except Exception:
        logger.warning("scoped JS review asset persist failed", exc_info=True)
        if db is not None:
            db.rollback()
        return False
    finally:
        if db is not None:
            db.close()


def mark_secrets_on_urls(
    db: Session,
    organization_id: int,
    urls: Iterable[str],
    *,
    source: str = "js_recon",
) -> int:
    n = 0
    by_host: Dict[str, List[str]] = {}
    for u in urls:
        parsed = parse_discovered_url(str(u))
        if not parsed:
            continue
        by_host.setdefault(parsed["host"], []).append(parsed["url"])
    for host, host_urls in by_host.items():
        asset = find_asset_for_host(db, organization_id, host)
        if not asset:
            continue
        n += ingest_urls_for_asset(
            db, organization_id, asset, host_urls, source=source, has_secrets=True
        )
    return n


def link_screenshot(
    db: Session,
    asset: Asset,
    url: str,
    *,
    screenshot_id: Optional[int],
    http_status: Optional[int] = None,
    response_title: Optional[str] = None,
    source: str = "screenshot",
) -> int:
    return ingest_urls_for_asset(
        db,
        asset.organization_id,
        asset,
        [url],
        source=source,
        http_status=http_status,
        response_title=response_title,
        screenshot_id=screenshot_id,
    )


def hydrate_from_asset_json(db: Session, asset: Asset) -> int:
    """One-shot backfill from legacy asset.endpoints / login_portals JSON."""
    existing = (
        db.query(SitemapEntry.id)
        .filter(SitemapEntry.asset_id == asset.id)
        .limit(1)
        .first()
    )
    if existing:
        return 0
    n = 0
    org_id = asset.organization_id
    endpoints = list(asset.endpoints or [])
    if endpoints:
        n += ingest_urls_for_asset(db, org_id, asset, endpoints, source="legacy_endpoints")
    portals = list(asset.login_portals or [])
    if portals:
        n += ingest_urls_for_asset(
            db, org_id, asset, portals, source="login_portal", has_login=True
        )
    js_files = list(asset.js_files or [])
    if js_files:
        n += ingest_urls_for_asset(db, org_id, asset, js_files, source="legacy_js")
    return n


def entries_for_asset(
    db: Session,
    asset_id: int,
    *,
    kind: Optional[str] = None,
    secrets: Optional[bool] = None,
    login: Optional[bool] = None,
    sso: Optional[bool] = None,
    screenshots: Optional[bool] = None,
    response: Optional[bool] = None,
    search: Optional[str] = None,
    limit: int = 5000,
) -> List[SitemapEntry]:
    q = db.query(SitemapEntry).filter(SitemapEntry.asset_id == asset_id)
    if kind:
        q = q.filter(SitemapEntry.kind == kind)
    if secrets is True:
        q = q.filter(SitemapEntry.has_secrets.is_(True))
    if login is True:
        q = q.filter(SitemapEntry.has_login.is_(True))
    if sso is True:
        q = q.filter(SitemapEntry.has_sso.is_(True))
    if screenshots is True:
        q = q.filter(SitemapEntry.screenshot_count > 0)
    if response is True:
        q = q.filter(SitemapEntry.http_status.isnot(None))
    if search:
        like = f"%{search.strip()}%"
        q = q.filter(
            (SitemapEntry.path.ilike(like))
            | (SitemapEntry.url.ilike(like))
            | (SitemapEntry.host.ilike(like))
        )
    return (
        q.order_by(SitemapEntry.kind, SitemapEntry.path)
        .limit(max(1, min(limit, 20000)))
        .all()
    )


def summarize_entries(entries: Sequence[SitemapEntry]) -> Dict[str, int]:
    return {
        "sitemap": sum(1 for e in entries if e.kind == KIND_SITEMAP),
        "api": sum(1 for e in entries if e.kind == KIND_API),
        "external": sum(1 for e in entries if e.kind == KIND_EXTERNAL),
        "secrets": sum(1 for e in entries if e.has_secrets),
        "login": sum(1 for e in entries if e.has_login),
        "sso": sum(1 for e in entries if e.has_sso),
        "screenshots": sum(1 for e in entries if (e.screenshot_count or 0) > 0),
        "with_response": sum(1 for e in entries if e.http_status is not None),
        "total": len(entries),
    }
