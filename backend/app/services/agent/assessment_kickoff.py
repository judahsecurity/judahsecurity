"""
Fast assessment kickoff — give the agent early signal before the long crawl.

When the user pastes a URL, we immediately:
  1. Probe reachability / status / title
  2. Fingerprint the homepage with local Wappalyzer + WhatRuns (both)
  3. Fetch robots.txt + sitemap.xml (bounded)
  4. Probe a tiny set of high-value paths (login, reset, admin, swagger, .git)

This runs in seconds, emits thinking heartbeats, and injects a compact brief
into agent state so the LLM is not planning blind while Interceptor starts.
"""

from __future__ import annotations

import asyncio
import logging
import re
from typing import Any, Callable, Dict, List, Optional, Sequence
from urllib.parse import urljoin, urlparse

logger = logging.getLogger(__name__)

_QUICK_PATHS = (
    "robots.txt",
    "sitemap.xml",
    "login",
    "signin",
    "account/login",
    "password/reset",
    "forgot-password",
    "admin",
    "wp-admin",
    "wp-json",
    "wp-json/wp/v2/users",
    "xmlrpc.php",
    "swagger",
    "swagger.json",
    "openapi.json",
    "api/schema",
    ".git/config",
    ".well-known/security.txt",
)

_APPSMITH_PATHS = (
    "user/login",
    "api/v1/tenants/current",
    "api/v1/users/me",
    "api/v1/applications",
)

# Only probed when the seed host is *.azurecr.io — never globally.
_ACR_PATHS = (
    "oauth2/token?service={host}&scope=registry:catalog:*",
    "v2/_catalog?n=50",
)

_ROOT_BODY_LIMIT = 250_000
_PATH_BODY_LIMIT = 2_000
_WHATRUNS_TIMEOUT_SEC = 8.0
_EMPTY_SURFACE_RE = re.compile(
    r"\b(404|not found|doesn'?t exist|does not exist|page not found|cannot get)\b",
    re.I,
)


def root_needs_dir_brute(hits: Sequence[Dict[str, Any]]) -> bool:
    """404 / forbidden / empty root → directory brute-force is mandatory."""
    root = next((h for h in hits if h.get("kind") == "root"), hits[0] if hits else None)
    if not root:
        return False
    try:
        status = int(root.get("status") or 0)
    except (TypeError, ValueError):
        status = 0
    if status in (404, 403, 410):
        return True
    blob = f"{root.get('title') or ''} {root.get('snippet') or ''}"
    if _EMPTY_SURFACE_RE.search(blob):
        return True
    try:
        size = int(root.get("bytes") or 0)
    except (TypeError, ValueError):
        size = 0
    return bool(status == 200 and size < 180 and not (root.get("title") or "").strip())


def _normalize_base(url: str) -> str:
    u = (url or "").strip()
    if not u:
        return ""
    if not u.startswith("http"):
        u = f"https://{u}"
    parsed = urlparse(u)
    return f"{parsed.scheme}://{parsed.netloc}"


def _tech_label(name: str, version: Optional[str] = None) -> str:
    name = (name or "").strip()
    version = (version or "").strip()
    if version and version.lower() not in name.lower():
        return f"{name}:{version}"
    return name


def merge_tech_labels(
    wappalyzer: Sequence[Any],
    whatruns: Sequence[Any],
) -> List[str]:
    """Prefer versioned Wappalyzer labels; keep WhatRuns-only apps."""
    by_key: Dict[str, str] = {}
    for tech in wappalyzer or []:
        name = getattr(tech, "name", None) or (tech.get("name") if isinstance(tech, dict) else "")
        version = getattr(tech, "version", None) or (tech.get("version") if isinstance(tech, dict) else None)
        slug = (getattr(tech, "slug", None) or str(name).lower())
        if not name:
            continue
        by_key[str(slug).lower()] = _tech_label(str(name), version)
    for tech in whatruns or []:
        name = getattr(tech, "name", None) or (tech.get("name") if isinstance(tech, dict) else "")
        slug = (getattr(tech, "slug", None) or str(name).lower())
        if not name:
            continue
        key = str(slug).lower()
        if key not in by_key:
            by_key[key] = _tech_label(str(name))
    return sorted(by_key.values(), key=str.lower)


async def _emit(thought: str) -> None:
    try:
        from app.services.agent.orchestrator import _status_callback_var

        cb = _status_callback_var.get(None)
        if not cb:
            return
        maybe = cb({"type": "thinking", "phase": "informational", "thought": thought[:500]})
        if asyncio.iscoroutine(maybe):
            await maybe
    except Exception:
        pass


_MAX_REDIRECTS = 5
_REDIRECT_STATUSES = (301, 302, 303, 307, 308)

HopCheck = Callable[[str], Optional[str]]
Recorder = Callable[[Dict[str, Any]], Any]


def same_host_check(seed_url: str) -> HopCheck:
    """Default hop check: only the seed's own host (exact, no subdomains)."""
    seed_host = (urlparse(seed_url).hostname or "").lower().rstrip(".")

    def check(url: str) -> Optional[str]:
        host = (urlparse(url).hostname or "").lower().rstrip(".")
        if host and host == seed_host:
            return None
        return f"{host or '?'} is not the kickoff seed host"

    return check


def _hop_refusal(url: str, check: Optional[HopCheck]) -> Optional[str]:
    """Why a redirect target must not be fetched, or None."""
    try:
        parsed = urlparse(url)
    except ValueError:
        return "unparsable redirect target"
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        return "redirect target is not an absolute http(s) URL"
    if parsed.username or parsed.password:
        return "redirect target carries credentials"
    if check is None:
        return "no scope check configured"
    try:
        return check(url)
    except Exception as exc:  # a scope check that raises refuses
        return str(exc)[:200] or type(exc).__name__


async def _record(recorder: Optional[Recorder], url: str, resp: Any, text: str) -> None:
    """Record one kickoff exchange like other agent traffic (best effort)."""
    if recorder is None:
        return
    try:
        headers = {str(k).lower(): str(v) for k, v in (getattr(resp, "headers", None) or {}).items()}
    except Exception:
        headers = {}
    exchange = {
        "request": {"method": "GET", "url": url, "identity": "anonymous",
                    "headers": {"user-agent": _default_user_agent()}, "body": "", "body_len": 0},
        "response": {"status": int(getattr(resp, "status_code", 0) or 0),
                     "url": str(getattr(resp, "url", url)), "headers": headers,
                     "body": text, "body_preview": text[:4000], "length": len(text)},
        "source": "assessment_kickoff",
    }
    try:
        result = recorder(exchange)
        if asyncio.iscoroutine(result):
            await result
    except Exception as exc:
        logger.debug("kickoff exchange not recorded: %s", exc)


async def _get_capped(client: Any, url: str, *, timeout: float, body_limit: int) -> tuple:
    """GET ``url`` and read at most ``body_limit`` characters of its body.

    q5: the body is streamed and reading stops at the cap (a few bytes over,
    for a multi-byte character cut at the edge), so a target answering with
    a huge or endless body cannot hold the kickoff or its memory. Clients
    without ``stream`` (test doubles) keep the plain ``get``."""
    stream = getattr(client, "stream", None)
    if stream is None:
        resp = await client.get(url, follow_redirects=False, timeout=timeout)
        try:
            return resp, (resp.text or "")[:body_limit]
        except Exception:
            return resp, ""
    byte_cap = body_limit * 4 + 4  # UTF-8: at most four bytes a character
    async with stream("GET", url, follow_redirects=False, timeout=timeout) as resp:
        chunks, size = [], 0
        try:
            async for chunk in resp.aiter_bytes():
                chunks.append(chunk)
                size += len(chunk)
                if size >= byte_cap:
                    break
        except Exception:
            pass
    raw = b"".join(chunks)[:byte_cap]
    encoding = getattr(resp, "charset_encoding", None) or "utf-8"
    try:
        text = raw.decode(encoding, errors="replace")
    except LookupError:
        text = raw.decode("utf-8", errors="replace")
    return resp, text[:body_limit]


async def _fetch(
    client: Any,
    url: str,
    *,
    timeout: float = 8.0,
    body_limit: int = _PATH_BODY_LIMIT,
    keep_headers: bool = False,
    hop_check: Optional[HopCheck] = None,
    recorder: Optional[Recorder] = None,
) -> Dict[str, Any]:
    try:
        current = url
        redirect_blocked = ""
        resp = None
        text = ""
        for hop in range(_MAX_REDIRECTS + 1):
            # Redirects are followed by hand so every hop is scope checked;
            # the transport judges each connection's address (never-list, RoE).
            resp, text = await _get_capped(client, current, timeout=timeout,
                                           body_limit=max(0, int(body_limit)))
            await _record(recorder, current, resp, text)
            status = int(getattr(resp, "status_code", 0) or 0)
            location = ""
            try:
                location = str(resp.headers.get("location") or "")
            except Exception:
                location = ""
            if status not in _REDIRECT_STATUSES or not location:
                break
            nxt = urljoin(str(getattr(resp, "url", current) or current), location.strip())
            why = _hop_refusal(nxt, hop_check)
            if why:
                redirect_blocked = f"redirect to {nxt[:200]} not followed: {why}"
                break
            if hop == _MAX_REDIRECTS:
                redirect_blocked = "too many redirects"
                break
            current = nxt
        title = ""
        m = re.search(r"<title[^>]*>([^<]{1,120})</title>", text, re.I)
        if m:
            title = re.sub(r"\s+", " ", m.group(1)).strip()
        ctype = ""
        product = ""
        try:
            ctype = str(resp.headers.get("content-type") or "")
            if resp.headers.get("x-appsmith-request-id"):
                product = "appsmith"
        except Exception:
            pass
        out: Dict[str, Any] = {
            "url": str(resp.url),
            "status": int(resp.status_code),
            "title": title,
            "bytes": len(text),
            "snippet": re.sub(r"\s+", " ", text)[:180] if text else "",
            "content_type": ctype,
        }
        if redirect_blocked:
            out["redirect_blocked"] = redirect_blocked
        if product:
            out["product"] = product
        if keep_headers:
            out["body"] = text
            out["headers"] = {str(k).lower(): str(v) for k, v in resp.headers.items()}
            cookies: Dict[str, str] = {}
            try:
                cookies = {c.name: c.value for c in resp.cookies.jar}
            except Exception:
                try:
                    cookies = {k: str(v) for k, v in dict(resp.cookies).items()}
                except Exception:
                    cookies = {}
            out["cookies"] = cookies
        return out
    except Exception as e:
        return {"url": url, "status": 0, "error": str(e)[:120]}


async def _run_wappalyzer(base: str, root: Dict[str, Any]) -> List[Any]:
    try:
        from app.services.wappalyzer_service import get_wappalyzer_service

        svc = get_wappalyzer_service()
        html = root.get("body") or ""
        headers = root.get("headers") or {}
        cookies = root.get("cookies") or {}
        return await asyncio.to_thread(
            svc.analyze_page,
            base + "/",
            html,
            headers,
            cookies,
        )
    except Exception as e:
        logger.warning("kickoff Wappalyzer failed for %s: %s", base, e)
        return []


async def _run_whatruns(base: str) -> List[Any]:
    try:
        from app.services.whatruns_service import WhatRunsService

        host = urlparse(base).netloc
        svc = WhatRunsService(timeout=_WHATRUNS_TIMEOUT_SEC)
        return await asyncio.wait_for(
            svc.detect_technologies(host, base + "/"),
            timeout=_WHATRUNS_TIMEOUT_SEC,
        )
    except Exception as e:
        logger.warning("kickoff WhatRuns failed for %s: %s", base, e)
        return []


def is_spa_shell(hit: Dict[str, Any], root: Optional[Dict[str, Any]]) -> bool:
    """SPA catch-all: same HTML 200 as /, so /wp-json is not WordPress."""
    if not hit or (hit.get("status") or 0) != 200:
        return False
    ctype = str(hit.get("content_type") or "").lower()
    if any(tok in ctype for tok in ("json", "javascript", "text/plain", "text/xml", "application/xml")):
        return False
    snippet = str(hit.get("snippet") or "")
    if snippet.lstrip().startswith("{") or snippet.lstrip().startswith("["):
        return False
    root = root or {}
    root_title = str(root.get("title") or "").strip().lower()
    hit_title = str(hit.get("title") or "").strip().lower()
    if root_title and hit_title == root_title:
        return True
    root_snip = str(root.get("snippet") or "")[:60]
    if root_snip and snippet[:60] == root_snip:
        return True
    return bool(ctype.startswith("text/html") and "<!doctype html" in snippet.lower()[:80])


def wordpress_really_in_play(
    hits: Sequence[Dict[str, Any]],
    technologies: Sequence[Any],
) -> bool:
    """WordPress only from tech or a non-SPA response on a WP path."""
    if any("wordpress" in str(t).lower() for t in technologies or []):
        return True
    root = next((h for h in hits if h.get("kind") == "root"), hits[0] if hits else {})
    blob = f"{root.get('snippet') or ''} {root.get('body') or ''}"
    if re.search(r"wp-content|wp-includes|content=\"WordPress", blob, re.I):
        return True
    for h in hits or []:
        path = str(h.get("path") or "")
        if not re.search(r"wp-admin|wp-json|xmlrpc|wp-login|wp-content", path, re.I):
            continue
        if h.get("spa_shell") or is_spa_shell(h, root):
            continue
        st = int(h.get("status") or 0)
        ctype = str(h.get("content_type") or "").lower()
        snip = str(h.get("snippet") or "")
        if "json" in ctype and st == 200:
            return True
        if st in (301, 302, 401, 403):
            return True
        if "xml-rpc" in snip.lower() or "wordpress" in snip.lower():
            return True
    return False


def _format_tech_line(label: str, techs: Sequence[Any], *, with_version: bool) -> str:
    names: List[str] = []
    for tech in techs or []:
        name = getattr(tech, "name", None) or (tech.get("name") if isinstance(tech, dict) else "")
        version = getattr(tech, "version", None) or (tech.get("version") if isinstance(tech, dict) else None)
        if not name:
            continue
        names.append(_tech_label(str(name), version if with_version else None))
    if not names:
        return f"  Tech ({label}): (none)"
    return f"  Tech ({label}): " + ", ".join(names[:24])


async def run_assessment_kickoff(
    seed_url: str,
    *,
    hop_check: Optional[HopCheck] = None,
    recorder: Optional[Recorder] = None,
) -> Dict[str, Any]:
    """
    Fast parallel probes. Always returns a dict with ``brief`` for the LLM.
    Soft-fails — never raises into the agent loop.

    Requests go through the assessment transport (connect-time pinning:
    never-list, RoE address exclusions, scope-request pins; the assessment
    proxy when configured; environment proxies ignored). A redirect is
    followed only when ``hop_check`` (default: the seed's own host) accepts
    the next URL. ``recorder`` receives each exchange for the session's
    evidence store.
    """
    base = _normalize_base(seed_url)
    empty = {
        "success": False,
        "brief": "",
        "hits": [],
        "technologies": [],
        "tech_by_source": {"wappalyzer": [], "whatruns": []},
        "base": base,
    }
    if not base:
        return empty

    try:
        from app.services.agent.registry_surface import host_is_azurecr

        acr_host = host_is_azurecr(base)
    except Exception:
        acr_host = False

    await _emit(f"Kickoff: probing {base} (status, robots, key paths, tech)…")

    hits: List[Dict[str, Any]] = []
    wapp_techs: List[Any] = []
    wr_techs: List[Any] = []
    try:
        import httpx
    except ImportError:
        return {
            **empty,
            "brief": f"Kickoff skipped (httpx unavailable). Seed: {base}",
        }

    root: Dict[str, Any] = {}
    if hop_check is None:
        hop_check = same_host_check(base)
    seed_refused = _hop_refusal(base + "/", hop_check)
    if seed_refused:
        return {
            **empty,
            "brief": f"Kickoff skipped for {base}: {seed_refused}",
        }
    try:
        from app.services.agent.assessment_proxy import scoped_assessment_options
        from app.services.agent.request_budget import DISCOVERY

        try:
            from app.services.agent.assessment_proxy_bootstrap import (
                ensure_assessment_proxy_ready,
            )

            await ensure_assessment_proxy_ready(base + "/")
        except Exception as exc:
            logger.debug("kickoff proxy readiness: %s", exc)
        # Redirects are followed by hand in _fetch (each hop scope checked and
        # recorded); unverified TLS stays as before unless a proxy is set.
        options = scoped_assessment_options(verify=False, phase=DISCOVERY)
        async with httpx.AsyncClient(
            headers={"User-Agent": _default_user_agent()},
            follow_redirects=False,
            **options,
        ) as client:
            root = await _fetch(
                client,
                base + "/",
                body_limit=_ROOT_BODY_LIMIT,
                keep_headers=True,
                hop_check=hop_check,
                recorder=recorder,
            )
            hits.append({
                "kind": "root",
                "url": root.get("url"),
                "status": root.get("status"),
                "title": root.get("title"),
                "bytes": root.get("bytes"),
                "snippet": root.get("snippet"),
                "error": root.get("error"),
                "content_type": root.get("content_type"),
                "product": root.get("product"),
                "redirect_blocked": root.get("redirect_blocked"),
            })

            async def _one(path: str) -> Dict[str, Any]:
                return {
                    "kind": "path",
                    "path": path,
                    **(await _fetch(client, urljoin(base + "/", path),
                                hop_check=hop_check, recorder=recorder)),
                }

            host_label = urlparse(base).netloc.split(":")[0]
            quick_paths = (
                tuple(p.format(host=host_label) for p in _ACR_PATHS)
                if acr_host
                else _QUICK_PATHS
            )

            path_results, wapp_techs, wr_techs = await asyncio.gather(
                asyncio.gather(*[_one(p) for p in quick_paths]),
                _run_wappalyzer(base, root),
                _run_whatruns(base),
            )
            root_hit = hits[0]
            for r in path_results:
                r["spa_shell"] = is_spa_shell(r, root_hit)
                st = r.get("status") or 0
                if st in (200, 201, 204, 301, 302, 307, 308, 401, 403, 405) or (
                    r.get("path") in ("robots.txt", "sitemap.xml") and st and st < 500
                ):
                    hits.append(r)
            title = str(root_hit.get("title") or "").lower()
            if (
                not acr_host
                and (root_hit.get("product") == "appsmith" or title == "appsmith")
            ):
                extra = await asyncio.gather(*[_one(p) for p in _APPSMITH_PATHS])
                seen = {str(h.get("path") or "") for h in hits}
                for r in extra:
                    r["spa_shell"] = is_spa_shell(r, root_hit)
                    if str(r.get("path") or "") in seen:
                        continue
                    st = r.get("status") or 0
                    if st in (200, 201, 204, 301, 302, 307, 308, 401, 403, 405):
                        hits.append(r)
    except Exception as e:
        logger.warning("assessment kickoff failed: %s", e)
        return {
            **empty,
            "brief": f"Kickoff probe error for {base}: {e}",
        }

    technologies = merge_tech_labels(wapp_techs, wr_techs)
    if acr_host and "Azure Container Registry" not in technologies:
        technologies = ["Azure Container Registry"] + list(technologies)

    root_headers = root.get("headers") if isinstance(root, dict) else {}
    root_body = root.get("body") if isinstance(root, dict) else ""
    passive_products: List[Dict[str, str]] = []
    try:
        from app.services.agent.passive_stack import (
            format_passive_stack,
            parse_passive_stack,
            versioned_products,
        )

        passive_products = parse_passive_stack(root_body or "", root_headers or {})
        for p in versioned_products(passive_products):
            label = f"{p['name']}:{p['version']}"
            if not any(str(t).lower() == label.lower() for t in technologies):
                technologies.append(label)
    except Exception:
        format_passive_stack = None  # type: ignore

    tech_by_source = {
        "wappalyzer": [
            _tech_label(getattr(t, "name", ""), getattr(t, "version", None))
            for t in wapp_techs
            if getattr(t, "name", None)
        ],
        "whatruns": [
            _tech_label(getattr(t, "name", ""), getattr(t, "version", None))
            for t in wr_techs
            if getattr(t, "name", None)
        ],
    }

    lines = [
        f"KICKOFF RECON (fast — before Interceptor crawl) for {base}:",
        f"  Root: status={hits[0].get('status') if hits else '?'} title={hits[0].get('title') if hits else ''}",
        *(
            [f"  Root redirect: {hits[0]['redirect_blocked']}"]
            if hits and hits[0].get("redirect_blocked")
            else []
        ),
        _format_tech_line("wappalyzer", wapp_techs, with_version=True),
        _format_tech_line("whatruns", wr_techs, with_version=False),
    ]
    if passive_products and format_passive_stack:
        lines.append(format_passive_stack(passive_products))
    blob = " ".join(technologies).lower()
    wp_real = wordpress_really_in_play(hits, technologies)
    if acr_host:
        lines.append(
            "  Registry: *.azurecr.io — this is not a website. "
            "Run probe_registry_anonymous (oauth2 token + /v2/_catalog). "
            "Do not Interceptor-crawl, do not ferox, do not docker pull."
        )
    elif wp_real or "wordpress" in blob:
        lines.append(
            "  CMS: WordPress is in-play now — check_cve_applicability on homepage "
            "plugin/core versions (Yoast HTML comment, generator, ?ver=) FIRST, then "
            "REST /wp-json/wp/v2/users and wp-admin hunts. Do not wait on WPScan. "
            "Version-in-range IS a finding."
        )
    spa_shells = [h for h in hits[1:] if h.get("spa_shell")]
    interesting = [
        h for h in hits[1:]
        if (h.get("status") or 0) > 0 and not h.get("spa_shell")
    ]
    if spa_shells:
        lines.append(
            f"  SPA catch-all: {len(spa_shells)} probed paths returned the same HTML as / "
            "(status 200 is not robots/git/WordPress/swagger)."
        )
    products = {str(h.get("product") or "") for h in hits if h.get("product")}
    if "appsmith" in products or (hits and str(hits[0].get("title") or "").lower() == "appsmith"):
        lines.append(
            "  Product: Appsmith (low-code). Login wall + /api/v1 JSON. "
            "A human queues datasource SSRF and query-editor SQLi *after* a session — "
            "not as login-form injection, and not because /wp-json returned HTML 200."
        )
    if interesting:
        lines.append("  Notable paths:")
        for h in interesting[:25]:
            path = h.get("path") or urlparse(h.get("url") or "").path
            ctype = str(h.get("content_type") or "").split(";")[0]
            lines.append(
                f"    [{h.get('status')}] /{path}"
                + (f" {ctype}" if ctype else "")
                + (f" — {h.get('title')}" if h.get("title") else "")
            )
    else:
        lines.append("  No distinct high-value paths from the quick list (still run Interceptor).")

    robots = next((h for h in hits if h.get("path") == "robots.txt" and h.get("status") == 200), None)
    if robots and robots.get("snippet") and not robots.get("spa_shell"):
        lines.append(f"  robots.txt snippet: {robots['snippet'][:240]}")

    needs_dirs = False if acr_host else root_needs_dir_brute(hits)
    root_status = hits[0].get("status") if hits else None
    if acr_host:
        host_label = urlparse(base).netloc.split(":")[0]
        lines.append(
            f"NEXT: probe_registry_anonymous(host='{host_label}') — unauth oauth2 "
            "token + catalog names. Do not crawl, ferox, or docker pull. "
            "If verdict=SUBMIT, create_finding High."
        )
    elif needs_dirs:
        lines.append(
            "  EMPTY/404 SURFACE: this is not 'no vulns'. Bounded directory brute-force "
            "(ferox/ffuf + app-dirs-common.txt) is mandatory, then parameter mining on "
            "anything that answers. Do not complete after fingerprinting."
        )
        lines.append(
            "NEXT: spawn_recon_workers(pack='enrich') is already starting (ferox+katana) → "
            "execute_interceptor/deep_crawl → ingest_urls_into_map → discover_parameters/"
            "arjun → sync_engagement_brain → fireteam_dispatch(specialists='auto')."
        )
    else:
        lines.append(
            "NEXT: execute_interceptor (attaches to early-queued crawl if workers were online) → "
            "spawn_recon_workers(pack='enrich') for ferox+katana → ingest_urls_into_map → "
            "discover_parameters on live URLs → sync_engagement_brain → "
            "fireteam_dispatch(specialists='auto'). Do not complete after recon."
        )
    brief = "\n".join(lines)
    try:
        from app.services.agent.page_assessment import assess_page

        pre = assess_page(
            None,
            kickoff={
                "brief": brief,
                "hits": hits,
                "technologies": technologies,
                "needs_dir_brute": needs_dirs,
            },
        )
        if pre.get("brief"):
            brief = brief + "\n\n" + pre["brief"]
    except Exception:
        pre = {}
    await _emit(
        f"Kickoff done — {len(interesting)} interesting paths, "
        f"{len(technologies)} technologies; start Interceptor next."
    )
    return {
        "success": True,
        "brief": brief,
        "hits": hits,
        "base": base,
        "technologies": technologies,
        "tech_by_source": tech_by_source,
        "passive_stack": passive_products,
        "root_status": root_status,
        "needs_dir_brute": needs_dirs,
        "assessment": pre,
    }


def _default_user_agent() -> str:
    from app.services.agent.traffic_shaping import default_user_agent

    return default_user_agent()
