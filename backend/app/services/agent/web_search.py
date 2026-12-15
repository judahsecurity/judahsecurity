"""Web search backends for the agent's research tool (parity P43).

``web_search`` used to call Tavily with ``TAVILY_API_KEY`` from the process
environment. Now each organization picks a backend and stores its own key
(encrypted, ``agent_traffic_settings``); the environment keys remain the
fallback. Backends implement ``SearchBackend.search`` and register in
``BACKENDS``; Tavily, Brave and (f6) a keyless DuckDuckGo HTML backend ship
here. A keyless backend is used only when the organization selects it: it is
never picked automatically, so choosing no backend keeps the old behaviour.

Search traffic is research egress, not target traffic: it never goes through
the assessment transport. If the organization selected an "LLM/search egress"
proxy from its proxy pool, search requests use it; otherwise they connect
through ``pinned_transport`` (public addresses only).
"""

from __future__ import annotations

import asyncio
from dataclasses import dataclass
from html.parser import HTMLParser
from typing import Any, Optional
from urllib.parse import parse_qs, urlsplit

import httpx

TIMEOUT_SECONDS = 30.0


class SearchError(RuntimeError):
    pass


@dataclass
class SearchHit:
    title: str
    url: str
    content: str


class SearchBackend:
    name = ""
    env_setting = ""
    requires_key = True

    async def search(self, client: httpx.AsyncClient, key: str, query: str,
                     max_results: int) -> list[SearchHit]:
        raise NotImplementedError


class TavilyBackend(SearchBackend):
    name = "tavily"
    env_setting = "TAVILY_API_KEY"

    async def search(self, client, key, query, max_results):
        response = await client.post("https://api.tavily.com/search", json={
            "api_key": key, "query": query, "search_depth": "basic", "max_results": max_results})
        if response.status_code >= 400:
            raise SearchError(f"Tavily answered HTTP {response.status_code}")
        data = response.json()
        return [SearchHit(str(h.get("title") or ""), str(h.get("url") or ""),
                          str(h.get("content") or "")) for h in data.get("results") or []]


class BraveBackend(SearchBackend):
    name = "brave"
    env_setting = "BRAVE_SEARCH_API_KEY"

    async def search(self, client, key, query, max_results):
        response = await client.get(
            "https://api.search.brave.com/res/v1/web/search",
            params={"q": query, "count": max_results},
            headers={"Accept": "application/json", "X-Subscription-Token": key})
        if response.status_code >= 400:
            raise SearchError(f"Brave Search answered HTTP {response.status_code}")
        data = response.json()
        results = ((data.get("web") or {}).get("results")) or []
        return [SearchHit(str(h.get("title") or ""), str(h.get("url") or ""),
                          str(h.get("description") or "")) for h in results]


MAX_TITLE = 300
MAX_SNIPPET = 1000
MAX_HTML = 2 * 1024 * 1024
DDG_HTML_URL = "https://html.duckduckgo.com/html/"


def _ddg_target(href: str) -> str:
    """The result URL behind a DuckDuckGo link (``/l/?uddg=...`` redirect or direct)."""
    href = (href or "").strip()
    if href.startswith("//"):
        href = "https:" + href
    try:
        parts = urlsplit(href)
    except ValueError:
        return ""
    host = (parts.hostname or "").lower()
    if host.endswith("duckduckgo.com"):
        if parts.path.startswith("/y.js"):
            return ""  # sponsored result
        target = (parse_qs(parts.query).get("uddg") or [""])[0]
        if not target:
            return ""
        href = target
        try:
            parts = urlsplit(href)
        except ValueError:
            return ""
    if parts.scheme not in ("http", "https") or not parts.hostname:
        return ""
    return href


class _DdgParser(HTMLParser):
    """Collects ``result__a`` links and ``result__snippet`` text; tolerant of markup drift.

    Results inside a ``result--ad`` block (sponsored) are dropped."""

    _VOID = {"br", "img", "hr", "input", "meta", "link", "wbr", "source"}

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.hits: list[dict] = []
        self._field: Optional[str] = None
        self._depth = 0
        self._divs: list[bool] = []

    @staticmethod
    def _classes(attrs) -> set:
        for key, value in attrs:
            if key == "class" and value:
                return set(value.split())
        return set()

    def handle_starttag(self, tag, attrs):
        classes = self._classes(attrs)
        if tag == "div":
            self._divs.append(bool(classes & {"result--ad", "result--ad--small"}))
        if tag in self._VOID:
            if tag == "br":
                self.handle_data(" ")
            return
        if self._field is not None:
            self._depth += 1
            return
        if tag == "a" and "result__a" in classes:
            href = dict(attrs).get("href") or ""
            ad = any(self._divs)
            self.hits.append({"url": "" if ad else _ddg_target(href), "title": "", "content": ""})
            self._field, self._depth = "title", 0
        elif "result__snippet" in classes and self.hits:
            self._field, self._depth = "content", 0

    def handle_endtag(self, tag):
        if tag == "div" and self._divs:
            self._divs.pop()
        if tag in self._VOID or self._field is None:
            return
        if self._depth == 0:
            self._field = None
        else:
            self._depth -= 1

    def handle_data(self, data):
        if self._field is None or not self.hits:
            return
        hit = self.hits[-1]
        limit = MAX_TITLE if self._field == "title" else MAX_SNIPPET
        if len(hit[self._field]) < limit:
            hit[self._field] = (hit[self._field] + data)[:limit]


def parse_duckduckgo_html(html: str, max_results: int = 10) -> list[SearchHit]:
    """Search hits from a DuckDuckGo HTML results page (defensive: never raises)."""
    parser = _DdgParser()
    try:
        parser.feed((html or "")[:MAX_HTML])
        parser.close()
    except Exception:
        pass
    out: list[SearchHit] = []
    seen: set = set()
    for hit in parser.hits:
        url = hit["url"]
        if not url or url in seen:
            continue
        seen.add(url)
        out.append(SearchHit(" ".join(hit["title"].split()), url, " ".join(hit["content"].split())))
        if len(out) >= max_results:
            break
    return out


class DuckDuckGoBackend(SearchBackend):
    """Keyless: the public HTML results page. Best effort (it may rate-limit or
    challenge automated clients); selected explicitly per organization."""

    name = "duckduckgo"
    env_setting = ""
    requires_key = False

    async def search(self, client, key, query, max_results):
        response = await client.post(
            DDG_HTML_URL, data={"q": query, "kl": "wt-wt"},
            headers={"Accept": "text/html", "User-Agent": "Mozilla/5.0 (compatible; research)"})
        if response.status_code >= 400 or response.status_code == 202:
            raise SearchError(f"DuckDuckGo answered HTTP {response.status_code} "
                              "(rate limited or challenged; try again later)")
        text = response.text[:MAX_HTML]
        hits = parse_duckduckgo_html(text, max_results)
        if not hits and "anomaly" in text.lower():
            raise SearchError("DuckDuckGo challenged the request (automated traffic check)")
        return hits


BACKENDS: dict[str, SearchBackend] = {
    b.name: b for b in (TavilyBackend(), BraveBackend(), DuckDuckGoBackend())}


def _env_key(backend: SearchBackend) -> str:
    from app.core.config import settings

    if not backend.env_setting:
        return ""
    return str(getattr(settings, backend.env_setting, "") or "")


def env_configured() -> bool:
    return any(_env_key(b) for b in BACKENDS.values())


def resolve(config: dict) -> tuple[Optional[SearchBackend], str, str]:
    """(backend, key, proxy) for an organization's search config dict."""
    keys = config.get("keys") or {}
    chosen = str(config.get("backend") or "")
    if chosen in BACKENDS and not BACKENDS[chosen].requires_key:
        return BACKENDS[chosen], "", str(config.get("proxy") or "")
    order = [chosen] if chosen else []
    order += [name for name in BACKENDS if name not in order]
    for name in order:
        backend = BACKENDS.get(str(name or ""))
        if backend is None or not backend.requires_key:
            continue
        key = str(keys.get(backend.name) or "") or _env_key(backend)
        if key:
            return backend, key, str(config.get("proxy") or "")
    return None, "", ""


async def org_config(organization_id: Any) -> dict:
    from app.services.agent.traffic_shaping_store import search_config

    return await asyncio.to_thread(search_config, organization_id)


async def available(organization_id: Any) -> bool:
    if env_configured():
        return True
    backend, _key, _proxy = resolve(await org_config(organization_id))
    return backend is not None


def _client(proxy: str) -> httpx.AsyncClient:
    options: dict = {"timeout": TIMEOUT_SECONDS}
    if not proxy:
        # g2: backends are public vendor APIs; connect only to public addresses
        # (judged at connect time, so a rebinding answer is never used).
        from app.services.pinned_transport import Pinner, enabled, pinned_client, public_only

        if enabled():
            return pinned_client(Pinner(public_only(), label="web search"), asynchronous=True,
                                 **options)
    if proxy:
        import inspect

        argument = "proxy" if "proxy" in inspect.signature(httpx.AsyncClient).parameters else "proxies"
        options[argument] = proxy
    return httpx.AsyncClient(**options)


async def run_search(backend: SearchBackend, key: str, query: str, max_results: int = 5,
                     *, proxy: str = "") -> list[SearchHit]:
    async with _client(proxy) as client:
        return await backend.search(client, key, query, max(1, min(10, int(max_results))))


async def search(organization_id: Any, query: str, max_results: int = 5) -> tuple[str, list]:
    """(backend name, hits) with the organization's backend; SearchError if none."""
    backend, key, proxy = resolve(await org_config(organization_id))
    if backend is None:
        raise SearchError("Web search is not configured: choose a backend and add its API key "
                          "in Settings > Traffic & network (or set TAVILY_API_KEY).")
    return backend.name, await run_search(backend, key, query, max_results, proxy=proxy)
