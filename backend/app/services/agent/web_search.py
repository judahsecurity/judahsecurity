"""Web search backends for the agent's research tool (parity P43).

``web_search`` used to call Tavily with ``TAVILY_API_KEY`` from the process
environment. Now each organization picks a backend and stores its own key
(encrypted, ``agent_traffic_settings``); the environment keys remain the
fallback. Backends implement ``SearchBackend.search`` and register in
``BACKENDS``; Tavily and Brave ship here.

Search traffic is research egress, not target traffic: it never goes through
the assessment transport. If the organization selected an "LLM/search egress"
proxy from its proxy pool, search requests use it; otherwise they connect
through ``pinned_transport`` (public addresses only).
"""

from __future__ import annotations

import asyncio
from dataclasses import dataclass
from typing import Any, Optional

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


BACKENDS: dict[str, SearchBackend] = {b.name: b for b in (TavilyBackend(), BraveBackend())}


def _env_key(backend: SearchBackend) -> str:
    from app.core.config import settings

    return str(getattr(settings, backend.env_setting, "") or "")


def env_configured() -> bool:
    return any(_env_key(b) for b in BACKENDS.values())


def resolve(config: dict) -> tuple[Optional[SearchBackend], str, str]:
    """(backend, key, proxy) for an organization's search config dict."""
    keys = config.get("keys") or {}
    order = [config.get("backend")] if config.get("backend") else []
    order += [name for name in BACKENDS if name not in order]
    for name in order:
        backend = BACKENDS.get(str(name or ""))
        if backend is None:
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
