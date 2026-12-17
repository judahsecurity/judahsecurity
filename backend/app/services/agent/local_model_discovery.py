"""Find OpenAI-compatible model servers running on operator-approved hosts.

Settings > "Detect local models" calls this to list local gateways (Ollama,
LM Studio, vLLM, llama.cpp, LiteLLM, ...) with the models they serve, so an
admin can pick one instead of typing a base URL.

Safety rules:

- Only hosts from ``LOCAL_MODEL_DISCOVERY_HOSTS`` (default loopback plus
  ``host.docker.internal``) and the host of the operator's ``OLLAMA_BASE_URL``
  are probed, and only on the fixed ports of the catalog below. Nothing in the
  request chooses a host or port, so the endpoint cannot be turned into SSRF.
- Probes carry no credentials: no API key, no environment proxy or ``.netrc``
  (``trust_env=False``), no redirects, a ~700 ms timeout and a 256 KiB body cap.
- A 401/403 still proves a gateway is listening; it is reported as detected
  with ``auth_required`` and no model list.

Idea borrowed from ARTEX-Ultra's local gateway catalog
(server/local_gateways.go); this is an independent implementation.
"""

from __future__ import annotations

import asyncio
import ipaddress
import json
import logging
import re
from collections.abc import Iterable
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlparse

import httpx

from app.core.config import settings

logger = logging.getLogger(__name__)

_BODY_CAP = 256 * 1024
_MAX_MODELS = 200
_HOSTNAME = re.compile(r"^(?=.{1,253}$)[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$")


@dataclass(frozen=True)
class Gateway:
    id: str
    name: str
    port: int
    provider: str = "openai_compatible"  # router provider string where one exists
    probe_path: str = "/v1/models"
    api_path: str = "/v1"


# Products sharing a port are probed once and reported together.
GATEWAY_CATALOG: tuple[Gateway, ...] = (
    Gateway("ollama", "Ollama", 11434, provider="ollama", probe_path="/api/tags"),
    Gateway("lm-studio", "LM Studio", 1234),
    Gateway("vllm", "vLLM", 8000),
    Gateway("llama-cpp", "llama.cpp server", 8080),
    Gateway("localai", "LocalAI", 8080),
    Gateway("litellm", "LiteLLM Proxy", 4000),
    Gateway("jan", "Jan", 1337),
    Gateway("tgi", "Text Generation Inference", 3000),
    Gateway("one-api", "One API / New API", 3000),
    Gateway("text-generation-webui", "Text generation web UI", 5000),
    Gateway("koboldcpp", "KoboldCpp", 5001),
    Gateway("sglang", "SGLang", 30000),
    Gateway("gpt4all", "GPT4All", 4891),
)


def _valid_host(host: str) -> bool:
    host = host.strip()
    if not host:
        return False
    try:
        ipaddress.ip_address(host.strip("[]"))
        return True
    except ValueError:
        return bool(_HOSTNAME.match(host))


def allowed_hosts() -> list[str]:
    """Hosts the operator allowed; malformed entries (schemes, ports, paths) are dropped."""
    raw = getattr(settings, "LOCAL_MODEL_DISCOVERY_HOSTS", "") or ""
    hosts: list[str] = []
    for entry in str(raw).split(","):
        entry = entry.strip().lower()
        if _valid_host(entry) and entry not in hosts:
            hosts.append(entry)
        elif entry:
            logger.warning("Ignoring invalid LOCAL_MODEL_DISCOVERY_HOSTS entry %r", entry)
    return hosts


def _url_host(host: str) -> str:
    try:
        if ipaddress.ip_address(host.strip("[]")).version == 6:
            return f"[{host.strip('[]')}]"
    except ValueError:
        pass
    return host


@dataclass(frozen=True)
class _Target:
    host: str
    port: int
    probe_path: str
    api_path: str
    gateways: tuple[Gateway, ...]

    @property
    def root(self) -> str:
        return f"http://{_url_host(self.host)}:{self.port}"


def _configured_ollama() -> tuple[str, int] | None:
    """Host and port of the operator's OLLAMA_BASE_URL (also operator-set)."""
    base = getattr(settings, "OLLAMA_BASE_URL", "") or ""
    try:
        parsed = urlparse(base)
        if parsed.scheme not in ("http", "https") or not parsed.hostname:
            return None
        host = parsed.hostname.lower()
        if not _valid_host(host):
            return None
        return host, parsed.port or (443 if parsed.scheme == "https" else 80)
    except ValueError:
        return None


def probe_targets(hosts: Iterable[str] | None = None) -> list[_Target]:
    hosts = list(hosts) if hosts is not None else allowed_hosts()
    grouped: dict[tuple[str, int, str], list[Gateway]] = {}
    for host in hosts:
        for gw in GATEWAY_CATALOG:
            grouped.setdefault((host, gw.port, gw.probe_path), []).append(gw)
    ollama = next(g for g in GATEWAY_CATALOG if g.id == "ollama")
    configured = _configured_ollama()
    if configured:
        key = (configured[0], configured[1], ollama.probe_path)
        grouped.setdefault(key, [ollama])
    return [
        _Target(host, port, path, gws[0].api_path, tuple(gws))
        for (host, port, path), gws in grouped.items()
    ]


def _parse_models(payload: Any, probe_path: str) -> list[str]:
    items: list[Any] = []
    if isinstance(payload, dict):
        items = payload.get("models" if probe_path == "/api/tags" else "data") or []
        if not items and probe_path == "/api/tags":
            items = payload.get("data") or []
    models: list[str] = []
    for item in items if isinstance(items, list) else []:
        name = None
        if isinstance(item, dict):
            name = item.get("id") or item.get("name") or item.get("model")
        elif isinstance(item, str):
            name = item
        if isinstance(name, str) and name.strip():
            models.append(name.strip()[:200])
        if len(models) >= _MAX_MODELS:
            break
    return models


async def _read_capped(resp: httpx.Response) -> bytes:
    body = bytearray()
    async for part in resp.aiter_bytes():
        body.extend(part)
        if len(body) >= _BODY_CAP:
            break
    return bytes(body[:_BODY_CAP])


async def _probe(client: httpx.AsyncClient, target: _Target) -> dict[str, Any] | None:
    url = target.root + target.probe_path
    try:
        async with client.stream("GET", url) as resp:
            status = resp.status_code
            body = await _read_capped(resp) if status == 200 else b""
    except Exception:
        return None
    auth_required = status in (401, 403)
    models: list[str] = []
    if status == 200:
        try:
            models = _parse_models(json.loads(body.decode("utf-8", "replace")), target.probe_path)
        except ValueError:
            return None
    elif not auth_required:
        return None
    primary = target.gateways[0]
    return {
        "id": f"{primary.id}@{target.host}:{target.port}",
        "gateway": primary.id,
        "name": " / ".join(g.name for g in target.gateways),
        "candidates": [g.id for g in target.gateways],
        "provider": primary.provider,
        "base_url": target.root + target.api_path,
        "host": target.host,
        "port": target.port,
        "models": models,
        "model_count": len(models),
        "auth_required": auth_required,
    }


async def discover_local_models(
    *, hosts: Iterable[str] | None = None, timeout: float | None = None,
    transport: httpx.AsyncBaseTransport | None = None,
) -> dict[str, Any]:
    """Probe every allowed target in parallel and return detected presets."""
    if not getattr(settings, "LOCAL_MODEL_DISCOVERY_ENABLED", True):
        return {"enabled": False, "presets": [], "hosts": [], "probed": 0}
    timeout = float(timeout or getattr(settings, "LOCAL_MODEL_DISCOVERY_TIMEOUT_SECONDS", 0.7) or 0.7)
    targets = probe_targets(hosts)
    client_kwargs: dict[str, Any] = {
        "timeout": httpx.Timeout(timeout),
        "follow_redirects": False,
        "trust_env": False,  # no env proxy, no .netrc credentials
        "headers": {"Accept": "application/json", "User-Agent": "prowl-local-model-discovery"},
    }
    if transport is not None:
        client_kwargs["transport"] = transport
    presets: list[dict[str, Any]] = []
    async with httpx.AsyncClient(**client_kwargs) as client:
        tasks = [asyncio.create_task(_probe(client, t)) for t in targets]
        done, pending = await asyncio.wait(tasks, timeout=timeout + 0.5) if tasks else (set(), set())
        for task in pending:
            task.cancel()
        for task in tasks:
            if task in done and not task.cancelled() and task.exception() is None and task.result():
                presets.append(task.result())
    presets.sort(key=lambda p: (p["auth_required"], -p["model_count"], p["port"], p["host"]))
    return {
        "enabled": True,
        "presets": presets,
        "hosts": sorted({t.host for t in targets}),
        "probed": len(targets),
    }
