"""Client for an optional Ghidra headless REST sidecar.

Targets the API of the public ``biniamfd/ghidra-headless-rest`` image (see
``docker-compose.ghidra.yml`` and ``docs/ghidra.md``):

- ``GET  /v1/health``
- ``POST /v1/jobs`` (multipart ``file``) -> ``{job_id | reused_job_id, status}``
- ``GET  /v1/jobs/{id}``
- ``GET  /v1/results/{id}/functions?search&offset&limit``
- ``GET  /v1/results/{id}/function/{addr}/decompile``
- ``GET  /v1/results/{id}/strings?min_length&offset&limit``
- ``GET  /v1/results/{id}/security/functions?band&category&min_score&offset&limit``

Guards: http(s) only, no ambient proxy, no redirects (a bearer key is never
forwarded elsewhere), per-request timeouts, response size cap, job ids and
addresses validated before they are put in a path. The sidecar analyzes
statically; it never runs the binary. Everything it returns (strings,
pseudocode) is untrusted data.
"""

from __future__ import annotations

import json
import re
from typing import Any, Dict, Optional
from urllib.parse import quote, urlsplit

MAX_RESPONSE_BYTES = 8 * 1024 * 1024
_JOB_ID = re.compile(r"^[A-Za-z0-9_-]{1,128}$")
_ADDR = re.compile(r"^(?:0x)?[0-9A-Fa-f]{1,16}$|^[A-Za-z0-9_.]{1,64}:[0-9A-Fa-f]{1,16}$")
TERMINAL_STATES = ("done", "completed", "failed", "cancelled", "interrupted", "error")


class GhidraError(RuntimeError):
    pass


def configured() -> bool:
    from app.core.config import settings

    return bool((getattr(settings, "GHIDRA_URL", "") or "").strip())


def valid_job_id(job_id: str) -> str:
    job_id = str(job_id or "").strip()
    if not _JOB_ID.match(job_id):
        raise GhidraError("invalid job_id")
    return job_id


def valid_addr(addr: str) -> str:
    addr = str(addr or "").strip()
    if not _ADDR.match(addr):
        raise GhidraError("invalid address (expect hex like 0x401000)")
    return addr


class GhidraClient:
    def __init__(self, base_url: str, api_key: str = "", *, timeout: float = 60.0,
                 transport: Any = None):
        base_url = (base_url or "").strip().rstrip("/")
        parts = urlsplit(base_url)
        if parts.scheme not in ("http", "https") or not parts.hostname:
            raise GhidraError("GHIDRA_URL must be an http(s) URL")
        if parts.username or parts.password or parts.query or parts.fragment:
            raise GhidraError("GHIDRA_URL must not contain credentials, a query or a fragment")
        self.base_url = base_url
        self.api_key = api_key or ""
        self.timeout = float(timeout)
        self._transport = transport

    @classmethod
    def from_settings(cls, transport: Any = None) -> "GhidraClient":
        from app.core.config import settings

        if not configured():
            raise GhidraError("Ghidra is not configured (GHIDRA_URL is empty)")
        return cls(settings.GHIDRA_URL, settings.GHIDRA_API_KEY,
                   timeout=settings.GHIDRA_TIMEOUT_SECONDS, transport=transport)

    def _client(self):
        import httpx

        kwargs: Dict[str, Any] = {"timeout": self.timeout, "follow_redirects": False,
                                  "trust_env": False}
        if self._transport is not None:
            kwargs["transport"] = self._transport
        return httpx.Client(**kwargs)

    def _headers(self) -> Dict[str, str]:
        headers = {"Accept": "application/json", "User-Agent": "asm-platform-ghidra"}
        if self.api_key:
            headers["Authorization"] = f"Bearer {self.api_key}"
        return headers

    def _request(self, method: str, path: str, *, params: Optional[dict] = None,
                 files: Optional[dict] = None, timeout: Optional[float] = None) -> Any:
        import httpx

        try:
            with self._client() as client:
                with client.stream(method, self.base_url + path, params=params, files=files,
                                   headers=self._headers(),
                                   timeout=timeout or self.timeout) as resp:
                    chunks, size = [], 0
                    for chunk in resp.iter_bytes():
                        size += len(chunk)
                        if size > MAX_RESPONSE_BYTES:
                            raise GhidraError("Ghidra response exceeds the size cap")
                        chunks.append(chunk)
                    status = resp.status_code
        except httpx.TimeoutException:
            raise GhidraError("Ghidra request timed out") from None
        except httpx.HTTPError as exc:
            raise GhidraError(f"Ghidra connection failed: {type(exc).__name__}") from None
        body = b"".join(chunks)
        if 300 <= status < 400:
            raise GhidraError(f"Ghidra answered with a redirect (HTTP {status}); not followed")
        if status >= 400:
            detail = ""
            try:
                data = json.loads(body)
                detail = str(data.get("detail") or data.get("error") or data.get("message") or "")
            except Exception:
                detail = body[:200].decode("utf-8", "replace")
            raise GhidraError(f"Ghidra HTTP {status}: {detail[:200]}".rstrip(": "))
        try:
            return json.loads(body or b"null")
        except ValueError:
            raise GhidraError("Ghidra returned a non-JSON answer") from None

    @staticmethod
    def _page(offset: int, limit: int) -> Dict[str, int]:
        return {"offset": max(0, int(offset)), "limit": max(1, min(int(limit), 500))}

    def health(self) -> Any:
        return self._request("GET", "/v1/health")

    def upload(self, filename: str, content: bytes) -> Dict[str, Any]:
        from app.core.config import settings

        if len(content) > int(getattr(settings, "GHIDRA_MAX_UPLOAD_BYTES", 536870912)):
            raise GhidraError("file exceeds GHIDRA_MAX_UPLOAD_BYTES")
        data = self._request("POST", "/v1/jobs",
                             files={"file": (filename, content, "application/octet-stream")},
                             timeout=max(self.timeout, 120.0))
        if not isinstance(data, dict):
            raise GhidraError("unexpected upload answer")
        job_id = data.get("job_id") or data.get("reused_job_id") or data.get("id")
        if not job_id:
            raise GhidraError("upload answer has no job id")
        return {"job_id": valid_job_id(str(job_id)), "status": data.get("status") or "queued",
                "cache_hit": bool(data.get("cache_hit") or data.get("reused_job_id")),
                "sha256": data.get("sha256") or ""}

    def job(self, job_id: str) -> Dict[str, Any]:
        data = self._request("GET", f"/v1/jobs/{quote(valid_job_id(job_id), safe='')}")
        return data if isinstance(data, dict) else {"raw": data}

    def functions(self, job_id: str, search: str = "", offset: int = 0, limit: int = 100) -> Any:
        params: Dict[str, Any] = self._page(offset, limit)
        if search:
            params["search"] = str(search)[:128]
        return self._request("GET", f"/v1/results/{quote(valid_job_id(job_id), safe='')}/functions",
                             params=params)

    def decompile(self, job_id: str, addr: str) -> Any:
        return self._request(
            "GET", f"/v1/results/{quote(valid_job_id(job_id), safe='')}/function/"
                   f"{quote(valid_addr(addr), safe='')}/decompile")

    def strings(self, job_id: str, min_length: int = 6, offset: int = 0, limit: int = 200) -> Any:
        params: Dict[str, Any] = self._page(offset, limit)
        params["min_length"] = max(1, min(int(min_length), 256))
        return self._request("GET", f"/v1/results/{quote(valid_job_id(job_id), safe='')}/strings",
                             params=params)

    def security_functions(self, job_id: str, band: str = "", category: str = "",
                           min_score: Optional[float] = None, offset: int = 0,
                           limit: int = 50) -> Any:
        params: Dict[str, Any] = self._page(offset, limit)
        if band:
            if band not in ("critical", "high", "medium", "low"):
                raise GhidraError("band must be critical, high, medium or low")
            params["band"] = band
        if category:
            params["category"] = re.sub(r"[^A-Za-z0-9_-]", "", category)[:64]
        if min_score is not None:
            params["min_score"] = float(min_score)
        return self._request(
            "GET", f"/v1/results/{quote(valid_job_id(job_id), safe='')}/security/functions",
            params=params)
