"""Recognise JavaScript bot challenges and tell the agent to switch to a browser.

A Cloudflare, Vercel, AWS WAF, DataDome or PerimeterX challenge answers every
plain HTTP request the same way: a 403/429/503 (or a 200 interstitial) with a
challenge page. Repeating curl, httpx or a scanner against it only burns
requests. ARTEX turns such a response into a non-retryable error that points
at the browser (github.com/BaaRai/ARTEX, egress/checkpoint.go); independent
implementation here.

``detect(status, headers, body)`` names the vendor or returns "".
``assessment_proxy`` calls ``note_response`` from its httpx response hook;
``ASMToolsManager._execute_recorded`` opens a per-call collector with
``collect()`` and, when anything was seen, adds ``bot_checkpoint`` and a hint
to the tool result.
"""

from __future__ import annotations

from contextlib import contextmanager
from contextvars import ContextVar
from typing import Any, Dict, Iterator, List, Mapping, Optional

_collector: ContextVar[Optional[List[Dict[str, str]]]] = ContextVar("bot_checkpoint_collector",
                                                                    default=None)
BODY_SCAN = 32 * 1024


def _headers(headers: Any) -> Dict[str, str]:
    out: Dict[str, str] = {}
    try:
        items = headers.items() if hasattr(headers, "items") else headers or []
        for key, value in items:
            out[str(key).lower()] = str(value).lower()
    except Exception:
        pass
    return out


def detect(status: int, headers: Any, body: str = "") -> str:
    """Vendor name of a bot challenge in this response, or ""."""
    h = _headers(headers)
    text = (body or "")[:BODY_SCAN].lower()
    if h.get("cf-mitigated") == "challenge":
        return "cloudflare"
    if status in (403, 429, 503) and "cloudflare" in h.get("server", "") and (
            "challenge-platform" in text or "cf-chl" in text or "just a moment" in text):
        return "cloudflare"
    if h.get("x-vercel-mitigated") == "challenge" or "vercel security checkpoint" in text:
        return "vercel"
    if h.get("x-amzn-waf-action") in ("challenge", "captcha") or (
            status in (202, 405) and "awswafintegration" in text):
        return "aws_waf"
    if "x-datadome" in h or "datadome" in h.get("server", "") or (
            status in (403, 429) and "captcha-delivery.com" in text):
        return "datadome"
    if status in (403, 429) and ("px-captcha" in text or "_pxcaptcha" in text
                                 or "perimeterx" in text):
        return "perimeterx"
    if status == 403 and "akamaighost" in h.get("server", "") and "reference #" in text:
        return "akamai"
    return ""


def collecting() -> bool:
    return _collector.get() is not None


def note_response(url: str, status: int, headers: Any, body: str = "") -> str:
    vendor = detect(status, headers, body)
    collector = _collector.get()
    if vendor and collector is not None and len(collector) < 20:
        collector.append({"vendor": vendor, "url": str(url)[:300], "status": str(status)})
    return vendor


@contextmanager
def collect() -> Iterator[List[Dict[str, str]]]:
    seen: List[Dict[str, str]] = []
    token = _collector.set(seen)
    try:
        yield seen
    finally:
        _collector.reset(token)


def annotate(result: Dict[str, Any], seen: List[Dict[str, str]]) -> Dict[str, Any]:
    """Add the checkpoint finding and a one-line hint to a tool result."""
    if not seen or not isinstance(result, dict):
        return result
    vendors = sorted({row["vendor"] for row in seen})
    result["bot_checkpoint"] = {"vendors": vendors, "responses": seen[:5]}
    hint = (f"\n\nBOT CHALLENGE: the target answered with a {', '.join(vendors)} JavaScript "
            "challenge. Plain HTTP requests (curl, httpx, scanners) will keep getting it; do "
            "not retry them. Use sandbox_browser or execute_browser for this host, or a "
            "captured authenticated session.")
    output = result.get("output")
    if isinstance(output, str):
        result["output"] = output + hint
    else:
        result["checkpoint_hint"] = hint.strip()
    return result


__all__ = ["detect", "note_response", "collect", "collecting", "annotate"]
