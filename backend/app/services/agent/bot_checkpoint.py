"""Detect JavaScript bot checkpoints (interstitial challenge pages).

A WAF / bot manager answering with a challenge page means further requests
are being judged, and hammering the host only burns the engagement (and can
get the tester's address blocked). The egress governor and the sandbox
egress relay use ``detect`` to surface a ``bot_checkpoint`` signal and to cool
the host down.

Markers are public, vendor-documented or widely observed strings of the
challenge pages and headers; matching is case-insensitive and bounded to the
first 64 KiB of the body. ``probe_sandbox/egress.py`` carries the same table
(it cannot import the backend); ``test_d4_egress`` keeps them identical.
"""

from __future__ import annotations

from typing import Iterable, Optional

SCAN_BYTES = 64 * 1024
CHALLENGE_STATUSES = (200, 403, 405, 429, 503)
SMALL_PAGE = 20_000
# Vendors whose headers also appear on ordinary (non-challenge) responses.
WEAK_HEADER_VENDORS = ("akamai", "imperva", "datadome")
# Markers that ordinary pages behind the vendor load too.
SENSOR_ONLY = ("/cdn-cgi/challenge-platform/",)

# vendor -> (header markers "name" or "name:value-substring", body markers)
MARKERS: dict = {
    "cloudflare": (("cf-mitigated:challenge", "cf-chl-bypass"),
                   ("/cdn-cgi/challenge-platform/", "cf_chl_opt", "cf-browser-verification",
                    "<title>just a moment...</title>", "attention required! | cloudflare")),
    "akamai": (("akamai-grn",),
               ("/_sec/cp_challenge/", "sec-if-cpt-container", "bm-verify=",
                "ak_bmsc_challenge")),
    "perimeterx": (("x-px-block",),
                   ("_pxcaptcha", "px-captcha", "window._pxappid", "captcha.px-cdn.net",
                    "/px/captcha")),
    "datadome": (("x-datadome", "x-dd-b"),
                 ("geo.captcha-delivery.com", "ct.captcha-delivery.com", "datadome captcha")),
    "imperva": (("x-iinfo",),
                ("_incapsula_resource", "incapsula incident id")),
}


def _header_hits(headers: Iterable, markers: Iterable[str]) -> Optional[str]:
    pairs = [(str(k).lower(), str(v).lower()) for k, v in headers]
    for marker in markers:
        name, _, value = marker.partition(":")
        for key, val in pairs:
            if key == name and (not value or value in val.replace(" ", "")):
                return f"header {marker}"
    return None


def detect(status: int, headers, body) -> Optional[dict]:
    """``{"vendor", "marker", "status"}`` for a challenge page, else None.

    ``headers`` is a dict or a list of pairs; ``body`` bytes or text.
    """
    try:
        status = int(status or 0)
    except (TypeError, ValueError):
        status = 0
    if status not in CHALLENGE_STATUSES:
        return None
    items = list(headers.items()) if isinstance(headers, dict) else list(headers or [])
    if isinstance(body, (bytes, bytearray)):
        text = bytes(body[:SCAN_BYTES]).decode("utf-8", "replace").lower()
    else:
        text = str(body or "")[:SCAN_BYTES].lower()
    # On a 200 only a small page counts (an interstitial, not a real page that
    # merely loads the vendor's sensor script), and never the sensor path.
    body_ok = status != 200 or len(text) < SMALL_PAGE
    for vendor, (header_markers, body_markers) in MARKERS.items():
        hit = _header_hits(items, header_markers)
        if hit is not None and status == 200 and vendor in WEAK_HEADER_VENDORS:
            hit = None  # these headers ride on ordinary responses too
        if hit is None and body_ok and text:
            for marker in body_markers:
                if status == 200 and marker in SENSOR_ONLY:
                    continue
                if marker in text:
                    hit = f"body {marker}"
                    break
        if hit is not None:
            return {"vendor": vendor, "marker": hit, "status": status}
    return None
