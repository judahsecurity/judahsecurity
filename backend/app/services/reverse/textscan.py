"""Bounded string, URL, host and secret extraction for the RE fallbacks (b1, P52).

Shared by ``ipa`` and ``wasm``. Secrets are never returned in clear: each
match becomes the platform's ``secret_descriptor`` (redacted preview,
fingerprint, length) using the same typed detectors as the Android surface
(``android.surface._secret_patterns``). Standard library plus those
in-process helpers only; no network.
"""

from __future__ import annotations

import re
from typing import Any, Dict, Iterable, List
from urllib.parse import urlsplit

MAX_URLS = 500
MAX_HOSTS = 500
MAX_SECRETS = 200
MAX_SOURCES = 5
MAX_STRING_LEN = 400

_URL_RE = re.compile(r"\b(?:https?|wss?)://[^\s\"'<>\\`{}|^]{3,300}")


def printable_runs(data: bytes, minimum: int = 6, limit: int = 200_000) -> List[str]:
    """ASCII printable runs of at least ``minimum`` bytes (like ``strings``)."""
    pattern = re.compile(rb"[\x20-\x7e]{%d,}" % max(1, minimum))
    out: List[str] = []
    for match in pattern.finditer(data):
        out.append(match.group(0)[:MAX_STRING_LEN].decode("ascii"))
        if len(out) >= limit:
            break
    return out


class Collector:
    """URLs, hosts (from URLs and explicit additions such as ATS domains; free
    text is not guessed at, reverse-DNS identifiers look like hosts) and
    redacted secrets, each with the sources it came from."""

    def __init__(self) -> None:
        self.urls: Dict[str, List[str]] = {}
        self.hosts: Dict[str, List[str]] = {}
        self.secrets: Dict[str, Dict[str, Any]] = {}
        self.truncated: List[str] = []
        self._patterns = None

    def _cap(self, what: str) -> None:
        if what not in self.truncated:
            self.truncated.append(what)

    @staticmethod
    def _add_source(bucket: List[str], source: str) -> None:
        if source not in bucket and len(bucket) < MAX_SOURCES:
            bucket.append(source)

    def add_host(self, host: str, source: str) -> None:
        host = host.lower().strip(".")
        if not host or len(host) > 253:
            return
        if host not in self.hosts:
            if len(self.hosts) >= MAX_HOSTS:
                self._cap("hosts")
                return
            self.hosts[host] = []
        self._add_source(self.hosts[host], source)

    def scan(self, text: str, source: str) -> None:
        for match in _URL_RE.finditer(text):
            url = match.group(0).rstrip(".,;)]'\"")
            if url not in self.urls:
                if len(self.urls) >= MAX_URLS:
                    self._cap("urls")
                    continue
                self.urls[url] = []
            self._add_source(self.urls[url], source)
            try:
                host = urlsplit(url).hostname or ""
            except ValueError:
                host = ""
            if host:
                self.add_host(host, source)
        self._secrets(text, source)

    def scan_strings(self, values: Iterable[str], source: str, chunk: int = 2000) -> None:
        batch: List[str] = []
        for value in values:
            batch.append(value)
            if len(batch) >= chunk:
                self.scan("\n".join(batch), source)
                batch = []
        if batch:
            self.scan("\n".join(batch), source)

    def _secrets(self, text: str, source: str) -> None:
        from app.services.secret_safety import secret_descriptor

        if self._patterns is None:
            from app.services.android.surface import _secret_patterns

            self._patterns = _secret_patterns()
        for kind, pattern, group in self._patterns:
            for match in pattern.finditer(text):
                value = match.group(group) if group <= (pattern.groups or 0) else match.group(0)
                if not value:
                    continue
                desc = secret_descriptor(value)
                entry = self.secrets.get(desc["fingerprint"])
                if entry is None:
                    if len(self.secrets) >= MAX_SECRETS:
                        self._cap("secrets")
                        return
                    entry = self.secrets[desc["fingerprint"]] = {
                        "kind": kind, "fingerprint": desc["fingerprint"],
                        "redacted": desc["redacted"], "length": desc["length"], "sources": []}
                self._add_source(entry["sources"], source)

    def redact(self, text: str) -> str:
        """``text`` with every secret match replaced by its redacted preview."""
        from app.services.secret_safety import secret_descriptor

        if self._patterns is None:
            from app.services.android.surface import _secret_patterns

            self._patterns = _secret_patterns()
        for _kind, pattern, group in self._patterns:
            def sub(match, group=group, pattern=pattern):
                value = match.group(group) if group <= (pattern.groups or 0) else match.group(0)
                if not value:
                    return match.group(0)
                return match.group(0).replace(value, secret_descriptor(value)["redacted"])

            text = pattern.sub(sub, text)
        return text

    def as_dict(self) -> Dict[str, Any]:
        return {
            "urls": [{"url": u, "sources": s} for u, s in sorted(self.urls.items())],
            "hosts": [{"host": h, "sources": s} for h, s in sorted(self.hosts.items())],
            "secrets": sorted(self.secrets.values(), key=lambda e: (e["kind"], e["fingerprint"])),
            "truncated": self.truncated,
        }


__all__ = ["Collector", "printable_runs"]
