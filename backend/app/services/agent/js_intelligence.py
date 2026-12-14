"""Bounded JS intelligence through the existing HTTP transport.

Static extraction is deliberately heuristic. Credentials remain redacted
candidates; opt-in, provider-specific read-only validators cannot publish findings.
"""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass, field
from html.parser import HTMLParser
from urllib.parse import urljoin, urlsplit

from app.services.agent.evidence_store import origin

MAX_SOURCE = 1024 * 1024
_STRINGS = re.compile(r"""["'`]([^"'`\n]{1,2048})["'`]""")
_PROVIDERS = {
    "github": re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36,255}\b"),
    "stripe": re.compile(r"\bsk_live_[A-Za-z0-9]{16,128}\b"),
    "aws_access_key": re.compile(r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b"),
    "generic": re.compile(
        r"""(?i)(?:api[_-]?key|client[_-]?secret|access[_-]?token)\s*[:=]\s*["']([A-Za-z0-9_./+\-=]{16,256})["']"""
    ),
}


# Widget configuration often ships in data-* attributes of a plain HTML page
# (data-api-client-secret="...", data-query-endpoint="/api/..."), which no
# script parser sees. Attribute names are public; values stay private.
_SECRET_ATTRIBUTE = re.compile(
    r"(?:secret|api[-_]?key|apikey|token|password|passwd|client[-_]?id|"
    r"subscription[-_]?key|app[-_]?key|access[-_]?key)", re.I)
_ENDPOINT_ATTRIBUTE = re.compile(r"(?:endpoint|url|uri|api|path|href|base)", re.I)
_CONFIG_DOCUMENT = re.compile(r"\.(?:html?|json)\Z", re.I)

# Short identifiers the browser invents from a non-cryptographic PRNG. When
# the server stores data under such an ID and returns it to whoever sends the
# ID, every record can be found by guessing (capability_probe.py proves it).
_RADIX_KEY = re.compile(
    r"Math\.random\(\)\s*\.toString\(\s*(\d{1,2})\s*\)\s*\.(substring|substr|slice)"
    r"\(\s*(\d{1,2})\s*(?:,\s*(\d{1,2})\s*)?\)")
_RANGE_KEY = re.compile(
    r"Math\.(?:floor|round|ceil)\(\s*Math\.random\(\)\s*\*\s*([0-9][0-9_]*(?:\.[0-9]+)?(?:e[0-9]+)?)\s*\)", re.I)
_TIME_KEY = re.compile(r"(?:Date\.now\(\)|new Date\(\)\.getTime\(\))\s*\.toString\(\s*(\d{1,2})\s*\)")
_KEY_CONTEXT = re.compile(
    r"session|conversation|thread|chat|visitor|transcript|sid\b|user_?id|client_?id|device_?id|"
    r"anon|guest|cart|token", re.I)
_STRONG_RANDOM = re.compile(r"crypto\.(?:getRandomValues|randomUUID)|randomBytes\(")


def _key_generators(source: str, text: str) -> list[dict]:
    """Weak, client-side ID generators with the identifier context around them."""
    from app.services.agent.scoped_assessment.capability_probe import key_bits

    found = []

    def context(start: int, end: int) -> tuple[list[str], list[str], bool]:
        window = text[max(0, start - 400): end + 400]
        terms = sorted({m.group(0).lower() for m in _KEY_CONTEXT.finditer(window)})[:8]
        storage = re.findall(r"""(?:localStorage|sessionStorage)\.setItem\(\s*["']([^"']{1,80})["']""", window)
        return terms, sorted(set(storage))[:5], bool(_STRONG_RANDOM.search(window))

    def add(match, row: dict) -> None:
        terms, storage, strong = context(match.start(), match.end())
        if strong:
            return
        row.update(source=source, prng="Math.random" if row["kind"] != "time" else "Date.now",
                   expression=match.group(0)[:200], context_terms=terms, storage_keys=storage,
                   key_like=bool(terms))
        row["bits"] = key_bits(row)
        row["id"] = hashlib.sha256(
            f"{source}:{match.start()}:{row['expression']}".encode()).hexdigest()[:24]
        found.append(row)

    for match in _RADIX_KEY.finditer(text):
        radix = int(match.group(1))
        start = int(match.group(3))
        end = match.group(4)
        if not 2 <= radix <= 36:
            continue
        if end is None:
            length = 11
        elif match.group(2) == "substr":
            length = int(end)
        else:
            length = int(end) - start
        if not 1 <= length <= 64:
            continue
        add(match, {"kind": "radix", "radix": radix, "length": length, "range": None})
    for match in _RANGE_KEY.finditer(text):
        try:
            upper = int(float(match.group(1).replace("_", "")))
        except ValueError:
            continue
        if upper < 2:
            continue
        add(match, {"kind": "range", "radix": None, "length": None, "range": upper})
    for match in _TIME_KEY.finditer(text):
        add(match, {"kind": "time", "radix": None, "length": None, "range": None})
    return found[:50]


class Scripts(HTMLParser):
    def __init__(self):
        super().__init__()
        self.urls, self.inline = [], []
        self.active = False
        self.parts = []
        self.data_attributes: list[tuple[str, str]] = []

    def handle_starttag(self, tag, attrs):
        for name, value in attrs:
            if name and name.lower().startswith("data-") and value and len(self.data_attributes) < 500:
                self.data_attributes.append((name.lower()[:80], value[:2048]))
        if tag != "script":
            return
        attrs = dict(attrs)
        self.active = not attrs.get("src")
        if attrs.get("src"):
            self.urls.append(attrs["src"])
        self.parts = []

    def handle_data(self, data):
        if self.active:
            self.parts.append(data)

    def handle_endtag(self, tag):
        if tag == "script":
            if self.active:
                self.inline.append("".join(self.parts))
            self.active = False


@dataclass
class SecretCandidate:
    id: str
    provider: str
    source: str
    fingerprint: str
    value: str = field(repr=False)
    validation: str = "not_validated"
    evidence_id: str = ""
    attribute: str = ""

    def public(self):
        return dict(
            id=self.id,
            provider=self.provider,
            source=self.source,
            fingerprint=self.fingerprint,
            validation=self.validation,
            evidence_id=self.evidence_id,
            finding=False,
            **({"attribute": self.attribute} if self.attribute else {}),
        )


class JSIntelligence:
    def __init__(self):
        self.candidates: dict[str, SecretCandidate] = {}
        self.validators: dict[str, object] = {}
        self.generators: dict[str, dict] = {}

    def extract(self, source: str, text: str) -> dict:
        text = text[:MAX_SOURCE]
        result = {
            key: []
            for key in (
                "endpoints",
                "graphql_operations",
                "websockets",
                "feature_flags",
                "internal_hosts",
                "storage_references",
                "dependencies",
                "secret_candidates",
                "key_generators",
                "config_documents",
            )
        }
        for match in _STRINGS.finditer(text):
            value = match.group(1)
            if value.startswith(("/api/", "/graphql", "/rest/", "/v1/", "/v2/")):
                result["endpoints"].append(value.split("?", 1)[0])
            if value.startswith(("http://", "https://", "ws://", "wss://")):
                parsed = urlsplit(value)
                if parsed.username or parsed.password:
                    continue
                safe = value.split("?", 1)[0].split("#", 1)[0]
                if parsed.scheme in ("ws", "wss"):
                    result["websockets"].append(safe)
                else:
                    result["endpoints"].append(safe)
                host = parsed.hostname or ""
                if (
                    host.endswith((".internal", ".local", ".localhost"))
                    or host == "localhost"
                ):
                    result["internal_hosts"].append(host)
                if any(
                    part in host
                    for part in (
                        ".s3.",
                        ".blob.core.windows.net",
                        "storage.googleapis.com",
                    )
                ):
                    result["storage_references"].append(safe)
            if value.startswith("s3://"):
                result["storage_references"].append(value)
            if (value.startswith("/") and not value.startswith("//") and " " not in value
                    and _CONFIG_DOCUMENT.search(value.split("?", 1)[0])
                    and re.search(r"config|settings|widget|chat|feedback", value, re.I)):
                result["config_documents"].append(value.split("?", 1)[0])
        result["graphql_operations"] = re.findall(
            r"\b(?:query|mutation|subscription)\s+([A-Za-z_]\w*)\s*(?:\(|\{)", text
        )
        result["feature_flags"] = re.findall(
            r"""(?:featureFlags?|flags)\s*(?:\.([\w]+)|\[\s*["']([^"']+)["']\s*\])""",
            text,
        )
        result["feature_flags"] = [a or b for a, b in result["feature_flags"]]
        result["storage_references"] += re.findall(
            r"""(?:localStorage|sessionStorage)\.(?:getItem|setItem)\(\s*["']([^"']+)["']""",
            text,
        )
        deps = re.findall(
            r"""(?:import\s*\(|import\s+[^;\n]*?from\s*|import\s*|require\s*\()\s*["']([^"']+\.(?:js|mjs)(?:\?[^"']*)?)["']""",
            text,
        )
        deps += re.findall(r"[#@]\s*sourceMappingURL=([^\s*]+)", text)
        result["dependencies"] = deps
        for provider, pattern in _PROVIDERS.items():
            for match in pattern.finditer(text):
                value = match.group(1) if provider == "generic" else match.group(0)
                digest = hashlib.sha256(value.encode()).hexdigest()
                cid = hashlib.sha256((provider + ":" + digest).encode()).hexdigest()[
                    :24
                ]
                if cid not in self.candidates and len(self.candidates) >= 2000:
                    continue
                candidate = self.candidates.setdefault(
                    cid, SecretCandidate(cid, provider, source, digest, value)
                )
                if len(result["secret_candidates"]) < 500 and not any(
                    row["id"] == cid for row in result["secret_candidates"]
                ):
                    result["secret_candidates"].append(candidate.public())
        generators = _key_generators(source, text)
        self.generators.update({row["id"]: row for row in generators})
        result["key_generators"] = generators
        for key in result:
            if key not in ("secret_candidates", "key_generators"):
                result[key] = sorted(set(result[key]))[:500]
        return result

    def _remember(self, provider: str, source: str, value: str, result: dict,
                  attribute: str = "") -> None:
        digest = hashlib.sha256(value.encode()).hexdigest()
        cid = hashlib.sha256((provider + ":" + digest).encode()).hexdigest()[:24]
        if cid not in self.candidates and len(self.candidates) >= 2000:
            return
        candidate = self.candidates.setdefault(
            cid, SecretCandidate(cid, provider, source, digest, value, attribute=attribute))
        if len(result["secret_candidates"]) < 500 and not any(
                row["id"] == cid for row in result["secret_candidates"]):
            result["secret_candidates"].append(candidate.public())

    def extract_attributes(self, source: str, attributes: list[tuple[str, str]]) -> dict:
        """Endpoints and credential-like values from HTML data-* attributes."""
        result = {"endpoints": [], "secret_candidates": [], "config_attributes": []}
        for name, value in attributes:
            value = value.strip()
            if _SECRET_ATTRIBUTE.search(name) and re.fullmatch(r"[A-Za-z0-9_./+=:-]{8,256}", value):
                self._remember("html_data_attribute", source, value, result, attribute=name)
                result["config_attributes"].append(name)
            elif _ENDPOINT_ATTRIBUTE.search(name) and (
                    value.startswith(("/", "http://", "https://")) and " " not in value):
                result["endpoints"].append(value.split("?", 1)[0].split("#", 1)[0][:300])
                result["config_attributes"].append(name)
        result["endpoints"] = sorted(set(result["endpoints"]))[:200]
        result["config_attributes"] = sorted(set(result["config_attributes"]))[:100]
        return result

    def public_value(self, candidate_id: str, *, provider: str = "html_data_attribute") -> str:
        """A value the target served anonymously in first-party HTML/JS, for header replay.

        Only candidates from a data-* attribute or the generic key pattern are
        released, and only to proof code (never to the model or an artifact).
        """
        candidate = self.candidates.get(candidate_id)
        if candidate is None or candidate.provider not in (provider, "generic"):
            raise ValueError("Unknown public configuration value; collect_js_intelligence first")
        return candidate.value

    async def collect(self, url: str, *, fetch, max_files=20) -> dict:
        allowed_origin = origin(url)
        max_files = max(1, min(int(max_files), 50))
        queue, seen, artifacts, analyses, gaps = [url], set(), [], [], []
        while queue and len(seen) < max_files:
            current = queue.pop(0)
            if current in seen:
                continue
            try:
                if origin(current) != allowed_origin:
                    gaps.append(
                        "Cross-origin dependency not fetched: "
                        + current.split("?", 1)[0]
                    )
                    continue
            except ValueError:
                gaps.append("Unsupported dependency URL")
                continue
            seen.add(current)
            try:
                response = await fetch(current)
                status = response.get("response", {}).get("status", 0)
                if not 200 <= status < 300:
                    gaps.append("Dependency fetch failed: " + current)
                    continue
                text = response.get("_body_text", "")
                if len(text) > MAX_SOURCE:
                    gaps.append("Source exceeds byte budget: " + current)
                    continue
                if response.get("evidence_id"):
                    artifacts.append(response["evidence_id"])
                content_type = str(
                    response.get("response", {})
                    .get("headers", {})
                    .get("content-type", "")
                )
                if "html" in content_type or text.lstrip().lower().startswith(
                    ("<!doctype html", "<html")
                ):
                    parser = Scripts()
                    parser.feed(text)
                    queue.extend(urljoin(current, item) for item in parser.urls)
                    sources = [
                        (current + "#inline-" + str(i), src)
                        for i, src in enumerate(parser.inline)
                    ]
                    if parser.data_attributes:
                        attributes = self.extract_attributes(current + "#data-attributes",
                                                             parser.data_attributes)
                        if attributes["endpoints"] or attributes["secret_candidates"]:
                            analyses.append(dict(source=current + "#data-attributes",
                                                 **attributes))
                elif urlsplit(current).path.endswith(".map"):
                    data = json.loads(text)
                    sources = [
                        (current + "#source-" + str(i), src)
                        for i, src in enumerate(data.get("sourcesContent", [])[:100])
                        if isinstance(src, str)
                    ]
                    if not sources:
                        gaps.append(
                            "Source map has no embedded source content: " + current
                        )
                else:
                    sources = [(current, text)]
                for source, content in sources:
                    extracted = self.extract(source, content)
                    analyses.append(dict(source=source, **extracted))
                    queue.extend(
                        urljoin(current, item) for item in extracted["dependencies"]
                    )
                    # Same-origin config pages a widget loads at runtime
                    # (feedback-config.html) carry its endpoints and keys.
                    queue.extend(
                        urljoin(current, item) for item in extracted["config_documents"]
                    )
            except Exception:
                gaps.append(
                    "Source could not be collected or parsed: "
                    + current.split("?", 1)[0]
                )
        if queue:
            gaps.append("File budget reached; dependencies remain uncollected")
        return dict(
            sources=analyses, evidence_ids=artifacts, gaps=gaps, discovery_only=True
        )

    async def validate(
        self, candidate_id: str, *, enabled: bool, allowed_providers: list[str]
    ) -> dict:
        candidate = self.candidates[candidate_id]
        validator = self.validators.get(candidate.provider)
        if (
            not enabled
            or candidate.provider not in allowed_providers
            or validator is None
        ):
            return {
                **candidate.public(),
                "validation": "blocked",
                "reason": "Provider validation is not enabled/configured",
            }
        # Validator plugins are trusted application code with fixed provider endpoints,
        # read-only permissions and timeouts. Never construct a URL from source JS.
        try:
            import asyncio

            result = await asyncio.wait_for(validator(candidate.value), timeout=10)
            status = result.get("status", "inconclusive")
            if status not in ("valid", "invalid", "inconclusive"):
                status = "inconclusive"
            candidate.validation = status
            candidate.evidence_id = str(result.get("evidence_id", ""))
            if status in ("valid", "invalid") and not candidate.evidence_id:
                candidate.validation = "inconclusive"
        except Exception:
            candidate.validation = "inconclusive"
        return candidate.public()
