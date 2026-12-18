"""Backend API endpoints of an Android package (E61, q3).

``surface.py`` collects absolute URLs from dex strings, resources and
assets; ``dex_code.py`` reads Retrofit-style route annotations and the
constant arguments of base-URL calls. This module turns them into one
endpoint inventory:

* **Absolute URLs** (``origin=url``): scheme, host, port and path kept;
  userinfo, query values and fragments dropped (query *names* kept as
  parameters); static files skipped.
* **Annotated routes** (``origin=route``): HTTP method, path template and
  ``@Path`` / ``@Query`` / ``@Field`` names; a relative route is joined to the
  package's base URLs the way Retrofit resolves it (a leading ``/`` replaces
  the base path, otherwise the path is appended to the base directory).
* **Relative API path strings** (``origin=path_string``): dex strings that
  look like API paths (an ``api`` / ``v1`` / ``graphql`` / ``rest`` segment
  or a ``{template}``), joined the same way.

Base URLs are the constant ``baseUrl(...)`` / ``setEndpoint(...)`` arguments
when there are any, else absolute URLs whose path looks like an API root.
Path placeholders are normalized to ``{name}`` (``:id``, ``%s`` and ``%d``
become ``{id}`` / ``{param}``). Nothing here decides scope: every endpoint
keeps its host and a ``third_party`` SDK tag, and ingestion runs the
organization scope check. Bounded; the number of endpoints left out is
reported.

Idea from ARTEX (agent/android_ingest_tool.go endpoint assets);
independent implementation.
"""

from __future__ import annotations

import re
from typing import Any, Callable, Dict, Iterable, List, Optional, Tuple
from urllib.parse import parse_qsl, urlsplit

MAX_ENDPOINTS = 400
MAX_BASES = 4
MAX_PATH_STRINGS = 2000
MAX_PATH_LEN = 300

_SEGMENT = r"(?:[A-Za-z0-9_\-.~]+|\{[A-Za-z0-9_]+\}|:[A-Za-z_][A-Za-z0-9_]*|%[sd])"
PATH_RE = re.compile(rf"^/?{_SEGMENT}(?:/{_SEGMENT})+/?$")
_API_HINT = re.compile(r"(?i)(?:^|/)(?:api|apis|rest|graphql|gql|rpc|v\d{1,2}(?:\.\d)?|\{[^}]+\})(?:/|$)")
_STATIC_EXT = re.compile(r"(?i)\.(?:png|jpe?g|gif|svg|webp|ico|css|js|map|woff2?|ttf|otf|mp[34]|"
                         r"webm|avi|mov|pdf|zip|apk|so|dex|xml|kt|java|class|txt|html?)$")
_NOT_API_PREFIX = ("res/", "assets/", "meta-inf/", "lib/", "/data/", "/system/", "/sdcard",
                   "/proc/", "/dev/", "/storage/", "/mnt/", "/etc/", "/sys/", "/vendor/",
                   "/cache/", "android/", "java/", "javax/", "kotlin/", "com/", "org/", "io/",
                   "net/", "okhttp3/", "androidx/", "dalvik/", "text/", "application/", "image/",
                   "video/", "audio/", "multipart/", "font/")
_API_ROOT = re.compile(r"(?i)(?:^/?$|/$|/(?:api|apis|rest|graphql|gql|rpc|v\d{1,2}(?:\.\d)?)/?$)")
_COLON_PARAM = re.compile(r"(?<=/):([A-Za-z_][A-Za-z0-9_]*)")
_FORMAT_PARAM = re.compile(r"%[sd]")


def looks_like_api_path(text: str) -> bool:
    """Whether a dex string is a plausible relative API path."""
    if not text or len(text) > MAX_PATH_LEN or "//" in text or " " in text:
        return False
    if text.lower().startswith(_NOT_API_PREFIX):
        return False
    if not PATH_RE.match(text) or _STATIC_EXT.search(text.rstrip("/")):
        return False
    return bool(_API_HINT.search(text if text.startswith("/") else "/" + text))


def normalize_path(path: str) -> Tuple[str, List[str]]:
    """Path with ``{name}`` placeholders, and the placeholder names."""
    path = path or "/"
    path = _COLON_PARAM.sub(lambda m: "{" + m.group(1) + "}", path)
    path = _FORMAT_PARAM.sub("{param}", path)
    if not path.startswith("/"):
        path = "/" + path
    path = re.sub(r"/{2,}", "/", path)[:MAX_PATH_LEN]
    names = list(dict.fromkeys(re.findall(r"\{([A-Za-z0-9_]+)\}", path)))
    return path, names


def _authority(parts: Any) -> Optional[Tuple[str, str, Optional[int]]]:
    """(scheme, host, port) of a parsed URL, None when it has no usable host."""
    scheme = (parts.scheme or "").lower()
    if scheme not in ("http", "https", "ws", "wss"):
        return None
    try:
        host = (parts.hostname or "").lower().rstrip(".")
        port = parts.port
    except ValueError:
        return None
    if not host:
        return None
    default = 443 if scheme in ("https", "wss") else 80
    return scheme, host, (port if port and port != default else None)


def join(base: str, path: str) -> str:
    """Resolve ``path`` against ``base`` as Retrofit does."""
    if re.match(r"(?i)^(?:https?|wss?)://", path):
        return path
    parts = urlsplit(base)
    root = f"{parts.scheme}://{parts.netloc}"
    if path.startswith("/"):
        return root + path
    directory = parts.path if parts.path.endswith("/") else parts.path.rsplit("/", 1)[0] + "/"
    return root + (directory or "/") + path


def _url_shaped(value: str) -> bool:
    from app.services.agent.vulnerability_catalog import value_shape

    return value_shape(value) in {"url", "hostname", "ip_address"}


class _Inventory:
    def __init__(self, third_party: Callable[[str], str]):
        self.rows: Dict[Tuple, Dict[str, Any]] = {}
        self.dropped = 0
        self.third_party = third_party

    def add(self, url: str, *, method: str, origin: str, source: str,
            query: Iterable[str] = (), fields: Iterable[str] = (), body: bool = False,
            url_params: Iterable[str] = (), dynamic_url: bool = False) -> None:
        try:
            parts = urlsplit(url.strip())
        except ValueError:
            return
        auth = _authority(parts)
        if auth is None:
            return
        scheme, host, port = auth
        path, path_params = normalize_path(parts.path or "/")
        if _STATIC_EXT.search(path):
            return
        if origin == "url" and path == "/" and not parts.query:
            return  # a bare origin is a host, already ingested as one
        pairs = parse_qsl(parts.query, keep_blank_values=True)[:20]
        names = [k for k, _v in pairs]
        # s8: query values are dropped, but whether one was a URL, host or IP
        # (an SSRF-shaped input) is kept as the parameter's evidence.
        url_valued = [k for k, v in pairs if _url_shaped(v)]
        names = list(dict.fromkeys([*names, *query]))[:20]
        key = (scheme, host, port, path, method)
        row = self.rows.get(key)
        if row is None:
            if len(self.rows) >= MAX_ENDPOINTS:
                self.dropped += 1
                return
            netloc = host if port is None else f"{host}:{port}"
            if ":" in host and not host.startswith("["):
                netloc = f"[{host}]" + (f":{port}" if port else "")
            sdk = self.third_party(host)
            row = self.rows[key] = {
                "url": f"{scheme}://{netloc}{path}", "scheme": scheme, "host": host,
                "port": port, "netloc": netloc, "path": path, "method": method,
                "path_params": path_params, "query": [], "fields": [], "body": False,
                "url_params": [], "dynamic_url": False,
                "origin": origin, "sources": [], "third_party": bool(sdk), "sdk": sdk or None,
            }
        row["query"] = list(dict.fromkeys([*row["query"], *names]))[:20]
        row["fields"] = list(dict.fromkeys([*row["fields"], *fields]))[:20]
        row["body"] = row["body"] or bool(body)
        row["url_params"] = list(dict.fromkeys([*row["url_params"], *url_valued,
                                                *url_params]))[:20]
        row["dynamic_url"] = row["dynamic_url"] or bool(dynamic_url)
        if source not in row["sources"] and len(row["sources"]) < 5:
            row["sources"].append(source)


def build_endpoints(urls: Iterable[str], *, routes: Iterable[Dict[str, Any]] = (),
                    base_args: Iterable[str] = (), path_strings: Iterable[str] = (),
                    third_party: Callable[[str], str] = lambda _h: "") -> Dict[str, Any]:
    """``{"endpoints": [...], "bases": [...], "unresolved_paths": [...], "dropped": n}``."""
    inv = _Inventory(third_party)
    urls = [u for u in urls if isinstance(u, str)]
    explicit = []
    for value in base_args:
        if isinstance(value, str) and re.match(r"(?i)^https?://", value):
            parts = urlsplit(value)
            if _authority(parts) and not third_party((parts.hostname or "").lower()):
                explicit.append(value)
    bases: List[str] = list(dict.fromkeys(explicit))[:MAX_BASES]
    if not bases:
        # API-looking roots first (".../api/", ".../v1"), bare origins only
        # when there is none.
        api_roots: List[str] = []
        origins: List[str] = []
        for url in urls:
            parts = urlsplit(url)
            if (not _authority(parts) or third_party((parts.hostname or "").lower())
                    or parts.query or not _API_ROOT.search(parts.path or "/")):
                continue
            base = f"{parts.scheme}://{parts.netloc}{parts.path or '/'}"
            (origins if (parts.path or "/") == "/" else api_roots).append(base)
        bases = list(dict.fromkeys(api_roots or origins))[:MAX_BASES]
    for url in urls:
        inv.add(url, method="UNKNOWN", origin="url", source="string")
    unresolved: List[str] = []
    for route in routes:
        path = str(route.get("path") or "")
        method = str(route.get("method") or "UNKNOWN").upper()[:10]
        source = f"route:{route.get('class')}.{route.get('name')}"[:200]
        extra = dict(query=route.get("query") or [], fields=route.get("fields") or [],
                     body=bool(route.get("body")), url_params=route.get("url_params") or [],
                     dynamic_url=bool(route.get("dynamic_url")))
        if re.match(r"(?i)^(?:https?|wss?)://", path):
            inv.add(path, method=method, origin="route", source=source, **extra)
            continue
        if not bases:
            if path and len(unresolved) < 100:
                unresolved.append(f"{method} {path}")
            continue
        for base in bases:
            inv.add(join(base, path), method=method, origin="route", source=source, **extra)
    seen_paths = 0
    for text in path_strings:
        if seen_paths >= MAX_PATH_STRINGS:
            break
        if not looks_like_api_path(text):
            continue
        seen_paths += 1
        if not bases:
            if len(unresolved) < 100:
                unresolved.append(text[:MAX_PATH_LEN])
            continue
        for base in bases:
            inv.add(join(base, text), method="UNKNOWN", origin="path_string", source="dex_string")
    endpoints = sorted(inv.rows.values(), key=lambda r: (r["third_party"], r["host"], r["path"],
                                                         r["method"]))
    return {"endpoints": endpoints, "bases": bases, "unresolved_paths": unresolved,
            "dropped": inv.dropped}


__all__ = ["MAX_ENDPOINTS", "build_endpoints", "join", "looks_like_api_path", "normalize_path"]
