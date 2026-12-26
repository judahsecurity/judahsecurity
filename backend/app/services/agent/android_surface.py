"""Offline static attack-surface extraction for an Android APK.

Reads one APK (a ZIP) without executing any of its code and without network
access, and returns a JSON-safe surface document (``prowl.android_surface.v1``):

* ``app``: package, version, min/target SDK, debuggable, allowBackup,
  usesCleartextTraffic, testOnly, networkSecurityConfig reference;
* ``permissions`` requested and ``custom_permissions`` declared;
* ``components`` (activity, activity-alias, service, receiver, provider) with
  the explicit ``exported`` flag, ``exported_effective`` (an intent filter made
  a component exported before Android 12; providers default to exported up to
  API 16), permissions, provider authorities and parsed intent filters;
* ``deeplinks``: BROWSABLE intent-filter data as URLs (``autoVerify`` noted);
* ``network_security_config``: every ``res/xml/*`` document whose root is
  ``network-security-config`` (base/domain cleartext flags, pins, user-CA trust,
  debug overrides);
* ``urls``, ``hosts`` (``third_party`` tagged for well-known SDK/schema hosts,
  with the files that mention each), ``endpoints`` (relative API-looking paths),
  ``secrets`` (high-confidence patterns, redacted preview + sha256 only, never
  the value), ``native_libs`` (path, size, sha256), and ``apk`` (sha256, size);
* ``signing`` (schemes and certificates, read but not verified), ``meta_data``,
  ``backup_rules``, ``file_provider_paths`` and ``split_bundle``;
* ``code_pointers``: which methods call the logging, storage, crypto, WebView
  and TLS APIs (``android_dex``);
* ``truncated``: lists that reached their limit, so a missing entry is not
  taken for an absent one.

A bundle of split APKs (.apks, .xapk, .apkm) is read as one app: every member
of the base package is merged, with paths written ``<member>!/<path>``.

Parsing is pure Python: a small Android binary XML (AXML) reader for
``AndroidManifest.xml`` and ``res/xml``, the DEX ``string_ids`` table for
``classes*.dex``, the global string pool of ``resources.arsc``, and bounded text
scans of ``assets/`` and ``res/raw``. Every size is bounded; a malformed file
produces an ``errors`` entry, never an exception from ``analyze_apk``.

``ingest_surface`` feeds the result into the engagement brain: only hosts and
endpoints inside the run's network scope become observations/hypothesis cards
(through ``recon_observation_adapter``); every other host (third-party SDKs,
out of scope) is returned as intel only and never adds scope. Device-only checks (exported
component delivery, provider access, deep-link handling, pinning) are listed as
``device_required`` leads, not coverage.

Modelled on ARTEX ``android/axml.go``, ``android/surface.go``,
``agent/android_ingest_tool.go`` (#1494 ingest rules) and
``skills/android-surface``. Independent implementation.
"""

from __future__ import annotations

import hashlib
import io
import re
import struct
import zipfile
from typing import Any, Dict, Iterable, List, Optional, Tuple
from urllib.parse import urlsplit

from app.services.agent import android_package
from app.services.agent.android_dex import CodeScan

SCHEMA = "prowl.android_surface.v1"

MAX_APK_BYTES = 300 * 1024 * 1024
MAX_MEMBER_BYTES = 64 * 1024 * 1024
MAX_TOTAL_SCANNED = 256 * 1024 * 1024
MAX_DEX_STRINGS = 400_000
MAX_URLS = 400
MAX_HOSTS = 300
MAX_ENDPOINTS = 300
MAX_SECRETS = 100
MAX_SOURCES_PER_ITEM = 5
MAX_XML_DEPTH = 256
MAX_XML_NODES = 50_000
TEXT_SUFFIXES = (".json", ".xml", ".txt", ".properties", ".js", ".html", ".htm", ".yml",
                 ".yaml", ".conf", ".cfg", ".ini", ".plist", ".config")

# android.R.attr ids, used when an obfuscator blanks attribute name strings.
ANDROID_ATTRS = {
    0x01010001: "label", 0x01010003: "name", 0x01010006: "permission",
    0x01010007: "readPermission", 0x01010008: "writePermission", 0x01010009: "protectionLevel",
    0x0101000F: "debuggable", 0x01010010: "exported", 0x01010018: "authorities",
    0x0101001B: "grantUriPermissions", 0x01010026: "mimeType", 0x01010027: "scheme",
    0x01010028: "host", 0x01010029: "port", 0x0101002A: "path", 0x0101002B: "pathPrefix",
    0x0101002C: "pathPattern", 0x01010202: "targetActivity", 0x0101020C: "minSdkVersion",
    0x0101021B: "versionCode", 0x0101021C: "versionName", 0x01010270: "targetSdkVersion",
    0x01010280: "allowBackup", 0x010104EC: "usesCleartextTraffic",
    0x01010527: "networkSecurityConfig",
    0x0101000B: "sharedUserId", 0x01010012: "taskAffinity", 0x0101001D: "launchMode",
    0x01010024: "value", 0x01010025: "resource", 0x0101027F: "backupAgent",
    0x01010473: "fullBackupOnly", 0x010104EB: "fullBackupContent", 0x010104EE: "autoVerify",
    0x0101063E: "dataExtractionRules",
}

THIRD_PARTY_SUFFIXES = (
    "schemas.android.com", "android.com", "w3.org", "xmlpull.org", "apache.org", "adobe.com",
    "google.com", "googleapis.com", "gstatic.com", "googlesyndication.com", "doubleclick.net",
    "google-analytics.com", "googletagmanager.com", "googleadservices.com", "app-measurement.com",
    "crashlytics.com", "firebase.google.com", "facebook.com", "facebook.net", "fb.com", "fbcdn.net",
    "instagram.com", "twitter.com", "x.com", "branch.io", "app.link", "adjust.com", "appsflyer.com",
    "sentry.io", "segment.io", "segment.com", "mixpanel.com", "amplitude.com", "onesignal.com",
    "braze.com", "appboy.com", "github.com", "githubusercontent.com", "example.com", "example.org",
    "example.net", "localhost", "youtube.com", "jquery.com", "mozilla.org", "schema.org",
    "openid.net", "ietf.org", "json.org", "bouncycastle.org", "squareup.com", "apple.com",
    "microsoft.com", "unity3d.com", "applovin.com", "ironsrc.com", "mopub.com", "newrelic.com",
    "bugsnag.com", "datadoghq.com", "cloudflare.com", "jsdelivr.net", "unpkg.com", "w3schools.com",
    "wikipedia.org", "creativecommons.org", "gnu.org", "opensource.org", "ns.adobe.com",
    "purl.org", "xmlsoap.org", "oasis-open.org", "openxmlformats.org", "paypal.com", "stripe.com",
)

_URL = re.compile(rb"https?://[A-Za-z0-9\-._~%!$&'()*+,;=:@/?#\[\]]{3,2000}")
_PATH = re.compile(r"^/(?:api|v[0-9]+|graphql|gql|rest|rpc|auth|oauth2?|login|user|users|account|"
                   r"accounts|admin|internal|mobile|app)(?:/[A-Za-z0-9_\-.{}:%]*)*$")
_PRINTABLE = re.compile(rb"[\x20-\x7e]{6,}")
SECRET_PATTERNS: Tuple[Tuple[str, "re.Pattern[str]"], ...] = (
    ("aws_access_key_id", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("google_api_key", re.compile(r"\bAIza[0-9A-Za-z_\-]{35}\b")),
    ("stripe_secret_key", re.compile(r"\b(?:sk|rk)_live_[0-9A-Za-z]{20,}\b")),
    ("slack_token", re.compile(r"\bxox[abprs]-[0-9A-Za-z\-]{10,}\b")),
    ("github_token", re.compile(r"\bgh[pousr]_[0-9A-Za-z]{36,}\b")),
    ("private_key", re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----")),
    ("jwt", re.compile(r"\beyJ[0-9A-Za-z_\-]{10,}\.eyJ[0-9A-Za-z_\-]{10,}\.[0-9A-Za-z_\-]{10,}\b")),
    ("twilio_api_key", re.compile(r"\bSK[0-9a-f]{32}\b")),
    ("sendgrid_api_key", re.compile(r"\bSG\.[0-9A-Za-z_\-]{22}\.[0-9A-Za-z_\-]{43}\b")),
    ("mailgun_api_key", re.compile(r"\bkey-[0-9a-f]{32}\b")),
)


# ---------------------------------------------------------------------------
# Android binary XML
# ---------------------------------------------------------------------------

class AxmlError(ValueError):
    pass


def _u16(data: bytes, off: int) -> int:
    return struct.unpack_from("<H", data, off)[0]


def _u32(data: bytes, off: int) -> int:
    return struct.unpack_from("<I", data, off)[0]


def parse_string_pool(chunk: bytes) -> List[str]:
    """ResStringPool chunk -> list of strings (UTF-8 or UTF-16)."""
    if len(chunk) < 28:
        raise AxmlError("string pool too short")
    header_size = _u16(chunk, 2)
    count, _styles, flags, strings_start = (_u32(chunk, 8), _u32(chunk, 12), _u32(chunk, 16),
                                            _u32(chunk, 20))
    if count > 1_000_000 or header_size + count * 4 > len(chunk):
        raise AxmlError("string pool count out of range")
    utf8 = bool(flags & 0x100)
    out: List[str] = []
    for i in range(count):
        off = strings_start + _u32(chunk, header_size + i * 4)
        try:
            if utf8:
                # utf16 length then utf8 length, each 1 or 2 bytes
                n = chunk[off]
                off += 2 if n & 0x80 else 1
                n = chunk[off]
                if n & 0x80:
                    n = ((n & 0x7F) << 8) | chunk[off + 1]
                    off += 2
                else:
                    off += 1
                out.append(chunk[off:off + n].decode("utf-8", "replace"))
            else:
                n = _u16(chunk, off)
                off += 2
                if n & 0x8000:
                    n = ((n & 0x7FFF) << 16) | _u16(chunk, off)
                    off += 2
                out.append(chunk[off:off + n * 2].decode("utf-16-le", "replace"))
        except (IndexError, struct.error):
            out.append("")
    return out


class XmlNode:
    __slots__ = ("tag", "attrs", "children", "text")

    def __init__(self, tag: str, attrs: Optional[Dict[str, str]] = None):
        self.tag = tag
        self.attrs: Dict[str, str] = attrs or {}
        self.children: List["XmlNode"] = []
        self.text = ""

    def iter(self, tag: Optional[str] = None) -> Iterable["XmlNode"]:
        stack = [self]
        while stack:
            node = stack.pop()
            if tag is None or node.tag == tag:
                yield node
            stack.extend(reversed(node.children))

    def find_all(self, tag: str) -> List["XmlNode"]:
        return [child for child in self.children if child.tag == tag]


def _typed_value(strings: List[str], raw_index: int, data_type: int, data: int) -> str:
    if raw_index != 0xFFFFFFFF and raw_index < len(strings):
        return strings[raw_index]
    if data_type == 0x03 and data < len(strings):
        return strings[data]
    if data_type == 0x12:
        return "true" if data else "false"
    if data_type == 0x10:
        return str(struct.unpack("<i", struct.pack("<I", data))[0])
    if data_type == 0x11:
        return f"0x{data:x}"
    if data_type in (0x01, 0x02):
        return f"@0x{data:08x}"
    return str(data)


def parse_axml(data: bytes) -> XmlNode:
    """Android binary XML (or plain XML text) -> element tree with local attr names."""
    stripped = data.lstrip(b"\xef\xbb\xbf \t\r\n")
    if stripped[:1] == b"<":
        return _parse_plain_xml(stripped)
    if len(data) < 8 or _u16(data, 0) != 0x0003:
        raise AxmlError("not an Android binary XML document")
    header_size = _u16(data, 2)
    total = min(_u32(data, 4), len(data))
    strings: List[str] = []
    res_ids: List[int] = []
    root: Optional[XmlNode] = None
    stack: List[XmlNode] = []
    nodes = 0
    off = header_size
    while off + 8 <= total:
        ctype, chsize, csize = _u16(data, off), _u16(data, off + 2), _u32(data, off + 4)
        if csize < 8 or chsize < 8 or chsize > csize or off + csize > total:
            raise AxmlError(f"malformed chunk at offset {off}")
        chunk = data[off:off + csize]
        if ctype == 0x0001:
            strings = parse_string_pool(chunk)
        elif ctype == 0x0180:
            res_ids = [_u32(chunk, chsize + 4 * i) for i in range((csize - chsize) // 4)]
        elif ctype == 0x0102:
            if len(stack) >= MAX_XML_DEPTH or nodes >= MAX_XML_NODES:
                raise AxmlError("XML too deep or too large")
            ext = chsize
            name_index = _u32(chunk, ext + 4)
            attr_start, attr_size, attr_count = (_u16(chunk, ext + 8), _u16(chunk, ext + 10),
                                                 _u16(chunk, ext + 12))
            attr_size = attr_size or 20
            node = XmlNode(strings[name_index] if name_index < len(strings) else "")
            base = ext + attr_start
            for i in range(attr_count):
                at = base + i * attr_size
                if at + 20 > len(chunk):
                    break
                name_i, raw_i = _u32(chunk, at + 4), _u32(chunk, at + 8)
                data_type, value = chunk[at + 15], _u32(chunk, at + 16)
                name = strings[name_i] if name_i < len(strings) else ""
                if not name and name_i < len(res_ids):
                    name = ANDROID_ATTRS.get(res_ids[name_i], f"attr_0x{res_ids[name_i]:08x}")
                if name and name not in node.attrs:
                    node.attrs[name] = _typed_value(strings, raw_i, data_type, value)
            if root is None:
                root = node
            elif stack:
                stack[-1].children.append(node)
            stack.append(node)
            nodes += 1
        elif ctype == 0x0103:
            if stack:
                stack.pop()
        elif ctype == 0x0104 and stack:
            index = _u32(chunk, chsize)
            if index < len(strings):
                stack[-1].text += strings[index]
        off += csize
    if root is None:
        raise AxmlError("document has no elements")
    return root


def _parse_plain_xml(data: bytes) -> XmlNode:
    from xml.etree import ElementTree

    if b"<!DOCTYPE" in data[:4096] or b"<!ENTITY" in data[:65536]:
        raise AxmlError("XML document type declarations are not accepted")
    try:
        element = ElementTree.fromstring(data)
    except ElementTree.ParseError as exc:
        raise AxmlError(f"xml: {exc}") from None

    def convert(el, depth=0) -> XmlNode:
        if depth > MAX_XML_DEPTH:
            raise AxmlError("XML too deep")
        node = XmlNode(el.tag.rsplit("}", 1)[-1],
                       {k.rsplit("}", 1)[-1]: v for k, v in el.attrib.items()})
        node.text = (el.text or "").strip()
        node.children = [convert(child, depth + 1) for child in el]
        return node

    return convert(element)


# ---------------------------------------------------------------------------
# DEX and resources string tables
# ---------------------------------------------------------------------------

def _uleb128(data: bytes, off: int) -> Tuple[int, int]:
    result = shift = 0
    while True:
        byte = data[off]
        off += 1
        result |= (byte & 0x7F) << shift
        if not byte & 0x80 or shift > 28:
            return result, off
        shift += 7


def dex_strings(data: bytes, limit: int = MAX_DEX_STRINGS) -> List[str]:
    """The DEX string_ids table (MUTF-8 decoded leniently)."""
    if len(data) < 0x70 or not data.startswith(b"dex\n"):
        raise ValueError("not a DEX file")
    size, offset = _u32(data, 0x38), _u32(data, 0x3C)
    if offset + size * 4 > len(data):
        raise ValueError("DEX string table out of range")
    out: List[str] = []
    for i in range(min(size, limit)):
        try:
            at = _u32(data, offset + 4 * i)
            _length, at = _uleb128(data, at)
            end = data.index(b"\x00", at, min(len(data), at + 65536))
            out.append(data[at:end].decode("utf-8", "replace"))
        except (ValueError, IndexError, struct.error):
            continue
    return out


def arsc_strings(data: bytes) -> List[str]:
    """Global value string pool of resources.arsc."""
    if len(data) < 12 or _u16(data, 0) != 0x0002:
        raise ValueError("not a resource table")
    off = _u16(data, 2)
    if off + 8 <= len(data) and _u16(data, off) == 0x0001:
        size = _u32(data, off + 4)
        return parse_string_pool(data[off:off + size])
    return []


# ---------------------------------------------------------------------------
# surface
# ---------------------------------------------------------------------------

def _bool(value: Optional[str]) -> Optional[bool]:
    if value is None:
        return None
    return str(value).lower() in ("true", "1", "0xffffffff", "-1")


def _int(value: Optional[str]) -> Optional[int]:
    try:
        return int(str(value), 0)
    except (TypeError, ValueError):
        return None


def _qualify(package: str, name: str) -> str:
    if name.startswith("."):
        return package + name
    if name and "." not in name and package:
        return f"{package}.{name}"
    return name


def _is_secret(value: str) -> bool:
    return any(p.search(value) for _kind, p in SECRET_PATTERNS)


def _meta_data(node: XmlNode) -> List[Dict[str, Any]]:
    rows = (android_package.metadata(m.attrs.get("name", ""),
                                     m.attrs.get("value") or m.attrs.get("resource") or "",
                                     _is_secret, _redacted)
            for m in node.find_all("meta-data"))
    return [r for r in rows if r]


def _uri_rules(node: XmlNode, tag: str) -> List[Dict[str, str]]:
    keep = ("path", "pathPrefix", "pathPattern", "permission", "readPermission", "writePermission")
    return [{k: n.attrs[k][:200] for k in keep if n.attrs.get(k)} for n in node.find_all(tag)][:50]


def _intent_filter(node: XmlNode) -> Dict[str, Any]:
    data = []
    for item in node.find_all("data"):
        row = {k: item.attrs[k] for k in ("scheme", "host", "port", "path", "pathPrefix",
                                          "pathPattern", "mimeType") if item.attrs.get(k)}
        if row:
            data.append(row)
    actions = [a.attrs.get("name", "") for a in node.find_all("action")][:20]
    categories = [c.attrs.get("name", "") for c in node.find_all("category")][:20]
    return {
        "actions": actions,
        "categories": categories,
        "data": data[:20],
        # Opens from a web page. auto_verify only asks Android to check the domain.
        "web_link": ("android.intent.action.VIEW" in actions
                     and "android.intent.category.BROWSABLE" in categories
                     and any(d.get("scheme") in ("http", "https") for d in data)),
        "auto_verify": _bool(node.attrs.get("autoVerify")) or False,
    }


def manifest_surface(root: XmlNode) -> Dict[str, Any]:
    if root.tag != "manifest":
        raise AxmlError("AndroidManifest.xml root is not <manifest>")
    package = root.attrs.get("package", "")
    sdk = next(iter(root.find_all("uses-sdk")), None)
    min_sdk = _int(sdk.attrs.get("minSdkVersion")) if sdk else None
    target_sdk = _int(sdk.attrs.get("targetSdkVersion")) if sdk else None
    app_node = next(iter(root.find_all("application")), XmlNode("application"))
    app = {
        "package": package,
        "version_name": root.attrs.get("versionName", ""),
        "version_code": root.attrs.get("versionCode", ""),
        "min_sdk": min_sdk, "target_sdk": target_sdk,
        "debuggable": bool(_bool(app_node.attrs.get("debuggable"))),
        "allow_backup": _bool(app_node.attrs.get("allowBackup")),
        "uses_cleartext_traffic": _bool(app_node.attrs.get("usesCleartextTraffic")),
        "test_only": bool(_bool(app_node.attrs.get("testOnly"))),
        "network_security_config": app_node.attrs.get("networkSecurityConfig", ""),
        "application_class": _qualify(package, app_node.attrs.get("name", "")),
        "shared_user_id": root.attrs.get("sharedUserId", ""),
        "full_backup_content": app_node.attrs.get("fullBackupContent", ""),
        "data_extraction_rules": app_node.attrs.get("dataExtractionRules", ""),
        "full_backup_only": _bool(app_node.attrs.get("fullBackupOnly")),
        "backup_agent": _qualify(package, app_node.attrs.get("backupAgent", "")),
    }
    if "taskAffinity" in app_node.attrs:
        app["task_affinity"] = app_node.attrs["taskAffinity"]
    # allowBackup defaults to true; cleartext defaults to permitted below API 28.
    if app["allow_backup"] is None:
        app["allow_backup_effective"] = True
    else:
        app["allow_backup_effective"] = app["allow_backup"]
    if app["uses_cleartext_traffic"] is None:
        app["cleartext_effective"] = (target_sdk or 0) < 28 and not app["network_security_config"]
    else:
        app["cleartext_effective"] = app["uses_cleartext_traffic"]

    components: List[Dict[str, Any]] = []
    deeplinks: List[Dict[str, Any]] = []
    for kind in ("activity", "activity-alias", "service", "receiver", "provider"):
        for node in app_node.find_all(kind):
            filters = [_intent_filter(f) for f in node.find_all("intent-filter")][:20]
            explicit = _bool(node.attrs.get("exported"))
            if explicit is not None:
                effective = explicit
            elif kind == "provider":
                effective = (target_sdk or 0) <= 16
            else:
                effective = bool(filters)
            row = {
                "type": kind,
                "name": _qualify(package, node.attrs.get("name", "")),
                "exported": explicit,
                "exported_effective": effective,
                "has_intent_filter": bool(filters),
                "permission": node.attrs.get("permission", ""),
                "intent_filters": filters,
                "meta_data": _meta_data(node)[:20],
            }
            if "taskAffinity" in node.attrs:
                row["task_affinity"] = node.attrs["taskAffinity"]
            if node.attrs.get("launchMode"):
                mode = node.attrs["launchMode"]
                row["launch_mode"] = android_package.LAUNCH_MODES.get(mode.replace("0x", ""), mode)
            if kind == "activity-alias":
                row["target_activity"] = _qualify(package, node.attrs.get("targetActivity", ""))
            if kind == "provider":
                row.update({
                    "authorities": [a for a in node.attrs.get("authorities", "").split(";") if a],
                    "read_permission": node.attrs.get("readPermission", ""),
                    "write_permission": node.attrs.get("writePermission", ""),
                    "grant_uri_permissions": bool(_bool(node.attrs.get("grantUriPermissions"))),
                    "uri_grant_paths": _uri_rules(node, "grant-uri-permission"),
                    "path_permissions": _uri_rules(node, "path-permission"),
                })
            components.append(row)
            if kind in ("activity", "activity-alias"):
                for flt in filters:
                    if "android.intent.category.BROWSABLE" not in flt["categories"]:
                        continue
                    schemes = [d["scheme"] for d in flt["data"] if d.get("scheme")] or []
                    hosts = [d["host"] for d in flt["data"] if d.get("host")] or [""]
                    paths = [d.get("path") or d.get("pathPrefix") or d.get("pathPattern") or ""
                             for d in flt["data"]] or [""]
                    for scheme in schemes:
                        for host in hosts:
                            for path in sorted(set(paths)):
                                deeplinks.append({
                                    "component": row["name"],
                                    "url": f"{scheme}://{host}{path}" if host else f"{scheme}:{path}",
                                    "scheme": scheme, "host": host,
                                    "auto_verify": flt["auto_verify"],
                                    "exported_effective": effective,
                                })
    return {
        "app": app,
        "permissions": sorted({p.attrs.get("name", "") for p in root.find_all("uses-permission")
                               if p.attrs.get("name")})[:200],
        "custom_permissions": [
            {"name": p.attrs.get("name", ""),
             "protection_level": android_package.protection_level(p.attrs.get("protectionLevel", ""))}
            for p in root.find_all("permission")][:100],
        "split": {k: root.attrs[a] for k, a in (("name", "split"), ("config_for", "configForSplit"),
                                                ("feature", "isFeatureSplit"),
                                                ("required", "isSplitRequired"),
                                                ("types", "splitTypes")) if root.attrs.get(a)},
        "meta_data": _meta_data(app_node)[:200],
        "components": components[:1000],
        "deeplinks": deeplinks[:300],
    }


def network_security_config(root: XmlNode, source: str) -> Dict[str, Any]:
    def trust(node: XmlNode) -> List[str]:
        anchors = next(iter(node.find_all("trust-anchors")), None)
        return [c.attrs.get("src", "") for c in anchors.find_all("certificates")] if anchors else []

    base = next(iter(root.find_all("base-config")), None)
    debug = next(iter(root.find_all("debug-overrides")), None)
    domains = []
    for node in root.iter("domain-config"):
        domains.append({
            "domains": [{"name": (d.text or d.attrs.get("name", "")).strip(),
                         "include_subdomains": bool(_bool(d.attrs.get("includeSubdomains")))}
                        for d in node.find_all("domain")][:50],
            "cleartext_permitted": _bool(node.attrs.get("cleartextTrafficPermitted")),
            "pins": [(p.text or "").strip()[:80] for ps in node.find_all("pin-set")
                     for p in ps.find_all("pin")][:20],
            "trust_anchors": trust(node),
        })
    config = {
        "source": source,
        "base_cleartext_permitted": _bool(base.attrs.get("cleartextTrafficPermitted")) if base else None,
        "base_trust_anchors": trust(base) if base else [],
        "debug_overrides_trust": trust(debug) if debug else [],
        "domain_configs": domains[:50],
    }
    config["trusts_user_ca"] = "user" in config["base_trust_anchors"] or any(
        "user" in d["trust_anchors"] for d in domains)
    return config


def _third_party(host: str) -> bool:
    return any(host == s or host.endswith("." + s) for s in THIRD_PARTY_SUFFIXES)


def _valid_host(host: str) -> bool:
    if re.fullmatch(r"\d{1,3}(?:\.\d{1,3}){3}", host):
        return True
    return bool(re.fullmatch(r"(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}",
                             host))


def _redacted(value: str) -> str:
    return f"{value[:4]}…{value[-2:]}" if len(value) > 8 else "…"


class _Collector:
    def __init__(self):
        self.urls: Dict[str, List[str]] = {}
        self.hosts: Dict[str, List[str]] = {}
        self.endpoints: Dict[str, List[str]] = {}
        self.secrets: Dict[Tuple[str, str], Dict[str, Any]] = {}
        self.full: set = set()

    def _add(self, name: str, key: Any, source: str, cap: int) -> None:
        bucket: Dict[Any, List[str]] = getattr(self, name)
        if key not in bucket:
            if len(bucket) >= cap:
                self.full.add(name)
                return
            bucket[key] = []
        if source not in bucket[key] and len(bucket[key]) < MAX_SOURCES_PER_ITEM:
            bucket[key].append(source)

    def add_host(self, host: str, source: str) -> None:
        host = host.lower().strip().rstrip(".")
        if _valid_host(host):
            self._add("hosts", host, source, MAX_HOSTS)

    def scan_text(self, text: str, source: str) -> None:
        for match in _URL.finditer(text.encode("utf-8", "replace")):
            url = match.group(0).decode("ascii", "replace").rstrip(".,;:)'\"]")
            try:
                parts = urlsplit(url)
                host = (parts.hostname or "").lower()
            except ValueError:
                continue
            if not host or "%s" in url or "{" in host:
                continue
            self._add("urls", url[:500], source, MAX_URLS)
            self.add_host(host, source)
        stripped = text.strip()
        if 2 < len(stripped) < 200 and _PATH.match(stripped):
            self._add("endpoints", stripped, source, MAX_ENDPOINTS)
        for kind, pattern in SECRET_PATTERNS:
            for found in pattern.finditer(text):
                value = found.group(0)
                digest = hashlib.sha256(value.encode()).hexdigest()
                key = (kind, digest)
                if key not in self.secrets:
                    if len(self.secrets) >= MAX_SECRETS:
                        self.full.add("secrets")
                        continue
                    self.secrets[key] = {"kind": kind, "preview": _redacted(value),
                                         "sha256": digest, "sources": []}
                sources = self.secrets[key]["sources"]
                if source not in sources and len(sources) < MAX_SOURCES_PER_ITEM:
                    sources.append(source)


def analyze_apk(path_or_bytes: Any) -> Dict[str, Any]:
    """Static surface of one APK. Never raises for malformed members."""
    errors: List[str] = []
    if isinstance(path_or_bytes, (bytes, bytearray)):
        blob = bytes(path_or_bytes)
        handle = io.BytesIO(blob)
        apk_meta = {"sha256": hashlib.sha256(blob).hexdigest(), "size": len(blob)}
    else:
        digest = hashlib.sha256()
        size = 0
        with open(path_or_bytes, "rb") as stream:
            for chunk in iter(lambda: stream.read(1 << 20), b""):
                digest.update(chunk)
                size += len(chunk)
        if size > MAX_APK_BYTES:
            raise ValueError("APK larger than the analysis limit")
        handle = open(path_or_bytes, "rb")
        apk_meta = {"sha256": digest.hexdigest(), "size": size}
    surface: Dict[str, Any] = {"schema": SCHEMA, "apk": apk_meta}
    collector = _Collector()
    code = CodeScan(_is_secret)
    try:
        try:
            archive = zipfile.ZipFile(handle)
        except zipfile.BadZipFile:
            raise ValueError("not a ZIP/APK archive") from None
        with archive:
            infos = [i for i in archive.infolist() if not i.is_dir()][:20000]
            names = {i.filename for i in infos}

            def read(info: zipfile.ZipInfo) -> Optional[bytes]:
                if info.file_size > MAX_MEMBER_BYTES:
                    errors.append(f"{info.filename}: skipped ({info.file_size} bytes)")
                    return None
                try:
                    with archive.open(info) as member:
                        return member.read(MAX_MEMBER_BYTES + 1)[:MAX_MEMBER_BYTES]
                except (zipfile.BadZipFile, RuntimeError, OSError, NotImplementedError) as exc:
                    errors.append(f"{info.filename}: {type(exc).__name__}")
                    return None

            by_name = {i.filename: i for i in infos}
            nested = [i for i in infos if i.filename.lower().endswith(".apk")
                      and "/" not in i.filename.strip("/")]
            if "AndroidManifest.xml" not in by_name and nested:
                # Split bundle (.apks / .xapk / .apkm): analyse the base APK.
                return _analyze_split(archive, nested, apk_meta, errors)
            manifest_info = by_name.get("AndroidManifest.xml")
            if manifest_info is None:
                errors.append("AndroidManifest.xml missing")
                surface.update({"app": {}, "permissions": [], "custom_permissions": [],
                                "components": [], "deeplinks": []})
            else:
                try:
                    surface.update(manifest_surface(parse_axml(read(manifest_info) or b"")))
                except (AxmlError, struct.error, IndexError) as exc:
                    errors.append(f"AndroidManifest.xml: {exc}")
                    surface.update({"app": {}, "permissions": [], "custom_permissions": [],
                                    "components": [], "deeplinks": []})

            surface["signing"] = android_package.signing(
                handle, archive.start_dir, sorted(names), lambda n: read(by_name[n]))
            backups: List[Dict[str, Any]] = []
            nsc: List[Dict[str, Any]] = []
            native: List[Dict[str, Any]] = []
            provider_paths: List[Dict[str, Any]] = []
            scanned = 0
            for info in infos:
                name = info.filename
                lower = name.lower()
                if scanned > MAX_TOTAL_SCANNED:
                    errors.append("scan budget reached; remaining members skipped")
                    break
                if lower.startswith("res/xml/") and lower.endswith(".xml"):
                    data = read(info)
                    if not data:
                        continue
                    try:
                        root = parse_axml(data)
                    except (AxmlError, struct.error, IndexError):
                        continue
                    if root.tag == "paths":
                        provider_paths.extend(file_provider_paths(root, name))
                    if root.tag in ("full-backup-content", "data-extraction-rules"):
                        backups.append(android_package.backup_rules(root, name))
                    if root.tag == "network-security-config":
                        nsc.append(network_security_config(root, name))
                        for cfg in nsc[-1]["domain_configs"]:
                            for dom in cfg["domains"]:
                                if dom["name"]:
                                    collector.add_host(dom["name"], name)
                    for node in root.iter():
                        for value in node.attrs.values():
                            collector.scan_text(value, name)
                elif re.fullmatch(r"classes\d*\.dex", lower):
                    data = read(info)
                    if not data:
                        code.skip(name, "unreadable or larger than the limit")
                        continue
                    code.scan(name, data)
                    scanned += len(data)
                    try:
                        for text in dex_strings(data):
                            collector.scan_text(text, name)
                    except ValueError as exc:
                        errors.append(f"{name}: {exc}")
                elif lower == "resources.arsc":
                    data = read(info)
                    if not data:
                        continue
                    scanned += len(data)
                    try:
                        for text in arsc_strings(data):
                            collector.scan_text(text, name)
                    except (ValueError, AxmlError, struct.error) as exc:
                        errors.append(f"{name}: {exc}")
                elif lower.startswith("lib/") and lower.endswith(".so"):
                    data = read(info)
                    if not data:
                        continue
                    scanned += len(data)
                    native.append({"path": name, "size": len(data),
                                   "sha256": hashlib.sha256(data).hexdigest()})
                    for match in _PRINTABLE.finditer(data):
                        text = match.group(0).decode("ascii")
                        if "://" in text or text.startswith("/") or "eyJ" in text or "AKIA" in text \
                                or "AIza" in text or "PRIVATE KEY" in text:
                            collector.scan_text(text, name)
                elif (lower.startswith(("assets/", "res/raw/")) and lower.endswith(TEXT_SUFFIXES)) \
                        or lower.endswith((".properties", ".json")) and not lower.startswith("meta-inf/"):
                    data = read(info)
                    if not data:
                        continue
                    scanned += len(data)
                    text = data.decode("utf-8", "replace")
                    collector.scan_text(text, name)
                    for line in text.splitlines()[:20000]:
                        if line.strip().startswith("/"):
                            collector.scan_text(line, name)
            limits = {"file_provider_paths": (provider_paths, 50), "native_libs": (native, 200),
                      "network_security_config": (nsc, 20), "backup_rules": (backups, 20),
                      "assets": ([n for n in names if n.startswith("assets/")], 200)}
            collector.full |= {k for k, (rows, cap) in limits.items() if len(rows) > cap}
            surface["backup_rules"] = backups[:20]
            surface["code_pointers"] = code.result()
            surface["file_provider_paths"] = provider_paths[:50]
            surface["frameworks"] = detect_frameworks(names, lambda n: read(by_name[n])
                                                      if n in by_name else None)
            surface["network_security_config"] = nsc[:20]
            surface["native_libs"] = native[:200]
            surface["assets"] = sorted(n for n in names if n.startswith("assets/"))[:200]
    finally:
        handle.close()
    surface["urls"] = [{"url": u, "sources": s} for u, s in collector.urls.items()]
    surface["hosts"] = [{"host": h, "third_party": _third_party(h), "sources": s}
                        for h, s in sorted(collector.hosts.items())]
    surface["endpoints"] = [{"path": p, "sources": s} for p, s in collector.endpoints.items()]
    surface["secrets"] = list(collector.secrets.values())
    if (surface.get("code_pointers") or {}).get("truncated"):
        collector.full.add("code_pointers")
    surface["truncated"] = sorted(collector.full)
    surface["risks"] = static_risks(surface)
    surface["errors"] = errors[:50]
    return surface


_PROVIDER_TAGS = ("root-path", "files-path", "cache-path", "external-path", "external-files-path",
                  "external-cache-path", "external-media-path")
HERMES_MAGIC = bytes.fromhex("c61fbc03c103191f")


def file_provider_paths(root: XmlNode, source: str) -> List[Dict[str, Any]]:
    """FileProvider <paths>: which directories the app can hand to other apps."""
    out = []
    for node in root.iter():
        if node.tag not in _PROVIDER_TAGS:
            continue
        path = str(node.attrs.get("path") or "")
        broad = node.tag == "root-path" or (
            path.strip("./") == "")
        out.append({"type": node.tag, "name": str(node.attrs.get("name") or "")[:80],
                    "path": path[:200], "broad": broad, "source": source})
    return out


def detect_frameworks(names: Iterable[str], read: Any = None) -> List[Dict[str, str]]:
    """Cross-platform frameworks: where the app's real logic lives."""
    found: List[Dict[str, str]] = []
    names = set(names)
    lower = {n.lower(): n for n in names}
    if any(n.endswith("libflutter.so") for n in lower):
        found.append({"name": "flutter", "evidence": "lib/*/libflutter.so",
                      "hint": "logic is in libapp.so (Dart AOT); strings and Ghidra, not DEX"})
    bundle = lower.get("assets/index.android.bundle")
    if bundle:
        head = b""
        if read is not None:
            try:
                head = (read(bundle) or b"")[:8]
            except Exception:
                head = b""
        hermes = head == HERMES_MAGIC
        found.append({"name": "react_native_hermes" if hermes else "react_native",
                      "evidence": "assets/index.android.bundle",
                      "hint": ("Hermes bytecode: decompile with hbc tools" if hermes else
                               "plain JS bundle: read it for API routes and keys")})
    if "assets/www/cordova.js" in lower or any(n.startswith("assets/www/") for n in lower) \
            and any(n.endswith("cordova.js") for n in lower):
        found.append({"name": "cordova", "evidence": "assets/www/",
                      "hint": "web app in assets/www: review JS and the WebView bridge"})
    if {"assets/capacitor.config.json", "assets/public/index.html"} <= set(lower) or any(
            n.startswith("assets/capacitor.") for n in lower):
        found.append({"name": "capacitor", "evidence": "assets/capacitor.config.json",
                      "hint": "web app in assets/public: review JS, plugins and allowNavigation"})
    if any(n.endswith("libmonodroid.so") for n in lower) or any(
            n.startswith("assemblies/") for n in lower):
        found.append({"name": "xamarin", "evidence": "libmonodroid.so / assemblies/",
                      "hint": ".NET assemblies: decompile the DLLs"})
    if any(n.endswith("libunity.so") for n in lower):
        found.append({"name": "unity", "evidence": "libunity.so",
                      "hint": "game logic in libil2cpp.so / Managed assemblies"})
    return found


# Lists joined over the members of a split bundle, with what makes a row unique.
_MERGED = {"permissions": None, "custom_permissions": "name", "deeplinks": None, "urls": "url",
           "hosts": "host", "endpoints": "path", "secrets": "sha256", "native_libs": None,
           "assets": None, "file_provider_paths": None, "network_security_config": None,
           "backup_rules": None, "meta_data": None, "components": None, "frameworks": "name"}
MAX_SPLIT_MEMBERS = 60


def _prefixed(rows: List[Any], member: str) -> List[Any]:
    """Rows of one member with every path marked as coming from it."""
    out = []
    for row in rows:
        if isinstance(row, dict):
            row = dict(row)
            if "sources" in row:
                row["sources"] = [f"{member}!/{s}" for s in row["sources"]]
            if "source" in row:
                row["source"] = f"{member}!/{row['source']}"
            if "sha256" in row and "path" in row:
                row["path"] = f"{member}!/{row['path']}"
        out.append(row)
    return out


def _merge_code(parts: List[Tuple[str, Dict[str, Any]]]) -> Optional[Dict[str, Any]]:
    total: Dict[str, Any] = {}
    pointers: Dict[Tuple[str, str], Dict[str, Any]] = {}
    for member, part in parts:
        for key, value in part.items():
            if key == "pointers":
                continue
            if key == "dex_skipped":
                value = [{**r, "file": f"{member}!/{r['file']}"} for r in value]
            total[key] = (total[key] or value) if key == "truncated" and key in total else (
                total[key] + value if key in total else value)
        for row in part["pointers"]:
            callers = [{**c, "dex": f"{member}!/{c['dex']}"} for c in row["callers"]]
            known = pointers.get((row["area"], row["api"]))
            if known is None:
                pointers[(row["area"], row["api"])] = {**row, "callers": callers}
                continue
            for key in ("calls", "caller_count", "app_callers"):
                known[key] += row[key]
            counts: Dict[str, int] = {}
            for arg in known["arguments"] + row["arguments"]:
                counts[arg["value"]] = counts.get(arg["value"], 0) + arg["count"]
            known["arguments"] = [{"value": v, "count": n} for v, n in
                                  sorted(counts.items(), key=lambda kv: -kv[1])][:20]
            both = sorted(known["callers"] + callers, key=lambda c: c["library"])
            known["callers"] = both[:25]
            known["callers_cut"] = known["callers_cut"] or row["callers_cut"] or len(both) > 25
    return {**total, "pointers": [pointers[k] for k in sorted(pointers)]} if parts else None


def _analyze_split(archive: "zipfile.ZipFile", nested: List["zipfile.ZipInfo"],
                   apk_meta: Dict[str, Any], errors: List[str]) -> Dict[str, Any]:
    base = next((i for i in nested if re.search(r"(^|[^a-z])base([^a-z]|$)", i.filename.lower())),
                None) or max(nested, key=lambda i: i.file_size)
    if base.file_size > MAX_APK_BYTES:
        raise ValueError("base APK in the split bundle is larger than the analysis limit")

    def load(info: "zipfile.ZipInfo") -> Dict[str, Any]:
        with archive.open(info) as member:
            return analyze_apk(member.read(MAX_APK_BYTES + 1)[:MAX_APK_BYTES])

    surface = load(base)
    package = (surface.get("app") or {}).get("package")
    parts, skipped, spent = [(base.filename, surface)], [], base.file_size
    for info in sorted((i for i in nested if i is not base), key=lambda i: i.filename):
        spent += info.file_size
        if len(parts) >= MAX_SPLIT_MEMBERS or spent > MAX_APK_BYTES:
            skipped.append({"file": info.filename[:200], "reason": "past the analysis limit"})
            continue
        try:
            part = load(info)
        except (ValueError, zipfile.BadZipFile, RuntimeError, OSError, NotImplementedError) as exc:
            skipped.append({"file": info.filename[:200], "reason": str(exc)[:120]})
            continue
        if (part.get("app") or {}).get("package") != package:
            skipped.append({"file": info.filename[:200], "reason": "belongs to another package"})
            continue
        parts.append((info.filename, part))
    for key, unique in _MERGED.items():
        rows: Dict[Any, Any] = {}
        for member, part in parts:
            for row in _prefixed(part.get(key) or [], member):
                ident = repr(row) if unique is None else row[unique]
                if ident not in rows:
                    rows[ident] = row
                elif "sources" in row:
                    joined = rows[ident]["sources"] + row["sources"]
                    rows[ident]["sources"] = joined[:MAX_SOURCES_PER_ITEM]
        surface[key] = list(rows.values())
    surface["code_pointers"] = _merge_code(
        [(m, p["code_pointers"]) for m, p in parts if p.get("code_pointers")])
    surface["truncated"] = sorted({t for _m, p in parts for t in p.get("truncated") or []})
    certificates = [{c["sha256"] for c in (p.get("signing") or {}).get("certificates") or []}
                    for _m, p in parts]
    surface["split_bundle"] = {
        "bundle": apk_meta, "base": base.filename,
        "splits": sorted(m for m, _p in parts[1:]),
        "members": [{"file": m, "sha256": p["apk"]["sha256"], **(p.get("split") or {})}
                    for m, p in parts],
        "skipped": skipped, "same_signer": all(c == certificates[0] for c in certificates)}
    surface["errors"] = (errors + [f"{m}!/{e}" for m, p in parts for e in p.get("errors") or []])[:50]
    surface["risks"] = static_risks(surface)
    return surface


def static_risks(surface: Dict[str, Any]) -> List[Dict[str, Any]]:
    """Manifest/config observations worth review; each says whether a device is needed."""
    app = surface.get("app") or {}
    risks: List[Dict[str, Any]] = []

    def add(kind: str, detail: str, severity_hint: str, device: bool, ref: str = "") -> None:
        risks.append({"kind": kind, "detail": detail[:300], "severity_hint": severity_hint,
                      "requires_device": device, "ref": ref[:200]})

    if app.get("debuggable"):
        add("debuggable", "android:debuggable=true in a shipped build", "high", False, "application")
    if app.get("test_only"):
        add("test_only", "android:testOnly=true", "low", False, "application")
    signing = surface.get("signing") or {}
    if signing.get("debug_certificate"):
        add("debug_certificate", "signed with an Android debug certificate, which is meant for "
            "development builds", "low", False, "signing")
    if signing.get("public_test_key"):
        add("public_test_key", "signed with Android's published test key, so anyone can sign an "
            "update for it", "high", False, "signing")
    if signing.get("schemes") == ["v1"]:
        add("v1_signature_only", "only the old JAR signature (v1) is present; on Android 7 and older "
            "it does not cover the whole file", "low", False, "signing")
    if app.get("shared_user_id"):
        add("shared_user_id", f"shares its data and permissions with apps of {app['shared_user_id']}",
            "info", False, "manifest")
    weak = {p["name"]: p["protection_level"] for p in surface.get("custom_permissions") or []
            if p["protection_level"].split("|")[0] in ("normal", "dangerous")}
    for comp in surface.get("components") or []:
        guards = {comp.get(k) for k in ("permission", "read_permission", "write_permission")} & set(weak)
        for guard in sorted(guards) if comp.get("exported_effective") else ():
            add("weak_permission_guard", f"{comp['type']} {comp['name']} is guarded by {guard}, which any "
                f"app can get (protection level {weak[guard]})", "medium", True, comp["name"])
        if comp["type"] == "activity" and comp.get("launch_mode") == "singleTask" and \
                comp.get("task_affinity", app.get("task_affinity")) != "":
            add("task_hijacking", f"activity {comp['name']} is singleTask with a task affinity another "
                "app can claim (Android 10 and older)", "low", True, comp["name"])
    if app.get("allow_backup_effective"):
        add("allow_backup", "app data can be extracted with adb backup (allowBackup)", "low", True,
            "application")
    if app.get("cleartext_effective"):
        add("cleartext", "cleartext HTTP is permitted app-wide", "medium", False, "application")
    for cfg in surface.get("network_security_config") or []:
        if cfg.get("base_cleartext_permitted"):
            add("cleartext", "network security config permits cleartext by default", "medium", False,
                cfg["source"])
        for dom in cfg.get("domain_configs") or []:
            if dom.get("cleartext_permitted"):
                add("cleartext_domain", "cleartext permitted for "
                    + ", ".join(d["name"] for d in dom["domains"][:5]), "low", False, cfg["source"])
        if cfg.get("trusts_user_ca"):
            add("user_ca_trust", "user-installed CAs are trusted (MITM-able)", "medium", False,
                cfg["source"])
    for entry in surface.get("file_provider_paths") or []:
        if entry.get("broad"):
            add("file_provider_broad", f"FileProvider shares {entry['type']} "
                f"path '{entry.get('path') or '/'}' (any file under it can be granted)",
                "medium", True, entry.get("source", ""))
    for comp in surface.get("components") or []:
        if comp["exported_effective"] and not comp.get("permission") and not comp["name"].startswith(
                ("androidx.", "com.google.")):
            launcher = any("android.intent.category.LAUNCHER" in f["categories"]
                           for f in comp.get("intent_filters") or [])
            if launcher:
                continue
            if comp["type"] == "provider" and not (comp.get("read_permission") or comp.get("write_permission")):
                add("exported_provider", f"exported provider {comp['name']} without permissions",
                    "high", True, ",".join(comp.get("authorities") or []))
            elif comp["type"] != "provider":
                add(f"exported_{comp['type'].replace('-', '_')}",
                    f"exported {comp['type']} {comp['name']} without a permission", "medium", True,
                    comp["name"])
    for link in surface.get("deeplinks") or []:
        if link["scheme"] in ("http", "https") and not link["auto_verify"]:
            add("unverified_app_link", f"{link['url']} is not autoVerify (link hijacking)", "low", True,
                link["component"])
        elif link["scheme"] not in ("http", "https"):
            add("custom_scheme_deeplink", f"{link['url']} handled by {link['component']}", "low", True,
                link["component"])
    for secret in surface.get("secrets") or []:
        add("embedded_secret", f"{secret['kind']} {secret['preview']}", "high", False,
            ",".join(secret["sources"][:3]))
    return risks[:300]


# ---------------------------------------------------------------------------
# ingest into the engagement brain (in-scope only)
# ---------------------------------------------------------------------------

def ingest_surface(brain: Any, surface: Dict[str, Any], *, scope_hosts: Iterable[str],
                   evidence_ref: str = "") -> Dict[str, Any]:
    """In-scope hosts/endpoints -> observations and cards; the rest is intel only."""
    from app.services.agent.engagement_brain import Hypothesis, _hyp_id, add_hypothesis
    from app.services.agent.recon_observation_adapter import _allowed, ingest_event, observation_event

    scope_hosts = tuple(scope_hosts)
    in_scope_hosts: List[str] = []
    intel_hosts: List[Dict[str, Any]] = []
    for row in surface.get("hosts") or []:
        host = row["host"]
        # The run's scope decides; the third_party tag (SDK/placeholder hosts)
        # only matters for hosts the operator did not register.
        if _allowed(host, scope_hosts):
            in_scope_hosts.append(host)
        else:
            intel_hosts.append({"host": host, "third_party": bool(row.get("third_party"))})
    added = 0
    for host in in_scope_hosts[:100]:
        added += int(ingest_event(brain, observation_event(
            "discovered_host", f"https://{host}", host, source="android_surface",
            scope_hosts=scope_hosts, evidence_ref=evidence_ref)))
    endpoints = 0
    for row in surface.get("urls") or []:
        try:
            parts = urlsplit(row["url"])
        except ValueError:
            continue
        host = (parts.hostname or "").lower()
        if (parts.scheme not in ("http", "https") or not host or host not in in_scope_hosts
                or not parts.path or parts.path == "/" or len(parts.path) > 256):
            continue
        added += int(ingest_event(brain, observation_event(
            "api_endpoint", f"{parts.scheme}://{host}{parts.path}", parts.path,
            source="android_surface", scope_hosts=scope_hosts, evidence_ref=evidence_ref)))
        endpoints += 1
        if endpoints >= 60:
            break
    # Relative API paths have no host: offer them against the primary target only.
    target = str(getattr(brain, "target", "") or "")
    target_host = urlsplit(target if "://" in target else f"https://{target}").hostname or ""
    if target_host and _allowed(target_host.lower(), scope_hosts):
        scheme = urlsplit(target).scheme if "://" in target else "https"
        for row in (surface.get("endpoints") or [])[:40]:
            added += int(ingest_event(brain, observation_event(
                "api_endpoint", f"{scheme}://{target_host.lower()}{row['path']}", row["path"],
                source="android_surface", scope_hosts=scope_hosts, evidence_ref=evidence_ref)))
    package = (surface.get("app") or {}).get("package") or "app"
    cards = 0
    existing = {h.id for h in brain.hypotheses}
    for secret in (surface.get("secrets") or [])[:20]:
        hid = _hyp_id("android_surface", package, secret["kind"], secret["sha256"])
        if hid in existing:
            continue
        admitted = add_hypothesis(brain, Hypothesis(
            id=hid, title=f"Embedded {secret['kind']} in {package}",
            assumption="A credential shipped in the APK may grant access to a backend",
            test=("Identify the service the key belongs to and check, with the operator-enabled "
                  "validator only, whether it is live and what it can reach"),
            pass_criteria="The key is live and grants access beyond what the public app needs",
            kill_criteria="The key is a public client identifier, restricted, or revoked",
            specialist="js_secrets", priority="medium", target=target or package,
            evidence=f"{evidence_ref}: {secret['kind']} {secret['preview']} in "
                     f"{', '.join(secret['sources'][:2])}",
            source="recon"))
        existing.add(hid)
        cards += int(admitted)
    brain.recon_observations.append({
        "kind": "android_surface", "id": f"android:{(surface.get('apk') or {}).get('sha256', '')[:16]}",
        "dedupe_key": f"android:{(surface.get('apk') or {}).get('sha256', '')}",
        "package": package, "evidence_ref": evidence_ref,
        "risks": [{k: r[k] for k in ("kind", "detail", "requires_device")}
                  for r in (surface.get("risks") or [])[:40]],
        "in_scope_hosts": in_scope_hosts[:50],
    })
    brain.recon_observations = brain.recon_observations[-200:]
    return {"observations_added": added, "secret_cards": cards, "in_scope_hosts": in_scope_hosts[:50],
            "intel_hosts": intel_hosts[:50], "intel_host_count": len(intel_hosts)}


def compact_code(code: Optional[Dict[str, Any]], callers: int = 3) -> Optional[Dict[str, Any]]:
    """The code pointers with only the first callers of each API."""
    if not code:
        return None
    return {**code, "pointers": [
        {**p, "callers": [f"{c['class']}.{c['method']}" for c in p["callers"][:callers]],
         "arguments": [a["value"] for a in p["arguments"][:8]]} for p in code["pointers"]]}


def compact_summary(surface: Dict[str, Any]) -> Dict[str, Any]:
    """Bounded view for the model; the full document stays in evidence."""
    comps = surface.get("components") or []
    return {
        "app": surface.get("app"),
        "apk": surface.get("apk"),
        "permissions": (surface.get("permissions") or [])[:40],
        "custom_permissions": (surface.get("custom_permissions") or [])[:40],
        "exported_components": [
            {k: c.get(k) for k in ("type", "name", "exported", "permission", "authorities")}
            for c in comps if c.get("exported_effective")][:40],
        "component_counts": {t: sum(1 for c in comps if c["type"] == t)
                             for t in ("activity", "activity-alias", "service", "receiver", "provider")},
        "deeplinks": (surface.get("deeplinks") or [])[:30],
        "network_security_config": surface.get("network_security_config"),
        "hosts": sorted(surface.get("hosts") or [], key=lambda h: bool(h.get("third_party")))[:60],
        "third_party_host_count": sum(1 for h in surface.get("hosts") or [] if h.get("third_party")),
        "endpoints": (surface.get("endpoints") or [])[:40],
        "secrets": surface.get("secrets") or [],
        "native_libs": [{k: n[k] for k in ("path", "size")} for n in surface.get("native_libs") or []][:30],
        "frameworks": surface.get("frameworks") or [],
        "file_provider_paths": (surface.get("file_provider_paths") or [])[:20],
        "signing": surface.get("signing"),
        "meta_data": (surface.get("meta_data") or [])[:40],
        "backup_rules": (surface.get("backup_rules") or [])[:10],
        "code_pointers": compact_code(surface.get("code_pointers")),
        "truncated": surface.get("truncated") or [],
        **({"split_bundle": surface["split_bundle"]} if surface.get("split_bundle") else {}),
        "risks": (surface.get("risks") or [])[:60],
        "errors": surface.get("errors") or [],
    }


__all__ = ["AxmlError", "SCHEMA", "analyze_apk", "arsc_strings", "compact_summary", "dex_strings",
           "ingest_surface", "manifest_surface", "network_security_config", "parse_axml",
           "parse_string_pool", "static_risks"]
