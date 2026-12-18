"""Static attack-surface extraction for an Android package (E60).

:func:`extract_surface` reads an APK (a zip) and returns a JSON-ready
document with schema ``android_surface.v1``. It never executes package code,
opens no network connection and needs no external tool, so it is safe to run
in the backend or in a sandbox.

What it reports:

* **Manifest.** Package, versions, min/target SDK, requested and declared
  permissions, application flags (``debuggable``, ``allowBackup``,
  ``usesCleartextTraffic``, ``testOnly``, ``networkSecurityConfig``) and
  every activity / activity-alias / service / receiver / provider with its
  effective export state, permissions and intent filters.
* **Deep links.** Every intent-filter ``<data>`` combination as a URI
  pattern, App Links (``autoVerify``) flagged.
* **Providers.** Authorities, ``grantUriPermissions`` and permissions.
* **Network security config.** Base / per-domain cleartext, pin sets and
  trust anchors, located through the manifest reference (resolved with a
  light ``resources.arsc`` reader) or, failing that, by scanning ``res/xml``.
* **Endpoints.** URLs and hosts from dex string tables, the resource string
  pool and text-like assets; hosts of well-known third-party SDKs are tagged.
* **Secrets.** Matches of the platform's typed secret detectors, reported
  only as fingerprints and redacted markers, never the value.
* **Native code.** ``lib/<abi>/*.so`` files and the ABI list; printable
  strings of each library are scanned for URLs and secrets too (g1).
* **Code signals (g1).** Dex string-table markers per Android risk class
  (``insecure_logging``, ``insecure_storage``, ``weak_crypto``, ``webview``,
  ``native_code``): e.g. ``android.util.Log``, external storage APIs, DES /
  ECB / MD5, ``addJavascriptInterface``, ``System.loadLibrary``. Leads for a
  review, not findings.

Hostile-input limits: member count, declared total size, per-member size
caps, a compression-ratio cap (zip bombs), a total read budget, bounded
string tables and bounded output lists. Anything skipped is listed in
``limits.notes``.

Effective export: an explicit ``android:exported`` wins. Otherwise a
component with an intent filter is exported when targetSdk < 31 (from
Android 12 such a manifest fails to install, reported as
``missing_explicit_exported``), and a provider without filters is exported
when targetSdk < 17 (the old default).

Idea from ARTEX (android/surface.go, android/axml.go); independent
implementation.
"""

from __future__ import annotations

import hashlib
import io
import ipaddress
import re
import struct
import zipfile
import zlib
from typing import Any, Dict, List, Optional, Tuple, Union

from app.services.android.axml import AXMLError, Element, ResourceTable, parse_axml

SCHEMA = "android_surface.v1"

MAX_APK_BYTES = 256 * 1024 * 1024
MAX_MEMBERS = 20_000
MAX_DECLARED_TOTAL = 2 * 1024 * 1024 * 1024
MAX_RATIO = 200  # uncompressed / compressed, checked for members above RATIO_FLOOR
RATIO_FLOOR = 1024 * 1024
MAX_READ_BUDGET = 192 * 1024 * 1024
MAX_MANIFEST = 8 * 1024 * 1024
MAX_ARSC = 32 * 1024 * 1024
MAX_DEX = 64 * 1024 * 1024
MAX_DEX_FILES = 16
MAX_DEX_STRINGS = 400_000
MAX_RES_XML = 1024 * 1024
MAX_RES_XML_SCAN = 300
MAX_ASSET = 4 * 1024 * 1024
MAX_ASSET_TOTAL = 32 * 1024 * 1024
MAX_ASSET_FILES = 500
MAX_URLS = 2000
MAX_HOSTS = 1000
MAX_SECRETS = 200
MAX_SOURCES = 5
MAX_COMPONENTS = 2000
MAX_DEEP_LINKS = 1000
MAX_NATIVE_SCAN_FILES = 24
MAX_NATIVE_SCAN = 16 * 1024 * 1024
MAX_NATIVE_SCAN_TOTAL = 48 * 1024 * 1024
MAX_SIGNAL_SOURCES = 5
MAX_SPLITS = 16
MAX_PATH_CANDIDATES = 4000

# g1 (f90fb235 semantics): code markers per Android risk class, matched against
# whole dex string-table entries (class descriptors, method names, constants).
# Presence is a review lead, never a finding: the code may be unused or safe.
CODE_SIGNALS: Dict[str, Dict[str, str]] = {
    "insecure_logging": {
        "Landroid/util/Log;": "android.util.Log",
        "Ltimber/log/Timber;": "Timber",
        "Ljava/util/logging/Logger;": "java.util.logging",
        "printStackTrace": "printStackTrace",
    },
    "insecure_storage": {
        "getExternalStorageDirectory": "external storage (legacy path)",
        "getExternalStoragePublicDirectory": "public external storage",
        "getExternalFilesDir": "app external files dir",
        "openFileOutput": "openFileOutput",
        "getSharedPreferences": "SharedPreferences",
        "Landroid/database/sqlite/SQLiteDatabase;": "SQLite",
        "Landroidx/security/crypto/EncryptedSharedPreferences;":
            "EncryptedSharedPreferences (mitigation present)",
        "Lnet/sqlcipher/database/SQLiteDatabase;": "SQLCipher (mitigation present)",
    },
    "weak_crypto": {
        "DES": "DES", "DESede": "3DES", "RC4": "RC4", "ARCFOUR": "RC4", "Blowfish": "Blowfish",
        "AES": "AES without mode (ECB by default)", "MD5": "MD5", "SHA1": "SHA-1",
        "SHA-1": "SHA-1", "Ljava/util/Random;": "java.util.Random",
        "AllowAllHostnameVerifier": "hostname verification disabled",
        "ALLOW_ALL_HOSTNAME_VERIFIER": "hostname verification disabled",
    },
    "webview": {
        "Landroid/webkit/WebView;": "WebView",
        "addJavascriptInterface": "addJavascriptInterface",
        "setJavaScriptEnabled": "setJavaScriptEnabled",
        "setAllowFileAccess": "setAllowFileAccess",
        "setAllowFileAccessFromFileURLs": "setAllowFileAccessFromFileURLs",
        "setAllowUniversalAccessFromFileURLs": "setAllowUniversalAccessFromFileURLs",
        "setWebContentsDebuggingEnabled": "setWebContentsDebuggingEnabled",
        "onReceivedSslError": "onReceivedSslError override",
    },
    "native_code": {
        "loadLibrary": "System.loadLibrary",
        "Ldalvik/system/DexClassLoader;": "DexClassLoader (dynamic code)",
        "Ldalvik/system/InMemoryDexClassLoader;": "InMemoryDexClassLoader (dynamic code)",
    },
}
_WEAK_CRYPTO_PREFIX = (("DES/", "DES"), ("DESede/", "3DES"), ("RC4/", "RC4"),
                       ("AES/ECB", "AES/ECB"), ("Blowfish/", "Blowfish"))
_PRINTABLE = re.compile(rb"[\x20-\x7e]{8,}")

COMPONENT_TAGS = ("activity", "activity-alias", "service", "receiver", "provider")
_TEXT_ASSET_EXT = (".json", ".xml", ".txt", ".properties", ".js", ".html", ".htm", ".cfg",
                   ".conf", ".ini", ".yaml", ".yml", ".plist", ".env", ".config", ".csv")
# q3: an optional userinfo part is matched (and dropped) so that
# ``https://a.example@b.example/x`` is attributed to its real host b.example.
_URL_RE = re.compile(r"(?i)\b(?:https?|wss?)://(?:[^\s/@\"'<>\\]{1,128}@)?[a-z0-9._-]+(?::\d{1,5})?"
                     r"(?:/[^\s\"'<>\\^`{|}\x00-\x1f]*)?")
_HOST_RE = re.compile(r"^(?=.{4,253}$)[a-z0-9](?:[a-z0-9-]{0,62})(?:\.[a-z0-9-]{1,63})*\.[a-z]{2,63}$")
_FILE_SUFFIX = re.compile(r"\.(?:png|jpe?g|gif|svg|webp|css|js|html?|xml|json|so|dex|class|java|kt|txt)$")

# Hosts that are XML namespaces, specs or documentation, not endpoints.
NOISE_HOSTS = frozenset({
    "schemas.android.com", "www.w3.org", "w3.org", "xmlpull.org", "www.xmlpull.org",
    "ns.adobe.com", "www.apache.org", "apache.org", "json-schema.org", "schemas.xmlsoap.org",
    "schemas.microsoft.com", "purl.org", "xml.org", "www.xml.org", "example.com",
    "www.example.com", "example.org", "localhost", "xmlns.com", "schema.org",
    "www.slf4j.org", "developer.android.com", "source.android.com", "issuetracker.google.com",
    "github.com", "www.github.com", "goo.gl", "bit.ly", "creativecommons.org", "opensource.org",
    "www.gnu.org", "www.opensource.org", "maven.apache.org", "kotlinlang.org",
})

# Host suffix -> SDK / vendor. A tagged host is third-party: never added to scope.
THIRD_PARTY_SDKS: Tuple[Tuple[str, str], ...] = (
    ("firebaseio.com", "firebase"), ("firebaseapp.com", "firebase"),
    ("firebase.google.com", "firebase"), ("firebasestorage.googleapis.com", "firebase"),
    ("firebaseinstallations.googleapis.com", "firebase"), ("firebaselogging.googleapis.com", "firebase"),
    ("firebaseremoteconfig.googleapis.com", "firebase"), ("crashlytics.com", "crashlytics"),
    ("app-measurement.com", "google_analytics"), ("google-analytics.com", "google_analytics"),
    ("googleapis.com", "google_apis"), ("googleusercontent.com", "google"), ("gstatic.com", "google"),
    ("google.com", "google"), ("googleadservices.com", "google_ads"), ("doubleclick.net", "google_ads"),
    ("googlesyndication.com", "google_ads"), ("admob.com", "google_ads"), ("gvt1.com", "google"),
    ("facebook.com", "facebook"), ("facebook.net", "facebook"), ("fbcdn.net", "facebook"),
    ("instagram.com", "instagram"), ("appsflyer.com", "appsflyer"), ("appsflyersdk.com", "appsflyer"),
    ("adjust.com", "adjust"), ("adjust.io", "adjust"), ("branch.io", "branch"), ("app.link", "branch"),
    ("amplitude.com", "amplitude"), ("mixpanel.com", "mixpanel"), ("segment.io", "segment"),
    ("segment.com", "segment"), ("sentry.io", "sentry"), ("onesignal.com", "onesignal"),
    ("braze.com", "braze"), ("appboy.com", "braze"), ("newrelic.com", "newrelic"),
    ("nr-data.net", "newrelic"), ("bugsnag.com", "bugsnag"), ("instabug.com", "instabug"),
    ("flurry.com", "flurry"), ("unity3d.com", "unity"), ("unityads.unity3d.com", "unity"),
    ("applovin.com", "applovin"), ("applvn.com", "applovin"), ("ironsrc.com", "ironsource"),
    ("ironsrc.mobi", "ironsource"), ("mopub.com", "mopub"), ("twitter.com", "twitter"),
    ("x.com", "twitter"), ("tiktok.com", "tiktok"), ("tiktokv.com", "tiktok"), ("bytedance.com", "tiktok"),
    ("pangle.io", "pangle"), ("vungle.com", "vungle"), ("chartboost.com", "chartboost"),
    ("inmobi.com", "inmobi"), ("startapp.com", "startapp"), ("yandex.ru", "yandex"),
    ("appcenter.ms", "appcenter"), ("datadoghq.com", "datadog"), ("launchdarkly.com", "launchdarkly"),
    ("optimizely.com", "optimizely"), ("stripe.com", "stripe"), ("paypal.com", "paypal"),
    ("braintreegateway.com", "braintree"), ("intercom.io", "intercom"), ("zendesk.com", "zendesk"),
    ("helpshift.com", "helpshift"), ("revenuecat.com", "revenuecat"), ("kochava.com", "kochava"),
    ("singular.net", "singular"), ("mparticle.com", "mparticle"), ("airship.com", "airship"),
    ("urbanairship.com", "airship"), ("cloudinary.com", "cloudinary"), ("mapbox.com", "mapbox"),
    ("here.com", "here"), ("youtube.com", "youtube"), ("play.google.com", "google_play"),
)


class SurfaceError(ValueError):
    pass


# ----------------------------------------------------------------- helpers


def third_party_sdk(host: str) -> str:
    """SDK label when ``host`` belongs to a known third-party service, else ''."""
    host = (host or "").lower().rstrip(".")
    for suffix, sdk in THIRD_PARTY_SDKS:
        if host == suffix or host.endswith("." + suffix):
            return sdk
    return ""


def valid_host(host: str) -> bool:
    host = (host or "").lower().rstrip(".")
    if not host or host in NOISE_HOSTS:
        return False
    try:
        ip = ipaddress.ip_address(host)
        return not ip.is_unspecified
    except ValueError:
        pass
    if not _HOST_RE.match(host) or _FILE_SUFFIX.search(host):
        return False
    return True


def _bool(value: Any) -> Optional[bool]:
    if isinstance(value, bool):
        return value
    if isinstance(value, int):
        return value != 0
    if isinstance(value, str):
        low = value.strip().lower()
        if low in ("true", "1"):
            return True
        if low in ("false", "0"):
            return False
    return None


def _int(value: Any) -> Optional[int]:
    if isinstance(value, bool):
        return int(value)
    if isinstance(value, int):
        return value
    try:
        return int(str(value).strip())
    except (TypeError, ValueError):
        return None


def _str(value: Any) -> str:
    if value is None:
        return ""
    return str(value)[:2048]


def _qualify(name: str, package: str) -> str:
    """Expand ``.Main`` / ``Main`` class names against the package."""
    name = (name or "").strip()
    if not name or not package:
        return name
    if name.startswith("."):
        return package + name
    if "." not in name:
        return f"{package}.{name}"
    return name


def _secret_patterns() -> List[Tuple[str, "re.Pattern[str]", int]]:
    """The platform's existing typed secret detectors (kind, pattern, group)."""
    out: List[Tuple[str, re.Pattern, int]] = []
    from app.services.agent import content_shield

    out.append(("private_key", content_shield._PRIVATE_KEY, 0))
    for kind, pattern in content_shield._TYPED_SECRETS:
        out.append((kind, pattern, 0))
    try:
        from app.services.agent.js_intelligence import _PROVIDERS

        generic = _PROVIDERS.get("generic")
        if generic is not None:
            out.append(("generic_credential", generic, 1))
    except Exception:  # js_intelligence is optional context
        pass
    return out


# ------------------------------------------------------------- zip access


class _Reader:
    """Bounded member reads with zip-bomb protections."""

    def __init__(self, zf: zipfile.ZipFile, notes: List[str], budget: Optional[int] = None):
        self.zf = zf
        self.notes = notes
        self.budget = MAX_READ_BUDGET if budget is None else max(0, min(budget, MAX_READ_BUDGET))
        self.start_budget = self.budget

    def read(self, info: zipfile.ZipInfo, cap: int) -> Optional[bytes]:
        name = info.filename
        if info.flag_bits & 0x1:
            self._note(f"{name}: encrypted member skipped")
            return None
        if info.file_size > cap:
            self._note(f"{name}: {info.file_size} bytes exceeds the {cap} byte cap; skipped")
            return None
        if info.file_size > RATIO_FLOOR and info.file_size > MAX_RATIO * max(info.compress_size, 1):
            self._note(f"{name}: compression ratio above {MAX_RATIO}; skipped (zip bomb guard)")
            return None
        if info.file_size > self.budget:
            self._note(f"{name}: total read budget exhausted; skipped")
            return None
        try:
            with self.zf.open(info) as fh:
                data = fh.read(cap + 1)
        except (zipfile.BadZipFile, NotImplementedError, OSError, RuntimeError, EOFError,
                zlib.error) as exc:
            # q3: a corrupt deflate stream raises zlib.error, which used to
            # escape and fail the whole extraction.
            self._note(f"{name}: unreadable ({type(exc).__name__})")
            return None
        if len(data) > cap:
            self._note(f"{name}: actual size exceeds declared cap; skipped")
            return None
        self.budget -= len(data)
        return data

    def _note(self, text: str) -> None:
        if len(self.notes) < 100:
            self.notes.append(text[:300])


# ------------------------------------------------------------- dex strings


def _uleb128(data: bytes, off: int) -> Tuple[int, int]:
    result = shift = 0
    for _ in range(5):
        if off >= len(data):
            raise ValueError("truncated uleb128")
        b = data[off]
        off += 1
        result |= (b & 0x7F) << shift
        if not b & 0x80:
            return result, off
        shift += 7
    raise ValueError("bad uleb128")


def dex_strings(data: bytes, limit: int = MAX_DEX_STRINGS) -> List[str]:
    """The string table of a dex file (MUTF-8 decoded leniently)."""
    if len(data) < 0x70 or not data.startswith(b"dex\n"):
        return []
    count, table = struct.unpack_from("<II", data, 0x38)
    if table + 4 * min(count, limit) > len(data):
        return []
    out: List[str] = []
    # q3: ids pointing into one long run each scanned 8 KiB (400k ids: ~3 GiB
    # of searching). Repeated offsets are reused and the scan is budgeted.
    budget = 4 * len(data) + (1 << 20)
    seen: Dict[int, Optional[str]] = {}
    for i in range(min(count, limit)):
        (off,) = struct.unpack_from("<I", data, table + 4 * i)
        if off in seen:
            if seen[off] is not None:
                out.append(seen[off])
            continue
        seen[off] = None
        try:
            _n, start = _uleb128(data, off)
        except ValueError:
            continue
        end = data.find(b"\x00", start, start + 8192)
        budget -= (end - start) if end >= 0 else 8192
        if budget < 0:
            break
        if end < 0:
            continue
        seen[off] = data[start:end].decode("utf-8", errors="replace")
        out.append(seen[off])
    return out


# --------------------------------------------------------------- collector


class _Collector:
    def __init__(self) -> None:
        self.urls: Dict[str, List[str]] = {}
        self.hosts: Dict[str, List[str]] = {}
        self.secrets: Dict[str, Dict[str, Any]] = {}
        self.signals: Dict[str, Dict[str, List[str]]] = {}
        self.patterns = _secret_patterns()
        # q3: counts of values dropped at a cap (reported in limits.notes).
        self.dropped = {"urls": 0, "hosts": 0, "secrets": 0}

    def secret_kind(self, text: str) -> str:
        """Kind of the first platform secret detector matching ``text``, or ''."""
        for kind, pattern, _group in self.patterns:
            if pattern.search(text or ""):
                return kind
        return ""

    def code_markers(self, strings: List[str], source: str) -> None:
        """Record which CODE_SIGNALS markers a dex string table contains."""
        present = set(strings)

        def hit(risk: str, label: str) -> None:
            sources = self.signals.setdefault(risk, {}).setdefault(label, [])
            if source not in sources and len(sources) < MAX_SIGNAL_SOURCES:
                sources.append(source)

        for risk, markers in CODE_SIGNALS.items():
            for marker, label in markers.items():
                if marker in present:
                    hit(risk, label)
        for text in strings:
            if len(text) > 40:
                continue
            for prefix, label in _WEAK_CRYPTO_PREFIX:
                if text.startswith(prefix) and "/" in text:
                    hit("weak_crypto", label)

    def add_host(self, host: str, source: str) -> None:
        host = (host or "").lower().rstrip(".")
        if not valid_host(host):
            return
        if host not in self.hosts and len(self.hosts) >= MAX_HOSTS:
            self.dropped["hosts"] += 1
            return
        sources = self.hosts.setdefault(host, [])
        if source not in sources and len(sources) < MAX_SOURCES:
            sources.append(source)

    def scan_text(self, text: str, source: str) -> None:
        if not text:
            return
        for match in _URL_RE.finditer(text):
            url = match.group(0).rstrip(".,;:)]}")[:2048]
            scheme, rest = url.split("://", 1)
            authority, slash, path = rest.partition("/")
            if "@" in authority:  # drop userinfo: never stored, never the host
                authority = authority.rsplit("@", 1)[1]
                url = f"{scheme}://{authority}{slash}{path}"
            host = authority.split(":", 1)[0].lower()
            if not valid_host(host):
                continue
            if url not in self.urls:
                if len(self.urls) < MAX_URLS:
                    self.urls[url] = []
                else:
                    self.dropped["urls"] += 1
            if url in self.urls and source not in self.urls[url] and len(self.urls[url]) < MAX_SOURCES:
                self.urls[url].append(source)
            self.add_host(host, source)
        self._secrets(text, source)

    def _secrets(self, text: str, source: str) -> None:
        from app.services.secret_safety import secret_descriptor

        for kind, pattern, group in self.patterns:
            for match in pattern.finditer(text):
                value = match.group(group) if group <= (pattern.groups or 0) else match.group(0)
                if not value:
                    continue
                desc = secret_descriptor(value)
                entry = self.secrets.get(desc["fingerprint"])
                if entry is None:
                    if len(self.secrets) >= MAX_SECRETS:
                        self.dropped["secrets"] += 1
                        return
                    entry = self.secrets[desc["fingerprint"]] = {
                        "kind": kind, "fingerprint": desc["fingerprint"],
                        "redacted": desc["redacted"], "length": desc["length"], "sources": [],
                    }
                if source not in entry["sources"] and len(entry["sources"]) < MAX_SOURCES:
                    entry["sources"].append(source)


# ---------------------------------------------------------------- manifest


def _exported(el: Element, kind: str, target_sdk: Optional[int]) -> Tuple[Optional[bool], bool, str]:
    """(explicit, effective, reason)."""
    explicit = _bool(el.get("exported"))
    has_filter = bool(el.find_all("intent-filter"))
    if explicit is not None:
        return explicit, explicit, "explicit"
    if has_filter:
        if target_sdk is not None and target_sdk >= 31:
            # Android 12+ refuses to install this; report it, treat as not exported.
            return None, False, "missing_explicit_exported"
        return None, True, "intent_filter_default"
    if kind == "provider" and (target_sdk is None or target_sdk < 17):
        return None, True, "provider_legacy_default"
    return None, False, "default_not_exported"


def _filters(el: Element) -> List[Dict[str, Any]]:
    out = []
    for f in el.find_all("intent-filter")[:50]:
        data = []
        for d in f.find_all("data")[:50]:
            spec = {k: _str(d.get(k)) for k in ("scheme", "host", "port", "path", "pathPrefix",
                                               "pathPattern", "pathSuffix", "pathAdvancedPattern",
                                               "mimeType") if d.get(k) not in (None, "")}
            if spec:
                data.append(spec)
        out.append({
            "actions": [_str(a.get("name")) for a in f.find_all("action")][:50],
            "categories": [_str(c.get("name")) for c in f.find_all("category")][:50],
            "data": data,
            "auto_verify": bool(_bool(f.get("autoVerify"))),
            "priority": _int(f.get("priority")),
        })
    return out


def _deep_links(component: Dict[str, Any]) -> List[Dict[str, Any]]:
    """URI patterns of every filter: Android combines schemes x hosts x paths per filter."""
    links = []
    for f in component["intent_filters"]:
        schemes = [d["scheme"] for d in f["data"] if d.get("scheme")]
        if not schemes:
            continue
        hosts = [(d.get("host", ""), d.get("port", "")) for d in f["data"] if d.get("host")] or [("", "")]
        paths: List[Tuple[str, str]] = []
        for d in f["data"]:
            for key in ("path", "pathPrefix", "pathPattern", "pathSuffix", "pathAdvancedPattern"):
                if d.get(key):
                    paths.append((key, d[key]))
        paths = paths or [("", "")]
        for scheme in dict.fromkeys(schemes):
            for host, port in dict.fromkeys(hosts):
                for kind, path in dict.fromkeys(paths):
                    authority = host + (f":{port}" if port else "")
                    uri = f"{scheme}://{authority}" if authority else f"{scheme}:"
                    if path:
                        shown = path if path.startswith("/") or kind != "path" else "/" + path
                        uri += shown if kind != "pathSuffix" else "*" + path
                        if kind == "pathPrefix":
                            uri += "*"
                    links.append({
                        "component": component["name"], "component_type": component["type"],
                        "uri": uri[:2048], "scheme": scheme, "host": host, "port": port,
                        "path_kind": kind, "path": path,
                        "browsable": "android.intent.category.BROWSABLE" in f["categories"],
                        "auto_verify": f["auto_verify"],
                        "exported": component["exported_effective"],
                    })
    return links


def parse_manifest(root: Element, resources: Optional[ResourceTable] = None) -> Dict[str, Any]:
    """Manifest facts from a decoded AndroidManifest.xml element tree."""
    if root.tag != "manifest":
        raise SurfaceError("AndroidManifest.xml root is not <manifest>")

    def res(value: Any) -> Any:
        if resources is not None and isinstance(value, str) and value.startswith("@0x"):
            resolved = resources.resolve(value)
            if resolved is not None:
                return resolved
        return value

    package = _str(root.get("package", android=False))
    sdk = next(iter(root.find_all("uses-sdk")), None)
    min_sdk = _int(res(sdk.get("minSdkVersion"))) if sdk is not None else None
    target_sdk = _int(res(sdk.get("targetSdkVersion"))) if sdk is not None else None
    if target_sdk is None and min_sdk is not None:
        target_sdk = min_sdk  # Android's own default
    app = next(iter(root.find_all("application")), None)
    app_info: Dict[str, Any] = {
        "package": package,
        "version_code": _str(res(root.get("versionCode"))) or None,
        "version_name": _str(res(root.get("versionName"))) or None,
        "min_sdk": min_sdk,
        "target_sdk": target_sdk,
        "compile_sdk": _int(root.get("compileSdkVersion")) or _int(
            root.get("platformBuildVersionCode", android=False)),
        "label": None, "debuggable": None, "allow_backup": None,
        "uses_cleartext_traffic": None, "test_only": None, "network_security_config": None,
        "application_class": None,
    }
    if app is not None:
        label = res(app.get("label"))
        app_info.update({
            "label": _str(label) or None,
            "debuggable": _bool(app.get("debuggable")),
            "allow_backup": _bool(app.get("allowBackup")),
            "uses_cleartext_traffic": _bool(app.get("usesCleartextTraffic")),
            "test_only": _bool(app.get("testOnly")),
            "network_security_config": _str(app.get("networkSecurityConfig")) or None,
            "application_class": _qualify(_str(app.get("name")), package) or None,
        })
    # Effective defaults documented next to the raw values.
    effective = {
        "debuggable": bool(app_info["debuggable"]),
        "allow_backup": True if app_info["allow_backup"] is None else app_info["allow_backup"],
        "uses_cleartext_traffic": (app_info["uses_cleartext_traffic"]
                                   if app_info["uses_cleartext_traffic"] is not None
                                   else (target_sdk is None or target_sdk < 28)),
    }
    app_info["effective"] = effective

    requested = sorted({_str(p.get("name")) for tag in ("uses-permission", "uses-permission-sdk-23")
                        for p in root.find_all(tag) if p.get("name")})
    declared = [{"name": _str(p.get("name")),
                 "protection_level": _str(p.get("protectionLevel")) or None}
                for p in root.find_all("permission") if p.get("name")]

    components: List[Dict[str, Any]] = []
    if app is not None:
        for child in app.children:
            if child.tag not in COMPONENT_TAGS or len(components) >= MAX_COMPONENTS:
                continue
            explicit, effective_exp, reason = _exported(child, child.tag, target_sdk)
            comp = {
                "type": child.tag,
                "name": _qualify(_str(child.get("name")), package),
                "exported": explicit,
                "exported_effective": effective_exp,
                "exported_reason": reason,
                "enabled": _bool(child.get("enabled")) is not False,
                "permission": _str(child.get("permission")) or None,
                "intent_filters": _filters(child),
            }
            if child.tag == "activity-alias":
                comp["target_activity"] = _qualify(_str(child.get("targetActivity")), package) or None
            if child.tag == "provider":
                authorities = [a.strip() for a in _str(child.get("authorities")).split(";") if a.strip()]
                comp.update({
                    "authorities": authorities,
                    "grant_uri_permissions": bool(_bool(child.get("grantUriPermissions"))),
                    "read_permission": _str(child.get("readPermission")) or None,
                    "write_permission": _str(child.get("writePermission")) or None,
                    "path_permissions": len(child.find_all("path-permission")),
                    "grant_uri_paths": [
                        _str(g.get("path") or g.get("pathPrefix") or g.get("pathPattern"))
                        for g in child.find_all("grant-uri-permission")][:20],
                })
            components.append(comp)
    deep_links: List[Dict[str, Any]] = []
    for comp in components:
        for link in _deep_links(comp):
            if len(deep_links) < MAX_DEEP_LINKS:
                deep_links.append(link)
    providers = [{k: c.get(k) for k in ("name", "authorities", "exported", "exported_effective",
                                         "exported_reason", "grant_uri_permissions", "permission",
                                         "read_permission", "write_permission", "path_permissions",
                                         "grant_uri_paths")}
                 for c in components if c["type"] == "provider"]
    return {"app": app_info, "permissions": {"requested": requested, "declared": declared},
            "components": components, "deep_links": deep_links, "providers": providers}


# -------------------------------------------------- network security config


def parse_network_security_config(root: Element) -> Dict[str, Any]:
    if root.tag != "network-security-config":
        raise SurfaceError("not a network security config")

    def cleartext(el: Element) -> Optional[bool]:
        return _bool(el.get("cleartextTrafficPermitted", android=False))

    def anchors(el: Element) -> List[Dict[str, Any]]:
        out = []
        for ta in el.find_all("trust-anchors"):
            for cert in ta.find_all("certificates"):
                out.append({"src": _str(cert.get("src", android=False)),
                            "override_pins": bool(_bool(cert.get("overridePins", android=False)))})
        return out

    def pins(el: Element) -> Dict[str, Any]:
        pin_sets = el.find_all("pin-set")
        if not pin_sets:
            return {}
        ps = pin_sets[0]
        return {"expiration": _str(ps.get("expiration", android=False)) or None,
                "pins": [{"digest": _str(p.get("digest", android=False)) or "SHA-256",
                          "value": p.text.strip()[:128]} for p in ps.find_all("pin")][:50]}

    out: Dict[str, Any] = {"base_cleartext": None, "base_trust_anchors": [], "domains": [],
                           "debug_overrides": None}
    for base in root.find_all("base-config"):
        out["base_cleartext"] = cleartext(base)
        out["base_trust_anchors"] = anchors(base)
    for debug in root.find_all("debug-overrides"):
        out["debug_overrides"] = {"trust_anchors": anchors(debug)}

    def walk(dc: Element, inherited: Optional[bool]) -> None:
        if len(out["domains"]) >= 200:
            return
        ct = cleartext(dc)
        ct = inherited if ct is None else ct
        entry = {
            "domains": [{"name": d.text.strip().lower()[:253],
                         "include_subdomains": bool(_bool(d.get("includeSubdomains", android=False)))}
                        for d in dc.find_all("domain")][:50],
            "cleartext": ct,
            "trust_anchors": anchors(dc),
            **({"pin_set": pins(dc)} if pins(dc) else {}),
        }
        out["domains"].append(entry)
        for nested in dc.find_all("domain-config"):
            walk(nested, ct)

    for dc in root.find_all("domain-config"):
        walk(dc, None)
    out["pinned_domains"] = sorted({d["name"] for e in out["domains"] if e.get("pin_set")
                                    for d in e["domains"] if d["name"]})
    out["cleartext_domains"] = sorted({d["name"] for e in out["domains"] if e.get("cleartext")
                                       for d in e["domains"] if d["name"]})
    out["debug_user_ca_trusted"] = any(
        a["src"] == "user" for a in (out["debug_overrides"] or {}).get("trust_anchors") or [])
    out["user_ca_trusted"] = any(
        a["src"] == "user" for a in out["base_trust_anchors"]
        + [a for e in out["domains"] for a in e["trust_anchors"]])
    return out


# ----------------------------------------------------------------- extract


def _open_zip(source: Union[str, bytes, io.IOBase]) -> Tuple[zipfile.ZipFile, str, int, str, bytes]:
    if isinstance(source, (bytes, bytearray)):
        data = bytes(source)
        name = ""
    elif isinstance(source, str):
        name = source.rsplit("/", 1)[-1]
        with open(source, "rb") as fh:
            data = fh.read(MAX_APK_BYTES + 1)
    else:
        name = ""
        data = source.read(MAX_APK_BYTES + 1)
    if len(data) > MAX_APK_BYTES:
        raise SurfaceError(f"package is larger than {MAX_APK_BYTES // (1024 * 1024)} MiB")
    sha = hashlib.sha256(data).hexdigest()
    try:
        zf = zipfile.ZipFile(io.BytesIO(data))
    except zipfile.BadZipFile as exc:
        raise SurfaceError("not a zip / APK file") from exc
    return zf, sha, len(data), name, data


def _resolve_xml(resources: Optional[ResourceTable], ref: Any,
                 by_name: Dict[str, zipfile.ZipInfo]) -> str:
    """``res/xml/...`` member a manifest reference points at, or ''."""
    if resources is None or not isinstance(ref, str) or not ref.startswith("@0x"):
        return ""
    target = resources.resolve(ref)
    return target if isinstance(target, str) and target in by_name else ""


def _xml_member(reader: "_Reader", by_name: Dict[str, zipfile.ZipInfo], member: str) -> Any:
    raw = reader.read(by_name[member], MAX_RES_XML)
    if raw is None:
        return None
    try:
        return parse_axml(raw)
    except (AXMLError, struct.error, IndexError):
        return None


def _static_facts(manifest_root: Element, manifest: Dict[str, Any], resources: Optional[ResourceTable],
                  by_name: Dict[str, zipfile.ZipInfo], reader: "_Reader", raw_apk: bytes,
                  collector: "_Collector", notes: List[str]) -> Dict[str, Any]:
    """q3 manifest-review facts (``static_facts.py``)."""
    from app.services.android import static_facts as sf

    app_info = manifest["app"]
    package = app_info.get("package") or ""
    app_el = next(iter(manifest_root.find_all("application")), None)
    members = sorted(by_name)

    def read(member: str, cap: int) -> Optional[bytes]:
        info = by_name.get(member)
        return reader.read(info, cap) if info is not None else None

    out: Dict[str, Any] = {
        "signing": sf.signing_facts(raw_apk, by_name, read, app_info.get("min_sdk")),
        "frameworks": sf.frameworks(members),
        "meta_data": sf.meta_data(app_el, package, collector.secret_kind),
        "task_affinity": sf.task_risks(app_el, package, app_info.get("target_sdk"), _qualify),
    }
    # Backup rules files.
    backup_files: List[Dict[str, Any]] = []
    full_backup = app_el.get("fullBackupContent") if app_el is not None else None
    extraction = app_el.get("dataExtractionRules") if app_el is not None else None
    for attr, ref in (("fullBackupContent", full_backup), ("dataExtractionRules", extraction)):
        member = _resolve_xml(resources, ref, by_name)
        if ref and not member and isinstance(ref, str) and ref.startswith("@"):
            notes.append(f"{attr} is referenced but the file was not located")
        if not member:
            continue
        root = _xml_member(reader, by_name, member)
        if root is not None and root.tag in ("full-backup-content", "data-extraction-rules"):
            backup_files.append({"attribute": attr, **sf.parse_backup_rules(root, member)})
    allow_backup = bool((app_info.get("effective") or {}).get("allow_backup"))
    out["backup"] = {"allow_backup": allow_backup, "files": backup_files,
                     **sf.backup_assessment(allow_backup, backup_files,
                                            full_backup if isinstance(full_backup, bool) else None)}
    # FileProvider paths files.
    providers: List[Dict[str, Any]] = []
    for el, ref in sf.file_provider_refs(app_el):
        member = _resolve_xml(resources, ref, by_name)
        name = _qualify(_str(el.get("name")), package)
        authorities = [a.strip() for a in _str(el.get("authorities")).split(";") if a.strip()]
        row: Dict[str, Any] = {"provider": name, "authorities": authorities[:10],
                               "exported": _bool(el.get("exported")),
                               "grant_uri_permissions": bool(_bool(el.get("grantUriPermissions")))}
        root = _xml_member(reader, by_name, member) if member else None
        if root is not None and root.tag == "paths":
            row.update(sf.parse_provider_paths(root, member))
        else:
            row.update({"file": member or None, "paths": []})
        row["broad"] = any(p.get("broad") for p in row.get("paths") or [])
        providers.append(row)
    out["file_providers"] = providers
    return out


def _merge_split(base: Dict[str, Any], split: Dict[str, Any], label: str) -> None:
    """Fold a split APK's surface into the base surface (dedup by identity)."""
    def merge_list(key: str, ident, cap: int) -> None:
        have = {ident(x) for x in base.get(key) or []}
        for item in split.get(key) or []:
            if ident(item) not in have and len(base.setdefault(key, [])) < cap:
                base[key].append(item)
                have.add(ident(item))

    merge_list("components", lambda c: (c.get("type"), c.get("name")), MAX_COMPONENTS)
    merge_list("deep_links", lambda d: (d.get("component"), d.get("uri")), MAX_DEEP_LINKS)
    merge_list("providers", lambda p: p.get("name"), MAX_COMPONENTS)
    merge_list("secrets", lambda s: s.get("fingerprint"), MAX_SECRETS)
    merge_list("api_endpoints", lambda e: (e.get("url"), e.get("method")), 400)
    base["urls"] = sorted(set(base.get("urls") or []) | set(split.get("urls") or []))[:MAX_URLS]
    hosts = {h["host"]: h for h in base.get("hosts") or []}
    for h in split.get("hosts") or []:
        if h["host"] not in hosts and len(hosts) < MAX_HOSTS:
            hosts[h["host"]] = h
    base["hosts"] = [hosts[k] for k in sorted(hosts)]
    libs = base.setdefault("native_libs", {"abis": [], "libraries": []})
    for lib in (split.get("native_libs") or {}).get("libraries") or []:
        if len(libs["libraries"]) < 500:
            libs["libraries"].append(lib)
    libs["abis"] = sorted({lib["abi"] for lib in libs["libraries"]})
    for risk, markers in (split.get("code_signals") or {}).items():
        have = {m["marker"] for m in base.setdefault("code_signals", {}).setdefault(risk, [])}
        base["code_signals"][risk].extend(m for m in markers if m["marker"] not in have)
    anchors = base.get("code_anchors") or {}
    other = split.get("code_anchors") or {}
    for key in ("anchors", "issues", "routes"):
        anchors.setdefault(key, []).extend((other.get(key) or [])[:300])
    for key in ("dex_files", "classes_scanned", "methods_scanned", "methods_unread"):
        anchors[key] = int(anchors.get(key) or 0) + int(other.get(key) or 0)
    base["code_anchors"] = anchors
    fws = {f["name"] for f in (base.get("static_facts") or {}).get("frameworks") or []}
    for fw in (split.get("static_facts") or {}).get("frameworks") or []:
        if fw["name"] not in fws:
            base.setdefault("static_facts", {}).setdefault("frameworks", []).append(fw)
    base.setdefault("errors", []).extend(f"{label}: {e}" for e in (split.get("errors") or [])[:10])


def _extract_split_set(zf: zipfile.ZipFile, infos: List[zipfile.ZipInfo], sha: str, size: int,
                       name: str, declared: int) -> Dict[str, Any]:
    """An APK set (.apks / .xapk / .apkm): the base APK plus its splits, merged."""
    notes: List[str] = []
    reader = _Reader(zf, notes)
    nested = [i for i in infos if i.filename.lower().endswith(".apk") and not i.is_dir()]
    if len(nested) > MAX_SPLITS:
        notes.append(f"only the first {MAX_SPLITS} of {len(nested)} split APKs read")
        nested = nested[:MAX_SPLITS]
    blobs: List[Tuple[str, bytes]] = []
    for info in nested:
        raw = reader.read(info, MAX_APK_BYTES)
        if raw is not None:
            blobs.append((info.filename, raw))
    if not blobs:
        raise SurfaceError("APK set holds no readable APK")
    surfaces: List[Tuple[str, Dict[str, Any]]] = []
    errors: List[str] = []
    for member, raw in blobs:
        remaining = reader.budget
        if remaining <= 0:
            notes.append(f"{member}: read budget exhausted; split skipped")
            continue
        try:
            doc = extract_surface(raw, name=member, _nested_budget=remaining)
        except SurfaceError as exc:
            errors.append(f"{member}: {exc}"[:300])
            continue
        reader.budget -= int((doc.get("limits") or {}).get("read_bytes") or 0)
        surfaces.append((member, doc))
    if not surfaces:
        raise SurfaceError("no APK in the set has a readable manifest: " + "; ".join(errors)[:300])

    def is_base(item: Tuple[str, Dict[str, Any]]) -> Tuple[int, str]:
        member, doc = item
        leaf = member.rsplit("/", 1)[-1].lower()
        return (0 if leaf in ("base.apk", "base-master.apk") or not (doc.get("app") or {}).get("split")
                else 1, member)

    surfaces.sort(key=is_base)
    base_member, base = surfaces[0]
    for member, doc in surfaces[1:]:
        _merge_split(base, doc, member)
    base["apk"] = {"name": name[:255], "sha256": sha, "size": size, "members": len(infos),
                   "declared_uncompressed": declared, "base_member": base_member}
    base["splits"] = [{"member": m, "split": (d.get("app") or {}).get("split"),
                       "package": (d.get("app") or {}).get("package")} for m, d in surfaces]
    mismatched = sorted({d["app"].get("package") for _m, d in surfaces
                         if (d.get("app") or {}).get("package") != base["app"].get("package")})
    if mismatched:
        notes.append("splits name other packages: " + ", ".join(str(p) for p in mismatched)[:200])
    limits = base.setdefault("limits", {"notes": [], "read_bytes": 0})
    limits["notes"] = (notes + list(limits.get("notes") or []))[:100]
    limits["read_bytes"] = reader.start_budget - reader.budget
    base.setdefault("errors", []).extend(errors)
    return base


def extract_surface(source: Union[str, bytes, io.IOBase], *, name: str = "",
                    _nested_budget: Optional[int] = None) -> Dict[str, Any]:
    """Static ``android_surface.v1`` document for an APK (path, bytes or file object).

    An APK set (``.apks`` / ``.xapk`` / ``.apkm``: a zip of a base APK and its
    splits) is merged into one document with a ``splits`` list (q3). An
    Android App Bundle (``.aab``) is refused with a hint: its manifest is
    protobuf, not binary XML.
    """
    from app.services.android import dex_code
    from app.services.android.endpoints import build_endpoints

    zf, sha, size, default_name, raw_apk = _open_zip(source)
    notes: List[str] = []
    errors: List[str] = []
    with zf:
        infos = zf.infolist()
        if len(infos) > MAX_MEMBERS:
            raise SurfaceError(f"package has more than {MAX_MEMBERS} members")
        declared = sum(max(i.file_size, 0) for i in infos)
        if declared > MAX_DECLARED_TOTAL:
            raise SurfaceError("declared uncompressed size is implausibly large (zip bomb guard)")
        reader = _Reader(zf, notes, _nested_budget)
        by_name: Dict[str, zipfile.ZipInfo] = {}
        duplicates = 0
        for info in infos:
            if info.filename in by_name:
                duplicates += 1
            by_name.setdefault(info.filename, info)
        if duplicates:
            # Android refuses packages with duplicate entries; tools differ on
            # which copy wins, so the first is analysed and the fact is noted.
            notes.append(f"{duplicates} duplicate zip entries (the first of each was read)")

        manifest_info = by_name.get("AndroidManifest.xml")
        if manifest_info is None:
            if "base/manifest/AndroidManifest.xml" in by_name:
                raise SurfaceError("this is an Android App Bundle (.aab); its manifest is protobuf. "
                                   "Build an APK set with bundletool and analyse that")
            if _nested_budget is None and any(n.lower().endswith(".apk") for n in by_name):
                return _extract_split_set(zf, infos, sha, size, name or default_name, declared)
            raise SurfaceError("AndroidManifest.xml not found (not an APK)")
        raw_manifest = reader.read(manifest_info, MAX_MANIFEST)
        if raw_manifest is None:
            raise SurfaceError("AndroidManifest.xml could not be read within limits")

        resources: Optional[ResourceTable] = None
        collector = _Collector()
        arsc_info = by_name.get("resources.arsc")
        if arsc_info is not None:
            raw = reader.read(arsc_info, MAX_ARSC)
            if raw is not None:
                try:
                    resources = ResourceTable(raw)
                except (AXMLError, struct.error, IndexError) as exc:
                    errors.append(f"resources.arsc: {exc}"[:300])
        try:
            manifest_root = parse_axml(raw_manifest)
        except (AXMLError, struct.error, IndexError) as exc:
            raise SurfaceError(f"AndroidManifest.xml is not valid binary XML: {exc}") from exc
        manifest = parse_manifest(manifest_root, resources)

        # Network security config: manifest reference first, then a res/xml scan.
        nsc: Optional[Dict[str, Any]] = None
        ref = manifest["app"].get("network_security_config")
        referenced = ""
        if ref and resources is not None:
            target = resources.resolve(ref)
            if isinstance(target, str) and target in by_name:
                referenced = target
        res_xml = [m for m in sorted(by_name)
                   if m.startswith("res/xml") and m.endswith(".xml") and m != referenced]
        likely = [m for m in res_xml if "network" in m or "security" in m]
        candidates = ([referenced] if referenced else []) + likely + [
            m for m in res_xml if m not in likely]
        for member in candidates[:MAX_RES_XML_SCAN]:
            raw = reader.read(by_name[member], MAX_RES_XML)
            if raw is None:
                continue
            try:
                root = parse_axml(raw)
            except (AXMLError, struct.error, IndexError):
                continue
            if root.tag == "network-security-config":
                nsc = {"file": member,
                       "located_by": "manifest_reference" if member == referenced else "res_xml_scan",
                       **parse_network_security_config(root)}
                break
        if nsc is None and ref:
            notes.append("networkSecurityConfig is referenced but the file was not located")

        # Endpoints and secrets: dex string tables, resource strings, assets.
        # q3: the same dex bytes also go through the bytecode reader (call
        # sites of risky APIs, trust-all classes, annotated routes).
        code = dex_code.CodeScan(secret_check=collector.secret_kind)
        path_candidates: Dict[str, None] = {}
        dex_members = sorted(n for n in by_name if re.fullmatch(r"classes\d*\.dex", n))
        if len(dex_members) > MAX_DEX_FILES:
            notes.append(f"only the first {MAX_DEX_FILES} of {len(dex_members)} dex files scanned")
        for member in dex_members[:MAX_DEX_FILES]:
            raw = reader.read(by_name[member], MAX_DEX)
            if raw is None:
                continue
            strings = dex_strings(raw)
            if not strings:
                errors.append(f"{member}: no dex string table")
                strings = [raw.decode("latin-1")]
            collector.code_markers(strings, member)
            collector.scan_text("\n".join(s for s in strings if len(s) >= 8), member)
            for text in strings:
                if (len(path_candidates) < MAX_PATH_CANDIDATES and 3 < len(text) <= 300
                        and "/" in text and "://" not in text):
                    path_candidates.setdefault(text, None)
            if code.units_budget > 0:
                code.scan(raw, member)
            else:
                code.dex_skipped.append(f"{member}: instruction budget exhausted")
                code.truncated = True
        if resources is not None:
            collector.scan_text("\n".join(s for s in resources.strings if len(s) >= 8),
                                "resources.arsc")
        asset_total, asset_files, asset_list = 0, 0, []
        for member in sorted(by_name):
            if not member.startswith(("assets/", "res/raw/")) or member.endswith("/"):
                continue
            if len(asset_list) < 200:
                asset_list.append(member)
            if not member.lower().endswith(_TEXT_ASSET_EXT):
                continue
            if asset_files >= MAX_ASSET_FILES or asset_total >= MAX_ASSET_TOTAL:
                notes.append("asset scan limit reached")
                break
            raw = reader.read(by_name[member], min(MAX_ASSET, MAX_ASSET_TOTAL - asset_total))
            if raw is None:
                continue
            asset_files += 1
            asset_total += len(raw)
            collector.scan_text(raw.decode("utf-8", errors="replace"), member)

        # Deep-link hosts (App Links claim these hosts).
        for link in manifest["deep_links"]:
            if link["scheme"] in ("http", "https") and link["host"] and "*" not in link["host"]:
                collector.add_host(link["host"], "manifest:deep_link")

        libs = []
        for member in sorted(by_name):
            m = re.fullmatch(r"lib/([^/]+)/([^/]+\.so)", member)
            if m and len(libs) < 500:
                libs.append({"abi": m.group(1), "name": m.group(2),
                             "size": by_name[member].file_size})

        # g1: printable strings of native libraries, for secrets (DEX/native
        # secrets review). One ABI per library name; bounded.
        native_scanned, native_total, seen_names = 0, 0, set()
        for lib in libs:
            if lib["name"] in seen_names:
                continue
            if native_scanned >= MAX_NATIVE_SCAN_FILES or native_total >= MAX_NATIVE_SCAN_TOTAL:
                notes.append("native library scan limit reached")
                break
            member = f"lib/{lib['abi']}/{lib['name']}"
            raw = reader.read(by_name[member], min(MAX_NATIVE_SCAN,
                                                   MAX_NATIVE_SCAN_TOTAL - native_total))
            if raw is None:
                continue
            seen_names.add(lib["name"])
            native_scanned += 1
            native_total += len(raw)
            text = "\n".join(m.decode("ascii") for m in _PRINTABLE.findall(raw)[:200_000])
            collector.scan_text(text, member)

        try:
            facts = _static_facts(manifest_root, manifest, resources, by_name, reader, raw_apk,
                                  collector, notes)
        except Exception as exc:  # facts are additive; never lose the surface over them
            errors.append(f"static facts: {type(exc).__name__}: {exc}"[:300])
            facts = {}

    for kind, count in collector.dropped.items():
        if count:
            notes.append(f"{count} further {kind} not listed (cap reached)")
    anchors = code.result()
    hosts = []
    for host in sorted(collector.hosts):
        sdk = third_party_sdk(host)
        hosts.append({"host": host, "third_party": bool(sdk), "sdk": sdk or None,
                      "sources": collector.hosts[host]})
    urls = sorted(collector.urls)[:MAX_URLS]
    inventory = build_endpoints(urls, routes=anchors.get("routes") or [],
                                base_args=anchors.get("endpoint_args") or [],
                                path_strings=list(path_candidates), third_party=third_party_sdk)
    if inventory["dropped"]:
        notes.append(f"{inventory['dropped']} further API endpoints not listed (cap reached)")
    split_name = manifest_root.get("split", android=False)
    if split_name:
        manifest["app"]["split"] = _str(split_name)[:200]
    return {
        "schema": SCHEMA,
        "apk": {"name": (name or default_name)[:255], "sha256": sha, "size": size,
                "members": len(infos), "declared_uncompressed": declared},
        **manifest,
        "network_security_config": nsc,
        "urls": urls,
        "hosts": hosts,
        "secrets": sorted(collector.secrets.values(), key=lambda s: (s["kind"], s["fingerprint"])),
        "native_libs": {"abis": sorted({lib["abi"] for lib in libs}), "libraries": libs},
        "code_signals": {risk: [{"marker": label, "sources": sources}
                                for label, sources in sorted(found.items())]
                         for risk, found in sorted(collector.signals.items())},
        "code_anchors": anchors,
        "api_endpoints": inventory["endpoints"],
        "api_bases": inventory["bases"],
        "api_paths_unresolved": inventory["unresolved_paths"],
        "api_endpoints_dropped": inventory["dropped"],
        "static_facts": facts,
        "assets": asset_list,
        "limits": {"notes": notes, "read_bytes": reader.start_budget - reader.budget},
        "errors": errors,
    }


def summarize(surface: Dict[str, Any], *, limit: int = 25) -> Dict[str, Any]:
    """Compact view for a model: counts plus the highest-signal items."""
    comps = surface.get("components") or []
    exported = [c for c in comps if c.get("exported_effective")]
    app = surface.get("app") or {}
    eff = app.get("effective") or {}
    flags = [name for name, bad in (
        ("debuggable", eff.get("debuggable")),
        ("allow_backup", eff.get("allow_backup")),
        ("uses_cleartext_traffic", eff.get("uses_cleartext_traffic")),
        ("test_only", app.get("test_only")),
    ) if bad]
    nsc = surface.get("network_security_config") or {}
    if nsc.get("base_cleartext") or nsc.get("cleartext_domains"):
        flags.append("nsc_cleartext")
    if nsc.get("user_ca_trusted"):
        flags.append("nsc_trusts_user_ca")
    if nsc.get("debug_user_ca_trusted") and eff.get("debuggable"):
        flags.append("nsc_debug_trusts_user_ca")
    hosts = surface.get("hosts") or []
    return {
        "schema": surface.get("schema"),
        "package": app.get("package"),
        "label": app.get("label"),
        "version": app.get("version_name"),
        "min_sdk": app.get("min_sdk"),
        "target_sdk": app.get("target_sdk"),
        "risky_flags": flags,
        "counts": {
            "components": len(comps), "exported": len(exported),
            "deep_links": len(surface.get("deep_links") or []),
            "providers": len(surface.get("providers") or []),
            "permissions": len((surface.get("permissions") or {}).get("requested") or []),
            "urls": len(surface.get("urls") or []), "hosts": len(hosts),
            "third_party_hosts": sum(1 for h in hosts if h.get("third_party")),
            "secrets": len(surface.get("secrets") or []),
            "native_libs": len((surface.get("native_libs") or {}).get("libraries") or []),
        },
        "exported_components": [
            {"type": c["type"], "name": c["name"], "reason": c["exported_reason"],
             "permission": c.get("permission")} for c in exported[:limit]],
        "deep_links": [d["uri"] for d in (surface.get("deep_links") or [])[:limit]],
        "providers": [{"name": p["name"], "authorities": p.get("authorities"),
                       "exported": p.get("exported_effective"),
                       "grant_uri_permissions": p.get("grant_uri_permissions")}
                      for p in (surface.get("providers") or [])[:limit]],
        "first_party_hosts": [h["host"] for h in hosts if not h.get("third_party")][:limit],
        "third_party_sdks": sorted({h["sdk"] for h in hosts if h.get("sdk")}),
        "secrets": [{"kind": s["kind"], "redacted": s["redacted"], "sources": s["sources"][:2]}
                    for s in (surface.get("secrets") or [])[:limit]],
        "network_security_config": {k: nsc.get(k) for k in (
            "file", "base_cleartext", "cleartext_domains", "pinned_domains", "user_ca_trusted")}
        if nsc else None,
        "abis": (surface.get("native_libs") or {}).get("abis"),
        "code_signals": {risk: [m["marker"] for m in markers][:12]
                         for risk, markers in (surface.get("code_signals") or {}).items()},
        **_summarize_depth(surface, limit),
        "limits": surface.get("limits"),
    }


def _summarize_depth(surface: Dict[str, Any], limit: int) -> Dict[str, Any]:
    """q3 additions to the summary: code anchors, API endpoints, static facts."""
    anchors = surface.get("code_anchors") or {}
    facts = surface.get("static_facts") or {}
    endpoints = surface.get("api_endpoints") or []
    signing = facts.get("signing") or {}
    backup = facts.get("backup") or {}
    task = facts.get("task_affinity") or {}
    return {
        "code_anchors": {
            "methods_scanned": anchors.get("methods_scanned"),
            "methods_unread": anchors.get("methods_unread"),
            "truncated": anchors.get("truncated"),
            "issues": [{k: i.get(k) for k in ("category", "issue", "class", "method", "value")
                        if i.get(k) not in (None, "")}
                       for i in sorted(anchors.get("issues") or [],
                                       key=lambda i: bool(i.get("library")))[:limit]],
            "apis": [{"api": a["api"], "category": a["category"], "call_sites": a["call_sites"],
                      "app_callers": a.get("app_callers"),
                      "first_caller": (f"{a['callers'][0]['class']}.{a['callers'][0]['method']}"
                                       if a.get("callers") else None)}
                     for a in (anchors.get("anchors") or [])
                     if a.get("category") != "insecure_logging"][:limit],
        },
        "api_endpoints": {
            "count": len(endpoints),
            "first_party": [f"{e['method']} {e['url']}" for e in endpoints
                            if not e.get("third_party")][:limit],
            "bases": surface.get("api_bases") or [],
            "unresolved_paths": (surface.get("api_paths_unresolved") or [])[:10],
            "dropped": surface.get("api_endpoints_dropped") or 0,
        },
        "signing": {"schemes": signing.get("schemes"), "risks": signing.get("risks"),
                    "debug_certificate": signing.get("debug_certificate")} if signing else None,
        "frameworks": [f["name"] for f in facts.get("frameworks") or []],
        "backup_risks": backup.get("risks") or [],
        "task_risks": [f"{r['risk']}: {r['activity']}" for r in task.get("risks") or []][:10],
        "file_providers": [{"provider": p["provider"], "broad": p.get("broad"),
                            "paths": [f"{x['type']}:{x['path'] or '.'}" for x in p.get("paths") or []][:8]}
                           for p in facts.get("file_providers") or []][:10],
        "splits": [s.get("split") or s.get("member") for s in surface.get("splits") or []] or None,
    }


__all__ = ["SCHEMA", "SurfaceError", "dex_strings", "extract_surface",
           "parse_manifest", "parse_network_security_config", "summarize", "third_party_sdk",
           "valid_host"]

