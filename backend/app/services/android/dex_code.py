"""Bounded DEX bytecode reader: call sites of risky platform APIs (E60, q3).

The string-table markers in ``surface.py`` (g1 ``code_signals``) say an API
name exists somewhere in a dex file. This module says **which methods call
it**: it walks ``class_defs`` -> ``class_data`` -> ``code_item`` and decodes
every instruction far enough to find ``invoke-*`` sites, then reports, per
risky API, the calling class / method and (when it can be read from the
instructions just before the call) the constant string or integer argument.

It also reads, from the same tables:

* **Trust-all TLS implementations:** a class implementing
  ``X509TrustManager`` whose ``checkServerTrusted`` body only returns, and a
  ``HostnameVerifier`` whose ``verify`` body only returns ``true``.
* **Retrofit-style route annotations:** ``@GET("users/{id}")`` and friends on
  interface methods (encoded annotations), with ``@Path`` / ``@Query`` /
  ``@Field`` parameter names, for the API endpoint inventory.
* **Base URL calls:** constant arguments of ``Retrofit.Builder.baseUrl`` and
  OkHttp ``Request.Builder.url`` / ``HttpUrl.parse``.

Argument resolution is a short window over straight-line code: a constant
loaded into the argument register a few instructions before the call, with
nothing writing that register in between and no branch / return in between.
It is a lead, not data flow. String constants that match the platform's
secret detectors are never reported, only their kind.

Hostile-input limits: dex size (caller), table counts, per-string length,
class and method counts, instructions per method and a total instruction
budget per package; every stop is counted (``methods_unread``,
``truncated``) and noted. Pure standard library; never executes code.

Idea from ARTEX (android/dex.go, code anchors); independent implementation
with Prowl's own API list.
"""

from __future__ import annotations

import struct
import sys
from array import array
from typing import Any, Dict, Iterable, List, Optional, Set, Tuple

MAX_STRING_BYTES = 1024
MAX_TABLE = 1 << 20  # string ids (const-string/jumbo reaches past 64k)
MAX_IDS = 1 << 16  # type, proto, field and method ids are 16-bit indexes in code
MAX_CLASSES = 60_000
MAX_INSNS_PER_METHOD = 1 << 16
MAX_TOTAL_UNITS = 24 << 20  # 16-bit code units over every dex file of a package
MAX_CALLERS = 20
MAX_ARGS = 15
MAX_ISSUES = 300
MAX_ROUTES = 600
MAX_ARG_LEN = 160
ARG_WINDOW = 12  # instructions between a constant load and the call

# ---------------------------------------------------------------- the list
#
# (category, declaring class descriptor or "*" for any receiver, method name,
#  string parameter index or None, int parameter index or None, label)
# Parameter indexes are 0-based and exclude the receiver. "*" matches the
# method name on any class: code calls these through app subclasses (an
# Activity for Context, a custom WebView).

RISKY_CALLS: Tuple[Tuple[str, str, str, Optional[int], Optional[int], str], ...] = (
    # WebView bridges, file access and debugging
    ("webview", "*", "addJavascriptInterface", 1, None, "JavaScript bridge exposed to page script"),
    ("webview", "Landroid/webkit/WebSettings;", "setJavaScriptEnabled", None, 0, "JavaScript enabled"),
    ("webview", "Landroid/webkit/WebSettings;", "setAllowFileAccess", None, 0, "file:// access"),
    ("webview", "Landroid/webkit/WebSettings;", "setAllowFileAccessFromFileURLs", None, 0,
     "file:// pages may read other files"),
    ("webview", "Landroid/webkit/WebSettings;", "setAllowUniversalAccessFromFileURLs", None, 0,
     "file:// pages may read any origin"),
    ("webview", "Landroid/webkit/WebSettings;", "setAllowContentAccess", None, 0, "content:// access"),
    ("webview", "Landroid/webkit/WebSettings;", "setMixedContentMode", None, 0, "mixed content mode"),
    ("webview", "*", "setWebContentsDebuggingEnabled", None, 0, "remote WebView debugging"),
    ("webview", "*", "loadUrl", 0, None, "loads a URL"),
    ("webview", "*", "loadDataWithBaseURL", 0, None, "loads HTML with a base URL"),
    ("webview", "*", "evaluateJavascript", 0, None, "runs script in the page"),
    ("webview", "Landroid/webkit/SslErrorHandler;", "proceed", None, None,
     "continues past a TLS error"),
    # TLS trust
    ("tls_trust", "*", "setHostnameVerifier", None, None, "custom hostname verifier"),
    ("tls_trust", "Ljavax/net/ssl/HttpsURLConnection;", "setDefaultHostnameVerifier", None, None,
     "process-wide hostname verifier"),
    ("tls_trust", "Ljavax/net/ssl/HttpsURLConnection;", "setDefaultSSLSocketFactory", None, None,
     "process-wide socket factory"),
    ("tls_trust", "Ljavax/net/ssl/SSLContext;", "init", None, None, "custom TLS context"),
    ("tls_trust", "*", "hostnameVerifier", None, None, "client hostname verifier"),
    ("tls_trust", "*", "sslSocketFactory", None, None, "client socket factory"),
    # Process execution
    ("runtime_exec", "Ljava/lang/Runtime;", "exec", 0, None, "runs a process"),
    ("runtime_exec", "Ljava/lang/ProcessBuilder;", "<init>", None, None, "builds a process"),
    ("runtime_exec", "Ljava/lang/ProcessBuilder;", "start", None, None, "starts a process"),
    # Dynamic code
    ("dynamic_code", "Ldalvik/system/DexClassLoader;", "<init>", 0, None, "loads dex from a path"),
    ("dynamic_code", "Ldalvik/system/PathClassLoader;", "<init>", 0, None, "loads dex from a path"),
    ("dynamic_code", "Ldalvik/system/InMemoryDexClassLoader;", "<init>", None, None,
     "loads dex from memory"),
    ("dynamic_code", "Ldalvik/system/BaseDexClassLoader;", "<init>", 0, None, "loads dex"),
    ("dynamic_code", "Ljava/lang/System;", "load", 0, None, "loads a native library by path"),
    ("dynamic_code", "Ljava/lang/System;", "loadLibrary", 0, None, "loads a native library"),
    ("dynamic_code", "*", "createPackageContext", 0, None, "another package's code/context"),
    # Crypto
    ("weak_crypto", "Ljavax/crypto/Cipher;", "getInstance", 0, None, "cipher transformation"),
    ("weak_crypto", "Ljava/security/MessageDigest;", "getInstance", 0, None, "digest algorithm"),
    ("weak_crypto", "Ljavax/crypto/Mac;", "getInstance", 0, None, "MAC algorithm"),
    ("weak_crypto", "Ljavax/crypto/KeyGenerator;", "getInstance", 0, None, "key generator"),
    ("weak_crypto", "Ljavax/crypto/SecretKeyFactory;", "getInstance", 0, None, "key derivation"),
    ("weak_crypto", "Ljavax/crypto/spec/SecretKeySpec;", "<init>", 1, None, "key from bytes"),
    ("weak_crypto", "Ljavax/crypto/spec/IvParameterSpec;", "<init>", None, None, "IV from bytes"),
    ("weak_crypto", "Ljavax/crypto/spec/PBEKeySpec;", "<init>", None, None, "password-based key"),
    ("weak_crypto", "Ljava/security/SecureRandom;", "setSeed", None, None, "seeded SecureRandom"),
    ("weak_crypto", "Ljava/util/Random;", "<init>", None, None, "non-cryptographic random"),
    # Storage
    ("insecure_storage", "*", "getSharedPreferences", 0, 1, "SharedPreferences file"),
    ("insecure_storage", "*", "openFileOutput", 0, 1, "private file write"),
    ("insecure_storage", "*", "openOrCreateDatabase", 0, 1, "SQLite database"),
    ("insecure_storage", "Landroid/os/Environment;", "getExternalStorageDirectory", None, None,
     "shared external storage"),
    ("insecure_storage", "Landroid/os/Environment;", "getExternalStoragePublicDirectory", 0, None,
     "public external storage"),
    ("insecure_storage", "*", "getExternalFilesDir", 0, None, "app external files"),
    ("insecure_storage", "*", "getExternalCacheDir", None, None, "app external cache"),
    ("insecure_storage", "Ljava/io/File;", "setReadable", None, 1, "file readable flag"),
    ("insecure_storage", "Ljava/io/File;", "setWritable", None, 1, "file writable flag"),
    ("insecure_storage", "*", "setPrimaryClip", None, None, "clipboard write"),
    # Intents
    ("implicit_intent", "Landroid/content/Intent;", "<init>", 0, None, "intent by action"),
    ("implicit_intent", "*", "sendBroadcast", None, None, "broadcast"),
    ("implicit_intent", "*", "sendStickyBroadcast", None, None, "sticky broadcast"),
    ("implicit_intent", "*", "sendOrderedBroadcast", None, None, "ordered broadcast"),
    ("implicit_intent", "Landroid/app/PendingIntent;", "getActivity", None, 3, "PendingIntent"),
    ("implicit_intent", "Landroid/app/PendingIntent;", "getBroadcast", None, 3, "PendingIntent"),
    ("implicit_intent", "Landroid/app/PendingIntent;", "getService", None, 3, "PendingIntent"),
    ("implicit_intent", "*", "setResult", None, None, "returns a result intent"),
    # SMS / telephony
    ("sms_telephony", "Landroid/telephony/SmsManager;", "sendTextMessage", 0, None, "sends SMS"),
    ("sms_telephony", "Landroid/telephony/SmsManager;", "sendMultipartTextMessage", 0, None,
     "sends SMS"),
    ("sms_telephony", "Landroid/telephony/SmsManager;", "sendDataMessage", 0, None, "sends SMS"),
    ("sms_telephony", "Landroid/telephony/TelephonyManager;", "getDeviceId", None, None,
     "device identifier"),
    ("sms_telephony", "Landroid/telephony/TelephonyManager;", "getImei", None, None,
     "device identifier"),
    ("sms_telephony", "Landroid/telephony/TelephonyManager;", "getSubscriberId", None, None,
     "subscriber identifier"),
    ("sms_telephony", "Landroid/telephony/TelephonyManager;", "getLine1Number", None, None,
     "phone number"),
    ("sms_telephony", "Landroid/telephony/TelephonyManager;", "getSimSerialNumber", None, None,
     "SIM serial"),
    # Logging (anchors for the existing insecure_logging review)
    ("insecure_logging", "Landroid/util/Log;", "d", None, None, "debug log"),
    ("insecure_logging", "Landroid/util/Log;", "v", None, None, "verbose log"),
    ("insecure_logging", "Landroid/util/Log;", "i", None, None, "info log"),
    ("insecure_logging", "Landroid/util/Log;", "w", None, None, "warning log"),
    ("insecure_logging", "Landroid/util/Log;", "e", None, None, "error log"),
)
# Calls whose constant argument is an endpoint hint, not a risk.
ENDPOINT_CALLS: Tuple[Tuple[str, str, int], ...] = (
    ("Lretrofit2/Retrofit$Builder;", "baseUrl", 0),
    ("Lretrofit/RestAdapter$Builder;", "setEndpoint", 0),
    ("Lokhttp3/Request$Builder;", "url", 0),
    ("Lokhttp3/HttpUrl;", "parse", 0),
    ("Lokhttp3/HttpUrl;", "get", 0),
    ("Lokhttp3/HttpUrl$Companion;", "get", 0),
    ("Ljava/net/URL;", "<init>", 0),
)
# Retrofit 2 / 1 HTTP method annotations.
ROUTE_ANNOTATIONS = {f"L{pkg}/http/{verb};": verb for pkg in ("retrofit2", "retrofit")
                     for verb in ("GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS")}
ROUTE_HTTP = {"Lretrofit2/http/HTTP;", "Lretrofit/http/HTTP;"}
PARAM_ANNOTATIONS = {f"L{pkg}/http/{kind};": kind.lower() for pkg in ("retrofit2", "retrofit")
                     for kind in ("Path", "Query", "Field", "Header", "QueryMap", "Body", "Url")}
# Java/Kotlin parameter types that hold a URL (s8: URL-typed route inputs).
URL_TYPES = frozenset({"Ljava/net/URL;", "Ljava/net/URI;", "Landroid/net/Uri;",
                       "Lokhttp3/HttpUrl;"})

LIBRARY_PREFIXES = (
    "Landroidx/", "Landroid/", "Lcom/google/", "Lkotlin/", "Lkotlinx/", "Ljava/", "Ljavax/",
    "Lokhttp3/", "Lokio/", "Lretrofit2/", "Lretrofit/", "Lcom/squareup/", "Lio/reactivex/",
    "Lcom/facebook/", "Lorg/apache/", "Lorg/json/", "Lcom/bumptech/", "Lio/flutter/",
    "Lcom/fasterxml/", "Lorg/chromium/", "Lcom/android/", "Ldagger/", "Lcom/crashlytics/",
    "Lio/sentry/", "Lcom/appsflyer/", "Lcom/adjust/", "Lcom/amplitude/", "Lorg/bouncycastle/",
)

_MODE_WORLD_READABLE, _MODE_WORLD_WRITEABLE = 0x1, 0x2
_FLAG_IMMUTABLE, _FLAG_MUTABLE = 0x04000000, 0x02000000
_WEAK_DIGESTS = {"md5", "md4", "md2", "sha1", "sha-1", "sha"}
_WEAK_CIPHERS = ("des", "desede", "tripledes", "rc4", "arcfour", "rc2", "blowfish")

# --------------------------------------------------------- instruction sizes
# Size in 16-bit code units for each opcode (payload pseudo-ops handled apart).


def _size_table() -> List[int]:
    t = [1] * 256
    for op in (0x02, 0x05, 0x08, 0x13, 0x15, 0x16, 0x19, 0x1A, 0x1C, 0x1F, 0x20, 0x22, 0x23,
               0x29, 0xFE, 0xFF):
        t[op] = 2
    for op in (0x03, 0x06, 0x09, 0x14, 0x17, 0x1B, 0x24, 0x25, 0x26, 0x2A, 0x2B, 0x2C, 0xFC,
               0xFD):
        t[op] = 3
    t[0x18] = 5
    for rng, size in (((0x2D, 0x31), 2), ((0x32, 0x3D), 2), ((0x44, 0x6D), 2),
                      ((0x6E, 0x72), 3), ((0x74, 0x78), 3), ((0x90, 0xAF), 2),
                      ((0xD0, 0xE2), 2), ((0xFA, 0xFB), 4)):
        for op in range(rng[0], rng[1] + 1):
            t[op] = size
    return t


_SIZE = _size_table()
_INVOKE_35C = frozenset(range(0x6E, 0x73)) | {0xFC}
_INVOKE_3RC = frozenset(range(0x74, 0x79)) | {0xFD}
_STATIC_INVOKES = frozenset({0x71, 0x77})
_END_BLOCK = frozenset({0x0E, 0x0F, 0x10, 0x11, 0x27, 0x28, 0x29, 0x2A, 0x2B, 0x2C}) | frozenset(
    range(0x32, 0x3E))
# Writes to vA (4-bit, bits 8..11)
_DEST_A4 = frozenset({0x01, 0x04, 0x21, 0x20} | set(range(0x52, 0x59)) | set(range(0x7B, 0x90))
                     | set(range(0xB0, 0xD0)) | set(range(0xD0, 0xD8)))
# Writes to vAA (8-bit, bits 8..15)
_DEST_AA = frozenset({0x02, 0x05, 0x0A, 0x0B, 0x0D, 0x16, 0x17, 0x18, 0x19, 0x1C, 0x22}
                     | set(range(0x2D, 0x32)) | set(range(0x44, 0x4B)) | set(range(0x60, 0x67))
                     | set(range(0x90, 0xB0)) | set(range(0xD8, 0xE3)) | {0xFE, 0xFF})


class DexError(ValueError):
    pass


def _uleb(data: bytes, off: int) -> Tuple[int, int]:
    result = shift = 0
    for _ in range(5):
        if off >= len(data):
            raise DexError("truncated uleb128")
        b = data[off]
        off += 1
        result |= (b & 0x7F) << shift
        if not b & 0x80:
            return result, off
        shift += 7
    raise DexError("bad uleb128")


def _mutf8(raw: bytes) -> str:
    raw = raw.replace(b"\xc0\x80", b"\x00")
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        return raw.decode("utf-8", "replace")


def is_library(class_desc: str) -> bool:
    return class_desc.startswith(LIBRARY_PREFIXES)


def class_name(desc: str) -> str:
    if desc.startswith("L") and desc.endswith(";"):
        return desc[1:-1].replace("/", ".")
    return desc


class DexFile:
    """Bounds-checked tables of one dex file."""

    def __init__(self, data: bytes, name: str = "classes.dex"):
        if len(data) < 0x70 or not data.startswith(b"dex\n"):
            raise DexError("not a dex file")
        (endian,) = struct.unpack_from("<I", data, 0x28)
        if endian != 0x12345678:
            raise DexError("unsupported dex byte order")
        self.data = data
        self.name = name
        size = len(data)

        def table(off: int, width: int) -> Tuple[int, int]:
            count, start = struct.unpack_from("<II", data, off)
            if count > MAX_TABLE or (count and start + width * count > size):
                raise DexError(f"dex table at header 0x{off:x} out of bounds")
            return count, start

        self.n_strings, self.strings_off = table(0x38, 4)
        self.n_types, self.types_off = table(0x40, 4)
        self.n_protos, self.protos_off = table(0x48, 12)
        self.n_fields, self.fields_off = table(0x50, 8)
        self.n_methods, self.methods_off = table(0x58, 8)
        self.n_classes, self.classes_off = table(0x60, 32)
        if max(self.n_types, self.n_protos, self.n_methods, self.n_fields) > MAX_IDS:
            raise DexError("dex id table larger than 65536 entries")
        self._str: Dict[int, str] = {}
        self._str_scan_budget = 4 * size + (1 << 20)
        # code units view, for fast instruction reads (code items are 4-aligned)
        trimmed = data[: len(data) & ~1]
        self.units = array("H")
        self.units.frombytes(trimmed)
        if sys.byteorder != "little":
            self.units.byteswap()

    def string(self, idx: int) -> str:
        if idx in self._str:
            return self._str[idx]
        if not 0 <= idx < self.n_strings:
            return ""
        (off,) = struct.unpack_from("<I", self.data, self.strings_off + 4 * idx)
        try:
            _n, start = _uleb(self.data, off)
        except DexError:
            return ""
        if self._str_scan_budget <= 0:
            return ""
        end = self.data.find(b"\x00", start, start + MAX_STRING_BYTES + 1)
        self._str_scan_budget -= (end - start) if end >= 0 else MAX_STRING_BYTES
        value = _mutf8(self.data[start:end if end >= 0 else start + MAX_STRING_BYTES])
        if len(self._str) < 200_000:
            self._str[idx] = value
        return value

    def type_desc(self, idx: int) -> str:
        if not 0 <= idx < self.n_types:
            return ""
        (sidx,) = struct.unpack_from("<I", self.data, self.types_off + 4 * idx)
        return self.string(sidx)

    def method_ref(self, idx: int) -> Tuple[str, str, int]:
        """(declaring class descriptor, method name, proto index)."""
        if not 0 <= idx < self.n_methods:
            return "", "", -1
        cls, proto, name = struct.unpack_from("<HHI", self.data, self.methods_off + 8 * idx)
        return self.type_desc(cls), self.string(name), proto

    def proto_params(self, idx: int) -> List[str]:
        if not 0 <= idx < self.n_protos:
            return []
        _shorty, _ret, params = struct.unpack_from("<III", self.data, self.protos_off + 12 * idx)
        return self.type_list(params)

    def proto_return(self, idx: int) -> str:
        if not 0 <= idx < self.n_protos:
            return ""
        _shorty, ret, _params = struct.unpack_from("<III", self.data, self.protos_off + 12 * idx)
        return self.type_desc(ret)

    def type_list(self, off: int) -> List[str]:
        if not off or off + 4 > len(self.data):
            return []
        (count,) = struct.unpack_from("<I", self.data, off)
        if count > 256 or off + 4 + 2 * count > len(self.data):
            return []
        return [self.type_desc(struct.unpack_from("<H", self.data, off + 4 + 2 * i)[0])
                for i in range(count)]


# ------------------------------------------------------------------ results


class CodeScan:
    """Accumulates call sites, issues and routes over every dex of a package."""

    def __init__(self, secret_check=None) -> None:
        self.anchors: Dict[Tuple[str, str, str], Dict[str, Any]] = {}
        self.issues: List[Dict[str, Any]] = []
        self.issue_keys: Set[Tuple] = set()
        self.routes: List[Dict[str, Any]] = []
        self.route_keys: Set[Tuple] = set()
        self.endpoint_args: Dict[str, int] = {}
        self.dex_files = 0
        self.dex_skipped: List[str] = []
        self.classes_scanned = 0
        self.methods_scanned = 0
        self.methods_unread = 0
        self.classes_unread = 0
        self.units_budget = MAX_TOTAL_UNITS
        self.truncated = False
        self.notes: List[str] = []
        self.secret_check = secret_check
        self.issues_dropped = 0
        self.routes_dropped = 0

    # -- helpers --------------------------------------------------------
    def note(self, text: str) -> None:
        if text not in self.notes and len(self.notes) < 40:
            self.notes.append(text[:300])

    def _safe_arg(self, value: str) -> str:
        """A constant argument as reported: clipped, credential-looking values withheld."""
        if self.secret_check is not None:
            kind = self.secret_check(value)
            if kind:
                return f"<withheld: looks like {kind}>"
        value = value.replace("\n", " ")
        return value if len(value) <= MAX_ARG_LEN else value[:MAX_ARG_LEN] + "..."

    def issue(self, category: str, issue: str, api: str, caller: Dict[str, Any], value: str = "",
              detail: str = "") -> None:
        key = (category, issue, caller.get("class"), caller.get("method"), value)
        if key in self.issue_keys:
            return
        if len(self.issues) >= MAX_ISSUES:
            self.issues_dropped += 1
            return
        self.issue_keys.add(key)
        row = {"category": category, "issue": issue, "api": api, "class": caller.get("class"),
               "method": caller.get("method"), "dex": caller.get("dex"),
               "library": caller.get("library", False)}
        if value:
            row["value"] = value
        if detail:
            row["detail"] = detail[:200]
        self.issues.append(row)

    def record_call(self, spec: Tuple, api: str, caller: Dict[str, Any],
                    str_arg: Optional[str], int_arg: Optional[int]) -> None:
        category, _cls, _name, _s, _i, label = spec
        key = (category, api, label)
        entry = self.anchors.get(key)
        if entry is None:
            entry = self.anchors[key] = {"category": category, "api": api, "label": label,
                                         "call_sites": 0, "callers": [], "caller_count": 0,
                                         "args": {}, "_seen": set()}
        entry["call_sites"] += 1
        ckey = (caller["class"], caller["method"], caller["dex"])
        if ckey not in entry["_seen"]:
            entry["_seen"].add(ckey)
            entry["caller_count"] += 1
            if len(entry["callers"]) < MAX_CALLERS * 3:
                entry["callers"].append(caller)
        shown = None
        if str_arg is not None:
            shown = self._safe_arg(str_arg)
        elif int_arg is not None:
            shown = str(int_arg)
        if shown is not None and (shown in entry["args"] or len(entry["args"]) < MAX_ARGS):
            entry["args"][shown] = entry["args"].get(shown, 0) + 1
        self._judge(category, _name, api, caller, str_arg, int_arg)

    def _judge(self, category: str, name: str, api: str, caller: Dict[str, Any],
               str_arg: Optional[str], int_arg: Optional[int]) -> None:
        """Turn a resolved constant into a concrete issue where the value alone decides it."""
        low = (str_arg or "").strip().lower()
        if category == "weak_crypto" and str_arg is not None:
            if name == "getInstance" and "Cipher" in api:
                algo = low.split("/", 1)[0]
                if "/ecb" in low or low in ("aes", "des", "desede", "blowfish"):
                    self.issue(category, "ecb_mode", api, caller, self._safe_arg(str_arg),
                               "a block cipher in ECB mode (explicit or the provider default)")
                if algo in _WEAK_CIPHERS:
                    self.issue(category, "weak_cipher", api, caller, self._safe_arg(str_arg))
            elif name == "getInstance" and "MessageDigest" in api and low in _WEAK_DIGESTS:
                self.issue(category, "weak_digest", api, caller, self._safe_arg(str_arg))
        if category == "insecure_storage" and int_arg is not None:
            if name in ("getSharedPreferences", "openFileOutput", "openOrCreateDatabase"):
                if int_arg & _MODE_WORLD_READABLE:
                    self.issue(category, "world_readable_mode", api, caller, str(int_arg))
                if int_arg & _MODE_WORLD_WRITEABLE:
                    self.issue(category, "world_writeable_mode", api, caller, str(int_arg))
            if name in ("setReadable", "setWritable") and int_arg == 0:
                # ownerOnly=false: readable/writable by everyone
                self.issue(category, f"world_{name[3:].lower()}_file", api, caller, "ownerOnly=false")
        if category == "webview" and int_arg is not None:
            if name in ("setAllowUniversalAccessFromFileURLs", "setAllowFileAccessFromFileURLs",
                        "setWebContentsDebuggingEnabled") and int_arg == 1:
                self.issue(category, name, api, caller, "true")
            if name == "setMixedContentMode" and int_arg == 0:
                self.issue(category, "mixed_content_always_allow", api, caller, "0")
        if category == "implicit_intent" and name.startswith("get") and int_arg is not None:
            if not int_arg & (_FLAG_IMMUTABLE | _FLAG_MUTABLE):
                self.issue(category, "pending_intent_without_mutability_flag", api, caller,
                           hex(int_arg))
            elif int_arg & _FLAG_MUTABLE:
                self.issue(category, "mutable_pending_intent", api, caller, hex(int_arg))
        if category == "dynamic_code" and str_arg is not None and name in ("<init>", "load"):
            if any(p in low for p in ("/sdcard", "/storage/", "getexternal", "/download")):
                self.issue(category, "code_from_external_storage", api, caller,
                           self._safe_arg(str_arg))
        if category == "runtime_exec" and str_arg is not None:
            if low.startswith(("su", "/system/xbin/su", "/system/bin/su")):
                self.issue(category, "su_invocation", api, caller, self._safe_arg(str_arg))

    def add_route(self, route: Dict[str, Any]) -> None:
        key = (route.get("method"), route.get("path"), route.get("class"), route.get("name"))
        if key in self.route_keys:
            return
        if len(self.routes) >= MAX_ROUTES:
            self.routes_dropped += 1
            return
        self.route_keys.add(key)
        self.routes.append(route)

    def result(self) -> Dict[str, Any]:
        anchors = []
        for entry in sorted(self.anchors.values(),
                            key=lambda e: (e["category"], e["api"], e["label"])):
            callers = sorted(entry["callers"], key=lambda c: (c.get("library", False),
                                                               c["class"], c["method"]))
            anchors.append({
                "category": entry["category"], "api": entry["api"], "label": entry["label"],
                "call_sites": entry["call_sites"], "caller_methods": entry["caller_count"],
                "callers": callers[:MAX_CALLERS],
                "callers_truncated": entry["caller_count"] > MAX_CALLERS,
                "app_callers": sum(1 for c in entry["callers"] if not c.get("library")),
                "args": [{"value": v, "count": n} for v, n in
                         sorted(entry["args"].items(), key=lambda kv: (-kv[1], kv[0]))],
            })
        if self.issues_dropped:
            self.note(f"{self.issues_dropped} further code issues not listed (cap {MAX_ISSUES})")
        if self.routes_dropped:
            self.note(f"{self.routes_dropped} further annotated routes not listed (cap {MAX_ROUTES})")
        return {
            "dex_files": self.dex_files, "dex_skipped": self.dex_skipped[:20],
            "classes_scanned": self.classes_scanned, "methods_scanned": self.methods_scanned,
            "classes_unread": self.classes_unread, "methods_unread": self.methods_unread,
            "truncated": self.truncated, "notes": self.notes,
            "anchors": anchors, "issues": self.issues,
            "routes": self.routes,
            "endpoint_args": sorted(self.endpoint_args)[:200],
        }

    # -- scanning -------------------------------------------------------
    def scan(self, data: bytes, name: str) -> None:
        try:
            dex = DexFile(data, name)
        except (DexError, struct.error) as exc:
            self.dex_skipped.append(f"{name}: {exc}"[:200])
            return
        self.dex_files += 1
        targets, endpoint_targets = self._targets(dex)
        if dex.n_classes > MAX_CLASSES:
            self.note(f"{name}: only the first {MAX_CLASSES} of {dex.n_classes} classes read")
            self.truncated = True
        for ci in range(min(dex.n_classes, MAX_CLASSES)):
            if self.units_budget <= 0:
                self.truncated = True
                self.note("instruction budget exhausted; remaining classes not read")
                return
            try:
                self._scan_class(dex, ci, targets, endpoint_targets)
            except (DexError, struct.error, IndexError):
                self.classes_unread += 1

    def _targets(self, dex: DexFile) -> Tuple[Dict[int, Tuple], Dict[int, int]]:
        """method_idx -> risky spec; method_idx -> endpoint string param, for this dex."""
        exact: Dict[Tuple[str, str], Tuple] = {}
        any_recv: Dict[str, Tuple] = {}
        for spec in RISKY_CALLS:
            if spec[1] == "*":
                any_recv[spec[2]] = spec
            else:
                exact[(spec[1], spec[2])] = spec
        ep = {(c, m): p for c, m, p in ENDPOINT_CALLS}
        names = {s[2] for s in RISKY_CALLS} | {m for _c, m, _p in ENDPOINT_CALLS}
        targets: Dict[int, Tuple] = {}
        endpoints: Dict[int, int] = {}
        for mi in range(dex.n_methods):
            cls_idx, _proto, name_idx = struct.unpack_from("<HHI", dex.data, dex.methods_off + 8 * mi)
            name = dex.string(name_idx)
            if name not in names:
                continue
            cls = dex.type_desc(cls_idx)
            spec = exact.get((cls, name)) or any_recv.get(name)
            if spec is not None:
                targets[mi] = spec
            if (cls, name) in ep:
                endpoints[mi] = ep[(cls, name)]
        return targets, endpoints

    def _scan_class(self, dex: DexFile, ci: int, targets: Dict[int, Tuple],
                    endpoint_targets: Dict[int, int]) -> None:
        base = dex.classes_off + 32 * ci
        (cls_idx, _flags, super_idx, ifaces_off, source_idx, annotations_off,
         data_off, _static) = struct.unpack_from("<8I", dex.data, base)
        cls = dex.type_desc(cls_idx)
        self.classes_scanned += 1
        interfaces = set(dex.type_list(ifaces_off))
        superclass = dex.type_desc(super_idx) if super_idx != 0xFFFFFFFF else ""
        trust_manager = ("Ljavax/net/ssl/X509TrustManager;" in interfaces
                         or superclass == "Ljavax/net/ssl/X509ExtendedTrustManager;")
        hostname_verifier = "Ljavax/net/ssl/HostnameVerifier;" in interfaces
        if annotations_off:
            try:
                self._annotations(dex, cls, annotations_off)
            except (DexError, struct.error, IndexError):
                self.note(f"{dex.name}: unreadable annotations in {class_name(cls)}")
        if not data_off:
            return
        if data_off >= len(dex.data):
            raise DexError("class data out of bounds")
        off = data_off
        sf, off = _uleb(dex.data, off)
        inf, off = _uleb(dex.data, off)
        dm, off = _uleb(dex.data, off)
        vm, off = _uleb(dex.data, off)
        if sf + inf + dm + vm > 200_000:
            raise DexError("implausible class member counts")
        for _ in range(sf + inf):
            _d, off = _uleb(dex.data, off)
            _a, off = _uleb(dex.data, off)
        source = dex.string(source_idx) if source_idx != 0xFFFFFFFF else ""
        for count in (dm, vm):
            method_idx = 0
            for _ in range(count):
                diff, off = _uleb(dex.data, off)
                _access, off = _uleb(dex.data, off)
                code_off, off = _uleb(dex.data, off)
                method_idx += diff
                self.methods_scanned += 1
                if not code_off:
                    continue
                _mcls, mname, proto = dex.method_ref(method_idx)
                caller = {"class": class_name(cls), "method": mname, "dex": dex.name,
                          "library": is_library(cls)}
                if source:
                    caller["source_file"] = source[:120]
                ok = self._scan_code(dex, code_off, caller, targets, endpoint_targets,
                                     trust_manager=trust_manager and mname == "checkServerTrusted",
                                     hostname_verifier=(hostname_verifier and mname == "verify"
                                                        and dex.proto_return(proto) == "Z"))
                if not ok:
                    self.methods_unread += 1

    def _scan_code(self, dex: DexFile, code_off: int, caller: Dict[str, Any],
                   targets: Dict[int, Tuple], endpoint_targets: Dict[int, int], *,
                   trust_manager: bool, hostname_verifier: bool) -> bool:
        data = dex.data
        if code_off % 4 or code_off + 16 > len(data):
            return False
        (insns_size,) = struct.unpack_from("<I", data, code_off + 12)
        start = (code_off + 16) // 2
        end = start + insns_size
        if insns_size > MAX_INSNS_PER_METHOD or end > len(dex.units):
            return False
        if insns_size > self.units_budget:
            self.truncated = True
            self.units_budget = 0
            return False
        self.units_budget -= insns_size
        units = dex.units
        if trust_manager or hostname_verifier:
            body = [u for u in units[start:end] if u != 0]  # nop padding
            if trust_manager and body == [0x000E]:
                self.issue("tls_trust", "trust_all_certificates", "X509TrustManager.checkServerTrusted",
                           caller, detail="checkServerTrusted returns without checking the chain")
            if hostname_verifier and len(body) == 2 and body[0] & 0xFF == 0x12 \
                    and (body[0] >> 12) == 1 and body[1] & 0xFF == 0x0F \
                    and (body[1] >> 8) == ((body[0] >> 8) & 0xF):
                self.issue("tls_trust", "accept_all_hostnames", "HostnameVerifier.verify", caller,
                           detail="verify returns true for every host")
        # register -> (kind, value, instruction number)
        regs: Dict[int, Tuple[str, Any, int]] = {}
        last_result: Optional[Tuple[str, Any]] = None
        n = 0
        pos = start
        while pos < end:
            unit = units[pos]
            op = unit & 0xFF
            if op == 0x00 and unit in (0x0100, 0x0200, 0x0300):
                # switch / array payloads
                if pos + 4 > end:
                    return False
                if unit == 0x0300:
                    width = units[pos + 1]
                    count = units[pos + 2] | (units[pos + 3] << 16)
                    size = 4 + (width * count + 1) // 2
                elif unit == 0x0100:
                    size = 4 + 2 * units[pos + 1]
                else:
                    size = 2 + 4 * units[pos + 1]
                pos += size
                regs.clear()
                continue
            size = _SIZE[op]
            if pos + size > end:
                return False
            n += 1
            this_result, last_result = last_result, None
            if op == 0x1A:  # const-string vAA, string@BBBB
                regs[unit >> 8] = ("str", units[pos + 1], n)
            elif op == 0x1B:  # const-string/jumbo
                regs[unit >> 8] = ("str", units[pos + 1] | (units[pos + 2] << 16), n)
            elif op == 0x12:  # const/4 vA, #+B
                lit = unit >> 12
                regs[(unit >> 8) & 0xF] = ("int", lit - 16 if lit & 0x8 else lit, n)
            elif op == 0x13:  # const/16
                lit = units[pos + 1]
                regs[unit >> 8] = ("int", lit - 0x10000 if lit & 0x8000 else lit, n)
            elif op == 0x14:  # const
                lit = units[pos + 1] | (units[pos + 2] << 16)
                regs[unit >> 8] = ("int", lit - (1 << 32) if lit & 0x80000000 else lit, n)
            elif op == 0x15:  # const/high16
                lit = (units[pos + 1] << 16) & 0xFFFFFFFF
                regs[unit >> 8] = ("int", lit - (1 << 32) if lit & 0x80000000 else lit, n)
            elif op == 0x23:  # new-array vA, vB, type
                regs[(unit >> 8) & 0xF] = ("array", None, n)
            elif op == 0x26:  # fill-array-data vAA
                held = regs.get(unit >> 8)
                if held and held[0] == "array":
                    regs[unit >> 8] = ("static_bytes", "an array literal", n)
            elif op == 0x07:  # move-object vA, vB
                src = regs.get(unit >> 12)
                dst = (unit >> 8) & 0xF
                if src:
                    regs[dst] = (src[0], src[1], n)
                else:
                    regs.pop(dst, None)
            elif op == 0x08:  # move-object/from16 vAA, vBBBB
                src = regs.get(units[pos + 1])
                if src:
                    regs[unit >> 8] = (src[0], src[1], n)
                else:
                    regs.pop(unit >> 8, None)
            elif op == 0x0C:  # move-result-object vAA
                if this_result:
                    regs[unit >> 8] = (this_result[0], this_result[1], n)
                else:
                    regs.pop(unit >> 8, None)
            elif op in _INVOKE_35C or op in _INVOKE_3RC:
                method_idx = units[pos + 1]
                if op in _INVOKE_35C:
                    count = unit >> 12
                    packed = units[pos + 2]
                    arg_regs = [packed & 0xF, (packed >> 4) & 0xF, (packed >> 8) & 0xF,
                                (packed >> 12) & 0xF, (unit >> 8) & 0xF][:count]
                else:
                    count = unit >> 8
                    first = units[pos + 2]
                    arg_regs = list(range(first, first + min(count, 64)))
                shift = 0 if op in _STATIC_INVOKES else 1
                spec = targets.get(method_idx)
                if spec is not None:
                    self._call(dex, spec, method_idx, arg_regs, shift, regs, n, caller)
                ep = endpoint_targets.get(method_idx)
                if ep is not None:
                    held = self._arg(regs, arg_regs, ep + shift, n)
                    if held and held[0] == "str":
                        value = dex.string(held[1])
                        if value and len(self.endpoint_args) < 400:
                            self.endpoint_args[value[:500]] = 1
                if op in (0x6E, 0x74):  # invoke-virtual: String.getBytes / Base64.decode
                    mcls, mname, _p = dex.method_ref(method_idx)
                    recv = self._arg(regs, arg_regs, 0, n)
                    if (mcls == "Ljava/lang/String;" and mname in ("getBytes", "toCharArray")
                            and recv and recv[0] == "str"):
                        last_result = ("static_bytes", "a string constant")
                elif op in (0x71, 0x77):
                    mcls, mname, _p = dex.method_ref(method_idx)
                    first_arg = self._arg(regs, arg_regs, 0, n)
                    if (mname == "decode" and mcls in ("Landroid/util/Base64;",
                                                       "Lorg/apache/commons/codec/binary/Hex;")
                            and first_arg and first_arg[0] == "str"):
                        last_result = ("static_bytes", "an encoded string constant")
            elif op in _END_BLOCK:
                regs.clear()
            elif op in _DEST_A4:
                dst = (unit >> 8) & 0xF
                regs.pop(dst, None)
                regs.pop(dst + 1, None)
            elif op in _DEST_AA:
                dst = unit >> 8
                regs.pop(dst, None)
                regs.pop(dst + 1, None)
            elif op in (0x03, 0x06, 0x09):  # move/16 vAAAA
                dst = units[pos + 1]
                src = regs.get(units[pos + 2])
                if op == 0x09 and src:
                    regs[dst] = (src[0], src[1], n)
                else:
                    regs.pop(dst, None)
                    regs.pop(dst + 1, None)
            pos += size
        return True

    @staticmethod
    def _arg(regs: Dict[int, Tuple], arg_regs: List[int], index: int, n: int) -> Optional[Tuple]:
        if not 0 <= index < len(arg_regs):
            return None
        held = regs.get(arg_regs[index])
        if held is None or n - held[2] > ARG_WINDOW:
            return None
        return held

    def _call(self, dex: DexFile, spec: Tuple, method_idx: int, arg_regs: List[int], shift: int,
              regs: Dict[int, Tuple], n: int, caller: Dict[str, Any]) -> None:
        mcls, mname, _p = dex.method_ref(method_idx)
        api = f"{class_name(mcls)}.{mname}"
        str_arg = int_arg = None
        if spec[3] is not None:
            held = self._arg(regs, arg_regs, spec[3] + shift, n)
            if held and held[0] == "str":
                str_arg = dex.string(held[1])
        if spec[4] is not None:
            held = self._arg(regs, arg_regs, spec[4] + shift, n)
            if held and held[0] == "int":
                int_arg = held[1]
        self.record_call(spec, api, caller, str_arg, int_arg)
        if spec[0] == "weak_crypto" and mname == "<init>" and (
                "SecretKeySpec" in mcls or "IvParameterSpec" in mcls):
            held = self._arg(regs, arg_regs, shift, n)  # the byte[] argument
            if held and held[0] == "static_bytes":
                kind = "static_key" if "SecretKeySpec" in mcls else "static_iv"
                self.issue("weak_crypto", kind, api, caller, detail=f"bytes from {held[1]}")

    # -- annotations ----------------------------------------------------
    def _annotations(self, dex: DexFile, cls: str, off: int) -> None:
        data = dex.data
        if off + 16 > len(data):
            raise DexError("annotations directory out of bounds")
        _class_ann, n_fields, n_methods, n_params = struct.unpack_from("<4I", data, off)
        if n_fields + n_methods + n_params > 100_000:
            raise DexError("implausible annotation counts")
        pos = off + 16 + 8 * n_fields
        method_routes: Dict[int, Dict[str, Any]] = {}
        for i in range(n_methods):
            midx, set_off = struct.unpack_from("<II", data, pos + 8 * i)
            for type_desc, elements in self._annotation_set(dex, set_off):
                verb = ROUTE_ANNOTATIONS.get(type_desc)
                if verb:
                    path = elements.get("value")
                    method_routes[midx] = {"method": verb, "path": path if isinstance(path, str) else ""}
                elif type_desc in ROUTE_HTTP:
                    method_routes[midx] = {"method": str(elements.get("method") or "UNKNOWN").upper(),
                                           "path": str(elements.get("path") or "")}
        pos += 8 * n_methods
        params: Dict[int, Dict[str, List[str]]] = {}
        for i in range(n_params):
            midx, ref_off = struct.unpack_from("<II", data, pos + 8 * i)
            if midx not in method_routes or not ref_off or ref_off + 4 > len(data):
                continue
            (size,) = struct.unpack_from("<I", data, ref_off)
            types = dex.proto_params(dex.method_ref(midx)[2])
            for p in range(min(size, 64)):
                (set_off,) = struct.unpack_from("<I", data, ref_off + 4 + 4 * p)
                for type_desc, elements in self._annotation_set(dex, set_off):
                    kind = PARAM_ANNOTATIONS.get(type_desc)
                    value = elements.get("value")
                    if kind and isinstance(value, str) and value:
                        params.setdefault(midx, {}).setdefault(kind, []).append(value[:80])
                        if kind in ("query", "field", "path") and p < len(types) \
                                and types[p] in URL_TYPES:
                            params[midx].setdefault("url_typed", []).append(value[:80])
                    elif kind in ("body", "querymap", "url"):
                        params.setdefault(midx, {}).setdefault(kind, []).append(kind)
        for midx, route in method_routes.items():
            _c, mname, _p = dex.method_ref(midx)
            found = params.get(midx, {})
            self.add_route({"method": route["method"], "path": route["path"][:500],
                            "class": class_name(cls), "name": mname, "dex": dex.name,
                            "path_params": found.get("path", [])[:20],
                            "query": found.get("query", [])[:20],
                            "fields": found.get("field", [])[:20],
                            "body": bool(found.get("body")) or bool(found.get("field")),
                            # s8: @Url (the whole request URL is an argument) and
                            # inputs whose declared type is a URL.
                            "dynamic_url": bool(found.get("url")),
                            "url_params": found.get("url_typed", [])[:20]})

    def _annotation_set(self, dex: DexFile, off: int) -> Iterable[Tuple[str, Dict[str, Any]]]:
        data = dex.data
        if not off or off + 4 > len(data):
            return []
        (size,) = struct.unpack_from("<I", data, off)
        out = []
        for i in range(min(size, 64)):
            (item,) = struct.unpack_from("<I", data, off + 4 + 4 * i)
            if item + 2 > len(data):
                continue
            pos = item + 1  # visibility byte
            type_desc, elements, _ = self._encoded_annotation(dex, pos, depth=0)
            out.append((type_desc, elements))
        return out

    def _encoded_annotation(self, dex: DexFile, pos: int, depth: int) -> Tuple[str, Dict[str, Any], int]:
        data = dex.data
        type_idx, pos = _uleb(data, pos)
        size, pos = _uleb(data, pos)
        if size > 256:
            raise DexError("too many annotation elements")
        elements: Dict[str, Any] = {}
        for _ in range(size):
            name_idx, pos = _uleb(data, pos)
            value, pos = self._encoded_value(dex, pos, depth)
            elements[dex.string(name_idx)] = value
        return dex.type_desc(type_idx), elements, pos

    def _encoded_value(self, dex: DexFile, pos: int, depth: int) -> Tuple[Any, int]:
        data = dex.data
        if pos >= len(data) or depth > 8:
            raise DexError("encoded value out of bounds")
        head = data[pos]
        pos += 1
        vtype, arg = head & 0x1F, head >> 5
        if vtype == 0x1C:  # array
            count, pos = _uleb(data, pos)
            if count > 4096:
                raise DexError("encoded array too long")
            values = []
            for _ in range(count):
                value, pos = self._encoded_value(dex, pos, depth + 1)
                if len(values) < 32:
                    values.append(value)
            return values, pos
        if vtype == 0x1D:  # annotation
            _t, elements, pos = self._encoded_annotation(dex, pos, depth + 1)
            return elements, pos
        if vtype in (0x1E, 0x1F):  # null, boolean
            return (bool(arg) if vtype == 0x1F else None), pos
        width = arg + 1
        if pos + width > len(data):
            raise DexError("encoded value out of bounds")
        raw = int.from_bytes(data[pos:pos + width], "little")
        pos += width
        if vtype == 0x17:  # string
            return dex.string(raw), pos
        if vtype == 0x18:  # type
            return dex.type_desc(raw), pos
        return raw, pos


def scan_dex_files(files: Iterable[Tuple[str, bytes]], secret_check=None) -> Dict[str, Any]:
    """Code anchors, trust-all implementations and routes for a package's dex files."""
    scan = CodeScan(secret_check=secret_check)
    for name, data in files:
        if scan.units_budget <= 0:
            scan.dex_skipped.append(f"{name}: instruction budget exhausted")
            scan.truncated = True
            continue
        scan.scan(data, name)
    return scan.result()


__all__ = ["CodeScan", "DexError", "DexFile", "ENDPOINT_CALLS", "RISKY_CALLS", "class_name",
           "is_library", "scan_dex_files"]
