"""Where an app's code calls security-relevant platform APIs.

A reader for ``classes*.dex`` in pure Python: it walks the tables and method
bodies and lists which methods call the APIs that decide how an app logs,
stores data, encrypts, uses WebViews and checks TLS certificates. Nothing is
decompiled or executed. The result says where to look, not what is wrong, and
calls made by reflection, from native code or from a JavaScript or Dart bundle
are not seen.

A constant argument is reported when it was put in the argument's register
shortly before the call and nothing overwrote it. That is no data-flow analysis:
a value from a variable or another branch is missing, never guessed.
"""

from __future__ import annotations

import struct
import time
from collections import Counter
from typing import Any, Callable, Dict, Iterator, List, Optional, Tuple

MAX_DEX_FILES = 32
MAX_CALLERS = 25
MAX_VALUES = 20
MAX_VALUE_CHARS = 200
SCAN_SECONDS = 60
# How many instructions a constant stays attached to its register.
WINDOW = 12

LIBRARY_PREFIXES = (
    "android.", "androidx.", "kotlin.", "kotlinx.", "java.", "javax.", "dagger.", "okhttp3.",
    "okio.", "retrofit2.", "com.google.", "com.android.", "com.squareup.", "com.facebook.",
    "com.bumptech.", "com.airbnb.", "io.reactivex.", "io.flutter.", "io.sentry.", "org.apache.",
    "org.bouncycastle.", "org.chromium.", "org.conscrypt.", "com.appsflyer.", "com.adjust.",
    "com.microsoft.", "com.amazonaws.", "com.unity3d.", "org.json.", "org.jetbrains.",
)

_LOG = "Landroid/util/Log;"
_SETTINGS = "Landroid/webkit/WebSettings;"
# (class or "" for any class, method) -> (area, name shown, constant argument).
# The argument counts from 0 without the receiver; -1 means none is worth showing.
# Context and WebView are matched by method name alone: code calls them through
# its own subclasses.
APIS: Dict[Tuple[str, str], Tuple[str, str, int]] = {
    **{(_SETTINGS, m): ("webview", f"WebSettings.{m}", 0) for m in (
        "setJavaScriptEnabled", "setAllowFileAccess", "setAllowContentAccess",
        "setAllowFileAccessFromFileURLs", "setAllowUniversalAccessFromFileURLs",
        "setMixedContentMode", "setSafeBrowsingEnabled")},
    ("", "addJavascriptInterface"): ("webview", "WebView.addJavascriptInterface", 1),
    ("", "loadUrl"): ("webview", "WebView.loadUrl", 0),
    ("", "loadDataWithBaseURL"): ("webview", "WebView.loadDataWithBaseURL", 0),
    ("", "evaluateJavascript"): ("webview", "WebView.evaluateJavascript", 0),
    ("", "setWebContentsDebuggingEnabled"): ("webview", "WebView.setWebContentsDebuggingEnabled", 0),
    ("Landroid/webkit/SslErrorHandler;", "proceed"): ("webview", "SslErrorHandler.proceed", -1),
    ("Ljavax/crypto/Cipher;", "getInstance"): ("weak_crypto", "Cipher.getInstance", 0),
    ("Ljavax/crypto/Mac;", "getInstance"): ("weak_crypto", "Mac.getInstance", 0),
    ("Ljavax/crypto/KeyGenerator;", "getInstance"): ("weak_crypto", "KeyGenerator.getInstance", 0),
    ("Ljavax/crypto/SecretKeyFactory;", "getInstance"): (
        "weak_crypto", "SecretKeyFactory.getInstance", 0),
    ("Ljava/security/MessageDigest;", "getInstance"): ("weak_crypto", "MessageDigest.getInstance", 0),
    ("Ljava/security/Signature;", "getInstance"): ("weak_crypto", "Signature.getInstance", 0),
    ("Ljavax/crypto/spec/SecretKeySpec;", "<init>"): ("weak_crypto", "new SecretKeySpec", 1),
    ("Ljavax/crypto/spec/IvParameterSpec;", "<init>"): ("weak_crypto", "new IvParameterSpec", -1),
    ("Ljava/security/SecureRandom;", "setSeed"): ("weak_crypto", "SecureRandom.setSeed", -1),
    ("Ljava/util/Random;", "<init>"): ("weak_crypto", "new java.util.Random", -1),
    **{(_LOG, m): ("insecure_logging", f"Log.{m}", 0) for m in ("v", "d", "i", "w", "e", "wtf", "println")},
    ("Ljava/io/PrintStream;", "println"): ("insecure_logging", "PrintStream.println", -1),
    ("", "printStackTrace"): ("insecure_logging", "Throwable.printStackTrace", -1),
    ("", "getSharedPreferences"): ("insecure_storage", "Context.getSharedPreferences", 0),
    ("Landroid/preference/PreferenceManager;", "getDefaultSharedPreferences"): (
        "insecure_storage", "PreferenceManager.getDefaultSharedPreferences", -1),
    ("Landroid/content/SharedPreferences$Editor;", "putString"): (
        "insecure_storage", "SharedPreferences.Editor.putString", 0),
    ("", "openFileOutput"): ("insecure_storage", "Context.openFileOutput", 0),
    ("", "openOrCreateDatabase"): ("insecure_storage", "openOrCreateDatabase", 0),
    ("", "getExternalFilesDir"): ("insecure_storage", "Context.getExternalFilesDir", 0),
    ("", "getExternalCacheDir"): ("insecure_storage", "Context.getExternalCacheDir", -1),
    ("Landroid/os/Environment;", "getExternalStorageDirectory"): (
        "insecure_storage", "Environment.getExternalStorageDirectory", -1),
    ("Ljava/io/File;", "setReadable"): ("insecure_storage", "File.setReadable", -1),
    ("Ljavax/net/ssl/HttpsURLConnection;", "setHostnameVerifier"): (
        "tls_checks", "HttpsURLConnection.setHostnameVerifier", -1),
    ("Ljavax/net/ssl/HttpsURLConnection;", "setDefaultHostnameVerifier"): (
        "tls_checks", "HttpsURLConnection.setDefaultHostnameVerifier", -1),
    ("Ljavax/net/ssl/SSLContext;", "init"): ("tls_checks", "SSLContext.init", -1),
}
_BOOLEAN = {name for (_c, name) in APIS if name.startswith("set") and _c == _SETTINGS
            and name != "setMixedContentMode"} | {"setWebContentsDebuggingEnabled"}
# An app class of its own that answers whether a server is trusted.
TRUST_INTERFACES = {
    "Ljavax/net/ssl/X509TrustManager;": "implements X509TrustManager",
    "Ljavax/net/ssl/HostnameVerifier;": "implements HostnameVerifier",
}


def _instruction_units() -> bytes:
    """Length in 16-bit units of every Dalvik opcode."""
    units = bytearray([1] * 256)
    spans = {
        2: [(0x02, 0x02), (0x05, 0x05), (0x08, 0x08), (0x13, 0x13), (0x15, 0x16), (0x19, 0x1a),
            (0x1c, 0x1c), (0x1f, 0x20), (0x22, 0x23), (0x29, 0x29), (0x2d, 0x3d), (0x44, 0x6d),
            (0x90, 0xaf), (0xd0, 0xe2), (0xfe, 0xff)],
        3: [(0x03, 0x03), (0x06, 0x06), (0x09, 0x09), (0x14, 0x14), (0x17, 0x17), (0x1b, 0x1b),
            (0x24, 0x26), (0x2a, 0x2c), (0x6e, 0x72), (0x74, 0x78), (0xfc, 0xfd)],
        4: [(0xfa, 0xfb)],
        5: [(0x18, 0x18)],
    }
    for length, ranges in spans.items():
        for first, last in ranges:
            for op in range(first, last + 1):
                units[op] = length
    return bytes(units)


def _ops(*ranges: Tuple[int, int]) -> frozenset:
    return frozenset(op for first, last in ranges for op in range(first, last + 1))


_UNITS = _instruction_units()
# Opcodes that write a register, by where the register number is.
_DEST4 = _ops((0x01, 0x01), (0x04, 0x04), (0x07, 0x07), (0x12, 0x12), (0x20, 0x21), (0x23, 0x23),
              (0x52, 0x58), (0x7b, 0x8f), (0xb0, 0xcf), (0xd0, 0xd7))
_DEST8 = _ops((0x02, 0x02), (0x05, 0x05), (0x08, 0x08), (0x0a, 0x0d), (0x13, 0x1c), (0x22, 0x22),
              (0x2d, 0x31), (0x44, 0x4a), (0x60, 0x66), (0x90, 0xaf), (0xd8, 0xe2), (0xfe, 0xff))
_DEST16 = frozenset((0x03, 0x06, 0x09))
_WIDE = _ops((0x04, 0x06), (0x0b, 0x0b), (0x16, 0x19), (0x45, 0x45), (0x53, 0x53), (0x61, 0x61),
             (0x7d, 0x7e), (0x80, 0x81), (0x83, 0x83), (0x86, 0x86), (0x88, 0x89), (0x8b, 0x8b),
             (0x9b, 0xa5), (0xab, 0xaf), (0xbb, 0xc5), (0xcb, 0xcf))
_BLOCK_END = _ops((0x0e, 0x11), (0x27, 0x2c))
_INVOKE = _ops((0x6e, 0x72), (0x74, 0x78))
_STATIC = frozenset((0x71, 0x77))


class DexError(ValueError):
    pass


def _uleb(data: bytes, off: int) -> Tuple[int, int]:
    result = shift = 0
    while True:
        byte = data[off]
        off += 1
        result |= (byte & 0x7F) << shift
        if not byte & 0x80:
            return result, off
        shift += 7
        if shift > 28:
            raise DexError("bad number")


class Dex:
    def __init__(self, data: bytes):
        if len(data) < 0x70 or data[:4] != b"dex\n":
            raise DexError("not a DEX file")
        if data[4:7] >= b"041":
            raise DexError("DEX container with several files")
        if struct.unpack_from("<I", data, 0x28)[0] != 0x12345678:
            raise DexError("unusual byte order")
        self.data = data
        head = struct.unpack_from("<12I", data, 0x38)
        self.strings, self.types, self.protos, _fields, self.methods, self.classes = (
            (head[i], head[i + 1]) for i in range(0, 12, 2))
        for (count, off), size in ((self.strings, 4), (self.types, 4), (self.protos, 12),
                                   (self.methods, 8), (self.classes, 32)):
            if count and off + count * size > len(data):
                raise DexError("table out of range")
        self._cache: Dict[int, str] = {}

    def string(self, index: int) -> str:
        if index not in self._cache:
            if index >= self.strings[0]:
                raise DexError("string out of range")
            at = struct.unpack_from("<I", self.data, self.strings[1] + 4 * index)[0]
            _length, at = _uleb(self.data, at)
            end = self.data.index(b"\0", at)
            self._cache[index] = self.data[at:min(end, at + 65536)].decode("utf-8", "replace")
        return self._cache[index]

    def type(self, index: int) -> str:
        if index >= self.types[0]:
            raise DexError("type out of range")
        return self.string(struct.unpack_from("<I", self.data, self.types[1] + 4 * index)[0])

    def type_list(self, off: int) -> List[str]:
        if not off:
            return []
        count = struct.unpack_from("<I", self.data, off)[0]
        if count > 256:
            raise DexError("type list too long")
        return [self.type(i) for i in struct.unpack_from(f"<{count}H", self.data, off + 4)]

    def method(self, index: int) -> Tuple[str, str, str]:
        """Class, name and prototype."""
        if index >= self.methods[0]:
            raise DexError("method out of range")
        cls, proto, name = struct.unpack_from("<HHI", self.data, self.methods[1] + 8 * index)
        _short, ret, params = struct.unpack_from("<3I", self.data, self.protos[1] + 12 * proto)
        return self.type(cls), self.string(name), f"({''.join(self.type_list(params))}){self.type(ret)}"

    def wanted(self) -> Dict[int, Tuple[str, str, int]]:
        """Which entries of the method table are one of APIS."""
        names = {name for _cls, name in APIS}
        out, by_index = {}, {}
        for i, (cls, _proto, name) in enumerate(struct.iter_unpack(
                "<HHI", self.data[self.methods[1]:self.methods[1] + 8 * self.methods[0]])):
            if name not in by_index:
                try:
                    by_index[name] = self.string(name)
                except (ValueError, IndexError, struct.error):
                    by_index[name] = ""
            text = by_index[name]
            if text in names:
                api = APIS.get((self.type(cls), text)) or APIS.get(("", text))
                if api:
                    out[i] = api
        return out

    def class_defs(self) -> Iterator[Tuple[int, ...]]:
        start = self.classes[1]
        return struct.iter_unpack("<8I", self.data[start:start + 32 * self.classes[0]])

    def class_methods(self, off: int) -> Iterator[Tuple[int, int]]:
        """(method index, code offset) of one class_data_item."""
        counts = []
        for _ in range(4):
            value, off = _uleb(self.data, off)
            counts.append(value)
        for _ in range(counts[0] + counts[1]):
            _i, off = _uleb(self.data, off)
            _a, off = _uleb(self.data, off)
        for count in counts[2:]:
            index = 0
            for _ in range(count):
                step, off = _uleb(self.data, off)
                _a, off = _uleb(self.data, off)
                code, off = _uleb(self.data, off)
                index += step
                yield index, code

    def code(self, off: int) -> Tuple[int, ...]:
        count = struct.unpack_from("<I", self.data, off + 12)[0]
        if off + 16 + count * 2 > len(self.data):
            raise DexError("code out of range")
        return struct.unpack_from(f"<{count}H", self.data, off + 16)


def calls(code: Tuple[int, ...], wanted: Dict[int, Any]) -> Iterator[Tuple[int, List[Any]]]:
    """(method index, arguments) of the wanted calls in one method body. An
    argument is ("s", string index), ("i", number) or None."""
    known: Dict[int, Tuple[str, int, int]] = {}
    at = step = 0
    while at < len(code):
        unit = code[at]
        op = unit & 0xFF
        if op == 0 and unit:
            # Tables for switches and array contents, stored between instructions.
            if unit == 0x0100:
                size = code[at + 1] * 2 + 4
            elif unit == 0x0200:
                size = code[at + 1] * 4 + 2
            elif unit == 0x0300:
                size = (code[at + 1] * (code[at + 2] | code[at + 3] << 16) + 1) // 2 + 4
            else:
                raise DexError("unknown data in code")
            at += size
            continue
        size = _UNITS[op]
        if at + size > len(code):
            raise DexError("instruction cut short")
        step += 1
        if op in _INVOKE and code[at + 1] in wanted:
            if op <= 0x72:
                packed = code[at + 2]
                registers = [packed & 15, packed >> 4 & 15, packed >> 8 & 15, packed >> 12,
                             unit >> 8 & 15][:unit >> 12]
            else:
                registers = list(range(code[at + 2], code[at + 2] + (unit >> 8)))
            if op not in _STATIC:
                registers = registers[1:]
            args = []
            for r in registers:
                hit = known.get(r)
                args.append(hit[:2] if hit and step - hit[2] <= WINDOW else None)
            yield code[at + 1], args
        dest = (unit >> 8 & 15 if op in _DEST4 else unit >> 8 if op in _DEST8
                else code[at + 1] if op in _DEST16 else -1)
        if dest >= 0:
            known.pop(dest, None)
            if op in _WIDE:
                known.pop(dest + 1, None)
            if op == 0x1A:
                known[dest] = ("s", code[at + 1], step)
            elif op == 0x1B:
                known[dest] = ("s", code[at + 1] | code[at + 2] << 16, step)
            elif op == 0x12:
                value = unit >> 12
                known[dest] = ("i", value - 16 if value > 7 else value, step)
            elif op == 0x13:
                known[dest] = ("i", code[at + 1], step)
        elif op in _BLOCK_END:
            known.clear()
        at += size


def _java(descriptor: str) -> str:
    return descriptor[1:-1].replace("/", ".") if descriptor.startswith("L") else descriptor


class CodeScan:
    """Collects over all DEX files of a package. ``is_secret`` says that a
    string must not be shown."""

    def __init__(self, is_secret: Callable[[str], bool]):
        self.is_secret = is_secret
        self.rows: Dict[Tuple[str, str], Dict[str, Any]] = {}
        self.totals = {"dex_files": 0, "classes_scanned": 0, "methods_scanned": 0,
                       "classes_unread": 0, "methods_unread": 0}
        self.skipped: List[Dict[str, str]] = []
        self.truncated = False
        self.deadline = time.monotonic() + SCAN_SECONDS

    def skip(self, name: str, why: str) -> None:
        self.skipped.append({"file": name[:200], "reason": why[:120]})

    def _value(self, dex: Dex, name: str, arg: Any) -> Optional[str]:
        kind, value = arg
        if kind == "i":
            if name in _BOOLEAN:
                return {0: "false", 1: "true"}.get(value)
            return str(value) if name == "setMixedContentMode" else None
        text = dex.string(value)
        if len(text) > MAX_VALUE_CHARS or self.is_secret(text):
            return None
        return text

    def _add(self, area: str, api: str, caller: Dict[str, Any], count: int,
             values: Counter) -> None:
        row = self.rows.setdefault((area, api), {"calls": 0, "callers": [], "values": Counter()})
        row["calls"] += count
        row["callers"].append(caller)
        row["values"].update(values)

    def scan(self, name: str, data: bytes) -> None:
        if self.totals["dex_files"] >= MAX_DEX_FILES:
            return self.skip(name, f"more than {MAX_DEX_FILES} DEX files")
        try:
            dex = Dex(data)
            wanted = dex.wanted()
        except (ValueError, IndexError, struct.error) as exc:
            return self.skip(name, str(exc) or type(exc).__name__)
        self.totals["dex_files"] += 1
        indexes = set(wanted)
        for cls, _acc, _sup, interfaces, source, _ann, class_data, _values in dex.class_defs():
            if time.monotonic() > self.deadline:
                self.truncated = True
                return
            self.totals["classes_scanned"] += 1
            try:
                owner = _java(dex.type(cls))
                file = dex.string(source) if source != 0xFFFFFFFF else ""
                where = {"class": owner[:300], "source_file": file[:120], "dex": name[:200],
                         "library": owner.startswith(LIBRARY_PREFIXES)}
                for interface in dex.type_list(interfaces):
                    if interface in TRUST_INTERFACES:
                        self._add("tls_checks", TRUST_INTERFACES[interface],
                                  {**where, "method": "", "prototype": ""}, 1, Counter())
                methods = list(dex.class_methods(class_data)) if class_data else []
            except (ValueError, IndexError, struct.error):
                self.totals["classes_unread"] += 1
                continue
            for method, offset in methods:
                self.totals["methods_scanned"] += 1
                if not offset:
                    continue
                try:
                    code = dex.code(offset)
                    # Most bodies name none of the methods; skip those at once.
                    if indexes.isdisjoint(code):
                        continue
                    found: Dict[Tuple[str, str], List[Any]] = {}
                    for target, args in calls(code, wanted):
                        area, api, index = wanted[target]
                        hit = found.setdefault((area, api), [0, Counter()])
                        hit[0] += 1
                        if 0 <= index < len(args) and args[index]:
                            value = self._value(dex, api.rsplit(".", 1)[-1], args[index])
                            if value is not None:
                                hit[1][value] += 1
                    if found:
                        _cls, called, proto = dex.method(method)
                        for (area, api), (count, values) in found.items():
                            self._add(area, api, {**where, "method": called[:200],
                                                  "prototype": proto[:300]}, count, values)
                except (ValueError, IndexError, struct.error):
                    self.totals["methods_unread"] += 1

    def result(self) -> Optional[Dict[str, Any]]:
        if not self.totals["dex_files"] and not self.skipped:
            return None
        pointers = []
        for (area, api), row in sorted(self.rows.items()):
            callers = sorted(row["callers"], key=lambda c: (c["library"], c["class"], c["method"]))
            pointers.append({
                "area": area, "api": api, "calls": row["calls"], "caller_count": len(callers),
                "app_callers": sum(1 for c in callers if not c["library"]),
                "arguments": [{"value": v, "count": n}
                              for v, n in row["values"].most_common(MAX_VALUES)],
                "callers": callers[:MAX_CALLERS], "callers_cut": len(callers) > MAX_CALLERS,
            })
        return {**self.totals, "dex_skipped": self.skipped[:50], "truncated": self.truncated,
                "pointers": pointers}
