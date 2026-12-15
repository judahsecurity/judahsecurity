"""Minimal encoders that build synthetic APKs for tests (no downloads).

* :func:`axml` writes Android binary XML from a nested ``(tag, attrs, children)``
  tree. Attribute values: ``str`` (string), ``bool``, ``int``, or
  ``("ref", 0x7f......)`` for a resource reference. ``ns="android"`` attributes get
  the android namespace and a resource-map entry; ``strip_names`` blanks their
  names to mimic shrunk manifests (decoder falls back to the resource ids).
* :func:`arsc` writes a one-package ``resources.arsc`` with string values.
* :func:`dex` writes a dex header plus a string table.
* :func:`apk` zips members together.
"""

from __future__ import annotations

import io
import struct
import zipfile
from typing import Dict, List, Tuple

ANDROID_NS = "http://schemas.android.com/apk/res/android"
ATTR_IDS = {
    "label": 0x01010001, "name": 0x01010003, "permission": 0x01010006,
    "readPermission": 0x01010007, "writePermission": 0x01010008, "protectionLevel": 0x01010009,
    "enabled": 0x0101000E, "debuggable": 0x0101000F, "exported": 0x01010010,
    "authorities": 0x01010018, "grantUriPermissions": 0x0101001B, "mimeType": 0x01010026,
    "scheme": 0x01010027, "host": 0x01010028, "port": 0x01010029, "path": 0x0101002A,
    "pathPrefix": 0x0101002B, "pathPattern": 0x0101002C, "targetActivity": 0x01010202,
    "minSdkVersion": 0x0101020C, "versionCode": 0x0101021B, "versionName": 0x0101021C,
    "targetSdkVersion": 0x01010270, "testOnly": 0x01010272, "allowBackup": 0x01010280,
    "usesCleartextTraffic": 0x010104EC, "autoVerify": 0x010104EE,
    "networkSecurityConfig": 0x01010527,
}
NO_INDEX = 0xFFFFFFFF


def string_pool(strings: List[str], utf8: bool = False) -> bytes:
    data = bytearray()
    offsets = []
    for s in strings:
        offsets.append(len(data))
        if utf8:
            raw = s.encode("utf-8")
            for n in (len(s), len(raw)):
                data += bytes([n]) if n < 0x80 else bytes([0x80 | (n >> 8), n & 0xFF])
            data += raw + b"\x00"
        else:
            raw = s.encode("utf-16-le")
            data += struct.pack("<H", len(raw) // 2) + raw + b"\x00\x00"
    while len(data) % 4:
        data += b"\x00"
    header = 28
    strings_start = header + 4 * len(strings)
    size = strings_start + len(data)
    return (struct.pack("<HHIIIIII", 0x0001, header, size, len(strings), 0,
                        (1 << 8) if utf8 else 0, strings_start, 0)
            + b"".join(struct.pack("<I", o) for o in offsets) + bytes(data))


class _Pool:
    def __init__(self) -> None:
        self.attr_names: List[str] = []  # android attribute names first (resource map)
        self.others: List[str] = []

    def add_attr(self, name: str) -> None:
        if name not in self.attr_names:
            self.attr_names.append(name)

    def add(self, s: str) -> None:
        if s not in self.others and s not in self.attr_names:
            self.others.append(s)

    def finish(self) -> List[str]:
        self.all = self.attr_names + [s for s in self.others if s not in self.attr_names]
        return self.all

    def idx(self, s: str) -> int:
        return self.all.index(s)


def axml(tree: Tuple, *, utf8: bool = False, strip_names: bool = False) -> bytes:
    pool = _Pool()

    def collect(node: Tuple) -> None:
        tag, attrs, children = node[0], node[1], node[2]
        pool.add(tag)
        for ns, name, value in attrs:
            if ns == "android":
                pool.add_attr(name)
            else:
                pool.add(name)
            if isinstance(value, str):
                pool.add(value)
        if len(node) > 3 and node[3]:
            pool.add(node[3])
        for child in children:
            collect(child)

    collect(tree)
    pool.add("android")
    pool.add(ANDROID_NS)
    strings = pool.finish()
    android_attrs = pool.attr_names
    if strip_names:
        strings = ["" if i < len(android_attrs) else s for i, s in enumerate(strings)]
    body = bytearray()
    ns_idx = pool.idx(ANDROID_NS)
    pre_idx = pool.idx("android")
    body += struct.pack("<HHIIIII", 0x0100, 16, 24, 1, NO_INDEX, pre_idx, ns_idx)

    def emit(node: Tuple) -> None:
        tag, attrs, children = node[0], node[1], node[2]
        encoded = bytearray()
        for ns, name, value in attrs:
            a_ns = ns_idx if ns == "android" else NO_INDEX
            a_name = pool.idx(name)
            if isinstance(value, bool):
                raw, dtype, data = NO_INDEX, 0x12, 0xFFFFFFFF if value else 0
            elif isinstance(value, int):
                raw, dtype, data = NO_INDEX, 0x10, value & 0xFFFFFFFF
            elif isinstance(value, tuple) and value[0] == "ref":
                raw, dtype, data = NO_INDEX, 0x01, value[1]
            else:
                raw = pool.idx(value)
                dtype, data = 0x03, raw
            encoded += struct.pack("<IIIHBBI", a_ns, a_name, raw, 8, 0, dtype, data)
        size = 16 + 20 + len(encoded)
        body.extend(struct.pack("<HHIII", 0x0102, 16, size, 1, NO_INDEX))
        body.extend(struct.pack("<IIHHHHHH", NO_INDEX, pool.idx(tag), 20, 20, len(attrs), 0, 0, 0))
        body.extend(encoded)
        if len(node) > 3 and node[3]:
            body.extend(struct.pack("<HHIIIIHBBI", 0x0104, 16, 28, 1, NO_INDEX,
                                    pool.idx(node[3]), 8, 0, 0, 0))
        for child in children:
            emit(child)
        body.extend(struct.pack("<HHIIIII", 0x0103, 16, 24, 1, NO_INDEX, NO_INDEX, pool.idx(tag)))

    emit(tree)
    body += struct.pack("<HHIIIII", 0x0101, 16, 24, 1, NO_INDEX, pre_idx, ns_idx)
    sp = string_pool(strings, utf8=utf8)
    ids = [ATTR_IDS.get(n, 0x01010000) for n in android_attrs]
    resmap = struct.pack("<HHI", 0x0180, 8, 8 + 4 * len(ids)) + b"".join(struct.pack("<I", i) for i in ids)
    payload = sp + resmap + bytes(body)
    return struct.pack("<HHI", 0x0003, 8, 8 + len(payload)) + payload


def arsc(entries: Dict[str, List[Tuple[str, str]]], *, package: str = "com.example") -> bytes:
    """``entries``: type name -> [(key, string value)] ; ids are 0x7f<type 1-based><entry>."""
    type_names = list(entries)
    keys: List[str] = []
    values: List[str] = []
    for items in entries.values():
        for key, value in items:
            if key not in keys:
                keys.append(key)
            if value not in values:
                values.append(value)
    global_pool = string_pool(values)
    type_pool = string_pool(type_names)
    key_pool = string_pool(keys)
    pkg_header = 288
    type_chunks = bytearray()
    for t_index, (t_name, items) in enumerate(entries.items(), start=1):
        config = struct.pack("<I", 64) + b"\x00" * 60
        header = 20 + len(config)
        offsets = bytearray()
        data = bytearray()
        for key, value in items:
            offsets += struct.pack("<I", len(data))
            data += struct.pack("<HHI", 8, 0, keys.index(key))
            data += struct.pack("<HBBI", 8, 0, 0x03, values.index(value))
        entries_start = header + len(offsets)
        size = entries_start + len(data)
        type_chunks += struct.pack("<HHIBBHII", 0x0201, header, size, t_index, 0, 0, len(items),
                                   entries_start) + config + offsets + data
    name = package.encode("utf-16-le")[:254].ljust(256, b"\x00")
    type_off = pkg_header
    key_off = pkg_header + len(type_pool)
    pkg_size = pkg_header + len(type_pool) + len(key_pool) + len(type_chunks)
    pkg = (struct.pack("<HHII", 0x0200, pkg_header, pkg_size, 0x7F) + name
           + struct.pack("<IIIII", type_off, len(type_names), key_off, len(keys), 0)
           + type_pool + key_pool + bytes(type_chunks))
    total = 12 + len(global_pool) + len(pkg)
    return struct.pack("<HHII", 0x0002, 12, total, 1) + global_pool + pkg


def dex(strings: List[str]) -> bytes:
    header = bytearray(b"dex\n035\x00" + b"\x00" * (0x70 - 8))
    table_off = 0x70
    data_off = table_off + 4 * len(strings)
    blob = bytearray()
    ids = bytearray()
    for s in strings:
        ids += struct.pack("<I", data_off + len(blob))
        raw = s.encode("utf-8")
        n = len(s)
        while True:
            b = n & 0x7F
            n >>= 7
            blob.append(b | (0x80 if n else 0))
            if not n:
                break
        blob += raw + b"\x00"
    struct.pack_into("<II", header, 0x38, len(strings), table_off)
    return bytes(header) + bytes(ids) + bytes(blob)


def _uleb128(n: int) -> bytes:
    out = bytearray()
    while True:
        b = n & 0x7F
        n >>= 7
        out.append(b | (0x80 if n else 0))
        if not n:
            return bytes(out)


def dex_class(cls: str, fields: Dict[str, str]) -> bytes:
    """A complete, loadable dex (035) with one public class holding
    ``public static final String`` constants (no code items), for real
    decompilers: ``cls`` is a dotted name, ``fields`` maps name -> value.
    Header checksum (adler32) and SHA-1 signature are filled in."""
    import hashlib
    import zlib

    desc = "L" + cls.replace(".", "/") + ";"
    obj, string_t = "Ljava/lang/Object;", "Ljava/lang/String;"
    strings = sorted({desc, obj, string_t, *fields, *fields.values()})
    sidx = {v: i for i, v in enumerate(strings)}
    types = sorted({desc, obj, string_t}, key=lambda t: sidx[t])
    tidx = {t: i for i, t in enumerate(types)}
    names = sorted(fields, key=lambda n: sidx[n])  # field_ids order: class, name, type

    string_ids_off = 0x70
    type_ids_off = string_ids_off + 4 * len(strings)
    field_ids_off = type_ids_off + 4 * len(types)
    class_defs_off = field_ids_off + 8 * len(names)
    data_off = class_defs_off + 32
    data = bytearray()
    string_offs = []
    for value in strings:
        string_offs.append(data_off + len(data))
        data += _uleb128(len(value)) + value.encode("utf-8") + b"\x00"
    class_data_off = data_off + len(data)
    data += _uleb128(len(names)) + _uleb128(0) + _uleb128(0) + _uleb128(0)
    for i, _name in enumerate(names):
        data += _uleb128(0 if i == 0 else 1) + _uleb128(0x19)  # public static final
    static_values_off = data_off + len(data)
    data += _uleb128(len(names))
    for name in names:
        idx = sidx[fields[name]]
        raw = idx.to_bytes(max(1, (idx.bit_length() + 7) // 8), "little")
        data += bytes([((len(raw) - 1) << 5) | 0x17]) + raw  # VALUE_STRING
    while len(data) % 4:
        data += b"\x00"
    map_off = data_off + len(data)
    sections = [(0x0000, 1, 0), (0x0001, len(strings), string_ids_off), (0x0002, len(types), type_ids_off),
                (0x0004, len(names), field_ids_off), (0x0006, 1, class_defs_off),
                (0x2002, len(strings), string_offs[0]), (0x2000, 1, class_data_off),
                (0x2005, 1, static_values_off), (0x1000, 1, map_off)]
    data += struct.pack("<I", len(sections))
    for kind, size, off in sections:
        data += struct.pack("<HHII", kind, 0, size, off)

    body = bytearray()
    body += b"".join(struct.pack("<I", o) for o in string_offs)
    body += b"".join(struct.pack("<I", sidx[t]) for t in types)
    body += b"".join(struct.pack("<HHI", tidx[desc], tidx[string_t], sidx[n]) for n in names)
    body += struct.pack("<8I", tidx[desc], 0x1, tidx[obj], 0, NO_INDEX, 0, class_data_off, static_values_off)
    file_size = data_off + len(data)
    header = bytearray(b"dex\n035\x00" + b"\x00" * (0x70 - 8))
    struct.pack_into("<IIIIII", header, 32, file_size, 0x70, 0x12345678, 0, 0, map_off)
    struct.pack_into("<10I", header, 56, len(strings), string_ids_off, len(types), type_ids_off, 0, 0,
                     len(names), field_ids_off, 0, 0)
    struct.pack_into("<4I", header, 96, 1, class_defs_off, len(data), data_off)
    blob = bytearray(header + body + data)
    blob[12:32] = hashlib.sha1(blob[32:], usedforsecurity=False).digest()  # dex format checksum
    struct.pack_into("<I", blob, 8, zlib.adler32(bytes(blob[12:])) & 0xFFFFFFFF)
    return bytes(blob)


def class_file(cls: str, fields: Dict[str, str]) -> bytes:
    """A minimal Java class file (major 52) with ``public static final String``
    constants (ConstantValue attributes, no methods); the javac-free fallback."""
    pool: List[bytes] = []

    def utf8(text: str) -> int:
        raw = text.encode("utf-8")
        pool.append(b"\x01" + struct.pack(">H", len(raw)) + raw)
        return len(pool)

    def ref(tag: int, index: int) -> int:
        pool.append(bytes([tag]) + struct.pack(">H", index))
        return len(pool)

    this_cls = ref(7, utf8(cls.replace(".", "/")))
    super_cls = ref(7, utf8("java/lang/Object"))
    const_attr = utf8("ConstantValue")
    string_desc = utf8("Ljava/lang/String;")
    body = bytearray()
    for name, value in fields.items():
        body += struct.pack(">HHHH", 0x19, utf8(name), string_desc, 1)
        body += struct.pack(">HIH", const_attr, 2, ref(8, utf8(value)))
    out = bytearray(struct.pack(">IHHH", 0xCAFEBABE, 0, 52, len(pool) + 1))
    out += b"".join(pool)
    out += struct.pack(">HHHH", 0x21, this_cls, super_cls, 0)  # public super, no interfaces
    out += struct.pack(">H", len(fields)) + body
    out += struct.pack(">HH", 0, 0)  # no methods, no attributes
    return bytes(out)


def apk(members: Dict[str, bytes], *, compression: int = zipfile.ZIP_DEFLATED) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression) as zf:
        for name, data in members.items():
            zf.writestr(name, data)
    return buf.getvalue()


A = "android"


def sample_manifest(*, target_sdk: int = 30, debuggable: bool = True, nsc_ref: int = 0x7F020000,
                    package: str = "com.example.shop") -> Tuple:
    """A manifest with each component kind, deep links, a provider and risky flags."""
    view = ("action", [(A, "name", "android.intent.action.VIEW")], [])
    browsable = ("category", [(A, "name", "android.intent.category.BROWSABLE")], [])
    default = ("category", [(A, "name", "android.intent.category.DEFAULT")], [])
    return ("manifest", [(A, "versionCode", 42), (A, "versionName", "4.2.0"), ("", "package", package)], [
        ("uses-sdk", [(A, "minSdkVersion", 23), (A, "targetSdkVersion", target_sdk)], []),
        ("uses-permission", [(A, "name", "android.permission.INTERNET")], []),
        ("uses-permission", [(A, "name", "android.permission.READ_CONTACTS")], []),
        ("permission", [(A, "name", f"{package}.permission.SYNC"), (A, "protectionLevel", 0)], []),
        ("application", [(A, "label", ("ref", 0x7F010000)), (A, "debuggable", debuggable),
                         (A, "allowBackup", True), (A, "usesCleartextTraffic", True),
                         (A, "networkSecurityConfig", ("ref", nsc_ref)), (A, "name", ".ShopApp")], [
            ("activity", [(A, "name", ".MainActivity"), (A, "exported", True)], [
                ("intent-filter", [], [
                    ("action", [(A, "name", "android.intent.action.MAIN")], []),
                    ("category", [(A, "name", "android.intent.category.LAUNCHER")], []),
                ]),
            ]),
            ("activity", [(A, "name", ".DeepLinkActivity")], [
                ("intent-filter", [(A, "autoVerify", True)], [
                    view, browsable, default,
                    ("data", [(A, "scheme", "https"), (A, "host", "shop.example.test"),
                              (A, "pathPrefix", "/product")], []),
                ]),
                ("intent-filter", [], [
                    view, browsable, default,
                    ("data", [(A, "scheme", "shopapp"), (A, "host", "open")], []),
                ]),
            ]),
            ("activity", [(A, "name", "com.example.shop.InternalActivity"), (A, "exported", False)], []),
            ("activity-alias", [(A, "name", ".Alias"), (A, "targetActivity", ".MainActivity")], [
                ("intent-filter", [], [view]),
            ]),
            ("service", [(A, "name", ".SyncService"), (A, "exported", True),
                         (A, "permission", f"{package}.permission.SYNC")], []),
            ("receiver", [(A, "name", ".BootReceiver")], [
                ("intent-filter", [], [("action", [(A, "name", "android.intent.action.BOOT_COMPLETED")], [])]),
            ]),
            ("provider", [(A, "name", ".FilesProvider"), (A, "authorities", f"{package}.files;{package}.alt"),
                          (A, "exported", True), (A, "grantUriPermissions", True)], []),
            ("provider", [(A, "name", ".PrivateProvider"), (A, "authorities", f"{package}.private")], []),
        ]),
    ])


def sample_nsc() -> Tuple:
    return ("network-security-config", [], [
        ("base-config", [("", "cleartextTrafficPermitted", False)], [
            ("trust-anchors", [], [
                ("certificates", [("", "src", "system")], []),
                ("certificates", [("", "src", "user")], []),
            ]),
        ]),
        ("domain-config", [("", "cleartextTrafficPermitted", True)], [
            ("domain", [("", "includeSubdomains", True)], [], "legacy.example.test"),
        ]),
        ("domain-config", [], [
            ("domain", [], [], "api.example.test"),
            ("pin-set", [("", "expiration", "2030-01-01")], [
                ("pin", [("", "digest", "SHA-256")], [], "7HIpactkIAq2Y49orFOOQKurWxmmSFZhBCoQYcRhJ3Y="),
            ]),
        ]),
    ])


def sample_apk(**kw) -> bytes:
    google_key = "AI" + "za" + "Sy" + "A" * 33  # built at runtime; not a real key
    return apk({
        "AndroidManifest.xml": axml(sample_manifest(**kw)),
        "resources.arsc": arsc({"string": [("app_name", "Example Shop")],
                                "xml": [("network_security_config", "res/xml/network_security_config.xml")]}),
        "res/xml/network_security_config.xml": axml(sample_nsc(), utf8=True),
        "classes.dex": dex([
            "Lcom/example/shop/Api;",
            "https://api.example.test/v1/orders?id=",
            "https://cdn.example.test/img",
            "https://shopproject.firebaseio.com",
            "https://graph.facebook.com/v12.0/",
            "http://schemas.android.com/apk/res/android",
            "key=" + google_key,
        ]),
        "classes2.dex": dex(["wss://push.example.test/socket", "https://sentry.io/api/1/store/"]),
        "assets/config.json": b'{"base": "https://staging.example.test/api", "api_key": "abcd1234efgh5678ijkl"}',
        "assets/image.png": b"\x89PNG https://ignored.example.test",
        "lib/arm64-v8a/libnative.so": b"\x7fELF" + b"\x00" * 64,
        "lib/armeabi-v7a/libnative.so": b"\x7fELF" + b"\x00" * 64,
    })
