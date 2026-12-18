"""Decoder for Android binary XML (AXML) and a light ``resources.arsc`` reader.

Pure Python, no dependencies, no network. Every length and offset read from
the input is bounds-checked; malformed input raises :class:`AXMLError`
instead of looping or allocating without limit.

Binary XML layout (little endian): a ``RES_XML_TYPE`` chunk containing a
string pool, an optional resource-id map (string index -> attribute
resource id, used when a tool stripped attribute names) and a flat stream of
namespace / element / text chunks. :func:`parse_axml` rebuilds that stream
as a small element tree (:class:`Element`).

:class:`ResourceTable` reads only what static surface extraction needs from
``resources.arsc``: the global string pool (scanned for URLs and secrets) and
the default value of a ``0x7f...`` resource id, so a manifest reference like
``@xml/network_security_config`` or ``@string/app_name`` can be resolved.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple

# Chunk types.
RES_STRING_POOL = 0x0001
RES_TABLE = 0x0002
RES_XML = 0x0003
RES_XML_START_NAMESPACE = 0x0100
RES_XML_END_NAMESPACE = 0x0101
RES_XML_START_ELEMENT = 0x0102
RES_XML_END_ELEMENT = 0x0103
RES_XML_CDATA = 0x0104
RES_XML_RESOURCE_MAP = 0x0180
RES_TABLE_PACKAGE = 0x0200
RES_TABLE_TYPE = 0x0201
RES_TABLE_TYPE_SPEC = 0x0202

UTF8_FLAG = 1 << 8
NO_INDEX = 0xFFFFFFFF

# Res_value data types.
TYPE_NULL = 0x00
TYPE_REFERENCE = 0x01
TYPE_ATTRIBUTE = 0x02
TYPE_STRING = 0x03
TYPE_FLOAT = 0x04
TYPE_DIMENSION = 0x05
TYPE_FRACTION = 0x06
TYPE_INT_DEC = 0x10
TYPE_INT_HEX = 0x11
TYPE_INT_BOOLEAN = 0x12

ANDROID_NS = "http://schemas.android.com/apk/res/android"

# android:* attribute resource ids (framework public.xml). Used only when a
# build tool stripped the attribute name from the string pool.
ANDROID_ATTR_IDS: Dict[int, str] = {
    0x01010001: "label",
    0x01010003: "name",
    0x01010006: "permission",
    0x01010007: "readPermission",
    0x01010008: "writePermission",
    0x01010009: "protectionLevel",
    0x0101000E: "enabled",
    0x0101000F: "debuggable",
    0x01010010: "exported",
    0x01010012: "taskAffinity",
    0x0101001D: "launchMode",
    0x01010024: "value",
    0x01010025: "resource",
    0x01010018: "authorities",
    0x0101001B: "grantUriPermissions",
    0x01010026: "mimeType",
    0x01010027: "scheme",
    0x01010028: "host",
    0x01010029: "port",
    0x0101002A: "path",
    0x0101002B: "pathPrefix",
    0x0101002C: "pathPattern",
    0x01010202: "targetActivity",
    0x01010204: "allowTaskReparenting",
    0x0101020C: "minSdkVersion",
    0x0101021B: "versionCode",
    0x0101021C: "versionName",
    0x01010270: "targetSdkVersion",
    0x01010271: "maxSdkVersion",
    0x01010272: "testOnly",
    0x01010280: "allowBackup",
    0x010104EB: "fullBackupContent",
    0x010104EC: "usesCleartextTraffic",
    0x010104EE: "autoVerify",
    0x01010527: "networkSecurityConfig",
    0x0101063E: "dataExtractionRules",
}

MAX_STRINGS = 200_000
MAX_STRING_CHARS = 64 * 1024
MAX_ELEMENTS = 100_000
MAX_DEPTH = 256
MAX_ATTRS = 512


class AXMLError(ValueError):
    pass


def _u16(data: bytes, off: int) -> int:
    if off < 0 or off + 2 > len(data):
        raise AXMLError("truncated (u16)")
    return struct.unpack_from("<H", data, off)[0]


def _u32(data: bytes, off: int) -> int:
    if off < 0 or off + 4 > len(data):
        raise AXMLError("truncated (u32)")
    return struct.unpack_from("<I", data, off)[0]


def _chunk(data: bytes, off: int, end: int) -> Tuple[int, int, int]:
    """(type, header_size, size) of the chunk at ``off``, validated against ``end``."""
    ctype = _u16(data, off)
    header = _u16(data, off + 2)
    size = _u32(data, off + 4)
    if header < 8 or size < header or off + size > end:
        raise AXMLError(f"bad chunk 0x{ctype:04x} at {off}")
    return ctype, header, size


# ---------------------------------------------------------------- string pool


def parse_string_pool(data: bytes, off: int, *, limit: int = MAX_STRINGS) -> List[str]:
    """Strings of the ``ResStringPool`` chunk at ``off``."""
    ctype, header, size = _chunk(data, off, len(data))
    if ctype != RES_STRING_POOL or header < 28:
        raise AXMLError("not a string pool")
    count = _u32(data, off + 8)
    flags = _u32(data, off + 16)
    strings_start = _u32(data, off + 20)
    if count > limit:
        raise AXMLError("string pool too large")
    end = off + size
    index_off = off + header
    if index_off + 4 * count > end:
        raise AXMLError("string pool index truncated")
    base = off + strings_start
    utf8 = bool(flags & UTF8_FLAG)
    out: List[str] = []
    for i in range(count):
        pos = base + _u32(data, index_off + 4 * i)
        if pos >= end:
            raise AXMLError("string offset out of range")
        out.append(_read_utf8(data, pos, end) if utf8 else _read_utf16(data, pos, end))
    return out


def _read_utf8(data: bytes, pos: int, end: int) -> str:
    def length(p: int) -> Tuple[int, int]:
        if p >= end:
            raise AXMLError("truncated string length")
        first = data[p]
        if first & 0x80:
            if p + 1 >= end:
                raise AXMLError("truncated string length")
            return ((first & 0x7F) << 8) | data[p + 1], p + 2
        return first, p + 1

    _chars, pos = length(pos)
    nbytes, pos = length(pos)
    if pos + nbytes > end:
        raise AXMLError("string data out of range")
    raw = data[pos:pos + min(nbytes, MAX_STRING_CHARS * 4)]
    return raw.decode("utf-8", errors="replace")[:MAX_STRING_CHARS]


def _read_utf16(data: bytes, pos: int, end: int) -> str:
    n = _u16(data, pos)
    pos += 2
    if n & 0x8000:
        n = ((n & 0x7FFF) << 16) | _u16(data, pos)
        pos += 2
    if pos + 2 * n > end:
        raise AXMLError("string data out of range")
    n = min(n, MAX_STRING_CHARS)
    return data[pos:pos + 2 * n].decode("utf-16-le", errors="replace")


# ------------------------------------------------------------------ elements


@dataclass
class Attr:
    name: str
    namespace: str
    raw: Optional[str]
    type: int
    data: int
    resource_id: int = 0

    @property
    def is_android(self) -> bool:
        return self.namespace == ANDROID_NS or bool(self.resource_id >> 24 == 0x01)

    def value(self) -> object:
        """Typed value: str, int, bool, float, ``"@0x7f..."`` reference, or None."""
        t = self.type
        if t == TYPE_STRING:
            return self.raw if self.raw is not None else ""
        if t == TYPE_INT_BOOLEAN:
            return self.data != 0
        if t in (TYPE_INT_DEC, TYPE_INT_HEX):
            return self.data - (1 << 32) if self.data & 0x80000000 else self.data
        if t == TYPE_REFERENCE:
            return f"@0x{self.data:08x}"
        if t == TYPE_ATTRIBUTE:
            return f"?0x{self.data:08x}"
        if t == TYPE_FLOAT:
            return struct.unpack("<f", struct.pack("<I", self.data))[0]
        if t == TYPE_NULL:
            return None
        if self.raw is not None:
            return self.raw
        return self.data


@dataclass
class Element:
    tag: str
    attrs: List[Attr] = field(default_factory=list)
    children: List["Element"] = field(default_factory=list)
    namespace: str = ""
    text: str = ""

    def attr(self, name: str, *, android: bool = True) -> Optional[Attr]:
        """The attribute called ``name`` (android namespace by default)."""
        fallback = None
        for a in self.attrs:
            if a.name != name:
                continue
            if android and a.is_android:
                return a
            if not android and not a.namespace:
                return a
            fallback = fallback or a
        return fallback

    def get(self, name: str, default: object = None, *, android: bool = True) -> object:
        a = self.attr(name, android=android)
        return default if a is None else a.value()

    def iter(self, tag: Optional[str] = None):
        stack = [self]
        while stack:
            node = stack.pop()
            if tag is None or node.tag == tag:
                yield node
            stack.extend(reversed(node.children))

    def find_all(self, tag: str) -> List["Element"]:
        return [c for c in self.children if c.tag == tag]


def parse_axml(data: bytes) -> Element:
    """Parse binary XML into an element tree; raises AXMLError when malformed."""
    if len(data) < 8:
        raise AXMLError("file too small")
    ctype, header, size = _u16(data, 0), _u16(data, 2), _u32(data, 4)
    if ctype != RES_XML or header < 8:
        raise AXMLError("not binary XML")
    end = min(size, len(data))
    strings: List[str] = []
    res_ids: List[int] = []
    ns_uris: Dict[str, str] = {}
    root: Optional[Element] = None
    stack: List[Element] = []
    elements = 0
    off = header
    while off + 8 <= end:
        ctype, chdr, csize = _chunk(data, off, end)
        if ctype == RES_STRING_POOL:
            strings = parse_string_pool(data[: off + csize], off)
        elif ctype == RES_XML_RESOURCE_MAP:
            n = (csize - chdr) // 4
            res_ids = [_u32(data, off + chdr + 4 * i) for i in range(min(n, MAX_STRINGS))]
        elif ctype == RES_XML_START_NAMESPACE:
            prefix, uri = _u32(data, off + chdr), _u32(data, off + chdr + 4)
            ns_uris[_s(strings, prefix)] = _s(strings, uri)
        elif ctype == RES_XML_START_ELEMENT:
            elements += 1
            if elements > MAX_ELEMENTS or len(stack) >= MAX_DEPTH:
                raise AXMLError("document too large or too deep")
            el = _start_element(data, off, chdr, csize, strings, res_ids)
            if stack:
                stack[-1].children.append(el)
            elif root is None:
                root = el
            stack.append(el)
        elif ctype == RES_XML_END_ELEMENT:
            if stack:
                stack.pop()
        elif ctype == RES_XML_CDATA:
            if stack and len(stack[-1].text) < MAX_STRING_CHARS:
                stack[-1].text += _s(strings, _u32(data, off + chdr))
        off += csize
    if root is None:
        raise AXMLError("no root element")
    return root


def _s(strings: List[str], idx: int) -> str:
    if idx == NO_INDEX or idx >= len(strings):
        return ""
    return strings[idx]


def _start_element(data: bytes, off: int, chdr: int, csize: int, strings: List[str],
                   res_ids: List[int]) -> Element:
    ext = off + chdr
    ns_idx, name_idx = _u32(data, ext), _u32(data, ext + 4)
    attr_start, attr_size, attr_count = _u16(data, ext + 8), _u16(data, ext + 10), _u16(data, ext + 12)
    if attr_size < 20 or attr_count > MAX_ATTRS:
        raise AXMLError("bad attribute layout")
    el = Element(tag=_s(strings, name_idx), namespace=_s(strings, ns_idx))
    base = ext + attr_start
    if base + attr_size * attr_count > off + csize:
        raise AXMLError("attributes out of range")
    for i in range(attr_count):
        a = base + i * attr_size
        a_ns, a_name, a_raw = _u32(data, a), _u32(data, a + 4), _u32(data, a + 8)
        dtype, ddata = data[a + 15], _u32(data, a + 16)
        rid = res_ids[a_name] if a_name < len(res_ids) else 0
        name = _s(strings, a_name)
        if not name and rid in ANDROID_ATTR_IDS:
            name = ANDROID_ATTR_IDS[rid]
        raw = None if a_raw == NO_INDEX else _s(strings, a_raw)
        if dtype == TYPE_STRING and raw is None:
            raw = _s(strings, ddata)
        el.attrs.append(Attr(name=name, namespace=_s(strings, a_ns), raw=raw, type=dtype,
                             data=ddata, resource_id=rid))
    return el


def to_xml(el: Element, indent: int = 0) -> str:
    """Debug rendering (attribute values only, no escaping guarantees)."""
    pad = "  " * indent
    attrs = " ".join(f'{a.name}="{a.value()}"' for a in el.attrs)
    head = f"{pad}<{el.tag}{(' ' + attrs) if attrs else ''}"
    if not el.children:
        return head + "/>"
    body = "\n".join(to_xml(c, indent + 1) for c in el.children)
    return f"{head}>\n{body}\n{pad}</{el.tag}>"


# ---------------------------------------------------------- resources.arsc


class ResourceTable:
    """Default-config values of the app package's resources (light reader).

    Only simple (non-bag) entries are indexed. ``resolve(0x7fTTEEEE)`` returns
    a string for string-typed values (which is also how file resources such
    as ``res/xml/foo.xml`` are stored), else an int, else None.
    """

    MAX_ENTRIES = 500_000

    def __init__(self, data: bytes):
        self.strings: List[str] = []
        self.values: Dict[int, object] = {}
        self.type_names: Dict[Tuple[int, int], str] = {}
        self.key_names: Dict[int, str] = {}
        self._parse(data)

    def _parse(self, data: bytes) -> None:
        ctype, header, size = _chunk(data, 0, len(data))
        if ctype != RES_TABLE:
            raise AXMLError("not a resource table")
        off, end = header, size
        while off + 8 <= end:
            ctype, chdr, csize = _chunk(data, off, end)
            if ctype == RES_STRING_POOL and not self.strings:
                self.strings = parse_string_pool(data[: off + csize], off)
            elif ctype == RES_TABLE_PACKAGE:
                self._package(data, off, chdr, csize)
            off += csize

    def _package(self, data: bytes, off: int, chdr: int, csize: int) -> None:
        pkg_id = _u32(data, off + 8)
        type_strings_off = _u32(data, off + 8 + 4 + 256)
        key_strings_off = _u32(data, off + 8 + 4 + 256 + 8)
        type_names: List[str] = []
        key_names: List[str] = []
        sub_end = off + csize
        if type_strings_off:
            type_names = parse_string_pool(data[:sub_end], off + type_strings_off)
        if key_strings_off:
            key_names = parse_string_pool(data[:sub_end], off + key_strings_off)
        for i, name in enumerate(type_names):
            self.type_names[(pkg_id, i + 1)] = name
        p = off + chdr
        while p + 8 <= sub_end:
            ctype, thdr, tsize = _chunk(data, p, sub_end)
            if ctype == RES_TABLE_TYPE:
                self._type(data, p, thdr, tsize, pkg_id, key_names)
            p += tsize

    def _type(self, data: bytes, off: int, thdr: int, tsize: int, pkg_id: int,
              key_names: List[str]) -> None:
        type_id = data[off + 8]
        flags = data[off + 9]
        count = _u32(data, off + 12)
        entries_start = _u32(data, off + 16)
        end = off + tsize
        if count > self.MAX_ENTRIES:
            raise AXMLError("type chunk too large")
        sparse = bool(flags & 0x01)
        offset16 = bool(flags & 0x02)
        idx_off = off + thdr
        pairs: List[Tuple[int, int]] = []
        for i in range(count):
            if sparse:
                entry_idx = _u16(data, idx_off + 4 * i)
                rel = _u16(data, idx_off + 4 * i + 2) * 4
            elif offset16:
                entry_idx = i
                raw = _u16(data, idx_off + 2 * i)
                if raw == 0xFFFF:
                    continue
                rel = raw * 4
            else:
                entry_idx = i
                rel = _u32(data, idx_off + 4 * i)
                if rel == NO_INDEX:
                    continue
            pairs.append((entry_idx, rel))
        for entry_idx, rel in pairs:
            e = off + entries_start + rel
            if e + 8 > end:
                continue
            esize, eflags = _u16(data, e), _u16(data, e + 2)
            res_id = (pkg_id << 24) | (type_id << 16) | entry_idx
            if eflags & 0x0008:  # compact entry: key in the size field, type in the flags
                key, dtype, ddata = esize, eflags >> 8, _u32(data, e + 4)
            else:
                key = _u32(data, e + 4)
                dtype = ddata = None
            if key < len(key_names):
                self.key_names.setdefault(res_id, key_names[key])
            if eflags & 0x0001 or res_id in self.values:  # complex (bag) or already seen
                continue
            if dtype is None:
                v = e + esize
                if v + 8 > end:
                    continue
                dtype, ddata = data[v + 3], _u32(data, v + 4)
            if dtype == TYPE_STRING:
                self.values[res_id] = _s(self.strings, ddata)
            elif dtype in (TYPE_INT_DEC, TYPE_INT_HEX, TYPE_INT_BOOLEAN):
                self.values[res_id] = ddata
            elif dtype == TYPE_REFERENCE:
                self.values[res_id] = f"@0x{ddata:08x}"

    def resolve(self, ref: object, depth: int = 0) -> object:
        """Value of ``ref`` (an int id or ``"@0x..."``), following reference chains."""
        if isinstance(ref, str) and ref.startswith("@0x"):
            try:
                ref = int(ref[3:], 16)
            except ValueError:
                return None
        if not isinstance(ref, int):
            return None
        value = self.values.get(ref)
        if isinstance(value, str) and value.startswith("@0x") and depth < 8:
            return self.resolve(value, depth + 1)
        return value

    def name_of(self, res_id: int) -> str:
        """``type/key`` of a resource id when known (e.g. ``xml/network_security_config``)."""
        type_name = self.type_names.get((res_id >> 24, (res_id >> 16) & 0xFF), "")
        key = self.key_names.get(res_id, "")
        return f"{type_name}/{key}" if type_name and key else ""


__all__ = [
    "ANDROID_NS", "AXMLError", "Attr", "Element", "ResourceTable", "parse_axml",
    "parse_string_pool", "to_xml",
]
