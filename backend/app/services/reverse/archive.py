"""JAR / APK / AAR / DEX / class listing and string extraction (n7, P52 fallback).

Pure Python, standard library only; never runs package code. The fallback for
the jadx MCP sidecar (``deploy/mcp-rea``) when that image is not deployed:
no decompilation, but the class inventory and the string constants that drive
most static review (endpoints, keys, feature flags, SQL, intents).

* **DEX**: header, ``string_ids`` (MUTF-8 string data), ``type_ids`` and
  ``class_defs`` -> class descriptors. Every offset and count is bounds
  checked and capped.
* **Java class files**: constant pool walk (every tag of class file
  versions up to 21+); ``this_class`` name and ``CONSTANT_String`` literals.
* **Archives**: zip members ``*.dex`` (APK, nested ``classes*.dex``),
  ``*.class`` (JAR, AAR's ``classes.jar`` one level deep) with member count,
  per-member, total-read and compression-ratio caps (zip bombs), encrypted
  members skipped. Every cap that triggers is listed in ``limits.notes``.

``analyze(data, name) -> dict`` (schema ``re_archive.v1``).
"""

from __future__ import annotations

import hashlib
import io
import re
import struct
import zipfile
import zlib
from typing import Any, Dict, List, Optional, Tuple

SCHEMA = "re_archive.v1"
MAX_INPUT_BYTES = 256 * 1024 * 1024
MAX_MEMBERS = 20_000
MAX_DEX_BYTES = 64 * 1024 * 1024
MAX_DEX_FILES = 16
MAX_CLASS_BYTES = 4 * 1024 * 1024
MAX_CLASS_FILES = 20_000
MAX_READ_TOTAL = 256 * 1024 * 1024
MAX_RATIO = 200
MAX_DEX_STRINGS = 400_000
MAX_CLASSES_OUT = 20_000
MAX_STRINGS_OUT = 5_000
MAX_STRING_LEN = 400
MAX_NESTED_JARS = 4

_URL_RE = re.compile(r"\b(?:https?|wss?)://[^\s\"'<>\\]{3,300}")


class ArchiveError(ValueError):
    pass


def _uleb128(data: bytes, pos: int) -> Tuple[int, int]:
    result = shift = 0
    for _ in range(5):
        if pos >= len(data):
            raise ArchiveError("truncated uleb128")
        byte = data[pos]
        pos += 1
        result |= (byte & 0x7F) << shift
        if not byte & 0x80:
            return result, pos
        shift += 7
    raise ArchiveError("bad uleb128")


def _mutf8(raw: bytes) -> str:
    # Modified UTF-8: NUL as C0 80 and surrogate pairs as two 3-byte forms.
    raw = raw.replace(b"\xc0\x80", b"\x00")
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        try:
            # Supplementary characters arrive as CESU-8 surrogate pairs.
            return raw.decode("utf-8", "surrogatepass").encode("utf-16", "surrogatepass").decode("utf-16")
        except UnicodeError:
            return raw.decode("utf-8", "replace")


def parse_dex(data: bytes) -> Dict[str, Any]:
    """Strings and class descriptors of one dex file."""
    if len(data) < 0x70 or not data.startswith(b"dex\n") or data[7] != 0:
        raise ArchiveError("not a dex file")
    (string_ids_size, string_ids_off, type_ids_size, type_ids_off) = struct.unpack_from("<4I", data, 0x38)
    class_defs_size, class_defs_off = struct.unpack_from("<2I", data, 0x60)
    size = len(data)
    if string_ids_size > MAX_DEX_STRINGS or string_ids_off + 4 * string_ids_size > size:
        raise ArchiveError("dex string table out of bounds")
    if type_ids_off + 4 * type_ids_size > size or class_defs_off + 32 * class_defs_size > size:
        raise ArchiveError("dex type/class tables out of bounds")
    strings: List[str] = []
    # q3: every string used to be searched for its NUL to the end of the file;
    # string ids that share one long unterminated run made that quadratic.
    # Each search is now bounded by the declared length (MUTF-8 needs at most
    # three bytes per UTF-16 unit) and the total scan by a work budget.
    budget = 4 * size + (1 << 20)
    cache: Dict[int, str] = {}
    for i in range(string_ids_size):
        (offset,) = struct.unpack_from("<I", data, string_ids_off + 4 * i)
        if offset >= size:
            raise ArchiveError("dex string data out of bounds")
        if offset in cache:
            strings.append(cache[offset])
            continue
        utf16_len, pos = _uleb128(data, offset)
        window = min(3 * utf16_len + 1, 1 << 18)
        end = data.find(b"\x00", pos, pos + window)
        budget -= (end - pos) if end >= 0 else window
        if end < 0:
            raise ArchiveError("unterminated dex string")
        if budget < 0:
            raise ArchiveError("dex string table exceeds the work budget")
        cache[offset] = _mutf8(data[pos:end])
        strings.append(cache[offset])
    types: List[str] = []
    for i in range(type_ids_size):
        (sidx,) = struct.unpack_from("<I", data, type_ids_off + 4 * i)
        types.append(strings[sidx] if sidx < len(strings) else "")
    classes: List[str] = []
    for i in range(class_defs_size):
        (tidx,) = struct.unpack_from("<I", data, class_defs_off + 32 * i)
        if tidx < len(types):
            classes.append(descriptor_to_name(types[tidx]))
    return {"strings": strings, "classes": classes, "version": data[4:7].decode("ascii", "replace")}


def descriptor_to_name(descriptor: str) -> str:
    if descriptor.startswith("L") and descriptor.endswith(";"):
        return descriptor[1:-1].replace("/", ".")
    return descriptor


# constant pool tag -> payload size (Utf8 handled separately)
_CP_SIZES = {3: 4, 4: 4, 5: 8, 6: 8, 7: 2, 8: 2, 9: 4, 10: 4, 11: 4, 12: 4, 15: 3, 16: 2,
             17: 4, 18: 4, 19: 2, 20: 2}


def parse_class(data: bytes) -> Dict[str, Any]:
    """Class name and string literals of one Java class file."""
    if len(data) < 10 or data[:4] != b"\xca\xfe\xba\xbe":
        raise ArchiveError("not a class file")
    _minor, major, count = struct.unpack_from(">HHH", data, 4)
    pos = 10
    utf8: Dict[int, str] = {}
    class_refs: Dict[int, int] = {}
    string_refs: List[int] = []
    index = 1
    while index < count:
        if pos >= len(data):
            raise ArchiveError("truncated constant pool")
        tag = data[pos]
        pos += 1
        if tag == 1:
            if pos + 2 > len(data):
                raise ArchiveError("truncated constant pool")
            (length,) = struct.unpack_from(">H", data, pos)
            pos += 2
            if pos + length > len(data):
                raise ArchiveError("truncated constant pool")
            utf8[index] = _mutf8(data[pos:pos + length])
            pos += length
        elif tag in _CP_SIZES:
            width = _CP_SIZES[tag]
            if pos + width > len(data):
                raise ArchiveError("truncated constant pool")
            if tag == 7:
                class_refs[index] = struct.unpack_from(">H", data, pos)[0]
            elif tag == 8:
                string_refs.append(struct.unpack_from(">H", data, pos)[0])
            pos += width
            if tag in (5, 6):
                index += 1  # longs and doubles take two slots
        else:
            raise ArchiveError(f"unknown constant pool tag {tag}")
        index += 1
    if pos + 6 > len(data):
        raise ArchiveError("truncated class header")
    _access, this_class = struct.unpack_from(">HH", data, pos)
    name = utf8.get(class_refs.get(this_class, -1), "")
    return {"class": name.replace("/", "."), "major": major,
            "strings": [utf8[i] for i in string_refs if i in utf8]}


class _Budget:
    def __init__(self) -> None:
        self.read = 0
        self.notes: List[str] = []

    def note(self, text: str) -> None:
        if text not in self.notes and len(self.notes) < 50:
            self.notes.append(text)


def _read_member(zf: zipfile.ZipFile, info: zipfile.ZipInfo, cap: int, budget: _Budget) -> Optional[bytes]:
    if info.flag_bits & 0x1:
        budget.note(f"{info.filename}: encrypted, skipped")
        return None
    if info.file_size > cap:
        budget.note(f"{info.filename}: {info.file_size} bytes exceeds the {cap} byte cap, skipped")
        return None
    if info.file_size > 1024 * 1024 and info.compress_size and info.file_size / info.compress_size > MAX_RATIO:
        budget.note(f"{info.filename}: compression ratio above {MAX_RATIO}:1, skipped")
        return None
    if budget.read + info.file_size > MAX_READ_TOTAL:
        budget.note("total read budget reached; remaining members skipped")
        return None
    try:
        with zf.open(info) as handle:
            data = handle.read(info.file_size + 1)
    except (zipfile.BadZipFile, NotImplementedError, OSError, EOFError, RuntimeError,
            zlib.error) as exc:
        # q3: a corrupt or unsupported member used to raise out of analyze()
        # (BadZipFile / zlib.error are not ValueErrors), failing the tool.
        budget.note(f"{info.filename}: unreadable ({type(exc).__name__})")
        return None
    if len(data) > info.file_size:
        budget.note(f"{info.filename}: larger than declared, skipped")
        return None
    budget.read += len(data)
    return data


def _interesting(value: str) -> bool:
    if not 4 <= len(value) <= MAX_STRING_LEN:
        return False
    if not any(ch.isalnum() for ch in value):
        return False
    # Descriptors and method signatures are type noise, not data.
    if (value.startswith(("L", "[")) and value.endswith(";")) or value.startswith("("):
        return False
    return True


def analyze(data: bytes, name: str = "") -> Dict[str, Any]:
    if len(data) > MAX_INPUT_BYTES:
        raise ArchiveError(f"input larger than {MAX_INPUT_BYTES // (1024 * 1024)} MiB")
    budget = _Budget()
    out: Dict[str, Any] = {"schema": SCHEMA, "input": {"name": name, "size": len(data),
                                                       "sha256": hashlib.sha256(data).hexdigest()},
                           "kind": "", "dex": [], "class_files": 0, "errors": []}
    classes: List[str] = []
    strings: List[str] = []

    def add_dex(blob: bytes, label: str) -> None:
        try:
            parsed = parse_dex(blob)
        except ArchiveError as exc:
            out["errors"].append(f"{label}: {exc}")
            return
        out["dex"].append({"name": label, "version": parsed["version"],
                           "classes": len(parsed["classes"]), "strings": len(parsed["strings"])})
        classes.extend(parsed["classes"])
        strings.extend(s for s in parsed["strings"] if _interesting(s))

    def add_class(blob: bytes, label: str) -> None:
        try:
            parsed = parse_class(blob)
        except ArchiveError as exc:
            if len(out["errors"]) < 50:
                out["errors"].append(f"{label}: {exc}")
            return
        out["class_files"] += 1
        if parsed["class"]:
            classes.append(parsed["class"])
        strings.extend(s for s in parsed["strings"] if _interesting(s))

    def walk_zip(blob: bytes, prefix: str, depth: int) -> None:
        try:
            zf = zipfile.ZipFile(io.BytesIO(blob))
        except (zipfile.BadZipFile, OSError) as exc:
            out["errors"].append(f"{prefix or name}: not a zip archive ({exc})")
            return
        infos = zf.infolist()
        if len(infos) > MAX_MEMBERS:
            budget.note(f"{len(infos)} members; only the first {MAX_MEMBERS} are read")
            infos = infos[:MAX_MEMBERS]
        dex_seen = class_seen = 0
        for info in infos:
            member = info.filename
            label = prefix + member
            if member.endswith(".dex"):
                if dex_seen >= MAX_DEX_FILES:
                    budget.note(f"more than {MAX_DEX_FILES} dex files; rest skipped")
                    continue
                blob2 = _read_member(zf, info, MAX_DEX_BYTES, budget)
                if blob2 is not None:
                    dex_seen += 1
                    add_dex(blob2, label)
            elif member.endswith(".class"):
                if class_seen >= MAX_CLASS_FILES:
                    budget.note(f"more than {MAX_CLASS_FILES} class files; rest skipped")
                    continue
                blob2 = _read_member(zf, info, MAX_CLASS_BYTES, budget)
                if blob2 is not None:
                    class_seen += 1
                    add_class(blob2, label)
            elif member.endswith(".jar") and depth < 1:
                if out.setdefault("nested_jars", 0) >= MAX_NESTED_JARS:
                    budget.note("more nested jars than the cap; rest skipped")
                    continue
                blob2 = _read_member(zf, info, MAX_DEX_BYTES, budget)
                if blob2 is not None:
                    out["nested_jars"] += 1
                    walk_zip(blob2, label + "!/", depth + 1)
        names = {i.filename for i in infos}
        if not prefix:
            out["members"] = len(infos)
            if "AndroidManifest.xml" in names and any(n.endswith(".dex") for n in names):
                out["kind"] = "apk"
            elif "AndroidManifest.xml" in names and "classes.jar" in names:
                out["kind"] = "aar"
            else:
                out["kind"] = "jar"

    if data.startswith(b"dex\n"):
        out["kind"] = "dex"
        add_dex(data, name or "classes.dex")
    elif data[:4] == b"\xca\xfe\xba\xbe":
        out["kind"] = "class"
        add_class(data, name or "class")
    elif data[:2] == b"PK":
        walk_zip(data, "", 0)
    else:
        raise ArchiveError("not a DEX, class file, JAR, AAR or APK")

    unique_classes = sorted(set(classes))
    packages: Dict[str, int] = {}
    for cls in unique_classes:
        package = cls.rsplit(".", 1)[0] if "." in cls else "(default)"
        packages[package] = packages.get(package, 0) + 1
    seen = set()
    unique_strings = []
    for value in strings:
        if value not in seen:
            seen.add(value)
            unique_strings.append(value)
    urls = sorted({m.group(0).rstrip(".,;)") for s in unique_strings for m in _URL_RE.finditer(s)})
    if len(unique_classes) > MAX_CLASSES_OUT:
        budget.note(f"{len(unique_classes)} classes; the first {MAX_CLASSES_OUT} are listed")
    if len(unique_strings) > MAX_STRINGS_OUT:
        budget.note(f"{len(unique_strings)} strings; the first {MAX_STRINGS_OUT} are listed")
    out.update({
        "classes": unique_classes[:MAX_CLASSES_OUT],
        "class_count": len(unique_classes),
        "packages": sorted(packages.items(), key=lambda kv: (-kv[1], kv[0]))[:200],
        "strings": unique_strings[:MAX_STRINGS_OUT],
        "string_count": len(unique_strings),
        "urls": urls[:500],
        "limits": {"notes": budget.notes, "read_bytes": budget.read},
    })
    return out


def summarize(doc: Dict[str, Any], *, classes: int = 40, strings: int = 60) -> Dict[str, Any]:
    return {"schema": doc["schema"], "kind": doc["kind"], "input": doc["input"],
            "class_count": doc.get("class_count", 0), "string_count": doc.get("string_count", 0),
            "dex": doc.get("dex", []), "class_files": doc.get("class_files", 0),
            "top_packages": doc.get("packages", [])[:20],
            "classes_sample": doc.get("classes", [])[:classes],
            "urls": doc.get("urls", [])[:50],
            "strings_sample": doc.get("strings", [])[:strings],
            "limits": doc.get("limits", {}), "errors": doc.get("errors", [])[:10]}
