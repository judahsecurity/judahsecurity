"""WebAssembly module inventory (b1, P52 fallback). Pure Python; nothing runs.

``analyze(data, name) -> dict`` (schema ``re_wasm.v1``): the binary format
(version 1) section by section with every length, count and index bounds
checked against its section:

* sections (id, name, size, offset) and custom sections by name (``name``,
  ``producers``, ``sourceMappingURL``, ``external_debug_info``, DWARF
  ``.debug_*``);
* types (function signatures), imports (module, field, kind, signature or
  limits), exports (name, kind, index, signature), the start function;
* function counts (imported + defined), code bodies, memories and tables
  with limits, globals;
* data segments (active / passive, offset expression, size) and printable
  strings in them -> URLs, hosts and redacted secrets;
* the ``name`` custom section: module name and function names (attached to
  imports and exports); ``producers`` (language, toolchain, SDK).

Malformed sections are reported in ``errors`` and parsing goes on with the
next section; caps are listed in ``limits.notes``.
"""

from __future__ import annotations

import hashlib
import struct
from typing import Any, Dict, List, Optional

from app.services.reverse.textscan import Collector, printable_runs

SCHEMA = "re_wasm.v1"
MAGIC = b"\x00asm"
MAX_INPUT_BYTES = 128 * 1024 * 1024
MAX_ITEMS = 1_000_000  # any vector count above this is treated as corrupt
MAX_OUT = 2_000
MAX_NAME = 300
MAX_DATA_SCAN = 32 * 1024 * 1024
MAX_EXPR_OPS = 64

SECTION_NAMES = {0: "custom", 1: "type", 2: "import", 3: "function", 4: "table", 5: "memory", 6: "global",
                 7: "export", 8: "start", 9: "element", 10: "code", 11: "data", 12: "datacount", 13: "tag"}
KINDS = {0: "func", 1: "table", 2: "memory", 3: "global", 4: "tag"}
VALTYPES = {0x7F: "i32", 0x7E: "i64", 0x7D: "f32", 0x7C: "f64", 0x7B: "v128", 0x70: "funcref",
            0x6F: "externref", 0x6E: "anyref", 0x6D: "eqref", 0x6C: "i31ref", 0x6B: "structref",
            0x6A: "arrayref", 0x71: "nullref", 0x72: "nullexternref", 0x73: "nullfuncref",
            0x69: "exnref", 0x74: "nullexnref"}


class WasmError(ValueError):
    pass


class _Reader:
    def __init__(self, data: bytes, pos: int = 0, end: Optional[int] = None) -> None:
        self.data = data
        self.pos = pos
        self.end = len(data) if end is None else end

    def need(self, n: int) -> None:
        if n < 0 or self.pos + n > self.end:
            raise WasmError(f"truncated at offset {self.pos}")

    def byte(self) -> int:
        self.need(1)
        value = self.data[self.pos]
        self.pos += 1
        return value

    def bytes(self, n: int) -> bytes:
        self.need(n)
        value = self.data[self.pos:self.pos + n]
        self.pos += n
        return value

    def uleb(self, bits: int = 32) -> int:
        result = shift = 0
        for _ in range((bits + 6) // 7):
            b = self.byte()
            result |= (b & 0x7F) << shift
            if not b & 0x80:
                return result
            shift += 7
        raise WasmError(f"uleb128 too long at offset {self.pos}")

    def sleb(self, bits: int = 32) -> int:
        result = shift = 0
        for _ in range((bits + 6) // 7):
            b = self.byte()
            result |= (b & 0x7F) << shift
            shift += 7
            if not b & 0x80:
                if b & 0x40:
                    result -= 1 << shift
                return result
        raise WasmError(f"sleb128 too long at offset {self.pos}")

    def count(self) -> int:
        n = self.uleb()
        if n > MAX_ITEMS or n > self.end - self.pos:  # every item takes at least one byte
            raise WasmError(f"vector count {n} exceeds its section")
        return n

    def name(self) -> str:
        n = self.uleb()
        return self.bytes(n)[:MAX_NAME].decode("utf-8", "replace")

    def valtype(self) -> str:
        b = self.byte()
        if b in (0x63, 0x64):  # (ref null? ht): heap type is an s33
            heap = self.sleb(33)
            return f"ref{' null' if b == 0x63 else ''} {heap if heap >= 0 else VALTYPES.get(heap & 0x7F, heap)}"
        return VALTYPES.get(b, f"0x{b:02x}")

    def limits(self) -> Dict[str, Any]:
        flag = self.byte()
        if flag > 0x07:
            raise WasmError(f"bad limits flag {flag:#x}")
        bits = 64 if flag & 0x04 else 32
        out: Dict[str, Any] = {"min": self.uleb(bits)}
        if flag & 0x01:
            out["max"] = self.uleb(bits)
        if flag & 0x02:
            out["shared"] = True
        if flag & 0x04:
            out["memory64"] = True
        return out


def _signature(types: List[Dict[str, Any]], index: int) -> Optional[str]:
    if 0 <= index < len(types):
        t = types[index]
        return f"({', '.join(t['params'])}) -> ({', '.join(t['results'])})"
    return None


def _skip_const_expr(r: _Reader) -> Dict[str, Any]:
    """A constant expression; returns its value when it is a single const/global.get."""
    value: Dict[str, Any] = {}
    for _ in range(MAX_EXPR_OPS):
        op = r.byte()
        if op == 0x0B:
            return value
        if op == 0x41:
            value = {"i32.const": r.sleb(32)}
        elif op == 0x42:
            value = {"i64.const": r.sleb(64)}
        elif op == 0x43:
            r.bytes(4)
            value = {"f32.const": True}
        elif op == 0x44:
            r.bytes(8)
            value = {"f64.const": True}
        elif op in (0x23, 0xD2):  # global.get, ref.func
            value = {("global.get" if op == 0x23 else "ref.func"): r.uleb()}
        elif op == 0xD0:  # ref.null heaptype
            r.sleb(33)
            value = {"ref.null": True}
        elif op in (0x6A, 0x6B, 0x6C, 0x7C, 0x7D, 0x7E):  # extended-const arithmetic
            value = {"expr": "extended"}
        elif op == 0xFD:  # v128.const
            if r.uleb() != 12:
                raise WasmError("unsupported SIMD op in constant expression")
            r.bytes(16)
            value = {"v128.const": True}
        elif op == 0xFB:  # GC constant ops (struct.new, array.new_fixed, ...): give up on this expr
            raise WasmError("GC constant expressions are not decoded")
        else:
            raise WasmError(f"unsupported opcode {op:#x} in constant expression")
    raise WasmError("constant expression too long")


def _custom_name(payload: bytes, out: Dict[str, Any]) -> None:
    r = _Reader(payload)
    functions: Dict[int, str] = {}
    while r.pos < r.end:
        sub = r.byte()
        size = r.uleb()
        r.need(size)
        sr = _Reader(r.data, r.pos, r.pos + size)
        r.pos += size
        if sub == 0:
            out["module_name"] = sr.name()
        elif sub == 1:
            for _ in range(sr.count()):
                idx = sr.uleb()
                name = sr.name()
                if len(functions) < 50_000:
                    functions[idx] = name
    out["function_names"] = functions


def _custom_producers(payload: bytes) -> Dict[str, List[str]]:
    r = _Reader(payload)
    out: Dict[str, List[str]] = {}
    for _ in range(min(r.count(), 20)):
        field = r.name()
        values = []
        for _ in range(min(r.count(), 50)):
            values.append(f"{r.name()} {r.name()}".strip())
        out[field] = values
    return out


def analyze(data: bytes, name: str = "") -> Dict[str, Any]:
    if len(data) > MAX_INPUT_BYTES:
        raise WasmError(f"input larger than {MAX_INPUT_BYTES // (1024 * 1024)} MiB")
    if len(data) < 8 or data[:4] != MAGIC:
        raise WasmError("not a WebAssembly module (bad magic)")
    (version,) = struct.unpack_from("<I", data, 4)
    if version != 1:
        raise WasmError(f"unsupported WebAssembly binary version {version} (component model?)")
    notes: List[str] = []
    errors: List[str] = []
    collector = Collector()
    out: Dict[str, Any] = {"schema": SCHEMA, "kind": "wasm", "version": version,
                           "input": {"name": name, "size": len(data), "sha256": hashlib.sha256(data).hexdigest()}}
    sections: List[Dict[str, Any]] = []
    custom: List[Dict[str, Any]] = []
    types: List[Dict[str, Any]] = []
    imports: List[Dict[str, Any]] = []
    exports: List[Dict[str, Any]] = []
    memories: List[Dict[str, Any]] = []
    tables: List[Dict[str, Any]] = []
    globals_: List[Dict[str, Any]] = []
    data_segments: List[Dict[str, Any]] = []
    func_types: List[int] = []
    names: Dict[str, Any] = {}
    counts = {"imported_functions": 0, "defined_functions": 0, "code_bodies": 0, "elements": 0}
    start: Optional[int] = None
    data_bytes_scanned = 0

    r = _Reader(data, 8)
    last_id = 0
    while r.pos < r.end:
        sec_offset = r.pos
        try:
            sid = r.byte()
            size = r.uleb()
            r.need(size)
        except WasmError as exc:
            errors.append(f"section header at {sec_offset}: {exc}")
            break
        body_start = r.pos
        r.pos += size
        sname = SECTION_NAMES.get(sid, f"unknown_{sid}")
        entry = {"id": sid, "name": sname, "offset": sec_offset, "size": size}
        if sid not in SECTION_NAMES:
            errors.append(f"unknown section id {sid} at {sec_offset}")
            sections.append(entry)
            continue
        if sid not in (0, 12, 13) and sid < last_id:
            errors.append(f"section {sname} out of order")
        if sid not in (0, 12, 13):
            last_id = sid
        s = _Reader(data, body_start, body_start + size)
        try:
            if sid == 0:
                cname = s.name()
                payload = data[s.pos:s.end]
                entry["custom"] = cname
                custom.append({"name": cname, "size": len(payload)})
                if cname == "name":
                    try:
                        _custom_name(payload, names)
                    except WasmError as exc:
                        errors.append(f"name section: {exc}")
                elif cname == "producers":
                    try:
                        out["producers"] = _custom_producers(payload)
                    except WasmError as exc:
                        errors.append(f"producers section: {exc}")
                elif cname in ("sourceMappingURL", "external_debug_info"):
                    try:
                        value = _Reader(payload).name()
                    except WasmError:
                        value = payload[:MAX_NAME].decode("utf-8", "replace")
                    out[cname] = value
                    collector.scan(value, f"custom:{cname}")
                elif cname.startswith(".debug_"):
                    out["dwarf"] = True
            elif sid == 1:
                for _ in range(s.count()):
                    form = s.byte()
                    if form != 0x60:
                        raise WasmError(f"type form {form:#x} (GC/rec types) not decoded")
                    params = [s.valtype() for _ in range(s.count())]
                    results = [s.valtype() for _ in range(s.count())]
                    types.append({"params": params, "results": results})
            elif sid == 2:
                for _ in range(s.count()):
                    module, field, kind = s.name(), s.name(), s.byte()
                    item: Dict[str, Any] = {"module": module, "name": field, "kind": KINDS.get(kind, str(kind))}
                    if kind == 0:
                        tidx = s.uleb()
                        item["type"] = tidx
                        item["signature"] = _signature(types, tidx)
                        item["index"] = counts["imported_functions"]
                        counts["imported_functions"] += 1
                    elif kind == 1:
                        item["element"] = s.valtype()
                        item["limits"] = s.limits()
                    elif kind == 2:
                        item["limits"] = s.limits()
                    elif kind == 3:
                        item["type"] = s.valtype()
                        item["mutable"] = bool(s.byte())
                    elif kind == 4:
                        s.byte()
                        item["type"] = s.uleb()
                    else:
                        raise WasmError(f"bad import kind {kind}")
                    if len(imports) < MAX_OUT:
                        imports.append(item)
                    else:
                        _note(notes, f"more than {MAX_OUT} imports; rest not listed")
            elif sid == 3:
                n = s.count()
                for _ in range(n):
                    tidx = s.uleb()
                    if len(func_types) < MAX_ITEMS:
                        func_types.append(tidx)
                counts["defined_functions"] = n
            elif sid == 4:
                for _ in range(s.count()):
                    if s.data[s.pos:s.pos + 2] == b"\x40\x00":  # table with init expr
                        s.bytes(2)
                        elem = s.valtype()
                        limits = s.limits()
                        _skip_const_expr(s)
                    else:
                        elem = s.valtype()
                        limits = s.limits()
                    tables.append({"element": elem, **limits})
            elif sid == 5:
                for _ in range(s.count()):
                    memories.append(s.limits())
            elif sid == 6:
                for _ in range(s.count()):
                    gtype, mutable = s.valtype(), bool(s.byte())
                    init = _skip_const_expr(s)
                    if len(globals_) < MAX_OUT:
                        globals_.append({"type": gtype, "mutable": mutable, "init": init})
            elif sid == 7:
                for _ in range(s.count()):
                    ename, kind, idx = s.name(), s.byte(), s.uleb()
                    if len(exports) < MAX_OUT:
                        exports.append({"name": ename, "kind": KINDS.get(kind, str(kind)), "index": idx})
                    else:
                        _note(notes, f"more than {MAX_OUT} exports; rest not listed")
            elif sid == 8:
                start = s.uleb()
            elif sid == 9:
                counts["elements"] = s.count()  # element segments are counted, not decoded
                s.pos = s.end
            elif sid == 10:
                n = s.count()
                for _ in range(n):
                    body = s.uleb()
                    s.need(body)
                    s.pos += body
                counts["code_bodies"] = n
            elif sid == 11:
                for i in range(s.count()):
                    flag = s.uleb()
                    seg: Dict[str, Any] = {"index": i}
                    if flag == 0:
                        seg.update({"mode": "active", "memory": 0, "offset": _skip_const_expr(s)})
                    elif flag == 1:
                        seg["mode"] = "passive"
                    elif flag == 2:
                        seg.update({"mode": "active", "memory": s.uleb(), "offset": _skip_const_expr(s)})
                    else:
                        raise WasmError(f"bad data segment flag {flag}")
                    length = s.uleb()
                    blob = s.bytes(length)
                    seg["size"] = length
                    if data_bytes_scanned < MAX_DATA_SCAN:
                        part = blob[:MAX_DATA_SCAN - data_bytes_scanned]
                        data_bytes_scanned += len(part)
                        runs = printable_runs(part, minimum=5, limit=50_000)
                        seg["strings"] = len(runs)
                        collector.scan_strings(runs, f"data[{i}]")
                        out.setdefault("_strings", []).extend(runs[: max(0, 400 - len(out.get("_strings", [])))])
                    else:
                        _note(notes, f"data scan budget ({MAX_DATA_SCAN} bytes) reached")
                    if len(data_segments) < MAX_OUT:
                        data_segments.append(seg)
            elif sid == 12:
                entry["data_count"] = s.uleb()
            elif sid == 13:
                entry["tags"] = s.count()
                s.pos = s.end
            if s.pos != s.end and sid != 0:
                errors.append(f"section {sname}: {s.end - s.pos} trailing bytes")
        except WasmError as exc:
            errors.append(f"section {sname} at {sec_offset}: {exc}")
        sections.append(entry)

    fnames = names.get("function_names") or {}
    for item in imports:
        if item["kind"] == "func" and item.get("index") in fnames:
            item["debug_name"] = fnames[item["index"]]
    imported = counts["imported_functions"]
    for item in exports:
        if item["kind"] == "func":
            idx = item["index"]
            if idx in fnames:
                item["debug_name"] = fnames[idx]
            if idx < imported:
                item["reexported_import"] = True
                sig_idx = next((i.get("type") for i in imports if i["kind"] == "func" and i.get("index") == idx),
                               None)
            else:
                local = idx - imported
                sig_idx = func_types[local] if 0 <= local < len(func_types) else None
                if sig_idx is None:
                    errors.append(f"export {item['name']}: function index {idx} out of range")
            if sig_idx is not None:
                item["signature"] = _signature(types, sig_idx)
    if counts["code_bodies"] != counts["defined_functions"]:
        errors.append(f"function section declares {counts['defined_functions']} functions but the code section "
                      f"has {counts['code_bodies']} bodies")
    strings = out.pop("_strings", [])
    out.update({
        "sections": sections,
        "custom_sections": custom,
        "types": len(types),
        "imports": imports,
        "import_modules": sorted({i["module"] for i in imports}),
        "exports": exports,
        "start_function": start,
        "functions": {"imported": imported, "defined": counts["defined_functions"],
                      "total": imported + counts["defined_functions"], "code_bodies": counts["code_bodies"]},
        "memories": memories,
        "tables": tables,
        "globals": globals_,
        "element_segments": counts["elements"],
        "data_segments": data_segments,
        "data_bytes_scanned": data_bytes_scanned,
        "strings_sample": [collector.redact(v) for v in strings[:400]],
        "module_name": names.get("module_name"),
        "named_functions": len(fnames),
        "function_names_sample": [fnames[k] for k in sorted(fnames)[:200]],
        "dwarf": bool(out.get("dwarf")),
        "errors": errors[:50],
        "limits": {"notes": notes},
    })
    out.update(collector.as_dict())
    return out


def _note(notes: List[str], text: str) -> None:
    if text not in notes and len(notes) < 50:
        notes.append(text)


def summarize(doc: Dict[str, Any]) -> Dict[str, Any]:
    return {
        "schema": doc["schema"], "kind": "wasm", "input": doc["input"],
        "module_name": doc.get("module_name"), "producers": doc.get("producers"),
        "functions": doc.get("functions"),
        "sections": [s["name"] + (f":{s['custom']}" if s.get("custom") else "") for s in doc.get("sections", [])],
        "import_modules": doc.get("import_modules", []),
        "imports": [f"{i['module']}.{i['name']} ({i['kind']})" for i in doc.get("imports", [])][:80],
        "exports": [f"{e['name']} ({e['kind']}{', ' + e['signature'] if e.get('signature') else ''})"
                    for e in doc.get("exports", [])][:80],
        "start_function": doc.get("start_function"),
        "memories": doc.get("memories"), "data_segments": len(doc.get("data_segments", [])),
        "sourceMappingURL": doc.get("sourceMappingURL"), "dwarf": doc.get("dwarf"),
        "named_functions": doc.get("named_functions"),
        "function_names_sample": doc.get("function_names_sample", [])[:40],
        "strings_sample": doc.get("strings_sample", [])[:60],
        "urls": [u["url"] for u in doc.get("urls", [])][:50],
        "hosts": [h["host"] for h in doc.get("hosts", [])][:80],
        "secrets": doc.get("secrets", [])[:30],
        "limits": doc.get("limits", {}), "errors": doc.get("errors", [])[:10],
    }


def is_wasm(data: bytes) -> bool:
    return data[:4] == MAGIC


__all__ = ["WasmError", "analyze", "is_wasm", "summarize"]

