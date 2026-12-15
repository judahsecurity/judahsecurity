"""P52: pure-Python RE fallback (archives, dex, class files, source maps),
the jadx MCP sidecar server, the rea profile template and the agent tools."""

from __future__ import annotations

import base64
import importlib.util
import io
import json
import os
import stat
import struct
import sys
import zipfile
from pathlib import Path

import pytest

from app.services.reverse import archive, sourcemap

ROOT = Path(__file__).resolve().parents[2]


# --- builders ---------------------------------------------------------------

def _uleb(n):
    out = b""
    while True:
        byte = n & 0x7F
        n >>= 7
        out += bytes([byte | (0x80 if n else 0)])
        if not n:
            return out


def make_dex(strings, classes):
    """A minimal dex: string_ids, type_ids (one per class descriptor), class_defs."""
    strings = sorted(set(strings) | set(classes))
    n = len(strings)
    header = 0x70
    string_ids_off = header
    type_ids_off = string_ids_off + 4 * n
    class_defs_off = type_ids_off + 4 * len(classes)
    data_off = class_defs_off + 32 * len(classes)
    blob = b""
    offsets = []
    for s in strings:
        offsets.append(data_off + len(blob))
        raw = s.encode("utf-8")
        blob += _uleb(len(s)) + raw + b"\x00"
    out = bytearray(b"dex\n035\x00" + b"\x00" * (header - 8))
    struct.pack_into("<4I", out, 0x38, n, string_ids_off, len(classes), type_ids_off)
    struct.pack_into("<2I", out, 0x60, len(classes), class_defs_off)
    for off in offsets:
        out += struct.pack("<I", off)
    for cls in classes:
        out += struct.pack("<I", strings.index(cls))
    for i in range(len(classes)):
        out += struct.pack("<8I", i, 1, 0xFFFFFFFF, 0, 0xFFFFFFFF, 0, 0, 0)
    return bytes(out) + blob


def make_class(name, literals):
    pool = []

    def utf8(text):
        raw = text.encode()
        pool.append(b"\x01" + struct.pack(">H", len(raw)) + raw)
        return len(pool)

    name_idx = utf8(name)
    pool.append(b"\x07" + struct.pack(">H", name_idx))
    this_class = len(pool)
    pool.append(b"\x05" + struct.pack(">q", 42))  # long: two slots
    pool.append(None)
    for lit in literals:
        idx = utf8(lit)
        pool.append(b"\x08" + struct.pack(">H", idx))
    body = b"".join(p for p in pool if p is not None)
    count = len(pool) + 1
    return (b"\xca\xfe\xba\xbe" + struct.pack(">HHH", 0, 61, count) + body
            + struct.pack(">HHH", 0x21, this_class, 0) + b"\x00" * 8)


def _zip(members):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        for name, data in members.items():
            zf.writestr(name, data)
    return buf.getvalue()


DEX = make_dex(["https://api.example.com/v1/login", "debug_token_value", "ab"],
               ["Lcom/example/shop/MainActivity;", "Lcom/example/shop/net/Api;", "Lokhttp3/OkHttpClient;"])


# --- archive ----------------------------------------------------------------

def test_dex_parse():
    parsed = archive.parse_dex(DEX)
    assert parsed["classes"] == ["com.example.shop.MainActivity", "com.example.shop.net.Api",
                                 "okhttp3.OkHttpClient"]
    assert "https://api.example.com/v1/login" in parsed["strings"]
    with pytest.raises(archive.ArchiveError):
        archive.parse_dex(DEX[:0x80])  # tables out of bounds
    broken = bytearray(DEX)
    struct.pack_into("<I", broken, 0x38, 10 ** 6)
    with pytest.raises(archive.ArchiveError):
        archive.parse_dex(bytes(broken))


def test_class_parse_handles_wide_constants():
    parsed = archive.parse_class(make_class("com/example/Lib", ["jdbc:mysql://db.internal/app", "x"]))
    assert parsed["class"] == "com.example.Lib" and parsed["strings"][0].startswith("jdbc:")
    with pytest.raises(archive.ArchiveError):
        archive.parse_class(b"\xca\xfe\xba\xbe" + b"\x00\x00\x00\x3d\x00\x05\x63")


def test_apk_and_jar_analysis():
    apk = _zip({"AndroidManifest.xml": b"\x03\x00", "classes.dex": DEX,
                "classes2.dex": make_dex(["wss://ws.example.com/feed"], ["Lcom/example/Two;"])})
    doc = archive.analyze(apk, "shop.apk")
    assert doc["kind"] == "apk" and doc["class_count"] == 4 and len(doc["dex"]) == 2
    assert "https://api.example.com/v1/login" in doc["urls"] and "wss://ws.example.com/feed" in doc["urls"]
    assert ("com.example.shop", 1) in [tuple(p) for p in doc["packages"]]
    assert "ab" not in doc["strings"]  # too short to be interesting
    jar = _zip({"com/example/Lib.class": make_class("com/example/Lib", ["https://cdn.example.org/x.js"]),
                "META-INF/MANIFEST.MF": b"Manifest-Version: 1.0\n"})
    doc = archive.analyze(jar, "lib.jar")
    assert doc["kind"] == "jar" and doc["classes"] == ["com.example.Lib"]
    aar = _zip({"AndroidManifest.xml": b"x", "classes.jar": jar})
    doc = archive.analyze(aar, "lib.aar")
    assert doc["kind"] == "aar" and doc["classes"] == ["com.example.Lib"] and doc["nested_jars"] == 1
    assert archive.analyze(DEX, "classes.dex")["kind"] == "dex"
    summary = archive.summarize(doc)
    assert summary["class_count"] == 1 and "classes" not in summary
    with pytest.raises(archive.ArchiveError):
        archive.analyze(b"not an archive")


def test_zip_bomb_and_size_caps(monkeypatch):
    bomb = _zip({"classes.dex": b"\x00" * (8 * 1024 * 1024)})
    doc = archive.analyze(bomb, "bomb.apk")
    assert any("compression ratio" in n for n in doc["limits"]["notes"])
    monkeypatch.setattr(archive, "MAX_CLASS_BYTES", 10)
    doc = archive.analyze(_zip({"A.class": make_class("A", [])}), "a.jar")
    assert any("cap" in n for n in doc["limits"]["notes"]) and doc["class_count"] == 0


# --- source maps --------------------------------------------------------------

MAP = {"version": 3, "file": "app.js", "sourceRoot": "",
       "sources": ["webpack:///./src/api.ts", "webpack:///../../etc/passwd", "webpack:///./src/api.ts",
                   "webpack:///node_modules/x/index.js"],
       "sourcesContent": ["export const API = '/api/v2/admin';\n", "root:x:0:0\n", "dup\n", None],
       "mappings": "AAAA"}


def test_inline_base64_map():
    b64 = base64.b64encode(json.dumps(MAP).encode()).decode()
    bundle = "console.log(1);\n//# sourceMappingURL=data:application/json;charset=utf-8;base64," + b64 + "\n"
    doc = sourcemap.recover(bundle, "static/app.js")
    paths = [f["path"] for f in doc["files"]]
    assert paths == ["src/api.ts", "etc/passwd", "src/api~1.ts"]  # never escapes the output dir
    assert doc["missing"] == ["webpack:///node_modules/x/index.js"]
    assert doc["map_source"] == "inline" and doc["files"][0]["sha256"]


def test_separate_map_file_and_remote_refusal():
    bundle = "x()\n/*# sourceMappingURL=app.js.map */"
    loaded = []

    def loader(rel):
        loaded.append(rel)
        return json.dumps(MAP)

    doc = sourcemap.recover(bundle, "static/js/app.js", loader)
    assert loaded == ["static/js/app.js.map"] and len(doc["files"]) == 3
    with pytest.raises(sourcemap.SourceMapError, match="remote"):
        sourcemap.recover("x\n//# sourceMappingURL=https://cdn.example.com/app.js.map", "a.js", loader)
    with pytest.raises(sourcemap.SourceMapError, match="leaves"):
        sourcemap.recover("x\n//# sourceMappingURL=../../../secret.map", "a.js", loader)
    with pytest.raises(sourcemap.SourceMapError, match="no sourceMappingURL"):
        sourcemap.recover("x()", "a.js")
    # a .map file given directly; an index map with sections
    index = {"version": 3, "sections": [{"offset": {"line": 0, "column": 0}, "map": MAP},
                                        {"offset": {"line": 9, "column": 0}, "url": "other.map"}]}
    doc = sourcemap.recover(json.dumps(index), "bundle.js.map")
    assert len(doc["files"]) == 3 and any("not followed" in n for n in doc["limits"]["notes"])
    with pytest.raises(sourcemap.SourceMapError, match="version 3"):
        sourcemap.recover(json.dumps({"version": 2, "mappings": ""}), "x.map")


def test_percent_encoded_map_and_caps(monkeypatch):
    from urllib.parse import quote

    bundle = "x\n//# sourceMappingURL=data:application/json," + quote(json.dumps(MAP))
    assert len(sourcemap.recover(bundle, "a.js")["files"]) == 3
    monkeypatch.setattr(sourcemap, "MAX_SOURCE_BYTES", 5)
    doc = sourcemap.recover(json.dumps(MAP), "a.js.map")
    assert doc["files"] == [] or all(f["size"] <= 5 for f in doc["files"])
    assert any("larger than" in n for n in doc["limits"]["notes"])
    assert sourcemap.safe_path("C:\\Users\\dev\\src\\a.ts") == "Users/dev/src/a.ts"
    assert sourcemap.safe_path("/abs/../x/./y.js", "") == "abs/x/y.js"


# --- jadx MCP sidecar server ------------------------------------------------

def _server(tmp_path, monkeypatch):
    spec = importlib.util.spec_from_file_location("prowl_rea_server_t", ROOT / "deploy/mcp-rea/server.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    fake = tmp_path / "jadx"
    fake.write_text("#!/bin/sh\n"
                    "while [ $# -gt 0 ]; do case \"$1\" in --single-class) cls=$2; shift;; "
                    "--single-class-output) out=$2; shift;; esac; shift; done\n"
                    "printf 'package x;\\n// decompiled %s\\nclass A { String u = \"https://api\"; }\\n' "
                    "\"$cls\" > \"$out\"\n")
    fake.chmod(fake.stat().st_mode | stat.S_IEXEC)
    monkeypatch.setattr(module, "WORK", str(tmp_path / "work"))
    monkeypatch.setattr(module, "JADX", str(fake))
    return module


def _call(server, name, args):
    reply = server.handle({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                           "params": {"name": name, "arguments": args}})
    content = reply["result"]["content"][0]["text"]
    if reply["result"]["isError"]:
        raise RuntimeError(content)
    return json.loads(content)


def test_rea_server_protocol_and_tools(tmp_path, monkeypatch):
    server = _server(tmp_path, monkeypatch)
    init = server.handle({"jsonrpc": "2.0", "id": 0, "method": "initialize", "params": {}})
    assert init["result"]["serverInfo"]["name"] == "prowl-rea"
    names = [t["name"] for t in server.handle({"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
             ["result"]["tools"]]
    assert names == ["upload", "open", "classes", "decompile", "search", "manifest", "close"]
    apk = _zip({"AndroidManifest.xml": b"x", "classes.dex": DEX})
    job = _call(server, "upload", {"data_b64": base64.b64encode(apk[:100]).decode()})["job"]
    _call(server, "upload", {"job": job, "data_b64": base64.b64encode(apk[100:]).decode()})
    with pytest.raises(RuntimeError, match="open first"):
        _call(server, "classes", {"job": job})
    opened = _call(server, "open", {"job": job})
    assert opened["kind"] == "apk" and opened["size"] == len(apk)
    classes = _call(server, "classes", {"job": job, "filter": "shop"})
    assert classes["classes"] == ["com.example.shop.MainActivity", "com.example.shop.net.Api"]
    source = _call(server, "decompile", {"job": job, "class": "com.example.shop.net.Api"})["source"]
    assert "decompiled com.example.shop.net.Api" in source
    hits = _call(server, "search", {"job": job, "pattern": "https://", "filter": "shop"})["hits"]
    assert len(hits) == 2
    with pytest.raises(RuntimeError, match="fully qualified"):
        _call(server, "decompile", {"job": job, "class": "a; rm -rf /"})
    with pytest.raises(RuntimeError, match="unknown job"):
        _call(server, "classes", {"job": "../../etc"})
    assert _call(server, "close", {"job": job}) == {"closed": True}
    assert server.handle({"jsonrpc": "2.0", "method": "notifications/initialized"}) is None


def test_rea_template_and_dockerfile_pin():
    from app.services.agent import mcp_containers

    tpl = mcp_containers.template("rea")
    clean = mcp_containers.validate(tpl["name"], tpl["image"], tpl["command"], tpl["memory_mb"],
                                    tpl["allowed_specialists"])
    assert clean["name"] == "rea"
    dockerfile = (ROOT / "deploy/mcp-rea/Dockerfile").read_text()
    assert "JADX_SHA256" in dockerfile and "sha256sum -c" in dockerfile and "USER 65534" in dockerfile


# --- agent tools ---------------------------------------------------------------

@pytest.fixture
def tools(monkeypatch, tmp_path):
    from app.services.agent import device_re_tools as dre
    from app.services.agent.tools import ASMToolsManager

    files = {"app.apk": _zip({"AndroidManifest.xml": b"x", "classes.dex": DEX}),
             "js/app.js": b"x()\n//# sourceMappingURL=app.js.map\n",
             "js/app.js.map": json.dumps(MAP).encode()}
    saved, facts = {}, []

    def read(org, session, rel, cap):
        if rel not in files:
            raise ValueError(f"{rel} is not a file in this session's workspace")
        return {"path": rel, "data": files[rel], "truncated": False}

    monkeypatch.setattr(dre, "_read", read)
    monkeypatch.setattr(dre, "_save", lambda org, s, rel, data: saved.setdefault(rel, data) and rel)
    monkeypatch.setattr(dre, "_fact", lambda org, s, summary, ev, detail: facts.append((summary, ev)) or 7)
    manager = ASMToolsManager()
    manager._memory_context = lambda: (5, "sess-re")
    monkeypatch.setattr(type(manager), "_dre_evidence", lambda self, kind, payload: "ev-" + kind)
    return manager, saved, facts


@pytest.mark.asyncio
async def test_re_archive_tool_records_evidence_and_fact(tools):
    manager, saved, facts = tools
    out = json.loads(await manager.re_archive(path="app.apk"))
    assert out["ok"] and out["kind"] == "apk" and out["class_count"] == 3
    assert out["evidence_id"] == "ev-re_archive" and out["fact_id"] == 7
    assert facts[0][1] == "ev-re_archive" and "3 classes" in facts[0][0]
    assert any(k.endswith(".archive.json") for k in saved)
    missing = json.loads(await manager.re_archive(path="nope.apk"))
    assert missing["ok"] is False


@pytest.mark.asyncio
async def test_re_sourcemap_tool_writes_sources(tools):
    manager, saved, facts = tools
    out = json.loads(await manager.re_sourcemap(path="js/app.js"))
    assert out["ok"] and out["files"] == 3 and out["written"] == 3
    assert any(k.endswith("/src/src/api.ts") for k in saved)
    assert all(".." not in k for k in saved)
    assert facts[-1][1] == "ev-re_sourcemap"


@pytest.mark.asyncio
async def test_re_decompile_falls_back_without_the_container(tools, monkeypatch):
    from app.services import mcp_registry

    manager, _saved, _facts = tools
    monkeypatch.setattr(mcp_registry, "servers_for", lambda org, specialist="": [])
    out = json.loads(await manager.re_decompile(path="app.apk", classes=["com.example.shop.net.Api"]))
    assert out["ok"] and "not available" in out["decompiler"] and out["kind"] == "apk"


@pytest.mark.asyncio
async def test_re_decompile_through_the_rea_profile(tools, monkeypatch, tmp_path):
    from types import SimpleNamespace

    from app.services import mcp_registry
    from app.services.agent import device_re_tools as dre

    manager, saved, facts = tools
    server = _server(tmp_path, monkeypatch)
    monkeypatch.setattr(dre, "UPLOAD_CHUNK", 64)  # several upload calls
    calls = []

    def call(org, name, tool, args, specialist=""):
        assert org == 5 and name == "ctr-rea"
        calls.append(tool)
        reply = server.handle({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                               "params": {"name": tool, "arguments": args}})
        return reply["result"]

    monkeypatch.setattr(mcp_registry, "servers_for",
                        lambda org, specialist="": [SimpleNamespace(name="ctr-rea")] if org == 5 else [])
    monkeypatch.setattr(mcp_registry, "call", call)
    out = json.loads(await manager.re_decompile(path="app.apk", classes=["com.example.shop.net.Api"],
                                                pattern="https"))
    assert out["ok"] and out["server"] == "ctr-rea" and out["evidence_id"] == "ev-re_decompile"
    assert calls.count("upload") > 1 and calls[-1] == "close"
    assert "decompiled com.example.shop.net.Api" in out["decompiled"][0]["source"]
    assert any(k.endswith("/jadx/com.example.shop.net.Api.java") for k in saved)
    assert out["search"]["hits"]


def test_tools_registered_by_flag(monkeypatch):
    from app.core.config import settings
    from app.services.agent import device_re_tools

    assert set(device_re_tools.RE_TOOLS) <= set(device_re_tools.tool_names())
    monkeypatch.setattr(settings, "AGENT_RE_TOOLS", False)
    assert device_re_tools.tool_names() == []
    assert "re_archive" not in device_re_tools.tool_docs()


def test_no_network_in_fallback_modules():
    for mod in (archive, sourcemap):
        text = Path(mod.__file__).read_text()
        assert "urllib.request" not in text and "httpx" not in text and "socket" not in text


@pytest.mark.skipif(sys.platform != "linux", reason="posix shell")
def test_fake_jadx_is_executable(tmp_path, monkeypatch):
    server = _server(tmp_path, monkeypatch)
    assert os.access(server.JADX, os.X_OK)
