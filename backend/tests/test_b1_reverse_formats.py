"""b1 (P52): IPA and WebAssembly fallbacks, the agent tools, and the live sidecar pin.

Every input is built here: IPAs from plistlib (binary and XML plists),
hand-written Mach-O headers (thin and fat) and a fake mobileprovision; WASM
modules from a tiny section encoder.
"""

from __future__ import annotations

import io
import json
import plistlib
import struct
import zipfile
from datetime import datetime
from pathlib import Path

import pytest

from app.services.reverse import ipa, textscan, wasm
from tests import android_apk_builder as apkb

REPO = Path(__file__).resolve().parents[2]
FAKE_KEY = "AKIA" + "Q" * 16  # shaped like an AWS access key id, built at runtime
FAKE_STRIPE = "sk_" + "live_" + "x" * 24


# --- Mach-O --------------------------------------------------------------------

def _lc_dylib(name: str, cmd: int = ipa.LC_LOAD_DYLIB) -> bytes:
    raw = name.encode() + b"\x00"
    size = (24 + len(raw) + 7) // 8 * 8
    return struct.pack("<IIIIII", cmd, size, 24, 0, 0, 0) + raw.ljust(size - 24, b"\x00")


def macho(cputype=0x0100000C, subtype=0, filetype=2, encrypted=None, dylibs=(), pie=True, bits=64) -> bytes:
    cmds = b"".join(_lc_dylib(d) for d in dylibs)
    ncmds = len(dylibs)
    if encrypted is not None:
        cmds += struct.pack("<IIIIII", ipa.LC_ENCRYPTION_INFO_64, 24, 0x4000, 0x1000, 1 if encrypted else 0, 0)
        ncmds += 1
    cmds += struct.pack("<IIIIII", ipa.LC_BUILD_VERSION, 24, 2, (15 << 16), (17 << 16), 0)
    ncmds += 1
    magic = b"\xcf\xfa\xed\xfe" if bits == 64 else b"\xce\xfa\xed\xfe"
    header = magic + struct.pack("<iiIIII", cputype, subtype, filetype, ncmds, len(cmds),
                                 ipa.MH_PIE if pie else 0)
    if bits == 64:
        header += b"\x00" * 4
    return header + cmds + b"\x00" * 64


def fat(*slices) -> bytes:
    out = bytearray(b"\xca\xfe\xba\xbe" + struct.pack(">I", len(slices)))
    offset = 0x1000
    body = bytearray()
    entries = []
    for cputype, subtype, blob in slices:
        entries.append(struct.pack(">iiIII", cputype, subtype, offset + len(body), len(blob), 12))
        body += blob + b"\x00" * ((-len(blob)) % 0x1000)
    out += b"".join(entries)
    out += b"\x00" * (offset - len(out))
    return bytes(out + body)


# --- IPA -----------------------------------------------------------------------

INFO = {
    "CFBundleIdentifier": "com.example.shop", "CFBundleDisplayName": "Shop", "CFBundleExecutable": "Shop",
    "CFBundleShortVersionString": "4.2.0", "CFBundleVersion": "420", "MinimumOSVersion": "15.0",
    "UIDeviceFamily": [1, 2],
    "CFBundleURLTypes": [{"CFBundleURLSchemes": ["shop", "fb123456"]}],
    "LSApplicationQueriesSchemes": ["paypal"],
    "NSCameraUsageDescription": "Scan receipts",
    "NSAppTransportSecurity": {
        "NSAllowsArbitraryLoads": True,
        "NSExceptionDomains": {
            "legacy.shop.example": {"NSExceptionAllowsInsecureHTTPLoads": True, "NSIncludesSubdomains": True},
            "old-tls.shop.example": {"NSExceptionMinimumTLSVersion": "TLSv1.0"},
        },
    },
    "ApiBase": "https://api.shop.example/v2",
}


def _provision(get_task_allow=True, devices=("00008030-AAAA",)) -> bytes:
    body = plistlib.dumps({
        "Name": "Shop Dev", "TeamIdentifier": ["ABCDE12345"], "TeamName": "Example Inc",
        "ExpirationDate": datetime(2027, 1, 1), "ProvisionedDevices": list(devices),
        "Entitlements": {"application-identifier": "ABCDE12345.com.example.shop",
                         "get-task-allow": get_task_allow, "aps-environment": "development",
                         "com.apple.developer.associated-domains": ["applinks:links.shop.example"],
                         "keychain-access-groups": ["ABCDE12345.*"]},
    }, fmt=plistlib.FMT_XML)
    return b"0\x82\x10\x00CMS-SIGNED-DATA" + body + b"\x00\x01trailing-signature"


def make_ipa(*, binary_plist=True, extra=None, main=None) -> bytes:
    root = "Payload/Shop.app/"
    fw_info = plistlib.dumps({"CFBundleIdentifier": "org.alamofire.Alamofire",
                              "CFBundleShortVersionString": "5.8.1"}, fmt=plistlib.FMT_BINARY)
    members = {
        root + "Info.plist": plistlib.dumps(INFO, fmt=plistlib.FMT_BINARY if binary_plist else plistlib.FMT_XML),
        root + "Shop": main if main is not None else fat(
            (0x0100000C, 0, macho(encrypted=True, dylibs=["@rpath/Alamofire.framework/Alamofire",
                                                         "/usr/lib/libSystem.B.dylib"])),
            (0x0100000C, 2, macho(subtype=2, encrypted=True))) + (
            b"\x00https://telemetry.shop.example/v1/collect\x00" + FAKE_KEY.encode() + b"\x00"),
        root + "embedded.mobileprovision": _provision(),
        root + "Frameworks/Alamofire.framework/Alamofire": macho(filetype=6),
        root + "Frameworks/Alamofire.framework/Info.plist": fw_info,
        root + "Frameworks/libswiftCore.dylib": macho(filetype=6),
        root + "PlugIns/ShareExt.appex/ShareExt": macho(filetype=8),
        root + "config/endpoints.json": json.dumps({"payments": "https://pay.shop.example/api",
                                                    "stripe": FAKE_STRIPE}).encode(),
        root + "Assets.car": b"\x00" * 64,
    }
    members.update(extra or {})
    return apkb.apk(members)


def test_ipa_inventory_binary_plist():
    doc = ipa.analyze(make_ipa(), "Shop.ipa")
    assert doc["schema"] == "re_ipa.v1" and doc["app"] == "Shop.app" and doc["info_plist_format"] == "binary"
    bundle = doc["bundle"]
    assert bundle["bundle_id"] == "com.example.shop" and bundle["version"] == "4.2.0"
    assert bundle["url_schemes"] == ["fb123456", "shop"] and bundle["queried_schemes"] == ["paypal"]
    assert bundle["device_families"] == ["iphone", "ipad"]
    assert "NSCameraUsageDescription" in bundle["usage_descriptions"]
    ats = bundle["ats"]
    assert ats["NSAllowsArbitraryLoads"] is True and len(ats["exception_domains"]) == 2
    assert any("legacy.shop.example: cleartext HTTP allowed (with subdomains)" == r for r in ats["risks"])
    assert any("TLSv1.0" in r for r in ats["risks"])
    prov = doc["provisioning"]
    assert prov["kind"] == "development" and prov["entitlements"]["get_task_allow"] is True
    assert prov["entitlements"]["associated_domains"] == ["applinks:links.shop.example"]
    main = doc["main_binary"]
    assert main["archs"] == ["arm64", "arm64e"] and main["encrypted"] is True and main["pie"] is True
    assert main["min_os"] == "15.0.0"
    shop = next(b for b in doc["binaries"] if b["main"])
    assert shop["format"] == "fat" and "@rpath/Alamofire.framework/Alamofire" in shop["slices"][0]["dylibs"]
    names = {b["path"] for b in doc["binaries"]}
    assert {"Frameworks/Alamofire.framework/Alamofire", "Frameworks/libswiftCore.dylib",
            "PlugIns/ShareExt.appex/ShareExt"} <= names
    assert [f["name"] for f in doc["frameworks"]] == ["Alamofire.framework", "libswiftCore.dylib"]
    assert doc["frameworks"][0]["version"] == "5.8.1" and doc["extensions"] == ["ShareExt.appex"]
    urls = {u["url"] for u in doc["urls"]}
    assert {"https://api.shop.example/v2", "https://telemetry.shop.example/v1/collect",
            "https://pay.shop.example/api"} <= urls
    hosts = {h["host"] for h in doc["hosts"]}
    assert {"legacy.shop.example", "links.shop.example", "telemetry.shop.example"} <= hosts
    kinds = {s["kind"] for s in doc["secrets"]}
    assert {"aws_key", "stripe_key"} <= kinds
    blob = json.dumps(doc, default=str)
    assert FAKE_KEY not in blob and FAKE_STRIPE not in blob  # only redacted descriptors
    summary = ipa.summarize(doc)
    assert summary["main_binary"]["encrypted"] and summary["secrets"]


def test_ipa_xml_plist_and_thin_binary():
    data = make_ipa(binary_plist=False, main=macho(cputype=12, subtype=9, bits=32, pie=False))
    doc = ipa.analyze(data, "Shop.ipa")
    assert doc["info_plist_format"] == "xml" and doc["bundle"]["bundle_id"] == "com.example.shop"
    assert doc["main_binary"]["archs"] == ["armv7"] and doc["main_binary"]["pie"] is False
    assert doc["main_binary"]["encrypted"] is False


def test_ipa_caps_and_errors(monkeypatch):
    with pytest.raises(ipa.IpaError):
        ipa.analyze(apkb.apk({"classes.dex": b"x"}), "x.ipa")  # no Payload/*.app
    with pytest.raises(ipa.IpaError):
        ipa.analyze(b"not a zip", "x.ipa")
    # Zip bomb: a highly compressible member above the ratio cap is skipped, not inflated.
    bomb = make_ipa(extra={"Payload/Shop.app/huge.json": b"A" * (3 * 512 * 1024)})
    doc = ipa.analyze(bomb, "bomb.ipa")
    assert any("compression ratio" in n for n in doc["limits"]["notes"])
    monkeypatch.setattr(ipa, "MAX_PLIST_BYTES", 10)
    doc = ipa.analyze(make_ipa(), "small.ipa")
    assert any("Info.plist" in n and "cap" in n for n in doc["limits"]["notes"])
    assert doc["bundle"]["bundle_id"] == ""
    # Broken plist and provisioning are reported, the rest still parses.
    monkeypatch.setattr(ipa, "MAX_PLIST_BYTES", 4 * 1024 * 1024)
    broken = make_ipa(extra={"Payload/Shop.app/Info.plist": b"bplist00garbage",
                             "Payload/Shop.app/embedded.mobileprovision": b"no plist here"})
    doc = ipa.analyze(broken, "broken.ipa")
    assert any(e.startswith("Info.plist: unreadable plist") for e in doc["errors"])
    assert any(e.startswith("embedded.mobileprovision") for e in doc["errors"])
    assert doc["frameworks"]


def test_plist_flatten_is_bounded():
    shared = list(range(5000))
    value = {"a": [shared] * 5000}
    assert len(ipa._flatten(value)) <= 20_000


def test_macho_parser_rejects_java_class_and_truncation():
    assert ipa.parse_macho(b"\xca\xfe\xba\xbe\x00\x00\x00\x34" + b"\x00" * 40) is None  # class file, major 52
    assert ipa.parse_macho(b"\xcf\xfa\xed\xfe" + b"\x00" * 8) is None
    head = macho(dylibs=["/usr/lib/libz.dylib"])
    parsed = ipa.parse_macho(head[:40], "cut")
    assert parsed["archs"] == ["arm64"] and parsed["notes"]  # load commands outside the window


# --- WASM ----------------------------------------------------------------------

def _uleb(n: int) -> bytes:
    return apkb._uleb128(n)


def _name(s: str) -> bytes:
    raw = s.encode()
    return _uleb(len(raw)) + raw


def _vec(items) -> bytes:
    items = list(items)
    return _uleb(len(items)) + b"".join(items)


def _section(sid: int, body: bytes) -> bytes:
    return bytes([sid]) + _uleb(len(body)) + body


def make_wasm(*, data_strings=b"", extra_sections=b"", bad_export=False) -> bytes:
    types = _vec([b"\x60" + _vec([b"\x7f", b"\x7f"]) + _vec([b"\x7f"]),  # (i32, i32) -> i32
                  b"\x60" + _vec([]) + _vec([])])                        # () -> ()
    imports = _vec([_name("env") + _name("fetch_url") + b"\x00" + _uleb(0),
                    _name("env") + _name("memory") + b"\x02" + b"\x01" + _uleb(1) + _uleb(16),
                    _name("wasi_snapshot_preview1") + _name("fd_write") + b"\x00" + _uleb(0)])
    funcs = _vec([_uleb(0), _uleb(1), _uleb(0)])
    globals_ = _vec([b"\x7f\x01" + b"\x41" + _uleb(1024) + b"\x0b"])
    exports = _vec([_name("add") + b"\x00" + _uleb(99 if bad_export else 2),
                    _name("_start") + b"\x00" + _uleb(3),
                    _name("fd_write_reexport") + b"\x00" + _uleb(1)])
    body = _uleb(2) + b"\x00\x0b"  # no locals, end
    code = _vec([body, body, body])
    seg = b"Hello from wasm\x00https://api.wasm.example/v1/graphql\x00" + FAKE_KEY.encode() + b"\x00" + data_strings
    data = _vec([b"\x00" + b"\x41" + _uleb(1024) + b"\x0b" + _uleb(len(seg)) + seg,  # active, memory 0
                 b"\x01" + _uleb(5) + b"short"])                                     # passive
    name_payload = _name("name") + (b"\x00" + _uleb(len(_name("shop_core"))) + _name("shop_core")) + (
        b"\x01" + _uleb(len(_vec([_uleb(2) + _name("add_numbers"), _uleb(4) + _name("helper")])))
        + _vec([_uleb(2) + _name("add_numbers"), _uleb(4) + _name("helper")]))
    producers = _name("producers") + _vec([_name("language") + _vec([_name("Rust") + _name("")]),
                                           _name("processed-by") + _vec([_name("rustc") + _name("1.80.0")])])
    smap = _name("sourceMappingURL") + _name("https://cdn.wasm.example/app.wasm.map")
    return (b"\x00asm\x01\x00\x00\x00" + _section(1, types) + _section(2, imports) + _section(3, funcs)
            + _section(6, globals_) + _section(7, exports) + _section(8, _uleb(3)) + _section(10, code)
            + _section(11, data) + _section(0, name_payload) + _section(0, producers) + _section(0, smap)
            + _section(0, _name(".debug_info") + b"\x00" * 4) + extra_sections)


def test_wasm_module_inventory():
    doc = wasm.analyze(make_wasm(), "app.wasm")
    assert doc["schema"] == "re_wasm.v1" and doc["errors"] == []
    assert doc["functions"] == {"imported": 2, "defined": 3, "total": 5, "code_bodies": 3}
    assert doc["import_modules"] == ["env", "wasi_snapshot_preview1"]
    fetch = doc["imports"][0]
    assert fetch["name"] == "fetch_url" and fetch["signature"] == "(i32, i32) -> (i32)"
    assert doc["imports"][1]["limits"] == {"min": 1, "max": 16}
    add = doc["exports"][0]
    assert add["name"] == "add" and add["debug_name"] == "add_numbers" and add["signature"] == "(i32, i32) -> (i32)"
    assert doc["exports"][2]["reexported_import"] is True
    assert doc["start_function"] == 3 and doc["module_name"] == "shop_core"
    assert doc["named_functions"] == 2 and "helper" in doc["function_names_sample"]
    assert doc["producers"]["language"] == ["Rust"] and doc["producers"]["processed-by"] == ["rustc 1.80.0"]
    assert doc["sourceMappingURL"] == "https://cdn.wasm.example/app.wasm.map" and doc["dwarf"] is True
    assert [s["mode"] for s in doc["data_segments"]] == ["active", "passive"]
    assert doc["data_segments"][0]["offset"] == {"i32.const": 1024}
    assert doc["globals"][0] == {"type": "i32", "mutable": True, "init": {"i32.const": 1024}}
    assert "Hello from wasm" in doc["strings_sample"]
    urls = {u["url"] for u in doc["urls"]}
    assert {"https://api.wasm.example/v1/graphql", "https://cdn.wasm.example/app.wasm.map"} <= urls
    assert [s["kind"] for s in doc["secrets"]] == ["aws_key"]
    assert FAKE_KEY not in json.dumps(doc)  # strings sample is redacted too
    summary = wasm.summarize(doc)
    assert "add (func, (i32, i32) -> (i32))" in summary["exports"]
    assert "custom:name" in summary["sections"]


@pytest.mark.parametrize("blob, message", [
    (b"\x00asm\x02\x00\x00\x00", "version 2"),
    (b"\x7fELF\x01\x00\x00\x00", "bad magic"),
    (b"\x00asm", "bad magic"),
])
def test_wasm_header_rejections(blob, message):
    with pytest.raises(wasm.WasmError, match=message):
        wasm.analyze(blob)


def test_wasm_bounds_checks_keep_going():
    good = make_wasm()
    # A section that claims more bytes than the file has: reported, parsing stops cleanly.
    doc = wasm.analyze(good + b"\x0b\xff\xff\x03", "trunc.wasm")
    assert any("section header" in e for e in doc["errors"]) and doc["functions"]["total"] == 5
    # A vector count far above its section, inside an otherwise valid module.
    doc = wasm.analyze(good + _section(5, _uleb(500_000)), "count.wasm")
    assert any("exceeds its section" in e for e in doc["errors"])
    # Out-of-range export index and an unknown section id.
    doc = wasm.analyze(make_wasm(bad_export=True) + _section(42, b"zz"), "bad.wasm")
    assert any("out of range" in e for e in doc["errors"]) and any("unknown section id 42" in e
                                                                    for e in doc["errors"])
    # Overlong LEB128 is refused.
    with pytest.raises(wasm.WasmError):
        wasm._Reader(b"\xff" * 10).uleb()


def test_textscan_redacts():
    c = textscan.Collector()
    c.scan(f"key={FAKE_KEY} url=https://x.example/a", "src")
    assert c.as_dict()["secrets"][0]["kind"] == "aws_key"
    assert FAKE_KEY not in c.redact(f"k {FAKE_KEY}")


def test_no_network_in_new_modules():
    for mod in (ipa, wasm, textscan):
        text = Path(mod.__file__).read_text()
        assert "urllib.request" not in text and "httpx" not in text and "import socket" not in text


# --- agent tools -----------------------------------------------------------------

@pytest.fixture
def tools(monkeypatch):
    from app.services.agent import device_re_tools as dre
    from app.services.agent.tools import ASMToolsManager

    files = {"Shop.ipa": make_ipa(), "app.wasm": make_wasm(), "junk.bin": b"zzzz"}
    saved, facts = {}, []

    def read(org, session, rel, cap):
        if rel not in files:
            raise ValueError(f"{rel} is not a file in this session's workspace")
        return {"path": rel, "data": files[rel], "truncated": False}

    monkeypatch.setattr(dre, "_read", read)
    monkeypatch.setattr(dre, "_save", lambda org, s, rel, data: saved.setdefault(rel, data) and rel)
    monkeypatch.setattr(dre, "_fact", lambda org, s, summary, ev, detail: facts.append((summary, ev, detail)) or 9)
    manager = ASMToolsManager()
    manager._memory_context = lambda: (5, "sess-b1")
    monkeypatch.setattr(type(manager), "_dre_evidence", lambda self, kind, payload: "ev-" + kind)
    return manager, saved, facts


@pytest.mark.asyncio
async def test_re_ipa_tool(tools):
    manager, saved, facts = tools
    out = json.loads(await manager.re_ipa(path="Shop.ipa"))
    assert out["ok"] and out["kind"] == "ipa" and out["evidence_id"] == "ev-re_ipa" and out["fact_id"] == 9
    assert out["bundle"]["bundle_id"] == "com.example.shop" and out["main_binary"]["encrypted"]
    assert any(k.endswith(".ipa.json") for k in saved)
    assert "com.example.shop" in facts[0][0] and "encrypted" in facts[0][0] and facts[0][1] == "ev-re_ipa"
    assert FAKE_KEY not in json.dumps(out) and FAKE_KEY not in facts[0][2]
    assert FAKE_KEY.encode() not in b"".join(saved.values())
    # re_archive routes an IPA here.
    routed = json.loads(await manager.re_archive(path="Shop.ipa"))
    assert routed["schema"] == "re_ipa.v1"


@pytest.mark.asyncio
async def test_re_wasm_tool(tools):
    manager, saved, facts = tools
    out = json.loads(await manager.re_wasm(path="app.wasm"))
    assert out["ok"] and out["evidence_id"] == "ev-re_wasm" and out["functions"]["total"] == 5
    assert "5 functions" in facts[0][0]
    assert any(k.endswith(".wasm.json") for k in saved)
    routed = json.loads(await manager.re_archive(path="app.wasm"))
    assert routed["schema"] == "re_wasm.v1"
    bad = json.loads(await manager.re_wasm(path="junk.bin"))
    assert bad["ok"] is False and "magic" in bad["error"]


def test_new_tools_registered_and_phased(monkeypatch):
    from app.core.config import settings
    from app.services.agent import device_re_tools
    from app.services.agent.prompts import TOOL_PHASE_MAP

    names = device_re_tools.tool_names()
    assert {"re_ipa", "re_wasm"} <= set(names)
    assert {"re_ipa", "re_wasm"} <= set(TOOL_PHASE_MAP)
    docs = device_re_tools.tool_docs()
    assert "**re_ipa**" in docs and "**re_wasm**" in docs
    monkeypatch.setattr(settings, "AGENT_RE_TOOLS", False)
    assert "re_ipa" not in device_re_tools.tool_names()


# --- live-verified sidecar pin and builders ----------------------------------------

def test_dockerfile_pins_the_live_verified_jadx():
    dockerfile = (REPO / "deploy" / "mcp-rea" / "Dockerfile").read_text()
    assert "ARG JADX_VERSION=1.5.7" in dockerfile
    assert "ARG JADX_SHA256=1755e4242ade71a077438723689f404079592ec7764a3a0572f98fef94ebcbf3" in dockerfile
    assert "sha256sum -c" in dockerfile and "USER 65534:65534" in dockerfile
    # jadx's config dirs must not resolve to the read-only passwd home.
    assert "-Duser.home=/tmp" in dockerfile and "JADX_CONFIG_DIR=/tmp/" in dockerfile
    # The build CA is a BuildKit secret, never copied into the image.
    assert "--mount=type=secret,id=build_ca" in dockerfile and "COPY" not in dockerfile.replace(
        "COPY server.py", "")


def test_dex_and_class_builders_parse():
    from app.services.reverse import archive

    dex = archive.parse_dex(apkb.dex_class("com.example.shop.net.Config", {"API_BASE": "https://a.example"}))
    assert dex["classes"] == ["com.example.shop.net.Config"] and "https://a.example" in dex["strings"]
    cls = archive.parse_class(apkb.class_file("com.example.Keys", {"HOST": "https://k.example"}))
    assert cls["class"] == "com.example.Keys" and cls["strings"] == ["https://k.example"]


def test_live_test_is_opt_in():
    text = (REPO / "backend" / "tests" / "test_live_rea_sidecar.py").read_text()
    assert 'os.environ.get("PROWL_LIVE_DOCKER") != "1"' in text


def _zip_names(data: bytes):
    with zipfile.ZipFile(io.BytesIO(data)) as zf:
        return zf.namelist()


def test_ipa_detection():
    assert ipa.is_ipa(make_ipa()) and not ipa.is_ipa(apkb.apk({"a.class": b"x"}))
    assert "Payload/Shop.app/Info.plist" in _zip_names(make_ipa())
