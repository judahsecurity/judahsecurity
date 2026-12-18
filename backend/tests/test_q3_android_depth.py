"""q3: Android depth - API endpoints, DEX code anchors, static facts, device playbook,
plus the adjacent bugs found in the Android / reverse-engineering readers.

Every APK and DEX here is synthetic, built in the test (no network, no SDK)."""

import asyncio
import base64
import importlib.util
import io
import json
import time
import zipfile
from pathlib import Path

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

import app.models  # noqa: F401 - register every mapper
import app.models.agent_engine_memory  # noqa: F401
from app.core.config import settings
from app.db.database import Base
from app.models.asset import Asset, AssetType
from app.models.organization import Organization
from app.services.android import dex_code, endpoints, surface as surface_mod
from app.services.android.surface import extract_surface, summarize
from tests.android_apk_builder import (
    A,
    RETURN_VOID,
    apk,
    arsc,
    array_payload,
    axml,
    call,
    const,
    const4,
    const_string,
    dex,
    dex_program,
    fake_certificate,
    fill_array_data,
    move_result_object,
    mref,
    new_array,
    pkcs7_with,
    sample_apk,
    sample_manifest,
    with_v2_block,
)

ROOT = Path(__file__).resolve().parents[2]
STR = "Ljava/lang/String;"


# ----------------------------------------------------------------- fixtures


def _code_classes():
    cipher = mref("Ljavax/crypto/Cipher;", "getInstance", "Ljavax/crypto/Cipher;", (STR,))
    digest = mref("Ljava/security/MessageDigest;", "getInstance", "Ljava/security/MessageDigest;", (STR,))
    prefs = mref("Landroid/content/Context;", "getSharedPreferences",
                 "Landroid/content/SharedPreferences;", (STR, "I"))
    get_bytes = mref(STR, "getBytes", "[B")
    iv = mref("Ljavax/crypto/spec/IvParameterSpec;", "<init>", "V", ("[B",))
    key = mref("Ljavax/crypto/spec/SecretKeySpec;", "<init>", "V", ("[B", STR))
    bridge = mref("Lcom/example/shop/ShopWebView;", "addJavascriptInterface", "V",
                  ("Ljava/lang/Object;", STR))
    universal = mref("Landroid/webkit/WebSettings;", "setAllowUniversalAccessFromFileURLs", "V", ("Z",))
    exec_ = mref("Ljava/lang/Runtime;", "exec", "Ljava/lang/Process;", (STR,))
    loader = mref("Ldalvik/system/DexClassLoader;", "<init>", "V",
                  (STR, STR, STR, "Ljava/lang/ClassLoader;"))
    pending = mref("Landroid/app/PendingIntent;", "getActivity", "Landroid/app/PendingIntent;",
                   ("Landroid/content/Context;", "I", "Landroid/content/Intent;", "I"))
    sms = mref("Landroid/telephony/SmsManager;", "sendTextMessage", "V",
               (STR, STR, STR, "Landroid/app/PendingIntent;", "Landroid/app/PendingIntent;"))
    base_url = mref("Lretrofit2/Retrofit$Builder;", "baseUrl", "Lretrofit2/Retrofit$Builder;", (STR,))
    log = mref("Landroid/util/Log;", "d", "I", (STR, STR))
    code = (const_string(0, "AES/ECB/PKCS5Padding") + call("static", cipher, 0) + move_result_object(1)
            + const_string(0, "MD5") + call("static", digest, 0)
            + const_string(2, "session_prefs") + const4(3, 1) + call("virtual", prefs, 4, 2, 3)
            + const_string(0, "0123456789abcdef") + call("virtual", get_bytes, 0) + move_result_object(1)
            + call("direct", iv, 5, 1)
            + const4(2, 4) + new_array(1, 2, "[B") + fill_array_data(1) + const_string(3, "AES")
            + call("direct", key, 5, 1, 3)
            + const_string(2, "Android") + call("virtual", bridge, 6, 7, 2)
            + const4(1, 1) + call("virtual", universal, 6, 1)
            + const_string(1, "su -c id") + call("virtual", exec_, 6, 1)
            + const_string(1, "/sdcard/Download/plugin.dex") + call("direct", loader, 6, 1, 1, 1, 1)
            + const(3, 0) + call("static", pending, 6, 1, 2, 3)
            + const_string(1, "+15550100") + call("virtual", sms, 6, 1, 1, 1, 1)
            + const_string(1, "https://api.example.test/api/") + call("virtual", base_url, 6, 1)
            + call("static", log, 1, 1)
            + RETURN_VOID + array_payload(b"\x01\x02\x03\x04"))
    lib_log = const_string(0, "x") + call("static", log, 0, 0) + RETURN_VOID
    return [
        {"name": "Lcom/example/shop/Crypto;", "source": "Crypto.java",
         "methods": [{"name": "run", "code": code}]},
        {"name": "Lcom/example/shop/TrustAll;", "interfaces": ["Ljavax/net/ssl/X509TrustManager;"],
         "methods": [{"name": "checkServerTrusted", "params": ("[Ljava/security/cert/X509Certificate;", STR),
                      "code": RETURN_VOID}]},
        {"name": "Lcom/example/shop/AnyHost;", "interfaces": ["Ljavax/net/ssl/HostnameVerifier;"],
         "methods": [{"name": "verify", "ret": "Z", "params": (STR, "Ljavax/net/ssl/SSLSession;"),
                      "code": const4(0, 1) + [0x0F]}]},
        {"name": "Lcom/example/shop/StrictHost;", "interfaces": ["Ljavax/net/ssl/HostnameVerifier;"],
         "methods": [{"name": "verify", "ret": "Z", "params": (STR, "Ljavax/net/ssl/SSLSession;"),
                      "code": const4(0, 0) + [0x0F]}]},
        {"name": "Lcom/example/shop/net/Api;", "methods": [
            {"name": "order", "ret": "Ljava/lang/Object;", "params": (STR, STR), "code": None,
             "annotations": [("Lretrofit2/http/GET;", {"value": "v2/orders/{orderId}"})],
             "param_annotations": [[("Lretrofit2/http/Path;", {"value": "orderId"})],
                                   [("Lretrofit2/http/Query;", {"value": "callback_url"})]]},
            {"name": "update", "ret": "Ljava/lang/Object;", "params": (STR,), "code": None,
             "annotations": [("Lretrofit2/http/HTTP;", {"method": "PATCH", "path": "/v2/users/{userId}"})],
             "param_annotations": [[("Lretrofit2/http/Path;", {"value": "userId"})]]},
        ]},
        {"name": "Lokhttp3/internal/Logger;", "methods": [{"name": "log", "code": lib_log}]},
    ]


def depth_manifest(package="com.example.shop"):
    return ("manifest", [(A, "versionCode", 7), (A, "versionName", "7.0"), ("", "package", package)], [
        ("uses-sdk", [(A, "minSdkVersion", 21), (A, "targetSdkVersion", 30)], []),
        ("application", [(A, "label", "Shop"), (A, "allowBackup", True),
                         (A, "fullBackupContent", ("ref", 0x7F020001)),
                         (A, "dataExtractionRules", ("ref", 0x7F020003)),
                         (A, "taskAffinity", "com.other.bank")], [
            ("meta-data", [(A, "name", "com.example.API_KEY"), (A, "value", "k3y-" + "x" * 20)], []),
            ("meta-data", [(A, "name", "io.sentry.environment"), (A, "value", "production")], []),
            ("activity", [(A, "name", ".Main"), (A, "exported", True), (A, "launchMode", 2)], [
                ("intent-filter", [], [("action", [(A, "name", "android.intent.action.MAIN")], [])]),
            ]),
            ("activity", [(A, "name", ".Pay"), (A, "allowTaskReparenting", True),
                          (A, "taskAffinity", "")], []),
            ("provider", [(A, "name", "androidx.core.content.FileProvider"),
                          (A, "authorities", f"{package}.fileprovider"), (A, "exported", False),
                          (A, "grantUriPermissions", True)], [
                ("meta-data", [(A, "name", "android.support.FILE_PROVIDER_PATHS"),
                               (A, "resource", ("ref", 0x7F020002))], []),
            ]),
        ]),
    ])


def _resources():
    return arsc({"string": [("app_name", "Shop")],
                 "xml": [("network_security_config", "res/xml/network_security_config.xml"),
                         ("backup_rules", "res/xml/backup_rules.xml"),
                         ("file_paths", "res/xml/file_paths.xml"),
                         ("extraction", "res/xml/data_extraction_rules.xml")]})


def depth_apk(*, extra=None, strings=()):
    backup = ("full-backup-content", [], [
        ("include", [("", "domain", "sharedpref"), ("", "path", ".")], []),
        ("exclude", [("", "domain", "database"), ("", "path", "cache.db")], []),
    ])
    extraction = ("data-extraction-rules", [], [
        ("cloud-backup", [], [("include", [("", "domain", "root"), ("", "path", "")], [])]),
        ("device-transfer", [], [("exclude", [("", "domain", "file"), ("", "path", "tmp")], [])]),
    ])
    paths = ("paths", [], [
        ("root-path", [("", "name", "root"), ("", "path", "")], []),
        ("files-path", [("", "name", "docs"), ("", "path", "docs/")], []),
        ("external-path", [("", "name", "ext"), ("", "path", ".")], []),
    ])
    members = {
        "AndroidManifest.xml": axml(depth_manifest()),
        "resources.arsc": _resources(),
        "res/xml/backup_rules.xml": axml(backup),
        "res/xml/data_extraction_rules.xml": axml(extraction),
        "res/xml/file_paths.xml": axml(paths),
        "classes.dex": dex_program(_code_classes(), extra_strings=(
            "https://api.example.test/v1/users/:userId/profile?fields=all&token=abc",
            "/api/v1/accounts/{accountId}/statements",
            "http://169.254.169.254/latest/meta-data/iam",
            "https://legacy.example.test/api/v1/export",
            "https://good.example.test@evil.test/api/v1/collect",
            "https://graph.facebook.com/v12.0/me",
            "https://run-only.test/api/v1/ping",
            "text/plain", "com/example/shop/R", "res/layout/main.xml", *strings)),
        "lib/arm64-v8a/libflutter.so": b"\x7fELF" + b"\x00" * 16,
        "assets/flutter_assets/AssetManifest.json": b"{}",
        "META-INF/CERT.SF": b"Signature-Version: 1.0\r\n",
        "META-INF/CERT.RSA": pkcs7_with(fake_certificate("Android Debug")),
    }
    members.update(extra or {})
    return apk(members)


@pytest.fixture(scope="module")
def depth_surface():
    return extract_surface(depth_apk(), name="shop.apk")


# --------------------------------------------------------- 2. DEX anchors


def test_code_anchors_callers_and_resolved_arguments(depth_surface):
    code = depth_surface["code_anchors"]
    assert code["dex_files"] == 1 and code["methods_unread"] == 0 and not code["truncated"]
    by_api = {a["api"]: a for a in code["anchors"]}
    cipher = by_api["javax.crypto.Cipher.getInstance"]
    assert cipher["callers"][0]["class"] == "com.example.shop.Crypto"
    assert cipher["callers"][0]["method"] == "run"
    assert cipher["callers"][0]["source_file"] == "Crypto.java"
    assert cipher["args"] == [{"value": "AES/ECB/PKCS5Padding", "count": 1}]
    # any-receiver match: an app WebView subclass
    assert by_api["com.example.shop.ShopWebView.addJavascriptInterface"]["args"][0]["value"] == "Android"
    assert by_api["android.content.Context.getSharedPreferences"]["args"][0]["value"] == "session_prefs"
    # Log.d from a library class is marked as library
    log = by_api["android.util.Log.d"]
    assert any(c["library"] for c in log["callers"]) and log["app_callers"] == 1
    issues = {(i["category"], i["issue"]) for i in code["issues"]}
    assert {("weak_crypto", "ecb_mode"), ("weak_crypto", "weak_digest"),
            ("insecure_storage", "world_readable_mode"), ("weak_crypto", "static_iv"),
            ("weak_crypto", "static_key"), ("webview", "setAllowUniversalAccessFromFileURLs"),
            ("runtime_exec", "su_invocation"), ("dynamic_code", "code_from_external_storage"),
            ("implicit_intent", "pending_intent_without_mutability_flag"),
            ("tls_trust", "trust_all_certificates"), ("tls_trust", "accept_all_hostnames")} <= issues
    # verify() returning false is not "accept all"
    assert not any(i["class"] == "com.example.shop.StrictHost" for i in code["issues"])
    assert "https://api.example.test/api/" in code["endpoint_args"]


def test_code_anchor_secret_arguments_are_withheld():
    token = "gh" + "p_" + "A" * 36  # built at runtime; not a real token
    load = mref("Landroid/webkit/WebView;", "loadUrl", "V", (STR,))
    classes = [{"name": "Lcom/x/W;", "methods": [
        {"name": "go", "code": const_string(1, token) + call("virtual", load, 0, 1) + RETURN_VOID}]}]
    doc = extract_surface(apk({"AndroidManifest.xml": axml(sample_manifest()),
                               "classes.dex": dex_program(classes)}))
    text = json.dumps(doc["code_anchors"])
    assert token not in text and "withheld" in text


def test_routes_from_annotations(depth_surface):
    routes = {(r["method"], r["path"]): r for r in depth_surface["code_anchors"]["routes"]}
    order = routes[("GET", "v2/orders/{orderId}")]
    assert order["path_params"] == ["orderId"] and order["query"] == ["callback_url"]
    assert ("PATCH", "/v2/users/{userId}") in routes


def test_hostile_dex_is_bounded_and_counted(monkeypatch):
    good = dex_program(_code_classes())
    # A class whose code offset points past the end of the file.
    bad = bytearray(good)
    import struct

    n_classes, classes_off = struct.unpack_from("<II", bad, 0x60)
    struct.pack_into("<I", bad, classes_off + 24, len(bad) + 4096)  # class_data_off
    out = dex_code.scan_dex_files([("classes.dex", bytes(bad))])
    assert out["classes_unread"] >= 1
    # not a dex at all
    assert dex_code.scan_dex_files([("x.dex", b"nope")])["dex_skipped"]
    # instruction budget
    monkeypatch.setattr(dex_code, "MAX_TOTAL_UNITS", 10)
    out = dex_code.scan_dex_files([("classes.dex", good), ("classes2.dex", good)])
    assert out["truncated"] and any("budget" in s for s in out["dex_skipped"] + out["notes"])


def test_dex_string_overlap_does_not_go_quadratic():
    import struct

    count = 200_000
    table = 0x70
    blob_off = table + 4 * count
    data = bytearray(b"dex\n035\x00" + b"\x00" * (0x70 - 8))
    struct.pack_into("<I", data, 0x28, 0x12345678)
    struct.pack_into("<II", data, 0x38, count, table)
    data += struct.pack("<I", blob_off) * count
    # Every id points at one 2 MiB run whose only NUL is at the very end: the
    # old reader searched the whole run once per id (200k x 2 MiB).
    data += b"\x05" + b"A" * (2 * 1024 * 1024) + b"\x00"
    started = time.monotonic()
    surface_mod.dex_strings(bytes(data))
    from app.services.reverse import archive

    with pytest.raises(archive.ArchiveError):
        archive.parse_dex(bytes(data))
    assert time.monotonic() - started < 10


# ------------------------------------------------------- 1. API endpoints


def test_endpoint_inventory_joins_and_normalizes(depth_surface):
    eps = {(e["method"], e["url"]): e for e in depth_surface["api_endpoints"]}
    assert depth_surface["api_bases"] == ["https://api.example.test/api/"]
    order = eps[("GET", "https://api.example.test/api/v2/orders/{orderId}")]
    assert order["origin"] == "route" and order["query"] == ["callback_url"]
    assert ("PATCH", "https://api.example.test/v2/users/{userId}") in eps  # leading / replaces path
    profile = eps[("UNKNOWN", "https://api.example.test/v1/users/{userId}/profile")]
    assert profile["path_params"] == ["userId"] and profile["query"] == ["fields", "token"]
    assert "abc" not in json.dumps(profile)  # query values dropped
    joined = eps[("UNKNOWN", "https://api.example.test/api/v1/accounts/{accountId}/statements")]
    assert joined["origin"] == "path_string"
    # userinfo is dropped and the real host kept
    assert ("UNKNOWN", "https://evil.test/api/v1/collect") in eps
    assert not any("good.example.test" in u for _m, u in eps)
    assert eps[("UNKNOWN", "https://graph.facebook.com/v12.0/me")]["third_party"]
    assert not any("text/plain" in u or "/R" == e["path"] for (_m, u), e in eps.items())


def test_api_path_heuristics():
    yes = ["/api/v1/users", "v2/orders/{id}", "/graphql/query", "users/:id/api"]
    no = ["text/plain", "com/example/Foo", "res/layout/x.xml", "/data/data/x", "a/b",
          "/static/app.js", "application/json"]
    assert all(endpoints.looks_like_api_path(p) for p in yes)
    assert not any(endpoints.looks_like_api_path(p) for p in no)
    assert endpoints.join("https://h/api/", "v1/x") == "https://h/api/v1/x"
    assert endpoints.join("https://h/api/v2", "x") == "https://h/api/x"
    assert endpoints.join("https://h/api/", "/v1/x") == "https://h/v1/x"
    assert endpoints.normalize_path("users/%s/items/:item") == ("/users/{param}/items/{item}",
                                                               ["param", "item"])


def test_endpoint_cap_is_reported(monkeypatch):
    monkeypatch.setattr(endpoints, "MAX_ENDPOINTS", 2)
    out = endpoints.build_endpoints([f"https://api.example.test/v1/r{i}" for i in range(5)])
    assert len(out["endpoints"]) == 2 and out["dropped"] == 3


def test_relative_paths_without_a_base_are_unresolved():
    out = endpoints.build_endpoints([], routes=[{"method": "GET", "path": "v1/x"}],
                                    path_strings=["/api/v1/y"])
    assert out["endpoints"] == [] and out["unresolved_paths"] == ["GET v1/x", "/api/v1/y"]


# ------------------------------------------------------- 3. static facts


def test_signing_v1_debug_certificate_and_v1_only_risk(depth_surface):
    signing = depth_surface["static_facts"]["signing"]
    assert signing["schemes"] == ["v1"]
    assert signing["debug_certificate"] is True
    assert signing["certificates"][0]["subject"].startswith("CN=Android Debug")
    assert set(signing["risks"]) == {"debug_certificate", "v1_only_signature"}  # minSdk 21


def test_signing_v2_block_release_certificate():
    data = with_v2_block(sample_apk(), fake_certificate("Example Shop Release", "Example"))
    with zipfile.ZipFile(io.BytesIO(data)) as zf:  # still a valid zip
        assert "AndroidManifest.xml" in zf.namelist()
    signing = extract_surface(data)["static_facts"]["signing"]
    assert signing["schemes"] == ["v2"] and signing["debug_certificate"] is False
    assert signing["certificates"][0]["subject"].startswith("CN=Example Shop Release")
    assert signing["risks"] == []
    unsigned = extract_surface(sample_apk())["static_facts"]["signing"]
    assert unsigned["schemes"] == [] and unsigned["risks"] == ["unsigned"]


def test_frameworks_meta_data_backup_tasks_file_providers(depth_surface):
    facts = depth_surface["static_facts"]
    assert [f["name"] for f in facts["frameworks"]] == ["flutter"]
    meta = {m["name"]: m for m in facts["meta_data"]}
    assert "value" not in meta["com.example.API_KEY"] and meta["com.example.API_KEY"]["fingerprint"]
    assert "x" * 20 not in json.dumps(facts["meta_data"])
    assert meta["io.sentry.environment"]["value"] == "production"
    backup = facts["backup"]
    kinds = {f["kind"] for f in backup["files"]}
    assert kinds == {"full-backup-content", "data-extraction-rules"}
    assert any("whole sharedpref" in r for r in backup["risks"])
    assert any("whole root" in r for r in backup["risks"])
    assert any("does not require encryption" in r for r in backup["risks"])
    task = {(r["risk"], r["activity"]) for r in facts["task_affinity"]["risks"]}
    assert ("single_task_with_affinity", "com.example.shop.Main") in task
    assert ("allow_task_reparenting", "com.example.shop.Pay") in task
    assert ("foreign_task_affinity", "(application)") in task
    provider = facts["file_providers"][0]
    assert provider["file"] == "res/xml/file_paths.xml" and provider["broad"] is True
    broad = {(p["type"], p["path"]) for p in provider["paths"] if p["broad"]}
    assert broad == {("root-path", ""), ("external-path", ".")}
    summary = summarize(depth_surface)
    assert summary["frameworks"] == ["flutter"] and summary["signing"]["debug_certificate"]
    assert summary["api_endpoints"]["count"] == len(depth_surface["api_endpoints"])
    assert summary["code_anchors"]["issues"]


def test_split_apk_set_is_merged_and_aab_refused():
    feature_manifest = ("manifest", [("", "package", "com.example.shop"), ("", "split", "feature_pay")], [
        ("application", [], [
            ("activity", [(A, "name", "com.example.shop.pay.PayActivity"), (A, "exported", True)], []),
        ]),
    ])
    config_manifest = ("manifest", [("", "package", "com.example.shop"),
                                    ("", "split", "config.arm64_v8a")], [("application", [], [])])
    feature = apk({"AndroidManifest.xml": axml(feature_manifest),
                   "classes.dex": dex(["https://pay.example.test/api/v1/charge"])})
    config = apk({"AndroidManifest.xml": axml(config_manifest),
                  "lib/arm64-v8a/libpay.so": b"\x7fELF" + b"\x00" * 16})
    apks = apk({"base.apk": sample_apk(), "splits/feature_pay.apk": feature,
                "splits/config.arm64_v8a.apk": config, "toc.pb": b"\x00"})
    merged = extract_surface(apks, name="shop.apks")
    assert merged["app"]["package"] == "com.example.shop"
    assert merged["apk"]["base_member"] == "base.apk"
    assert {s["split"] for s in merged["splits"]} == {None, "feature_pay", "config.arm64_v8a"}
    names = {c["name"] for c in merged["components"]}
    assert "com.example.shop.pay.PayActivity" in names and "com.example.shop.MainActivity" in names
    assert "pay.example.test" in {h["host"] for h in merged["hosts"]}
    assert "libpay.so" in {lib["name"] for lib in merged["native_libs"]["libraries"]}
    aab = apk({"base/manifest/AndroidManifest.xml": b"\x0a\x00", "BundleConfig.pb": b""})
    with pytest.raises(surface_mod.SurfaceError, match="App Bundle"):
        extract_surface(aab)


# ------------------------------------------------- adjacent bug fixes


def _corrupt_member(data: bytes, member: str) -> bytes:
    out = bytearray(data)
    idx = out.find(member.encode()) + len(member)
    for k in range(3, 9):
        out[idx + k] ^= 0xFF
    return bytes(out)


def test_corrupt_deflate_member_is_noted_not_fatal():
    data = apk({"AndroidManifest.xml": axml(sample_manifest()),
                "classes.dex": dex(["https://api.example.test/" + "x" * 4000])})
    broken = _corrupt_member(data, "classes.dex")
    doc = extract_surface(broken)  # zlib.error used to escape
    assert any("classes.dex: unreadable" in n for n in doc["limits"]["notes"])
    from app.services.reverse import archive

    out = archive.analyze(broken, "x.apk")
    assert any("unreadable" in n for n in out["limits"]["notes"])


def test_url_and_host_truncation_is_reported(monkeypatch):
    monkeypatch.setattr(surface_mod, "MAX_URLS", 2)
    monkeypatch.setattr(surface_mod, "MAX_HOSTS", 2)
    doc = extract_surface(apk({"AndroidManifest.xml": axml(sample_manifest()),
                               "classes.dex": dex([f"https://h{i}.example.test/p" for i in range(5)])}))
    notes = " ".join(doc["limits"]["notes"])
    assert "further urls not listed" in notes and "further hosts not listed" in notes


def test_rea_sidecar_survives_hostile_dex(tmp_path, monkeypatch):
    spec = importlib.util.spec_from_file_location("prowl_rea_server_q3", ROOT / "deploy/mcp-rea/server.py")
    server = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(server)
    monkeypatch.setattr(server, "WORK", str(tmp_path / "work"))
    import struct

    bad = bytearray(b"dex\n035\x00" + b"\x00" * (0x70 - 8))
    struct.pack_into("<4I", bad, 0x38, 10, 0x70, 10, 0x70)
    struct.pack_into("<2I", bad, 0x60, 5, 0x70)
    bad += struct.pack("<I", 0xFFFFFF00) * 16  # every offset out of range
    assert server._dex_classes(bytes(bad)) == []
    payload = apk({"AndroidManifest.xml": b"x", "classes.dex": bytes(bad)})

    def rpc(name, args):
        reply = server.handle({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                               "params": {"name": name, "arguments": args}})
        return reply["result"]

    job = json.loads(rpc("upload", {"data_b64": base64.b64encode(payload).decode()})["content"][0]["text"])["job"]
    assert not rpc("open", {"job": job})["isError"]
    assert not rpc("classes", {"job": job})["isError"]
    monkeypatch.setattr(server, "call", lambda *_a: (_ for _ in ()).throw(IndexError("boom")))
    assert rpc("classes", {"job": job})["isError"]  # reported, the loop survives


# --------------------------------------------------------------- ingest


@pytest.fixture
def maker(monkeypatch, tmp_path):
    import app.db.database as database
    import app.services.platform_audit as platform_audit

    engine = create_engine("sqlite://", connect_args={"check_same_thread": False},
                           poolclass=StaticPool)
    Base.metadata.create_all(engine)
    factory = sessionmaker(bind=engine, autoflush=False)
    with factory() as db:
        db.add(Organization(name="Acme"))
        db.flush()
        db.add(Asset(name="example.test", value="example.test", asset_type=AssetType.DOMAIN,
                     organization_id=1, in_scope=True))
        db.add(Asset(name="evil.test", value="evil.test", asset_type=AssetType.DOMAIN,
                     organization_id=1, in_scope=True))
        db.add(Asset(name="legacy.example.test", value="legacy.example.test",
                     asset_type=AssetType.SUBDOMAIN, organization_id=1, in_scope=False))
        db.commit()
    monkeypatch.setattr(database, "SessionLocal", factory)
    monkeypatch.setattr(settings, "AGENT_WORKSPACE_DIR", str(tmp_path / "ws"))
    monkeypatch.setattr(platform_audit, "record", lambda action, **kw: None)
    yield factory
    engine.dispose()


def _tools():
    from app.services.agent import android_tools

    class Tools(android_tools.AndroidSurfaceTools):
        def __init__(self):
            self._assessment_scope = {"run-only.test"}
            self._engagement_brain = {}
            self._fallback_target = ""

        def _memory_context(self):
            return (1, "sess-1")

    return Tools()


def _ingest(tools, data=None):
    from app.services.agent import session_workspace

    session_workspace.write_file(1, "sess-1", "shop.apk", data or depth_apk())
    return json.loads(asyncio.run(tools.ingest_android_surface(path="shop.apk")))


def test_ingest_endpoints_scope_assets_and_web_cells(maker):
    tools = _tools()
    out = _ingest(tools)
    assert out["ok"], out
    assert "_in_scope_endpoints" not in out
    with maker() as db:
        rows = {a.value: a for a in db.query(Asset).filter(Asset.asset_type == AssetType.API_ENDPOINT)}
        app_asset = db.query(Asset).filter(Asset.asset_type == AssetType.APP).one()
        hosts = {a.value for a in db.query(Asset).filter(
            Asset.asset_type.in_([AssetType.DOMAIN, AssetType.SUBDOMAIN, AssetType.IP_ADDRESS]))}
        legacy = db.query(Asset).filter(Asset.value == "legacy.example.test").one()
        assert legacy.in_scope is False and not (legacy.metadata_ or {}).get("seen_in_apps")
        meta = app_asset.metadata_["android_surface"]
    assert "https://api.example.test/api/v2/orders/{orderId}" in rows
    assert rows["https://api.example.test/api/v2/orders/{orderId}"].in_scope is True
    assert rows["https://api.example.test/api/v2/orders/{orderId}"].discovery_source == "android_surface"
    assert "https://evil.test/api/v1/collect" in rows  # userinfo host fixed: evil.test is in scope
    assert not any("legacy" in v or "169.254" in v or "facebook" in v or "run-only" in v for v in rows)
    # run-scope-only host: tested in the run, never an organization asset
    assert "run-only.test" in out["in_scope_hosts"] and "run-only.test" in out["run_scope_only_hosts"]
    assert "run-only.test" not in hosts
    assert out["api_endpoints_run_scope_only"] >= 1
    # discovered, not tested: never-list, inventory exclusion, third-party
    reasons = {d["url"]: d["reason"] for d in meta["discovered_not_tested"]}
    assert "never a scan target" in reasons["http://169.254.169.254/latest/meta-data/iam"]
    assert "out of scope" in reasons["https://legacy.example.test/api/v1/export"]
    assert reasons["https://graph.facebook.com/v12.0/me"].startswith("third-party")
    assert "169.254.169.254" not in out["in_scope_hosts"]

    cells = tools._engagement_brain["coverage_cells"]
    web = [c for c in cells if c["vector"] == "web"]
    order = [c for c in web if c["path"] == "/api/v2/orders/{orderId}"]
    kinds = {(c["test_type"], c["parameter"]) for c in order}
    assert {("surface_review", "endpoint"), ("authz", "endpoint"), ("authz", "path:orderId"),
            ("input_boundary", "path:orderId"), ("input_boundary", "query:callback_url"),
            ("ssrf", "query:callback_url")} <= kinds
    assert all(c["method"] == "GET" and c["host"] == "api.example.test" for c in order)
    assert all(c["source"] == "android_static" for c in web)
    assert not any(c["host"] in ("legacy.example.test", "169.254.169.254", "graph.facebook.com")
                   for c in web)
    assert any(c["host"] == "run-only.test" for c in web)
    # unknown method: GET cell, noted
    assert any("HTTP method not known" in c["reason"] for c in web)

    again = _ingest(tools)
    assert again["coverage_cells_added"] == 0 and again["endpoint_assets_created"] == 0


def test_ingest_seeds_depth_cells_and_annotates_review_cells(maker):
    tools = _tools()
    _ingest(tools)
    cells = [c for c in tools._engagement_brain["coverage_cells"] if c["vector"] != "web"]
    by_type = {}
    for c in cells:
        by_type.setdefault(c["test_type"], []).append(c)
    crypto = [c for c in by_type["weak_crypto"] if c["method"] == "REVIEW"][0]
    assert "ecb_mode in com.example.shop.Crypto.run" in crypto["reason"]
    assert "framework flutter" in crypto["reason"]
    assert any(a.get("issue") == "static_key" for a in crypto["code_anchors"])
    webview = [c for c in by_type["webview"] if c["vector"] == "android_static"][0]
    assert webview["code_anchors"]
    tls = by_type["insecure_tls"]
    assert {c["vector"] for c in tls} == {"android_static", "device"}
    assert {"runtime_exec", "implicit_intent", "sms_telephony", "task_hijacking",
            "backup_rules"} <= set(by_type)
    paths = {c["path"] for c in cells}
    assert "/signing/debug_certificate" in paths
    assert "/fileprovider/com.example.shop.fileprovider" in paths
    assert any(p.startswith("/metadata/com.example.API_KEY/") for p in paths)
    assert all(c["specialist"] in ("mobile_static", "mobile_device") for c in cells)


def test_endpoint_cells_capped_and_flag_off(maker, monkeypatch):
    from app.services.agent import android_depth

    monkeypatch.setattr(android_depth, "MAX_ENDPOINT_CELLS", 3)
    tools = _tools()
    out = _ingest(tools)
    assert out["depth_cells_omitted"] > 0 and "not seeded (cap reached)" in out["note"]
    assert len([c for c in tools._engagement_brain["coverage_cells"] if c["vector"] == "web"]) == 3

    monkeypatch.setattr(settings, "AGENT_ANDROID_API_ENDPOINTS", False)
    tools2 = _tools()
    tools2._assessment_scope = set()
    with maker() as db:
        db.query(Asset).filter(Asset.asset_type == AssetType.API_ENDPOINT).delete()
        db.commit()
    out = _ingest(tools2)
    assert out["api_endpoints_in_scope"] == 0
    assert not [c for c in tools2._engagement_brain["coverage_cells"] if c["vector"] == "web"]
    with maker() as db:
        assert db.query(Asset).filter(Asset.asset_type == AssetType.API_ENDPOINT).count() == 0


def test_scope_unreadable_fails_closed(maker, monkeypatch):
    from app.services import target_scope

    monkeypatch.setattr(target_scope.OrgTargetScope, "load",
                        classmethod(lambda cls, *a, **k: (_ for _ in ()).throw(RuntimeError("x"))))
    out = _ingest(_tools())
    assert out["ok"] and out["in_scope_hosts"] == [] and out["api_endpoints_in_scope"] == 0
    with maker() as db:
        assert db.query(Asset).filter(Asset.asset_type == AssetType.API_ENDPOINT).count() == 0


# ------------------------------------------------------ 4. device playbook


def test_device_playbook_pack_and_visibility(monkeypatch):
    from app.services.agent import adb_access, android_playbook
    from app.services.agent.prompts import get_phase_tools
    from app.services.agent.skill_md import list_skill_packs, load_skill_md
    from app.services.agent.specialist_skills import skill_pack_for

    assert "android_device" in list_skill_packs()
    pack = load_skill_md("android_device")
    body = pack["body"]
    for needle in ("When device access is off", "exported_component", "provider_access", "deeplink",
                   "webview", "insecure_storage", "backup_rules", "insecure_logging", "Cleanup",
                   "record_surface_coverage"):
        assert needle in body

    monkeypatch.setattr(adb_access, "enabled", lambda: False)
    assert not android_playbook.visible() and android_playbook.lead_block() == ""
    assert "When device access is off" not in skill_pack_for("mobile_device")
    assert "Android device playbook" not in get_phase_tools("informational")

    monkeypatch.setattr(adb_access, "enabled", lambda: True)
    assert android_playbook.visible()
    assert "When device access is off" in skill_pack_for("mobile_device")
    assert "When device access is off" in skill_pack_for("mobile_static")
    assert "When device access is off" not in skill_pack_for("xss")
    assert "Android device playbook" in get_phase_tools("informational")

    monkeypatch.setattr(settings, "AGENT_ANDROID_DEVICE_PLAYBOOK", False)
    assert not android_playbook.visible()


def test_api_roots_preferred_over_bare_origins():
    out = endpoints.build_endpoints(["https://www.example.test/", "https://api.example.test/v1/"],
                                    path_strings=["/api/v2/items/{id}", "orders/{id}/api"])
    assert out["bases"] == ["https://api.example.test/v1/"]
    urls = {e["url"] for e in out["endpoints"]}
    assert "https://api.example.test/v1/orders/{id}/api" in urls
    assert "https://api.example.test/api/v2/items/{id}" in urls
    assert not any(u.startswith("https://www.example.test/api") for u in urls)
