"""E60: static Android surface extraction on synthetic APKs built in-test."""

import json
import zipfile

import pytest

from app.services.android.axml import AXMLError, ResourceTable, parse_axml
from app.services.android.surface import (
    SCHEMA,
    SurfaceError,
    dex_strings,
    extract_surface,
    summarize,
    third_party_sdk,
)
from tests.android_apk_builder import (
    A,
    apk,
    arsc,
    axml,
    dex,
    sample_apk,
    sample_manifest,
    sample_nsc,
)


def _by_name(surface):
    return {c["name"]: c for c in surface["components"]}


def test_manifest_components_and_flags():
    s = extract_surface(sample_apk())
    assert s["schema"] == SCHEMA == "android_surface.v1"
    app = s["app"]
    assert app["package"] == "com.example.shop"
    assert (app["version_code"], app["version_name"]) == ("42", "4.2.0")
    assert (app["min_sdk"], app["target_sdk"]) == (23, 30)
    assert app["label"] == "Example Shop"  # resolved through resources.arsc
    assert app["debuggable"] is True and app["allow_backup"] is True
    assert app["uses_cleartext_traffic"] is True
    assert app["application_class"] == "com.example.shop.ShopApp"
    assert s["permissions"]["requested"] == ["android.permission.INTERNET",
                                             "android.permission.READ_CONTACTS"]
    assert s["permissions"]["declared"][0]["name"] == "com.example.shop.permission.SYNC"

    comps = _by_name(s)
    assert comps["com.example.shop.MainActivity"]["exported_reason"] == "explicit"
    deep = comps["com.example.shop.DeepLinkActivity"]
    assert deep["exported"] is None and deep["exported_effective"] is True
    assert deep["exported_reason"] == "intent_filter_default"
    assert comps["com.example.shop.InternalActivity"]["exported_effective"] is False
    assert comps["com.example.shop.Alias"]["type"] == "activity-alias"
    assert comps["com.example.shop.Alias"]["target_activity"] == "com.example.shop.MainActivity"
    assert comps["com.example.shop.SyncService"]["permission"] == "com.example.shop.permission.SYNC"
    assert comps["com.example.shop.BootReceiver"]["exported_effective"] is True

    providers = {p["name"]: p for p in s["providers"]}
    files = providers["com.example.shop.FilesProvider"]
    assert files["authorities"] == ["com.example.shop.files", "com.example.shop.alt"]
    assert files["grant_uri_permissions"] is True and files["exported_effective"] is True
    assert providers["com.example.shop.PrivateProvider"]["exported_effective"] is False


def test_target_sdk_31_requires_explicit_exported():
    s = extract_surface(sample_apk(target_sdk=33))
    comps = _by_name(s)
    deep = comps["com.example.shop.DeepLinkActivity"]
    assert deep["exported_effective"] is False
    assert deep["exported_reason"] == "missing_explicit_exported"
    assert comps["com.example.shop.MainActivity"]["exported_effective"] is True  # explicit


def test_legacy_provider_default_exported_below_17():
    tree = ("manifest", [("", "package", "com.old")], [
        ("uses-sdk", [(A, "minSdkVersion", 9), (A, "targetSdkVersion", 16)], []),
        ("application", [], [("provider", [(A, "name", ".P"), (A, "authorities", "com.old.p")], [])]),
    ])
    s = extract_surface(apk({"AndroidManifest.xml": axml(tree)}))
    assert s["providers"][0]["exported_effective"] is True
    assert s["providers"][0]["exported_reason"] == "provider_legacy_default"
    # cleartext defaults on below API 28, allowBackup defaults on
    assert s["app"]["effective"]["uses_cleartext_traffic"] is True
    assert s["app"]["effective"]["allow_backup"] is True


def test_deep_links():
    s = extract_surface(sample_apk())
    uris = {d["uri"]: d for d in s["deep_links"]}
    assert set(uris) == {"https://shop.example.test/product*", "shopapp://open"}
    app_link = uris["https://shop.example.test/product*"]
    assert app_link["auto_verify"] is True and app_link["browsable"] is True
    assert app_link["component"] == "com.example.shop.DeepLinkActivity"
    assert uris["shopapp://open"]["auto_verify"] is False


def test_network_security_config_via_manifest_reference():
    nsc = extract_surface(sample_apk())["network_security_config"]
    assert nsc["file"] == "res/xml/network_security_config.xml"
    assert nsc["located_by"] == "manifest_reference"
    assert nsc["base_cleartext"] is False
    assert nsc["cleartext_domains"] == ["legacy.example.test"]
    assert nsc["pinned_domains"] == ["api.example.test"]
    assert nsc["user_ca_trusted"] is True
    pin_domain = next(d for d in nsc["domains"] if d.get("pin_set"))
    assert pin_domain["pin_set"]["expiration"] == "2030-01-01"
    assert pin_domain["pin_set"]["pins"][0]["value"].startswith("7HIpact")


def test_network_security_config_found_by_scan_without_resources():
    data = apk({
        "AndroidManifest.xml": axml(sample_manifest()),
        "res/xml/abc.xml": axml(("PreferenceScreen", [], [])),
        "res/xml/xyz.xml": axml(sample_nsc()),
    })
    s = extract_surface(data)
    assert s["network_security_config"]["file"] == "res/xml/xyz.xml"
    assert s["network_security_config"]["located_by"] == "res_xml_scan"
    assert s["app"]["label"] == "@0x7f010000"  # unresolved reference is reported as-is


def test_hosts_urls_third_party_and_sources():
    s = extract_surface(sample_apk())
    hosts = {h["host"]: h for h in s["hosts"]}
    assert hosts["api.example.test"]["third_party"] is False
    assert hosts["api.example.test"]["sources"] == ["classes.dex"]
    assert hosts["push.example.test"]["sources"] == ["classes2.dex"]
    assert hosts["staging.example.test"]["sources"] == ["assets/config.json"]
    assert hosts["shop.example.test"]["sources"] == ["manifest:deep_link"]
    assert hosts["shopproject.firebaseio.com"]["sdk"] == "firebase"
    assert hosts["graph.facebook.com"]["sdk"] == "facebook"
    assert hosts["sentry.io"]["third_party"] is True
    assert "schemas.android.com" not in hosts  # namespace noise
    assert "ignored.example.test" not in hosts  # binary asset not scanned
    assert "wss://push.example.test/socket" in s["urls"]
    assert third_party_sdk("x.app-measurement.com") == "google_analytics"
    assert third_party_sdk("api.example.test") == ""


def test_secrets_are_redacted_never_raw():
    google_key = "AI" + "za" + "Sy" + "A" * 33
    generic = "test-key-" + "q" * 20
    data = apk({
        "AndroidManifest.xml": axml(sample_manifest()),
        "classes.dex": dex(["k=" + google_key]),
        "assets/app.properties": f'api_key="{generic}"'.encode(),
    })
    s = extract_surface(data)
    kinds = {x["kind"]: x for x in s["secrets"]}
    assert set(kinds) == {"google_api_key", "generic_credential"}
    assert kinds["generic_credential"]["sources"] == ["assets/app.properties"]
    assert kinds["google_api_key"]["redacted"].startswith("[REDACTED sha256:")
    blob = json.dumps(s) + json.dumps(summarize(s))
    assert google_key not in blob and generic not in blob


def test_native_libs_and_summary():
    s = extract_surface(sample_apk())
    assert s["native_libs"]["abis"] == ["arm64-v8a", "armeabi-v7a"]
    assert {lib["name"] for lib in s["native_libs"]["libraries"]} == {"libnative.so"}
    summary = summarize(s)
    assert summary["package"] == "com.example.shop"
    assert {"debuggable", "allow_backup", "uses_cleartext_traffic", "nsc_cleartext",
            "nsc_trusts_user_ca"} <= set(summary["risky_flags"])
    assert summary["counts"]["exported"] == 6
    assert "firebase" in summary["third_party_sdks"]


def test_utf8_pool_and_stripped_attribute_names():
    tree = sample_manifest()
    s8 = extract_surface(apk({"AndroidManifest.xml": axml(tree, utf8=True)}))
    stripped = extract_surface(apk({"AndroidManifest.xml": axml(tree, strip_names=True)}))
    for s in (s8, stripped):
        assert s["app"]["package"] == "com.example.shop"
        assert s["app"]["target_sdk"] == 30
        assert _by_name(s)["com.example.shop.SyncService"]["exported_effective"] is True
        assert len(s["deep_links"]) == 2


def test_resource_table_resolves_strings_and_files():
    table = ResourceTable(arsc({"string": [("app_name", "Shop"), ("other", "x")],
                                "xml": [("nsc", "res/xml/nsc.xml")]}))
    assert table.resolve(0x7F010000) == "Shop"
    assert table.resolve("@0x7f010001") == "x"
    assert table.resolve(0x7F020000) == "res/xml/nsc.xml"
    assert table.name_of(0x7F020000) == "xml/nsc"
    assert table.resolve(0x7F090000) is None


def test_dex_string_table():
    assert dex_strings(dex(["alpha", "https://a.example.test/x", "ünïcode"])) == [
        "alpha", "https://a.example.test/x", "ünïcode"]
    assert dex_strings(b"not a dex") == []


def test_malformed_inputs_raise_cleanly():
    with pytest.raises(SurfaceError):
        extract_surface(b"not a zip")
    with pytest.raises(SurfaceError):
        extract_surface(apk({"classes.dex": dex(["x"])}))  # no manifest
    with pytest.raises(SurfaceError):
        extract_surface(apk({"AndroidManifest.xml": b"\x03\x00\x08\x00\xff\xff\xff\x7f"}))
    with pytest.raises(AXMLError):
        parse_axml(b"\x01\x02")
    good = axml(sample_manifest())
    for cut in (12, 40, len(good) // 2, len(good) - 3):
        with pytest.raises((AXMLError, ValueError)):
            parse_axml(good[:cut])


def test_zip_bomb_ratio_guard_skips_member():
    bomb = b"\x00" * (3 * 1024 * 1024)  # under the size cap, compresses ~1000:1
    data = apk({"AndroidManifest.xml": axml(sample_manifest()), "assets/bomb.json": bomb})
    s = extract_surface(data)
    assert any("compression ratio" in note for note in s["limits"]["notes"])
    assert s["app"]["package"] == "com.example.shop"


def test_member_count_and_size_limits(monkeypatch):
    from app.services.android import surface as mod

    monkeypatch.setattr(mod, "MAX_MEMBERS", 5)
    many = {f"assets/{i}.txt": b"x" for i in range(6)}
    with pytest.raises(SurfaceError, match="members"):
        extract_surface(apk({"AndroidManifest.xml": axml(sample_manifest()), **many}))
    monkeypatch.setattr(mod, "MAX_MEMBERS", 20_000)
    monkeypatch.setattr(mod, "MAX_ASSET", 10)
    s = extract_surface(apk({"AndroidManifest.xml": axml(sample_manifest()),
                             "assets/big.json": b'"https://big.example.test/"' * 5}))
    assert "big.example.test" not in {h["host"] for h in s["hosts"]}
    assert any("exceeds" in note for note in s["limits"]["notes"])
    monkeypatch.setattr(mod, "MAX_APK_BYTES", 100)
    with pytest.raises(SurfaceError, match="larger"):
        extract_surface(sample_apk())


def test_encrypted_member_is_skipped():
    data = bytearray(apk({"AndroidManifest.xml": axml(sample_manifest()),
                          "assets/c.json": b'"https://enc.example.test/"'}, compression=zipfile.ZIP_STORED))
    # Set the encrypted flag on the asset's central directory entry.
    cd = data.rfind(b"PK\x01\x02")
    data[cd + 8] |= 0x01
    s = extract_surface(bytes(data))
    assert any("encrypted" in note for note in s["limits"]["notes"])
