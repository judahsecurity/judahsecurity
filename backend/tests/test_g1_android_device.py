"""g1: Android risk classes (logging, storage, crypto, WebView, native code)
and device-aware coverage gating."""

import json

import pytest

from tests.android_apk_builder import apk, axml, dex, sample_manifest


def _signal_apk(*, with_native=True, native_secret=""):
    members = {
        "AndroidManifest.xml": axml(sample_manifest(debuggable=False)),
        "classes.dex": dex([
            "Landroid/util/Log;", "printStackTrace", "getExternalStorageDirectory",
            "Landroid/webkit/WebView;", "addJavascriptInterface", "setJavaScriptEnabled",
            "AES/ECB/PKCS5Padding", "MD5", "Ljava/util/Random;", "loadLibrary",
            "Lcom/example/Plain;",
        ]),
    }
    if with_native:
        members["lib/arm64-v8a/libcore.so"] = (b"\x7fELF\x00\x00" + b"junk" * 4 + b"\x00"
                                              + native_secret.encode() + b"\x00" * 8)
    return apk(members)


def test_surface_reports_code_signals_and_native_secrets():
    from app.services.android.surface import extract_surface, summarize

    secret = "AI" + "za" + "Sy" + "B" * 33
    surface = extract_surface(_signal_apk(native_secret="key=" + secret))
    signals = {risk: {m["marker"] for m in found}
               for risk, found in surface["code_signals"].items()}
    assert {"android.util.Log", "printStackTrace"} <= signals["insecure_logging"]
    assert "external storage (legacy path)" in signals["insecure_storage"]
    assert {"AES/ECB", "MD5", "java.util.Random"} <= signals["weak_crypto"]
    assert {"WebView", "addJavascriptInterface"} <= signals["webview"]
    assert "System.loadLibrary" in signals["native_code"]
    assert any("lib/arm64-v8a/libcore.so" in s["sources"] for s in surface["secrets"])
    assert secret not in json.dumps(surface)
    assert "webview" in summarize(surface)["code_signals"]


def test_plain_apk_has_no_code_signals():
    from app.services.android.surface import extract_surface

    surface = extract_surface(apk({
        "AndroidManifest.xml": axml(sample_manifest(debuggable=False)),
        "classes.dex": dex(["Lcom/example/Plain;", "hello world string"]),
    }))
    assert surface["code_signals"] == {}


def _brain():
    from app.services.agent.engagement_brain import engagement_brain_from_dict

    return engagement_brain_from_dict({"target": "https://shop.example.test"})


def test_seed_review_cells_per_class():
    from app.services.agent.coverage_cells import ANDROID_TEST_TYPES, seed_android_coverage_cells
    from app.services.android.surface import extract_surface

    brain = _brain()
    cells = seed_android_coverage_cells(brain, extract_surface(_signal_apk()))
    by = {}
    for cell in cells:
        by.setdefault(cell["test_type"], set()).add(cell["vector"])
    for risk in ("insecure_logging", "insecure_storage", "webview"):
        assert by[risk] == {"android_static", "device"}, risk
    assert by["weak_crypto"] == {"android_static"}
    assert by["native_code"] == {"android_static"}
    assert "android_static" in by["hardcoded_secret"]
    assert set(by) <= set(ANDROID_TEST_TYPES) and len(ANDROID_TEST_TYPES) == 10
    again = seed_android_coverage_cells(brain, extract_surface(_signal_apk()))
    assert again == []
    # without markers: runtime classes get only the device cell; no native cell
    plain = _brain()
    plain_cells = seed_android_coverage_cells(plain, extract_surface(apk({
        "AndroidManifest.xml": axml(sample_manifest(debuggable=False)),
        "classes.dex": dex(["Lcom/example/Plain;"]),
    })))
    kinds = {(c["test_type"], c["vector"]) for c in plain_cells}
    assert ("webview", "device") in kinds and ("webview", "android_static") not in kinds
    assert ("weak_crypto", "android_static") in kinds
    assert not any(t == "native_code" for t, _v in kinds)
