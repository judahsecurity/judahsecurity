"""APK depth: split bundles, FileProvider paths, cross-platform frameworks."""

import io
import zipfile

from app.services.agent.android_surface import HERMES_MAGIC, analyze_apk, compact_summary

MANIFEST = (b'<manifest package="com.shop.app"><application android:allowBackup="false">'
            b'</application></manifest>')
PATHS = (b'<paths><root-path name="all" path=""/><files-path name="docs" path="docs/"/>'
         b'<external-path name="ext" path="."/></paths>')


def _apk(members):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        for name, data in members.items():
            zf.writestr(name, data)
    return buf.getvalue()


def test_file_provider_paths_and_broad_risk():
    surface = analyze_apk(_apk({"AndroidManifest.xml": MANIFEST, "res/xml/file_paths.xml": PATHS}))
    paths = {(p["type"], p["broad"]) for p in surface["file_provider_paths"]}
    assert ("root-path", True) in paths and ("files-path", False) in paths
    assert ("external-path", True) in paths
    assert any(r["kind"] == "file_provider_broad" for r in surface["risks"])


def test_frameworks_are_detected():
    surface = analyze_apk(_apk({
        "AndroidManifest.xml": MANIFEST,
        "lib/arm64-v8a/libflutter.so": b"\x7fELF",
        "assets/index.android.bundle": HERMES_MAGIC + b"rest",
        "lib/arm64-v8a/libunity.so": b"\x7fELF",
    }))
    names = {f["name"] for f in surface["frameworks"]}
    assert {"flutter", "react_native_hermes", "unity"} <= names
    plain = analyze_apk(_apk({"AndroidManifest.xml": MANIFEST,
                              "assets/index.android.bundle": b"var api='/v1/orders';"}))
    assert [f["name"] for f in plain["frameworks"]] == ["react_native"]
    assert "frameworks" in compact_summary(plain)
    web = analyze_apk(_apk({"AndroidManifest.xml": MANIFEST, "assets/capacitor.config.json": b"{}",
                            "assets/public/index.html": b"<html>"}))
    assert [f["name"] for f in web["frameworks"]] == ["capacitor"]


def test_split_bundle_analyses_the_base_apk():
    base = _apk({"AndroidManifest.xml": MANIFEST, "res/xml/file_paths.xml": PATHS})
    split = _apk({"lib/arm64-v8a/libfoo.so": b"x"})
    bundle = _apk({"base.apk": base, "split_config.arm64_v8a.apk": split, "toc.pb": b"x"})
    surface = analyze_apk(bundle)
    assert surface["split_bundle"]["base"] == "base.apk"
    assert surface["split_bundle"]["splits"] == ["split_config.arm64_v8a.apk"]
    assert surface["apk"]["size"] == len(base)              # the base APK was analysed
    assert surface["split_bundle"]["bundle"]["size"] == len(bundle)
    assert surface["file_provider_paths"]
    assert "split_bundle" in compact_summary(surface)
