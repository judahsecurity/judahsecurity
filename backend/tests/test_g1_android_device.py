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


# ------------------------------------------------------------ device gating


def _device_cells_brain():
    from app.services.agent.coverage_cells import seed_android_coverage_cells
    from app.services.android.surface import extract_surface

    brain = _brain()
    seed_android_coverage_cells(brain, extract_surface(_signal_apk()))
    for cell in brain.coverage_cells:
        if not cell.get("requires_device"):
            cell["status"] = "tested_clean"
    return brain


def test_device_cells_block_only_with_a_device_and_respect_waivers():
    from app.services.agent.engagement_brain import coverage_progress

    brain = _device_cells_brain()
    host = brain.coverage_cells[0]["host"]
    off = coverage_progress(brain, device_state={"device": False})
    assert off["device_open_cell_count"] > 0 and off["blocking_open_cell_count"] == 0
    assert off["device_configured"] is False
    assert "not blocking" in off["summary"]
    on = coverage_progress(brain, device_state={"device": True, "waived_hosts": frozenset()})
    assert on["ready_to_complete_coverage"] is False
    assert on["device_blocking_open_cell_count"] == on["device_open_cell_count"] > 0
    assert on["blocking_open_cell_count"] == on["device_blocking_open_cell_count"]
    waived = coverage_progress(brain, device_state={"device": True,
                                                    "waived_hosts": frozenset({host})})
    assert waived["device_blocking_open_cell_count"] == 0
    assert waived["device_waived_open_cell_count"] == on["device_open_cell_count"]


def test_device_gate_state_needs_adb_access_and_an_enabled_endpoint(monkeypatch):
    from sqlalchemy import create_engine
    from sqlalchemy.orm import sessionmaker
    from sqlalchemy.pool import StaticPool

    import app.models  # noqa: F401
    from app.db.database import Base
    from app.models.agent_adb import AgentAdbEndpoint
    from app.models.agent_engine_memory import AgentCoverageWaiver
    from app.models.asset import Asset, AssetType
    from app.models.organization import Organization
    from app.services.agent import adb_access, device_gate, engine_store

    engine = create_engine("sqlite://", connect_args={"check_same_thread": False},
                           poolclass=StaticPool)
    Base.metadata.create_all(engine, tables=[Organization.__table__, Asset.__table__,
                                             AgentAdbEndpoint.__table__,
                                             AgentCoverageWaiver.__table__])
    make = sessionmaker(bind=engine)
    monkeypatch.setattr("app.db.database.SessionLocal", make)
    monkeypatch.setattr(engine_store, "_session", make)
    device_gate.invalidate()
    db = make()
    db.add(Organization(id=7, name="Acme"))
    db.add(Asset(id=5, organization_id=7, name="shop", value="android:com.example.shop",
                 asset_type=AssetType.APP))
    db.commit()
    monkeypatch.setattr(adb_access, "enabled", lambda: False)
    assert device_gate.load_state(7, "s1")["device"] is False
    monkeypatch.setattr(adb_access, "enabled", lambda: True)
    assert device_gate.load_state(7, "s1")["device"] is False  # no endpoint yet
    db.add(AgentAdbEndpoint(organization_id=7, name="lab", host="10.0.0.9", port=5037,
                            mode="server", enabled=True))
    db.commit()
    state = device_gate.state_for(7, "s1")
    assert state["device"] is True and state["waived_hosts"] == frozenset()
    from app.services.agent.asset_frontier import add_waiver

    add_waiver(7, asset_id=5, reason="no device build of this app", session_id="s1")
    assert device_gate.state_for(7, "s1")["waived_hosts"] == frozenset({"android:com.example.shop"})
    monkeypatch.setattr("app.core.config.settings.AGENT_DEVICE_AWARE_COVERAGE", False)
    assert device_gate.state_for(7, "s1")["device"] is False
    device_gate.invalidate()
    db.close()
