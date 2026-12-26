"""Tools the backend runs for David: uploads, APK, Ghidra and passive bbot."""

import io
import zipfile

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from app.api.routes import david as david_routes
from app.services import david_bridge, david_tools
from app.services.agent import bbot_recon, ghidra_headless, session_artifacts

TOKEN = "t" * 32


@pytest.fixture
def run(monkeypatch, tmp_path):
    monkeypatch.setenv("AGENT_ARTIFACT_DIR", str(tmp_path / "artifacts"))
    monkeypatch.setenv("AEGIS_EVIDENCE_DIR", str(tmp_path / "evidence"))
    monkeypatch.setattr(david_bridge, "_runs", {})
    r = david_bridge.DavidRun(session_id="s1", organization_id=3, user_id=7, token=TOKEN)
    david_bridge._runs["s1"] = r
    return r


@pytest.fixture
def client(run):
    app = FastAPI()
    app.include_router(david_routes.router)
    return TestClient(app)


def call(client, tool, args=None, token=TOKEN, session="s1"):
    return client.post(f"/agent/david/tools/{session}", json={"tool": tool, "args": args or {}},
                       headers={"X-David-Run-Token": token})


def apk() -> bytes:
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w") as z:
        z.writestr("AndroidManifest.xml",
                   '<manifest xmlns:android="http://schemas.android.com/apk/res/android" '
                   'package="com.shop"><application android:debuggable="true"/></manifest>')
        z.writestr("assets/config.json", '{"api": "https://api.shop.example.com/v1/orders"}')
        z.writestr("lib/arm64-v8a/libshop.so", b"\x7fELF native")
    return out.getvalue()


def upload(org=3, session="s1", data=None, kind="apk", name="shop.apk"):
    return session_artifacts.save_bytes(org, session, data or apk(), filename=name,
                                        kind=kind)["artifact_id"]


def test_only_the_runs_token_opens_the_tools(client):
    for response in (call(client, "list_uploads", token="wrong"),
                     call(client, "list_uploads", token=""),
                     call(client, "list_uploads", session="s2")):
        assert response.status_code == 404
        assert response.json()["detail"] == "Unknown run"
    assert call(client, "delete_everything").json()["ok"] is False


def test_a_run_sees_only_its_own_sessions_uploads(client):
    mine = upload()
    others = [upload(org=4), upload(session="s9")]
    listed = call(client, "list_uploads").json()["uploads"]
    assert [u["upload_id"] for u in listed] == [mine]
    for foreign in others + ["../../etc/passwd", ""]:
        reply = call(client, "analyze_apk", {"upload_id": foreign}).json()
        assert reply["ok"] is False


def test_analyze_apk_returns_the_surface(client):
    result = call(client, "analyze_apk", {"upload_id": upload()}).json()["result"]
    assert result["app"]["package"] == "com.shop"
    assert "api.shop.example.com" in [h["host"] for h in result["hosts"]]
    assert result["native_libs"][0]["path"] == "lib/arm64-v8a/libshop.so"
    assert result["file"]["filename"] == "shop.apk"


def test_a_missing_engine_is_reported_as_not_installed(client, monkeypatch):
    monkeypatch.setattr(ghidra_headless, "status", lambda: {"installed": False})
    monkeypatch.setattr(bbot_recon, "bbot_binary", lambda: None)
    for tool, args in (("analyze_binary", {"upload_id": upload()}),
                       ("bbot_recon", {"targets": ["example.com"], "scope": ["*.example.com"]})):
        reply = call(client, tool, args).json()
        assert (reply["ok"], reply["installed"]) == (False, False), tool


def test_analyze_binary_reads_one_library_of_an_apk(client, monkeypatch):
    seen = []

    async def analyze(path, *, timeout):
        assert timeout == 900
        seen.append(path.read_bytes())
        return {"ok": True, "installed": True, "export": {
            "strings": [{"value": "https://api.example.com/x", "address": "1"}]}}

    monkeypatch.setattr(ghidra_headless, "status", lambda: {"installed": True})
    monkeypatch.setattr(ghidra_headless, "analyze", analyze)
    uid = upload()
    reply = call(client, "analyze_binary",
                 {"upload_id": uid, "member": "lib/arm64-v8a/libshop.so"}).json()
    assert reply["result"]["urls"] == ["https://api.example.com/x"]
    assert seen == [b"\x7fELF native"]

    assert "member" in call(client, "analyze_binary", {"upload_id": uid}).json()["error"]
    missing = call(client, "analyze_binary", {"upload_id": uid, "member": "../x"}).json()
    assert missing["ok"] is False
    monkeypatch.setattr(ghidra_headless, "MAX_BINARY_BYTES", 4)
    large = call(client, "analyze_binary",
                 {"upload_id": uid, "member": "lib/arm64-v8a/libshop.so"}).json()
    assert "larger" in large["error"]
    assert len(seen) == 1


PARSED = {"in_scope": [{"type": "DNS_NAME", "host": "a.example.com"}],
          "intel": [{"type": "DNS_NAME", "host": "cdn.other.net"}], "skipped": 0}


@pytest.fixture
def bbot_calls(monkeypatch):
    calls = []

    async def run_bbot(targets, **kwargs):
        calls.append((targets, kwargs))
        return {"ok": True, "installed": True, "targets": targets, "timed_out": False,
                "parsed": PARSED}

    monkeypatch.setattr(bbot_recon, "run_bbot", run_bbot)
    return calls


def test_bbot_presets(client, bbot_calls):
    base = {"targets": ["example.com"], "scope": ["*.example.com"], "exclude": ["x.example.com"]}
    result = call(client, "bbot_recon", base).json()["result"]
    assert result["events"] == PARSED["in_scope"]
    assert result["intel"]["sample_hosts"] == ["cdn.other.net"] and result["evidence_id"]

    web = {**base, "preset": "web-basic", "mode": "active", "rate_limit": 5,
           "timeout": 99999}
    assert call(client, "bbot_recon", web).json()["ok"]
    assert call(client, "bbot_recon", {**web, "allow_writes": True}).json()["ok"]
    passive, held, free = (kwargs for _targets, kwargs in bbot_calls)
    assert passive["preset"] == "subdomain-enum" and passive["blacklist"] == ["x.example.com"]
    assert (passive["rate_limit"], passive["exclude_modules"], passive["timeout"]) == (0, (), 900)
    assert held["exclude_modules"] == bbot_recon.WRITING_MODULES
    assert held["rate_limit"] == 5 and held["timeout"] == 3600
    assert free["exclude_modules"] == ()


def test_active_bbot_needs_a_rate_and_every_exclusion(client, bbot_calls):
    web = {"targets": ["example.com"], "scope": ["example.com"], "preset": "web-basic",
           "mode": "active"}
    assert "rate limit" in call(client, "bbot_recon", web).json()["error"]
    many = {**web, "rate_limit": 5, "exclude": [f"h{n}.example.com" for n in range(51)]}
    assert "excluded hosts" in call(client, "bbot_recon", many).json()["error"]
    assert not bbot_calls


def test_bbot_refuses_a_target_outside_the_scope(client, monkeypatch):
    monkeypatch.setattr(bbot_recon, "bbot_binary", lambda: "/bin/false")
    reply = call(client, "bbot_recon", {"targets": ["other.net"], "scope": ["*.example.com"]}).json()
    assert reply["ok"] is False and "outside" in reply["error"]


def test_find_subdomains_merges_sources_and_survives_one_failing(client, monkeypatch):
    from app.services.mcp import server

    class Fake:
        crt = {"success": False, "error": "crt.sh returned HTTP 503"}

        async def _execute_subfinder(self, args):
            assert args == "-d example.com -silent"
            return {"success": True, "output": "API.example.com\nnotexample.com\n"}

        async def _execute_crtsh(self, domain):
            return self.crt

    monkeypatch.setattr(server, "get_mcp_server", lambda: Fake())
    args = {"domain": "example.com", "scope": ["*.example.com"]}
    result = call(client, "find_subdomains", args).json()["result"]
    assert result["hosts"] == ["api.example.com"]
    assert result["failed"] == {"crt.sh": "crt.sh returned HTTP 503"}
    for bad in ("other.net", "example.com -o /tmp/x"):
        assert call(client, "find_subdomains", {**args, "domain": bad}).json()["ok"] is False


def test_only_hosts_of_the_analysed_file_become_assets(client, monkeypatch):
    from app.services.agent import tools

    added = []

    class Manager:
        def add_asset(self, value, description=None):
            added.append((tools.get_tenant_context(), value))
            return "Asset added: id=1"

    monkeypatch.setattr(tools, "ASMToolsManager", Manager)
    args = {"upload_id": upload(), "hosts": ["api.shop.example.com"]}
    assert "analyse" in call(client, "register_assets", args).json()["error"]
    call(client, "analyze_apk", {"upload_id": args["upload_id"]})
    foreign = call(client, "register_assets", {**args, "hosts": ["evil.net"]}).json()
    assert foreign["ok"] is False and not added
    assert call(client, "register_assets", args).json()["result"]["assets"][0]["host"] == args["hosts"][0]
    assert added == [((7, 3), "api.shop.example.com")]


def test_results_are_kept_as_the_sessions_evidence(client, run):
    result = call(client, "analyze_apk", {"upload_id": upload()}).json()["result"]
    from app.services.agent.evidence_store import evidence_store

    record = evidence_store(run).records[result["evidence_id"]]
    assert record["kind"] == "android_surface"
    assert record["payload"]["app"]["package"] == "com.shop"


@pytest.mark.asyncio
async def test_one_analysis_at_a_time_and_the_lock_is_released(run, monkeypatch):
    run.engine_busy = True
    reply = await david_tools.run_tool("s1", TOKEN, "analyze_binary", {"upload_id": "x"})
    assert "still going" in reply["error"] and run.engine_busy
    run.engine_busy = False

    async def broken(_run, _args):
        raise RuntimeError("secret detail")

    monkeypatch.setitem(david_tools._TOOLS, "analyze_binary", broken)
    reply = await david_tools.run_tool("s1", TOKEN, "analyze_binary", {})
    assert reply == {"ok": False, "error": "analyze_binary failed on the server"}
    assert not run.engine_busy
