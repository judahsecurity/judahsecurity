"""Live check of the jadx MCP sidecar through Prowl's real MCP container path (b1, P52).

Skipped unless PROWL_LIVE_DOCKER=1. Needs a Docker daemon, `docker compose`,
the sandbox images from ``test_live_docker_sandbox.py`` and the sidecar image:

    docker build -t prowl-mcp-rea:1 deploy/mcp-rea

(override with PROWL_LIVE_REA_IMAGE). Nothing is pulled or built here.

Path exercised: ``ASMToolsManager.re_decompile`` -> P22 ``mcp_registry`` ->
the ``rea`` template profile (``AGENT_MCP_CONTAINERS``) -> probe-egress relay
-> docker-backend dispatcher -> a no-network stdio container running
``deploy/mcp-rea/server.py`` and jadx. Inputs (a DEX-backed APK and a JAR)
are built in-test; the JAR is compiled with ``javac`` when one is on PATH,
otherwise written by hand.
"""

from __future__ import annotations

import asyncio
import json
import os
import shutil
import subprocess
import zipfile
from io import BytesIO

import pytest

from tests import android_apk_builder as apkb
from tests.test_live_docker_sandbox import (
    EGRESS_IMAGE,
    REPO,
    RUNNER_IMAGE,
    Stack,
    _docker,
    _healthy,
    _inspect,
    _labelled,
    _require_images,
    _tokens,
    _wait,
)

pytestmark = pytest.mark.skipif(os.environ.get("PROWL_LIVE_DOCKER") != "1",
                                reason="live Docker test (set PROWL_LIVE_DOCKER=1)")

REA_IMAGE = os.environ.get("PROWL_LIVE_REA_IMAGE", "prowl-mcp-rea:1")
ORG, OTHER_ORG, SESSION = 1, 2, "live-rea-sess"
API_CLASS = "com.example.shop.net.Config"
JAR_CLASS = "com.example.shop.Api"


def _jar(tmp_path) -> tuple:
    """A JAR with one class; (bytes, how it was built)."""
    javac = shutil.which("javac")
    if javac:
        src = tmp_path / "src" / "com" / "example" / "shop"
        src.mkdir(parents=True)
        (src / "Api.java").write_text(
            "package com.example.shop;\n"
            "public class Api {\n"
            "    public static final String BASE = \"https://api.shop.example/v1\";\n"
            "    public String login(String user) { return BASE + \"/login?u=\" + user; }\n"
            "}\n")
        out = tmp_path / "classes"
        done = subprocess.run([javac, "--release", "8", "-nowarn", "-d", str(out), str(src / "Api.java")],
                              capture_output=True, text=True, timeout=120)
        if done.returncode == 0:
            data = (out / "com" / "example" / "shop" / "Api.class").read_bytes()
            how = "javac"
        else:
            data, how = None, ""
    else:
        data, how = None, ""
    if data is None:
        data = apkb.class_file(JAR_CLASS, {"BASE": "https://api.shop.example/v1"})
        how = "hand-built class file"
    buf = BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("com/example/shop/Api.class", data)
    return buf.getvalue(), how


def _apk() -> bytes:
    return apkb.apk({
        "AndroidManifest.xml": apkb.axml(apkb.sample_manifest()),
        "classes.dex": apkb.dex_class(API_CLASS, {"API_BASE": "https://api.shop.example/v1",
                                                  "TOKEN_HEADER": "X-Shop-Token"}),
    })


@pytest.fixture(scope="module")
def rea_stack():
    _require_images(EGRESS_IMAGE, RUNNER_IMAGE, REA_IMAGE)
    env = {**_tokens(), "PROBE_RUNNER_IMAGE": RUNNER_IMAGE,
           "PROBE_DOCKER_NETWORK": "prowl_liverea_probe_net", "PROBE_WORKER_IDLE_SECONDS": "300"}
    lab = REPO / "backend" / "tests" / "fixtures" / "live_docker" / "lab.yml"
    stack = Stack("prowlliverea", [REPO / "docker-compose.yml", REPO / "docker-compose.sandbox-docker.yml", lab],
                  env)
    stack.down()
    try:
        stack.compose("up", "-d", "--no-build", "probe-egress", "probe-runner")
        stack.base = f"http://{stack.ip('probe-egress', f'{stack.project}_asm_network')}:9000"
        _wait(lambda: _healthy(stack.base + "/healthz"), 30, "probe-egress")
        yield stack
    finally:
        stack.down()


@pytest.fixture
def rea_env(rea_stack, monkeypatch, tmp_path):
    from sqlalchemy import create_engine
    from sqlalchemy.orm import sessionmaker
    from sqlalchemy.pool import StaticPool

    from app.core.config import settings
    from app.models.mcp_server_registry import McpServerRegistration
    from app.models.sandbox_control import McpContainerProfile
    from app.services import mcp_registry
    from app.services.agent import device_re_tools as dre
    from app.services.agent import mcp_containers, session_workspace

    monkeypatch.setattr(settings, "AGENT_PROBE_RUNNER_URL", rea_stack.base)
    monkeypatch.setattr(settings, "AGENT_PROBE_RUNNER_TOKEN", rea_stack.env["AGENT_PROBE_RUNNER_TOKEN"])
    monkeypatch.setattr(settings, "AGENT_SANDBOX_REQUIRE_SELFTEST", False, raising=False)
    monkeypatch.setattr(settings, "AGENT_MCP_CONTAINERS", True)
    monkeypatch.setattr(settings, "AGENT_WORKSPACE_DIR", str(tmp_path / "ws"))
    engine = create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    McpContainerProfile.__table__.create(engine)
    McpServerRegistration.__table__.create(engine)
    factory = sessionmaker(bind=engine)
    monkeypatch.setattr(mcp_registry, "_session", factory)
    template = mcp_containers.template("rea")
    with factory() as db:  # what an admin creates from the "rea" template, in org 1 only
        db.add(McpContainerProfile(organization_id=ORG, name=template["name"], image=REA_IMAGE,
                                   command=template["command"], memory_mb=template["memory_mb"],
                                   enabled=True, allowed_specialists=["*"]))
        db.commit()
    facts = []
    monkeypatch.setattr(dre, "_fact", lambda org, s, summary, ev, detail: facts.append((org, summary, ev)) or 1)
    jar, how = _jar(tmp_path)
    for org in (ORG, OTHER_ORG):
        session_workspace.write_file(org, SESSION, "app.apk", _apk())
        session_workspace.write_file(org, SESSION, "app.jar", jar)
    return {"facts": facts, "jar_built_with": how}


def _run(org: int, coro_factory):
    from app.services.agent.tools import ASMToolsManager, current_organization_id, current_session_id

    async def go():
        manager = ASMToolsManager()
        manager._memory_context = lambda: (org, SESSION)
        tokens = (current_session_id.set(SESSION), current_organization_id.set(org))
        try:
            out = json.loads(await coro_factory(manager))
            if out.get("evidence_id"):  # read it back in the same session context
                from app.services.agent.evidence_store import evidence_store

                out["_evidence"] = evidence_store(manager).read(out["evidence_id"])
            return manager, out
        finally:
            current_session_id.reset(tokens[0])
            current_organization_id.reset(tokens[1])

    return asyncio.run(go())


def _manifest_and_cross_org() -> dict:
    """jadx's resource pass on the APK (direct registry calls), and org 2
    naming org 1's server directly."""
    import base64

    from app.services import mcp_registry
    from app.services.agent import device_re_tools as dre
    from app.services.agent import session_workspace
    from app.services.agent.tools import current_session_id

    token = current_session_id.set(SESSION)
    try:
        data = session_workspace.read_file(ORG, SESSION, "app.apk")["data"]

        def call(tool, args):
            return dre._mcp_json(mcp_registry.call(ORG, "ctr-rea", tool, args))

        job = call("upload", {"data_b64": base64.b64encode(data).decode()})["job"]
        call("open", {"job": job})
        manifest = call("manifest", {"job": job})["manifest"]
        call("close", {"job": job})
        try:
            mcp_registry.call(OTHER_ORG, "ctr-rea", "classes", {"job": job})
            cross = "REACHED"
        except Exception as exc:  # noqa: BLE001 - any refusal is fine
            cross = f"refused: {exc}"
        return {"manifest": manifest, "cross_org": cross}
    finally:
        current_session_id.reset(token)


def test_re_decompile_through_the_rea_container(rea_env, capsys):
    from app.services.agent import sandbox_jobs, session_workspace
    try:
        _manager, apk = _run(ORG, lambda m: m.re_decompile(path="app.apk", classes=[API_CLASS],
                                                          filter="com.example", pattern="https://"))
        assert apk["ok"], apk
        assert apk["server"] == "ctr-rea" and apk["opened"]["kind"] == "apk"
        assert API_CLASS in apk["classes"]["classes"]
        source = apk["decompiled"][0]["source"]
        assert "package com.example.shop.net;" in source
        assert 'public static final String API_BASE = "https://api.shop.example/v1";' in source
        assert any(h["class"] == API_CLASS for h in apk["search"]["hits"])
        # Evidence and the fact citing it; the decompiled source is in the workspace.
        assert apk["evidence_id"] and apk["_evidence"]["kind"] == "re_decompile"
        assert API_CLASS in json.dumps(apk["_evidence"])
        assert rea_env["facts"][-1][0] == ORG and rea_env["facts"][-1][2] == apk["evidence_id"]
        sha = apk["opened"]["sha256"][:12]
        saved = session_workspace.read_file(ORG, SESSION, f"artifacts/re/{sha}/jadx/{API_CLASS}.java")
        assert b"API_BASE" in saved["data"]

        _m, jar = _run(ORG, lambda m: m.re_decompile(path="app.jar", classes=[JAR_CLASS]))
        assert jar["ok"] and jar["opened"]["kind"] == "jar", jar
        jar_source = jar["decompiled"][0]["source"]
        assert "public class Api" in jar_source and "https://api.shop.example/v1" in jar_source
        assert jar["evidence_id"] and jar["evidence_id"] != apk["evidence_id"]

        # Hardening of the container that served both calls.
        containers = _labelled("mcp")
        assert len(containers) == 1
        info = _inspect(containers[0])
        host = info["HostConfig"]
        assert info["Config"]["Image"] == REA_IMAGE and info["Config"]["User"] == "65534:65534"
        assert host["NetworkMode"] == "none" and host["ReadonlyRootfs"] is True
        assert host["CapDrop"] == ["ALL"] and not host["CapAdd"] and host["Privileged"] is False
        assert host["SecurityOpt"] == ["no-new-privileges"] and not info["Mounts"]
        probe = _docker("exec", containers[0], "python3", "-I", "-c",
                        "import os, socket\n"
                        "print('uid', os.getuid())\n"
                        "print('caps', [l.split()[1] for l in open('/proc/self/status') if l.startswith('CapEff')][0])\n"
                        "try:\n    open('/opt/x', 'w'); print('rootfs writable')\n"
                        "except OSError as e:\n    print('rootfs', e.strerror)\n"
                        "try:\n    socket.create_connection(('1.1.1.1', 443), timeout=3); print('net REACHED')\n"
                        "except OSError as e:\n    print('net', e.strerror)\n"
                        "print('ifaces', sorted(os.listdir('/sys/class/net')))")
        assert "uid 65534" in probe and "caps 0000000000000000" in probe
        assert "rootfs Read-only file system" in probe and "net REACHED" not in probe
        assert "ifaces ['lo']" in probe

        # Org scoping: org 2 has no rea profile, so it never reaches the container.
        _m, other = _run(OTHER_ORG, lambda m: m.re_decompile(path="app.apk", classes=[API_CLASS]))
        assert other["ok"] and "not available" in other["decompiler"] and "server" not in other
        assert other["kind"] == "apk"  # the pure-Python fallback ran instead
        assert len(_labelled("mcp")) == 1
        manifest = _manifest_and_cross_org()
        assert 'package="com.example.shop"' in manifest["manifest"]
        assert manifest["cross_org"].startswith("refused:")

        with capsys.disabled():
            print("\n[live rea] jar built with:", rea_env["jar_built_with"])
            print("[live rea] apk:", json.dumps({k: apk[k] for k in ("server", "evidence_id", "opened")}))
            print("[live rea] apk classes:", apk["classes"])
            print("[live rea] apk search hits:", apk["search"]["hits"])
            print("[live rea] apk source:\n" + source)
            print("[live rea] jar source:\n" + jar_source)
            print("[live rea] container:", containers[0][:12], probe.replace("\n", "; "))
            print("[live rea] org 2:", other["decompiler"])
            print("[live rea] org 2 direct registry call:", manifest["cross_org"])
            print("[live rea] manifest (head):", manifest["manifest"][:300].replace("\n", " "))
    finally:
        asyncio.run(sandbox_jobs.cancel(session_id=SESSION, end_session=True))
    _wait(lambda: not _labelled("mcp"), 20, "MCP container removal")
