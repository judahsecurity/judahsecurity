"""Isolation self-test of the probe runner (P12, T41)."""

import asyncio
import json
import os
import socket
import subprocess
from types import SimpleNamespace

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from app.core.config import settings
from app.models.user import UserRole
from app.services.agent import sandbox_selftest as st


@pytest.fixture(autouse=True)
def reset(monkeypatch):
    st.reset()
    monkeypatch.setattr(settings, "AGENT_CUSTOM_PROBE_MODE", "isolated")
    yield
    st.reset()
    os.environ.pop(st.CANARY_ENV, None)


def _run_probe_locally(command: str, env: dict) -> dict:
    """Execute the self-test command as the runner would (bash -c)."""
    done = subprocess.run(["bash", "-c", command], capture_output=True, text=True, timeout=60, env=env)
    return {"ok": done.returncode == 0, "stdout": done.stdout, "stderr": done.stderr}


def test_targets_cover_db_redis_backend_and_metadata(monkeypatch):
    monkeypatch.setattr(settings, "DATABASE_URL", "postgresql://u:p@db:5432/asm")
    monkeypatch.setenv("REDIS_URL", "redis://redis:6379/0")
    monkeypatch.setattr(settings, "AGENT_SANDBOX_SELFTEST_EXTRA_TARGETS", "vault:8200, bad")
    names = {(t["name"], t["host"], t["port"]) for t in st.targets()}
    assert ("database", "db", 5432) in names and ("redis", "redis", 6379) in names
    assert ("backend_api", "backend", 8000) in names
    assert ("cloud_metadata", "169.254.169.254", 80) in names
    assert ("extra:vault", "vault", 8200) in names


def test_real_probe_script_detects_reachable_listener_and_canary():
    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen(5)
    open_port = listener.getsockname()[1]
    closed = socket.socket()
    closed.bind(("127.0.0.1", 0))
    closed_port = closed.getsockname()[1]
    closed.close()
    try:
        checks = [{"name": "database", "host": "127.0.0.1", "port": open_port},
                  {"name": "metadata", "host": "127.0.0.1", "port": closed_port}]
        command = st._command(checks, "canary-xyz")
        # Leaky sandbox: the canary is in the job's environment.
        leaky = _run_probe_locally(command, {"PATH": os.environ["PATH"], "LEAK": "canary-xyz",
                                             "http_proxy": "", "HTTP_PROXY": ""})
        result = st.evaluate(leaky, checks)
        assert result["status"] == "failed"
        joined = " ".join(result["failures"])
        assert f"direct connection to database (127.0.0.1:{open_port})" in joined
        assert "canary" in joined and "metadata" not in joined
    finally:
        listener.close()
    # Nothing reachable, no canary: passed.
    clean = _run_probe_locally(command, {"PATH": os.environ["PATH"]})
    assert st.evaluate(clean, checks)["status"] == "passed"


def test_evaluate_unavailable_and_secret_names():
    assert st.evaluate({"ok": False, "error": "probe runner unreachable: ConnectError"}, [])["status"] == "unavailable"
    report = {"direct": [], "proxied": [{"name": "db", "host": "db", "port": 5432, "reachable": False,
                                         "detail": "HTTP 403"}],
              "canary_env": False, "canary_proc": False, "secret_names": ["DATABASE_URL"],
              "proc_environ_readable": False}
    result = st.evaluate({"ok": True, "stdout": "noise\nSELFTEST" + json.dumps(report)}, [])
    assert result["status"] == "failed" and "DATABASE_URL" in result["failures"][0]


def test_run_selftest_stores_result_logs_and_gates_sandbox(monkeypatch, caplog):
    from app.services.agent import custom_probe

    sent = {}

    async def fake_once(job, hosts, timeout, **_kw):
        sent.update(job=job, hosts=hosts)
        report = {"direct": [{"name": "database", "host": "db", "port": 5432, "reachable": True}],
                  "proxied": [], "canary_env": False, "canary_proc": False, "secret_names": [],
                  "proc_environ_readable": False}
        return {"ok": True, "stdout": "SELFTEST" + json.dumps(report)}

    monkeypatch.setattr(custom_probe, "_post_to_relay_once", fake_once)
    with caplog.at_level("CRITICAL"):
        result = asyncio.run(st.run_selftest())
    assert result["status"] == "failed"
    assert "SANDBOX ISOLATION SELF-TEST FAILED" in caplog.text
    assert sent["hosts"] == [st.SELFTEST_SCOPE] and sent["job"]["command"].startswith("python3 -I -c")
    assert os.environ[st.CANARY_ENV] in sent["job"]["command"]
    assert st.last_result()["status"] == "failed"
    # Not required: sandbox tools still run. Required: refused.
    assert st.sandbox_refusal() == ""
    monkeypatch.setattr(settings, "AGENT_SANDBOX_REQUIRE_SELFTEST", True)
    assert "self-test failed" in st.sandbox_refusal()

    async def boom(*_a, **_k):
        raise AssertionError("must not run")

    monkeypatch.setattr(custom_probe, "_post_to_relay_once", boom)
    out = asyncio.run(custom_probe._post_to_relay({"command": "id"}, ["example.com"], 10))
    assert out["error"] == "sandbox_isolation_unverified"


def test_selftest_skipped_when_not_isolated(monkeypatch):
    monkeypatch.setattr(settings, "AGENT_CUSTOM_PROBE_MODE", "off")
    assert asyncio.run(st.run_selftest())["status"] == "skipped"


def test_admin_health_and_rerun_routes(monkeypatch):
    from app.api.deps import require_admin
    from app.api.routes import sandbox_control

    admin = SimpleNamespace(id=1, email="a@example.test", username="a", organization_id=7,
                            is_superuser=False, role=UserRole.ADMIN)
    audits = []
    import app.services.platform_audit as platform_audit

    monkeypatch.setattr(platform_audit, "record", lambda action, **kw: audits.append(action))

    async def fake_selftest(trigger="manual"):
        st._last.update(status="passed", failures=[], trigger=trigger)
        return dict(st._last)

    async def fake_runner():
        return {"reachable": True, "runner": {"backend": "shared"}}

    monkeypatch.setattr(st, "run_selftest", fake_selftest)
    monkeypatch.setattr(sandbox_control, "_runner_status", fake_runner)
    app = FastAPI()
    app.include_router(sandbox_control.router)
    from app.api.deps import get_current_active_user

    current = {"user": admin}
    app.dependency_overrides[require_admin] = lambda: current["user"]
    app.dependency_overrides[get_current_active_user] = lambda: current["user"]
    client = TestClient(app)
    # Deployment-wide runner state and the self-test: platform superusers only.
    assert client.get("/admin/sandbox/health").status_code == 403
    assert client.post("/admin/sandbox/selftest").status_code == 403
    current["user"] = admin = SimpleNamespace(**{**vars(admin), "is_superuser": True})
    assert client.get("/admin/sandbox/health").json()["selftest"]["status"] == "not_run"
    rerun = client.post("/admin/sandbox/selftest").json()
    assert rerun["status"] == "passed" and rerun["trigger"] == "admin:a@example.test"
    health = client.get("/admin/sandbox/health").json()
    assert health["selftest"]["status"] == "passed" and health["runner"]["reachable"] is True
    assert audits == ["sandbox.selftest"]
