"""Interactive PTY shells (n5, E64): runner manager, runner HTTP + cancel/reap,
egress credential bookkeeping, backend tools, interception gate mapping."""

from __future__ import annotations

import asyncio
import importlib.util
import json
import os
import sys
import threading
import re
import time
import urllib.request
from pathlib import Path

import pytest

_DIR = Path(__file__).resolve().parents[1] / "probe_sandbox"


def _load(name: str, alias: str):
    spec = importlib.util.spec_from_file_location(alias, _DIR / f"{name}.py")
    module = importlib.util.module_from_spec(spec)
    sys.modules[alias] = module
    spec.loader.exec_module(module)
    return module


pty_shell = _load("pty_shell", "probe_pty_shell_t")
KEY, OTHER = "s-n5session0001", "s-n5session0002"


def _real_spawn(req):
    """/bin/sh on a real pty as the current user (no privilege drop)."""
    import subprocess

    master, slave = os.openpty()
    process = subprocess.Popen(["/bin/sh", "-i"], stdin=slave, stdout=slave, stderr=slave,
                               start_new_session=True, env={"PS1": "$ ", "PATH": "/usr/bin:/bin",
                                                            "TERM": "dumb"})
    os.close(slave)

    def terminate():
        try:
            os.killpg(process.pid, 9)
        except OSError:
            pass
        process.wait(5)
        try:
            os.close(master)
        except OSError:
            pass
        return {"killed": 1}

    return pty_shell.Spawned(master, process.pid, terminate, process.poll)


def _limits(**overrides):
    limits = pty_shell.Limits()
    for key, value in overrides.items():
        setattr(limits, key, value)
    return limits


def _read_until(manager, shell_id, needle, key=KEY, timeout=5.0):
    out = ""
    deadline = time.time() + timeout
    while time.time() < deadline and needle not in out:
        out += manager.read(shell_id, key, wait_ms=500)["output"]
    return out


# --- runner-side manager ------------------------------------------------------

def test_open_send_read_close_and_session_isolation():
    manager = pty_shell.ShellManager(_real_spawn, _limits())
    opened = manager.open("pty-test-000001", KEY, {}, name="main<script>")
    assert opened["ok"] and opened["name"] == "mainscript"
    manager.send("pty-test-000001", KEY, "echo n5-$((40+2))")
    assert "n5-42" in _read_until(manager, "pty-test-000001", "n5-42")
    # Another session's key cannot read, send to, list or close it.
    for call in (lambda: manager.read("pty-test-000001", OTHER, wait_ms=0),
                 lambda: manager.send("pty-test-000001", OTHER, "id"),
                 lambda: manager.close("pty-test-000001", OTHER)):
        with pytest.raises(pty_shell.ShellError) as err:
            call()
        assert err.value.status == 404
    assert manager.list(OTHER) == []
    assert [s["shell_id"] for s in manager.list(KEY)] == ["pty-test-000001"]
    pid = manager._shells["pty-test-000001"].spawned.pid
    assert manager.close("pty-test-000001", KEY)["ok"]
    with pytest.raises(pty_shell.ShellError):
        manager.read("pty-test-000001", KEY)
    time.sleep(0.1)
    with pytest.raises(OSError):
        os.kill(pid, 0)


def test_caps_input_size_and_exit():
    manager = pty_shell.ShellManager(_real_spawn, _limits(per_session=2, total=3, max_send_bytes=50))
    manager.open("pty-cap-0000001", KEY, {})
    manager.open("pty-cap-0000002", KEY, {})
    with pytest.raises(pty_shell.ShellError) as err:
        manager.open("pty-cap-0000003", KEY, {})
    assert err.value.status == 429
    manager.open("pty-cap-0000004", OTHER, {})
    with pytest.raises(pty_shell.ShellError) as err:
        manager.open("pty-cap-0000005", OTHER, {})
    assert err.value.status == 503  # runner total
    with pytest.raises(pty_shell.ShellError) as err:
        manager.send("pty-cap-0000001", KEY, "x" * 60)
    assert err.value.status == 413
    manager.send("pty-cap-0000001", KEY, "exit 3")
    deadline = time.time() + 5
    result = {}
    while time.time() < deadline:
        result = manager.read("pty-cap-0000001", KEY, wait_ms=300)
        if result["eof"]:
            break
    assert result["eof"] and result["alive"] is False
    with pytest.raises(pty_shell.ShellError) as err:
        manager.send("pty-cap-0000001", KEY, "id")
    assert err.value.status == 409
    assert manager.close_session(KEY) == 2
    assert manager.close_session(OTHER) == 1


def test_ring_buffer_drops_oldest_and_strips_ansi():
    """The ring's semantics, fed directly (s4: deterministic; the old form
    waited for a real shell loop against a 20 s wall clock, which a starved
    or broken reader turned into a timeout)."""
    spawned = pty_shell.Spawned(-1, 0, lambda: {"killed": 0}, lambda: None)
    shell = pty_shell.Shell("pty-ring-000001", KEY, "", spawned, 4096, time.time)
    lines = b"".join(b"line-%d-padpadpadpad\r\n" % i for i in range(400)) + b"DONE\r\n$ "
    for k in range(0, len(lines), 1000):  # arrives in reads of any size
        shell.feed(lines[k:k + 1000])
    result = shell.read(wait_ms=0, max_bytes=65536)
    output = pty_shell.strip_ansi(result["data"].decode())
    assert result["dropped_bytes"] == len(lines) - 4096 > 0
    assert output.endswith("DONE\n$ ") and "line-0-" not in output
    assert len(result["data"]) == 4096
    assert shell.read(wait_ms=0, max_bytes=65536)["data"] == b""  # one cursor
    assert pty_shell.strip_ansi("\x1b[31mred\x1b[0m\r\nok\x1b]0;title\x07\rx") == "red\nokx"


def test_real_pty_output_overflows_the_ring():
    manager = pty_shell.ShellManager(_real_spawn, _limits(buffer_bytes=4096))
    manager.open("pty-ring-000002", KEY, {})
    manager.send("pty-ring-000002", KEY, "i=0; while [ $i -lt 400 ]; do echo line-$i-padpadpadpad; "
                                         "i=$((i+1)); done; echo DONE")
    # Wait (without consuming output) until the loop has finished. Woken by
    # every byte the reader feeds, so there is no polling window to miss; the
    # marker is the last output, so the ring's drops (oldest first) never
    # split it; and the wait ends at once if the reader stops (before s4 a
    # pty fd numbered 1024 or more made select() fail and the reader quit).
    shell = manager._get("pty-ring-000002", KEY)

    def finished():
        return shell.eof or re.search(rb"\nDONE\r?\n", bytes(shell.buf)) is not None

    with shell.cond:
        assert shell.cond.wait_for(finished, timeout=20), "the loop produced no DONE marker"
    assert not shell.eof, "the shell's reader stopped before the loop finished"
    result = manager.read("pty-ring-000002", KEY, wait_ms=2000, max_bytes=65536)
    assert result["dropped_bytes"] > 0
    assert "DONE" in result["output"] and "line-0-" not in result["output"]
    assert len(result["output"].encode()) <= 4096
    manager.close("pty-ring-000002", KEY)


def test_shell_works_when_its_pty_fd_is_above_select_limit():
    """s4: select() cannot watch a descriptor numbered 1024 or more; the
    reader (and the writer) used it, so a shell opened in a process with many
    open files lost all its output and read as exited."""
    import resource

    soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
    need = 1200
    if soft < need:
        if hard != resource.RLIM_INFINITY and hard < need:
            pytest.skip("RLIMIT_NOFILE too low to open a descriptor above 1024")
        resource.setrlimit(resource.RLIMIT_NOFILE, (need, hard))
    held = []
    try:
        while True:
            fd = os.open(os.devnull, os.O_RDONLY)
            held.append(fd)
            if fd >= 1030:
                break
        manager = pty_shell.ShellManager(_real_spawn, _limits())
        manager.open("pty-highfd-0001", KEY, {})
        shell = manager._get("pty-highfd-0001", KEY)
        assert shell.spawned.fd >= 1024
        sent = manager.send("pty-highfd-0001", KEY, "echo high-$((40+2))")
        assert sent["ok"] and sent["written"] > 0
        with shell.cond:
            shell.cond.wait_for(lambda: shell.eof or b"high-42" in bytes(shell.buf), timeout=30)
        assert not shell.eof and b"high-42" in bytes(shell.buf)
        manager.close("pty-highfd-0001", KEY)
    finally:
        for fd in held:
            os.close(fd)
        resource.setrlimit(resource.RLIMIT_NOFILE, (soft, hard))


def test_idle_and_lifetime_reaping_with_fake_clock():
    now = [1000.0]
    manager = pty_shell.ShellManager(_real_spawn, _limits(idle_seconds=60, lifetime_seconds=300),
                                     clock=lambda: now[0])
    manager.open("pty-idle-000001", KEY, {})
    manager.open("pty-life-000001", KEY, {})
    now[0] += 50
    manager.send("pty-life-000001", KEY, "true")
    now[0] += 20
    assert manager.reap_idle() == ["pty-idle-000001"]
    for _ in range(5):
        now[0] += 55
        manager.send("pty-life-000001", KEY, "true")
    assert manager.reap_idle() == ["pty-life-000001"]
    assert manager.count() == 0


# --- runner HTTP: per-job uid, egress env, cancel reaps -----------------------

@pytest.fixture
def runner(monkeypatch):
    if os.getuid() != 0:
        pytest.skip("per-job uids need root (the runner's real situation)")
    module = _load("runner", "probe_runner_n5_t")
    monkeypatch.setattr(module, "RUNNER_TOKEN", "n5-runner-token-" + "x" * 16)
    from http.server import ThreadingHTTPServer

    server = ThreadingHTTPServer(("127.0.0.1", 0), module.Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield module, f"http://127.0.0.1:{server.server_address[1]}"
    server.shutdown()


def _post(base, path, body, token="n5-runner-token-" + "x" * 16):
    request = urllib.request.Request(base + path, data=json.dumps(body).encode(), method="POST",
                                     headers={"Content-Type": "application/json",
                                              "Authorization": f"Bearer {token}"})
    try:
        with urllib.request.urlopen(request, timeout=30) as response:
            return response.status, json.loads(response.read())
    except urllib.error.HTTPError as exc:
        return exc.code, json.loads(exc.read() or b"{}")


def test_runner_shell_runs_as_job_uid_with_proxy_env_and_cancel_reaps(runner):
    module, base = runner
    assert _post(base, "/shell/open", {"job_id": "pty-run-000001", "session_key": KEY},
                 token="wrong")[0] == 401
    status, opened = _post(base, "/shell/open", {
        "job_id": "pty-run-000001", "session_key": KEY,
        "proxy_url": "http://job:tok@127.0.0.1:9", "socks_url": ""})
    assert status == 200 and opened["ok"]
    _post(base, "/shell/send", {"job_id": "pty-run-000001", "session_key": KEY,
                                "text": "id -u; echo P=$HTTPS_PROXY; (setsid sleep 300 &); echo END"})
    out = ""
    for _ in range(10):
        out += _post(base, "/shell/read", {"job_id": "pty-run-000001", "session_key": KEY,
                                           "wait_ms": 500})[1].get("output", "")
        if "END\n" in out:
            break
    uid = int([line for line in out.splitlines() if line.strip().isdigit()][0])
    assert module.JOB_UID_BASE <= uid < module.JOB_UID_BASE + module.JOB_UID_RANGE
    assert "P=http://job:tok@127.0.0.1:9" in out
    time.sleep(0.3)
    assert module.job_processes(uid)  # shell + the setsid'd sleep
    # Kill switch: /cancel by session key kills and reaps everything of the uid.
    status, cancelled = _post(base, "/cancel", {"session_keys": [KEY], "end_session": True})
    assert status == 200 and cancelled["killed"] >= 1
    assert module.job_processes(uid) == []
    assert _post(base, "/shell/read", {"job_id": "pty-run-000001", "session_key": KEY})[0] == 404
    assert _post(base, "/shell/list", {"session_key": KEY})[1]["shells"] == []


# --- probe-egress: one credential per shell, drained per call -----------------

@pytest.fixture
def egress(monkeypatch):
    module = _load("egress", "probe_egress_n5_t")
    calls = []

    def fake_runner(method, path, body, timeout, raw=False):
        calls.append((path, body))
        if path == "/shell/open":
            return 200, {"ok": True, "shell_id": body["job_id"]}
        if path in ("/shell/send", "/shell/read", "/shell/close", "/shell/list"):
            return 200, {"ok": True, "output": "out"}
        return 404, {}

    monkeypatch.setattr(module, "_runner_call", fake_runner)
    monkeypatch.setattr(module, "certificate_authority",
                        lambda: type("CA", (), {"cert_pem": "-----BEGIN CERTIFICATE-----x"})())
    return module, calls


def test_egress_shell_credential_lifecycle(egress):
    module, calls = egress
    status, _ = module.shell_request("open", {"job_id": "pty-eg-0000001", "session_key": KEY,
                                              "allowed_hosts": ["app.example.com"],
                                              "max_requests": 0})
    assert status == 200
    token = module._shells["pty-eg-0000001"]
    job = module._jobs[token]
    assert job["max_requests"] == 0 and job["session_key"] == KEY and job["shell"]
    assert calls[0][1]["proxy_url"].startswith("http://job:" + token)
    # A send raises the cap and widens the scope; the other session sees nothing.
    module.shell_request("send", {"job_id": "pty-eg-0000001", "session_key": KEY, "text": "id",
                                  "allowed_hosts": ["app.example.com", "api.example.com"],
                                  "max_requests": 100})
    assert job["max_requests"] == 100 and "api.example.com" in job["allowed"]
    assert module.shell_request("read", {"job_id": "pty-eg-0000001", "session_key": OTHER})[0] == 404
    # Recorded traffic is handed back once, then the slice is empty.
    job["exchanges"].append({"request": {"url": "https://app.example.com/"}})
    job["sent"] = 3
    status, payload = module.shell_request("read", {"job_id": "pty-eg-0000001", "session_key": KEY})
    assert payload["output"] == "out" and len(payload["exchanges"]) == 1
    assert payload["requests_sent"] == 3
    assert module.shell_request("read", {"job_id": "pty-eg-0000001",
                                         "session_key": KEY})[1]["exchanges"] == []
    # Kill switch: revoking the session drops the credential; the shell is gone.
    assert module.revoke_jobs([], [KEY]) == 1
    assert "pty-eg-0000001" not in module._shells
    assert module.shell_request("send", {"job_id": "pty-eg-0000001", "session_key": KEY,
                                         "text": "id"})[0] == 404
    # close still reaches the runner (ends the process)
    assert module.shell_request("close", {"job_id": "pty-eg-0000001", "session_key": KEY})[0] == 200
    assert calls[-1][0] == "/shell/close"


def test_egress_shell_open_failure_drops_credential(egress, monkeypatch):
    module, _calls = egress
    monkeypatch.setattr(module, "_runner_call", lambda *a, **k: (429, {"ok": False, "error": "cap"}))
    status, payload = module.shell_request("open", {"job_id": "pty-eg-0000002", "session_key": KEY,
                                                    "allowed_hosts": ["a.example.com"]})
    assert status == 429 and "pty-eg-0000002" not in module._shells
    assert not any(j.get("job_id") == "pty-eg-0000002" for j in module._jobs.values())
    assert module.shell_request("open", {"job_id": "bad", "session_key": KEY})[0] == 400


# --- backend service and tools -----------------------------------------------

@pytest.fixture
def backend(monkeypatch):
    from app.core.config import settings
    from app.services.agent import sandbox_jobs, sandbox_pty
    from app.services.agent.tools import current_organization_id, current_session_id

    monkeypatch.setattr(settings, "AGENT_SANDBOX_PTY", True)
    monkeypatch.setattr(settings, "AGENT_SANDBOX_SHELL", True)
    monkeypatch.setattr(settings, "AGENT_CUSTOM_PROBE_MODE", "isolated")
    monkeypatch.setattr(settings, "AGENT_SANDBOX_PTY_MAX_PER_SESSION", 2)
    calls = []
    state = {"sent": 0, "status": 200}

    async def fake_relay(op, payload, timeout=30.0):
        calls.append((op, payload))
        if state["status"] != 200:
            return state["status"], {"ok": False, "error": "gone"}
        if op == "list":
            return 200, {"ok": True, "shells": [{"shell_id": s["shell_id"], "alive": True}
                                                for s in sandbox_pty.shells_of("sess-a")]}
        data = {"ok": True, "requests_sent": state["sent"], "output": "hello\n",
                "exchanges": [], "egress": []}
        if op == "read" and state["sent"]:
            data["exchanges"] = [{"request": {"method": "GET", "url": "https://app.example.com/x"},
                                  "response": {"status": 200}}]
        return 200, data

    async def no_gate():
        return None

    from app.services.agent import custom_probe

    monkeypatch.setattr(sandbox_pty, "_relay", fake_relay)
    monkeypatch.setattr(custom_probe, "_sandbox_gate", no_gate)
    org_token = current_organization_id.set(5)
    sid_token = current_session_id.set("sess-a")
    yield sandbox_pty, calls, state
    current_session_id.reset(sid_token)
    current_organization_id.reset(org_token)
    for item in list(sandbox_pty._shells):
        sandbox_pty._forget(item)
    sandbox_jobs._inflight.clear()


def test_backend_open_send_read_close_and_ownership(backend):
    sandbox_pty, calls, state = backend
    from app.services.agent import sandbox_jobs
    from app.services.agent.tools import current_organization_id, current_session_id

    opened = asyncio.run(sandbox_pty.open_shell(hosts=["https://app.example.com"], name="w"))
    shell_id = opened["shell_id"]
    assert opened["ok"] and shell_id.startswith("pty-")
    op, payload = calls[0]
    assert op == "open" and payload["max_requests"] == 0
    assert payload["session_key"] == sandbox_jobs.session_key("sess-a")
    # An open shell is an in-flight sandbox job (kill switch / emergency stop).
    assert sandbox_jobs.sessions_with_jobs(5) == ["sess-a"]
    # The same refused flags as sandbox_shell.
    refused = asyncio.run(sandbox_pty.send(shell_id, "sqlmap -u x --os-shell", hosts=["app.example.com"]))
    assert refused["error"] == "Sandbox rejected command"
    sent = asyncio.run(sandbox_pty.send(shell_id, "curl https://app.example.com/x",
                                        hosts=["app.example.com"]))
    assert sent["ok"] and calls[-1][1]["max_requests"] == 100
    state["sent"] = 1
    read = asyncio.run(sandbox_pty.read(shell_id, wait_ms=10))
    assert read["output"] == "hello\n" and len(read["exchanges"]) == 1
    # Other session / other org: unknown shell.
    token = current_session_id.set("sess-b")
    assert asyncio.run(sandbox_pty.read(shell_id))["error"] == "no such shell in this session"
    current_session_id.reset(token)
    token = current_organization_id.set(6)
    assert asyncio.run(sandbox_pty.send(shell_id, "id", hosts=["a.example.com"]))["ok"] is False
    current_organization_id.reset(token)
    # Per-session cap (backend side).
    asyncio.run(sandbox_pty.open_shell(hosts=["app.example.com"]))
    capped = asyncio.run(sandbox_pty.open_shell(hosts=["app.example.com"]))
    assert capped["error"] == "shell_limit"
    listed = asyncio.run(sandbox_pty.list_shells())
    assert len(listed["shells"]) == 2
    assert asyncio.run(sandbox_pty.close(shell_id))["ok"]
    assert len(sandbox_pty.shells_of("sess-a")) == 1


def test_backend_budget_reserves_one_block_and_refunds_on_close(backend):
    sandbox_pty, calls, state = backend
    from app.services.agent.request_budget import RequestBudget, current_request_budget

    budget = RequestBudget(limit=1000, reserve=0)
    token = current_request_budget.set(budget)
    try:
        shell_id = asyncio.run(sandbox_pty.open_shell(hosts=["app.example.com"]))["shell_id"]
        asyncio.run(sandbox_pty.send(shell_id, "id", hosts=["app.example.com"]))
        assert budget.used == 100
        state["sent"] = 30
        asyncio.run(sandbox_pty.read(shell_id, wait_ms=0))  # the runner reports 30 sent
        asyncio.run(sandbox_pty.send(shell_id, "id", hosts=["app.example.com"]))
        # Topped up by what was spent only: 30 more, never two full blocks.
        assert budget.used == 130 and calls[-1][1]["max_requests"] == 130
        asyncio.run(sandbox_pty.close(shell_id))
        assert budget.used == 30
    finally:
        current_request_budget.reset(token)


def test_backend_gone_shell_and_disabled_flag(backend, monkeypatch):
    sandbox_pty, _calls, state = backend
    shell_id = asyncio.run(sandbox_pty.open_shell(hosts=["app.example.com"]))["shell_id"]
    state["status"] = 404
    gone = asyncio.run(sandbox_pty.read(shell_id))
    assert "gone" in gone["error"] and sandbox_pty.shells_of("sess-a") == []
    from app.core.config import settings

    monkeypatch.setattr(settings, "AGENT_SANDBOX_PTY", False)
    assert asyncio.run(sandbox_pty.open_shell(hosts=["a.example.com"]))["error"] == "sandbox_pty_disabled"


def test_stop_session_and_purge_end_shells(backend, monkeypatch):
    sandbox_pty, calls, _state = backend
    from app.services.agent import kill_switch, sandbox_jobs

    posted = []

    async def relay_post(path, payload):
        posted.append((path, payload))
        return {"ok": True}

    monkeypatch.setattr(sandbox_jobs, "_relay_post", relay_post)
    monkeypatch.setattr(kill_switch, "_broadcast", lambda *a, **k: asyncio.sleep(0, result=[]))
    shell_id = asyncio.run(sandbox_pty.open_shell(hosts=["app.example.com"]))["shell_id"]
    out = asyncio.run(kill_switch.stop_session("sess-a"))
    assert out["sandbox_jobs"] == 1
    assert posted[0][0] == "/cancel" and shell_id in posted[0][1]["job_ids"]
    assert sandbox_pty.shells_of("sess-a") == []
    # Session delete (sec3 purge) also ends them.
    asyncio.run(sandbox_pty.open_shell(hosts=["app.example.com"]))
    from app.services.agent.session_purge import PurgeContext, registered

    assert registered().get("sandbox_pty") is False
    asyncio.run(sandbox_pty._purge(PurgeContext(organization_id=5, session_id="sess-a")))
    assert sandbox_pty.shells_of("sess-a") == [] and posted[-1][0] == "/cancel"


def test_gate_view_maps_lines_to_sandbox_shell():
    from app.services.agent.sandbox_pty import gate_view

    assert gate_view("shell_send", {"id": "pty-1", "text": "git push", "_confirm_token": "t"}) == \
        ("sandbox_shell", {"command": "git push", "_confirm_token": "t"})
    assert gate_view("shell_read", {"id": "x"}) is None
    assert gate_view("shell_open", {"name": "a"}) == ("shell_open", {"name": "a"})


def test_executor_gates_each_line_as_sandbox_shell(backend, monkeypatch):
    from app.services.agent import confirmation_service
    from app.services.agent.tools import ASMToolsManager

    seen = []

    async def fake_gate(tool_name, tool_args, org, session):
        seen.append((tool_name, dict(tool_args)))
        return {"decision": "deny", "reason": "denied by interception rule 'no-push'"}

    monkeypatch.setattr(confirmation_service, "gate", fake_gate)
    manager = ASMToolsManager()
    assert "shell_send" in manager.tools and "shell_read" in manager.tools
    result = asyncio.run(manager._execute_impl("shell_send", {"id": "pty-x", "text": "git push"}))
    assert result["error"] == "policy_denied"
    assert seen == [("sandbox_shell", {"command": "git push"})]
    # Reading sends nothing to a target: no gate call.
    asyncio.run(manager._execute_impl("shell_read", {"id": "pty-x", "wait_ms": 0}))
    assert len(seen) == 1
