"""n2 (P78): Landlock filesystem policy in the probe runner's job wrapper.

Uses the real Landlock syscalls when this kernel has them (checked), and a
mocked ABI for the "kernel without Landlock" paths.
"""

import importlib.util
import os
import subprocess
import sys
import tempfile
from pathlib import Path

import pytest

_DIR = Path(__file__).resolve().parents[1] / "probe_sandbox"


def _load(name, alias):
    spec = importlib.util.spec_from_file_location(alias, _DIR / f"{name}.py")
    module = importlib.util.module_from_spec(spec)
    sys.modules[alias] = module
    spec.loader.exec_module(module)
    return module


ll = _load("landlock", "probe_landlock_n2")
ABI = ll.abi_version()
_real = pytest.mark.skipif(ABI <= 0, reason="this kernel has no Landlock")


def _run_fenced(prepared, command):
    return subprocess.run(["/bin/sh", "-c", command], capture_output=True, text=True, timeout=20,
                          pass_fds=(prepared.fd,), preexec_fn=lambda: ll.enforce(prepared.fd))


def test_rights_per_abi():
    assert ll.handled_for_abi(1) == ll.ABI1_RIGHTS
    assert ll.handled_for_abi(2) & ll.REFER and not ll.handled_for_abi(2) & ll.TRUNCATE
    assert ll.handled_for_abi(7) & ll.TRUNCATE
    handled = ll.handled_for_abi(3)
    assert ll.read_only(handled) == ll.EXECUTE | ll.READ_FILE | ll.READ_DIR
    assert not ll.read_write(handled) & (ll.MAKE_CHAR | ll.MAKE_BLOCK)
    assert "write_file" in ll.names(ll.read_write(handled))


def test_mode_parsing(monkeypatch):
    monkeypatch.delenv("PROBE_LANDLOCK", raising=False)
    assert ll.mode() == "best_effort"
    for value, expected in (("off", "off"), ("required", "required"), ("best-effort", "best_effort"),
                            ("bogus", "required")):  # an unknown value fails closed
        monkeypatch.setenv("PROBE_LANDLOCK", value)
        assert ll.mode() == expected


def test_kernel_without_landlock_best_effort_continues_required_refuses(tmp_path):
    soft = ll.prepare([str(tmp_path)], current_mode="best_effort", abi=0)
    assert soft.fd is None and not soft.refusal and soft.report["applied"] is False
    assert soft.report["reason"] == "kernel without Landlock"
    hard = ll.prepare([str(tmp_path)], current_mode="required", abi=0)
    assert hard.fd is None and "required" in hard.refusal
    off = ll.prepare([str(tmp_path)], current_mode="off")
    assert off.fd is None and not off.refusal and off.report == {"mode": "off", "abi": 0, "applied": False}


def test_ruleset_build_failure_required_refuses(monkeypatch, tmp_path):
    def broken(_handled):
        raise ll.LandlockError(22, "landlock_create_ruleset: Invalid argument")

    monkeypatch.setattr(ll, "_create_ruleset", broken)
    assert "could not be built" in ll.prepare([str(tmp_path)], current_mode="required", abi=3).refusal
    soft = ll.prepare([str(tmp_path)], current_mode="best_effort", abi=3)
    assert soft.fd is None and not soft.refusal and "ruleset not built" in soft.report["reason"]


@_real
def test_real_syscalls_confine_writes_to_the_workspace():
    workspace, other = tempfile.mkdtemp(), tempfile.mkdtemp()
    prepared = ll.prepare([workspace], current_mode="required")
    try:
        assert not prepared.refusal and prepared.fd is not None
        report = prepared.report
        assert report["applied"] and report["abi"] == ABI
        assert any(r["path"] == os.path.realpath(workspace) and "write_file" in r["access"]
                   for r in report["rules"])
        assert any(r["path"] == "/usr" and r["access"] == ["execute", "read_file", "read_dir"]
                   for r in report["rules"])
        out = _run_fenced(prepared, (
            f"echo ok > {workspace}/a && cat {workspace}/a; "
            f"(echo x > {other}/b && echo WROTE-OTHER) 2>/dev/null || echo DENIED-OTHER; "
            "(echo x > /tmp/n2-landlock-probe && echo WROTE-TMP) 2>/dev/null || echo DENIED-TMP; "
            "ls /usr >/dev/null && echo READ-USR; echo hi > /dev/null && echo DEVNULL; "
            "(cat /root/.profile >/dev/null 2>&1 || ls /root >/dev/null 2>&1) && echo READ-ROOT || echo NO-ROOT"))
    finally:
        prepared.close()
    assert "ok" in out.stdout and "DENIED-OTHER" in out.stdout and "DENIED-TMP" in out.stdout
    assert "READ-USR" in out.stdout and "DEVNULL" in out.stdout and "NO-ROOT" in out.stdout
    assert not os.path.exists(os.path.join(other, "b"))


@_real
def test_status_reports_mode_abi_and_permissions(monkeypatch):
    monkeypatch.setenv("PROBE_LANDLOCK", "best_effort")
    status = ll.status()
    assert status["mode"] == "best_effort" and status["abi"] == ABI and status["effective"] == "enforced"
    assert status["read_only"] == ["execute", "read_file", "read_dir"]
    assert "/usr" in status["read_only_paths"] and "<job workspace>" in status["read_write_paths"]


def test_status_without_landlock(monkeypatch):
    monkeypatch.setattr(ll, "abi_version", lambda: 0)
    monkeypatch.setenv("PROBE_LANDLOCK", "required")
    assert ll.status()["effective"] == "refusing jobs"
    monkeypatch.setenv("PROBE_LANDLOCK", "best_effort")
    assert ll.status()["effective"].startswith("unavailable")


# -- the runner's job wrapper --------------------------------------------------

def _load_runner(monkeypatch, alias, **env):
    monkeypatch.setenv("PROBE_RUNNER_TOKEN", "x" * 24)
    for key, value in env.items():
        monkeypatch.setenv(key, value)
    return _load("runner", alias)


_root = pytest.mark.skipif(sys.platform != "linux" or os.geteuid() != 0,
                           reason="needs root on Linux to run jobs as their own uid")


@_real
@_root
def test_runner_job_cannot_write_outside_its_workspace(monkeypatch):
    runner = _load_runner(monkeypatch, "probe_runner_n2_ll1", PROBE_LANDLOCK="required")
    victim = tempfile.mkdtemp()
    os.chmod(victim, 0o777)  # DAC would allow it: only Landlock stands in the way
    result = runner.run_script("", 20, "http://127.0.0.1:9", command=(
        f"echo hi > ./mine && cat ./mine; echo x > {victim}/pwn && echo WROTE || echo DENIED; "
        "echo $TMPDIR"), job_id="job-n2-landlock-1")
    assert result["ok"] is True, result
    assert "hi" in result["stdout"] and "DENIED" in result["stdout"]
    assert not os.path.exists(os.path.join(victim, "pwn"))
    assert result["landlock"]["applied"] is True and result["landlock"]["mode"] == "required"
    assert result["landlock"]["abi"] == ABI and "write_file" in result["landlock"]["read_write"]


@_root
def test_runner_refuses_when_required_and_unsupported(monkeypatch):
    runner = _load_runner(monkeypatch, "probe_runner_n2_ll2", PROBE_LANDLOCK="required")
    monkeypatch.setattr(runner._sibling("landlock"), "abi_version", lambda: 0)
    result = runner.run_script("", 20, "http://127.0.0.1:9", command="echo should-not-run",
                               job_id="job-n2-landlock-2")
    assert result["ok"] is False and "required" in result["error"]
    assert "should-not-run" not in str(result.get("stdout"))


@_root
def test_runner_best_effort_runs_without_landlock(monkeypatch):
    runner = _load_runner(monkeypatch, "probe_runner_n2_ll3", PROBE_LANDLOCK="best_effort")
    monkeypatch.setattr(runner._sibling("landlock"), "abi_version", lambda: 0)
    result = runner.run_script("", 20, "http://127.0.0.1:9", command="echo ran",
                               job_id="job-n2-landlock-3")
    assert result["ok"] is True and "ran" in result["stdout"]
    assert result["landlock"] == {"mode": "best_effort", "abi": 0, "applied": False,
                                  "reason": "kernel without Landlock"}


def test_identity_endpoint_carries_landlock_and_dns_pin(monkeypatch):
    runner = _load_runner(monkeypatch, "probe_runner_n2_ll4")
    status = runner.landlock_status()
    assert {"mode", "abi", "effective", "read_only", "read_write"} <= set(status)
    assert runner.dns_pin_status()["enabled"] is False
