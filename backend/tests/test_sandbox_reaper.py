"""T40 depth: the shared runner's reaper kills setsid / nohup / double-forked children."""

import importlib.util
import os
import sys
import threading
import time
from pathlib import Path

import pytest

_DIR = Path(__file__).resolve().parents[1] / "probe_sandbox"


def _load_runner(monkeypatch, alias="probe_runner_reaper_t", **env):
    monkeypatch.setenv("PROBE_RUNNER_TOKEN", "x" * 24)
    for k, v in env.items():
        monkeypatch.setenv(k, v)
    spec = importlib.util.spec_from_file_location(alias, _DIR / "runner.py")
    module = importlib.util.module_from_spec(spec)
    sys.modules[alias] = module
    spec.loader.exec_module(module)
    return module


def _fake_proc(root: Path, pid: int, uid: int, state="S (sleeping)", env: bytes = b"PATH=/bin"):
    d = root / str(pid)
    d.mkdir(parents=True, exist_ok=True)
    (d / "status").write_text(f"Name:\tx\nState:\t{state}\nPid:\t{pid}\nUid:\t{uid}\t{uid}\t{uid}\t{uid}\n")
    (d / "environ").write_bytes(env)


def test_reaper_kills_every_process_of_the_uid_with_respawns(tmp_path, monkeypatch):
    runner = _load_runner(monkeypatch)
    _fake_proc(tmp_path, 100, 63001)
    _fake_proc(tmp_path, 101, 63001)            # setsid'd child: other session, same uid
    _fake_proc(tmp_path, 102, 63002)            # another job
    _fake_proc(tmp_path, 103, 63001, state="Z (zombie)")  # already dead
    (tmp_path / "self").mkdir()
    killed = []
    respawned = {"done": False}

    def kill(pid, _sig):
        killed.append(pid)
        import shutil
        shutil.rmtree(tmp_path / str(pid))
        if pid == 100 and not respawned["done"]:
            respawned["done"] = True             # forked a child before dying
            _fake_proc(tmp_path, 104, 63001)

    result = runner.reap(uid=63001, proc_root=str(tmp_path), kill=kill, pause=0)
    assert sorted(killed) == [100, 101, 104]
    assert result == {"killed": 3, "remaining": 0, "rounds": 3}
    assert (tmp_path / "102").exists() and (tmp_path / "103").exists()


def test_reaper_is_bounded_and_reports_survivors(tmp_path, monkeypatch):
    runner = _load_runner(monkeypatch)
    _fake_proc(tmp_path, 200, 63005)

    def kill(_pid, _sig):
        raise PermissionError

    result = runner.reap(uid=63005, proc_root=str(tmp_path), kill=kill, rounds=4, pause=0)
    assert result["remaining"] == 1 and result["rounds"] == 4 and result["killed"] == 0


def test_reaper_by_env_tag_spares_other_jobs_and_itself(tmp_path, monkeypatch):
    runner = _load_runner(monkeypatch)
    _fake_proc(tmp_path, 300, 65534, env=b"A=1\0PROBE_JOB_TAG=aaaa\0")
    _fake_proc(tmp_path, 301, 65534, env=b"PROBE_JOB_TAG=bbbb\0")
    _fake_proc(tmp_path, 302, 65534, env=b"PROBE_JOB_TAG=aaaab\0")   # prefix is not a match
    _fake_proc(tmp_path, os.getpid(), 65534, env=b"PROBE_JOB_TAG=aaaa\0")  # never itself
    killed = []

    def kill(pid, _sig):
        killed.append(pid)
        import shutil
        shutil.rmtree(tmp_path / str(pid))

    result = runner.reap(uid=65534, env_tag="aaaa", proc_root=str(tmp_path), kill=kill, pause=0)
    assert killed == [300] and result["remaining"] == 0


def test_uid_claims_skip_uids_with_live_processes(monkeypatch):
    runner = _load_runner(monkeypatch)
    monkeypatch.setattr(runner, "per_job_uids", lambda: True)
    busy = set(range(runner.JOB_UID_BASE, runner.JOB_UID_BASE + runner.JOB_UID_RANGE - 1))
    monkeypatch.setattr(runner, "_uids_in_use", lambda proc_root="/proc": busy)
    assert runner._claim_uid("") == runner.JOB_UID_BASE + runner.JOB_UID_RANGE - 1
    assert runner._claim_uid("") is None  # everything busy or claimed
    # Workspace uids are passed through untouched when transparent capture is off.
    assert runner._claim_uid("", 61005) == 61005


def test_reap_fails_closed_when_proc_cannot_be_listed(tmp_path, monkeypatch):
    runner = _load_runner(monkeypatch, alias="probe_runner_reaper_s2a")
    uid = runner.JOB_UID_BASE + 7
    result = runner.reap(uid=uid, proc_root=str(tmp_path / "missing"), kill=lambda *_: None, pause=0)
    assert result["remaining"] == -1 and "cannot list" in result["error"]
    assert uid in runner._quarantined and uid in runner._uid_jobs
    assert runner._uid_jobs[uid] == {}  # reserved, no SOCKS credentials
    # A worker-mode reap by tag never quarantines the shared worker uid.
    out = runner.reap(uid=65534, env_tag="t", proc_root=str(tmp_path / "missing"), pause=0)
    assert "error" in out and 65534 not in runner._quarantined


def test_reap_fails_on_unreadable_or_incomplete_status_but_skips_exited(tmp_path, monkeypatch):
    runner = _load_runner(monkeypatch, alias="probe_runner_reaper_s2b")
    (tmp_path / "400").mkdir()                  # exited between listing and read: ENOENT
    _fake_proc(tmp_path, 401, 63001)
    assert runner.job_processes(63001, proc_root=str(tmp_path)) == [401]
    (tmp_path / "402" / "status").mkdir(parents=True)  # unreadable status (EISDIR)
    with pytest.raises(runner.ProcScanError, match="cannot read"):
        runner.job_processes(63001, proc_root=str(tmp_path))
    import shutil
    shutil.rmtree(tmp_path / "402")
    (tmp_path / "403").mkdir()
    (tmp_path / "403" / "status").write_text("Name:\tx\nState:\tS (sleeping)\n")  # no Uid line
    result = runner.reap(uid=63001, proc_root=str(tmp_path), kill=lambda *_: None, pause=0)
    assert result["remaining"] == -1 and "incomplete process status" in result["error"]
    with pytest.raises(runner.ProcScanError):
        runner._uids_in_use(str(tmp_path))


def test_reap_by_tag_fails_on_unreadable_environ(tmp_path, monkeypatch):
    runner = _load_runner(monkeypatch, alias="probe_runner_reaper_s2c")
    _fake_proc(tmp_path, 500, 65534)
    (tmp_path / "500" / "environ").unlink()
    (tmp_path / "500" / "environ").mkdir()
    result = runner.reap(uid=65534, env_tag="aaaa", proc_root=str(tmp_path), pause=0)
    assert result["remaining"] == -1 and "environ" in result["error"]


def test_failed_reap_keeps_the_uid_reserved_until_a_clean_scan(monkeypatch):
    runner = _load_runner(monkeypatch, alias="probe_runner_reaper_s2d")
    monkeypatch.setattr(runner, "per_job_uids", lambda: True)
    uid = runner.JOB_UID_BASE + 11
    runner._quarantine_uid(uid, "cannot list /proc")
    replies = [{"killed": 0, "remaining": -1, "rounds": 0, "error": "x"},
               {"killed": 0, "remaining": 0, "rounds": 1}]
    monkeypatch.setattr(runner, "reap", lambda **_kw: replies.pop(0))
    runner._release_uid(uid)
    assert uid in runner._uid_jobs and uid in runner._quarantined  # scan failed: still held
    runner._release_uid(uid)
    assert uid not in runner._uid_jobs and uid not in runner._quarantined
    # An unreadable /proc at claim time: no uid can be proven free.
    def broken(proc_root="/proc"):
        raise runner.ProcScanError(13, "cannot list /proc")

    monkeypatch.setattr(runner, "_uids_in_use", broken)
    assert runner._claim_uid("") is None
    # A clean scan without the uid's processes frees a quarantined uid.
    runner._quarantine_uid(uid, "x")
    monkeypatch.setattr(runner, "_uids_in_use", lambda proc_root="/proc": set())
    claimed = runner._claim_uid("")
    assert claimed is not None and uid not in runner._quarantined


_live = pytest.mark.skipif(
    sys.platform != "linux" or os.geteuid() != 0 or not os.path.exists("/bin/sh"),
    reason="needs root on Linux to run jobs as their own uid")


def _sleepers(tag: str) -> list:
    out = []
    for name in os.listdir("/proc"):
        if not name.isdigit():
            continue
        try:
            cmd = open(f"/proc/{name}/cmdline", "rb").read().replace(b"\0", b" ")
            state = open(f"/proc/{name}/status").read()
        except OSError:
            continue
        if tag.encode() in cmd and "\nState:\tZ" not in state:
            out.append(int(name))
    return out


@_live
def test_live_finished_job_leaves_no_setsid_or_nohup_children(monkeypatch):
    runner = _load_runner(monkeypatch, alias="probe_runner_reaper_live1")
    assert runner.per_job_uids()
    started = time.monotonic()
    result = runner.run_script(
        "", 20, "http://127.0.0.1:9",
        command="setsid sleep 3171 & nohup sleep 3172 >/dev/null 2>&1 & "
                "( ( sleep 3173 & ) & ) ; echo started",
        job_id="job-reap-live-01")
    assert result["ok"] is True and "started" in result["stdout"]
    # The setsid child holds stdout: before the reaper this waited the full timeout.
    assert time.monotonic() - started < 10
    assert result.get("reaped_processes", 0) >= 1
    time.sleep(0.2)
    assert _sleepers("sleep 317") == []


@_live
def test_live_cancel_kills_a_setsid_grandchild(monkeypatch):
    runner = _load_runner(monkeypatch, alias="probe_runner_reaper_live2")
    result = {}
    # Unique durations per invocation: concurrent test runs on one machine must
    # not see (and wait on, or miscount) each other's sleepers.
    base = 40_000_000 + (os.getpid() % 900_000) * 10
    a, b = base, base + 1
    tag = f"sleep {str(a)[:-1]}"

    def job():
        result.update(runner.run_script(
            "", 60, "http://127.0.0.1:9",
            command=f"sh -c 'setsid sleep {a} >/dev/null 2>&1 </dev/null &' ; sleep {b}",
            job_id="job-reap-live-02", session_key="s-reap-live"))

    thread = threading.Thread(target=job)
    thread.start()
    for _ in range(100):
        if len(_sleepers(tag)) >= 2:
            break
        time.sleep(0.05)
    assert len(_sleepers(tag)) >= 2
    assert runner.cancel_jobs([], ["s-reap-live"]) == 1
    thread.join(10)
    assert result["cancelled"] is True
    time.sleep(0.2)
    assert _sleepers(tag) == []


def test_kill_all_as_refuses_root_and_own_uid(monkeypatch):
    runner = _load_runner(monkeypatch)
    assert runner._kill_all_as(0) is False
    assert runner._kill_all_as(os.getuid()) is False
