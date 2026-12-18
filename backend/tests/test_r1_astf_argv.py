"""r1: the ASTF bearer token never appears on the spawned command line.

All ASTF arguments go in a 0600 @-file inside the run's private temporary
directory (picocli, which the ASTF CLI uses, expands ``@file`` itself); the
directory is removed after the run."""

import asyncio
import os
import stat
import sys

import pytest

from app.services import astf_service

TOKEN = "eyJ" + "test-bearer-" + "x" * 20


class FakeProc:
    returncode = 0

    async def communicate(self):
        return b"", b""

    def kill(self):
        pass

    async def wait(self):
        return 0


@pytest.fixture()
def spawn(monkeypatch):
    seen = {}

    async def fake_exec(*cmd, **kw):
        seen["cmd"] = list(cmd)
        seen["env"] = dict(kw.get("env") or {})
        argfile = next(c[1:] for c in cmd if c.startswith("@"))
        seen["argfile"] = argfile
        seen["mode"] = stat.S_IMODE(os.stat(argfile).st_mode)
        seen["dir_mode"] = stat.S_IMODE(os.stat(os.path.dirname(argfile)).st_mode)
        with open(argfile, encoding="utf-8") as handle:
            seen["contents"] = handle.read()
        return FakeProc()

    monkeypatch.setattr(astf_service.asyncio, "create_subprocess_exec", fake_exec)
    monkeypatch.setattr(astf_service, "_resolve_java", lambda: "/usr/bin/java")
    monkeypatch.setattr(astf_service, "_resolve_jar", lambda: "/opt/astf/astf.jar")
    return seen


@pytest.mark.parametrize("args", [
    {"url": "https://api.example.com", "token": TOKEN},
    f"-u https://api.example.com --token {TOKEN} -v",
    '{"cli": "-u https://api.example.com --token=' + TOKEN + '"}',
])
def test_token_goes_in_a_private_argfile_not_argv(spawn, args):
    asyncio.run(astf_service.run_astf(args))
    assert spawn["cmd"][:3] == ["/usr/bin/java", "-jar", "/opt/astf/astf.jar"]
    assert len(spawn["cmd"]) == 4 and spawn["cmd"][3].startswith("@")
    assert not any(TOKEN in part for part in spawn["cmd"])
    assert not any(TOKEN in str(v) for v in spawn["env"].values())
    assert TOKEN in spawn["contents"]
    assert spawn["mode"] == 0o600 and spawn["dir_mode"] == 0o700
    assert not os.path.exists(spawn["argfile"])  # removed with the run's directory


def test_argfile_quotes_for_picocli(tmp_path):
    path = astf_service.write_argfile(str(tmp_path), ["--token=a\"b c\\d'e#f", "-u", "x"])
    lines = open(path, encoding="utf-8").read().splitlines()
    assert lines[0] == '"--token=a\\"b c\\\\d\'e#f"' and lines[1:] == ['"-u"', '"x"']


def test_control_characters_are_refused(spawn):
    out = asyncio.run(astf_service.run_astf({"url": "https://api.example.com",
                                             "token": "abc\r\nX-Evil: 1"}))
    assert out["error"] == "bad_arguments" and "cmd" not in spawn


@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="reads /proc")
def test_real_process_cmdline_has_no_token(tmp_path, monkeypatch):
    """Spawn a stand-in ``astf`` wrapper that records its own /proc cmdline."""
    record = tmp_path / "cmdline"
    wrapper = tmp_path / "astf"
    wrapper.write_text("#!/bin/sh\ntr '\\0' ' ' < /proc/$$/cmdline > \"$ASTF_RECORD\"\n"
                       "cat \"${1#@}\" >> \"$ASTF_RECORD.args\"\n")
    wrapper.chmod(0o755)
    monkeypatch.setenv("PATH", f"{tmp_path}{os.pathsep}{os.environ.get('PATH', '')}")
    monkeypatch.setattr(astf_service, "_resolve_jar", lambda: "astf")
    monkeypatch.setattr(astf_service, "_resolve_java", lambda: None)
    real_env = astf_service.scanner_env
    monkeypatch.setattr(astf_service, "scanner_env",
                        lambda cmd: {**real_env(cmd), "ASTF_RECORD": str(record)})
    asyncio.run(astf_service.run_astf({"url": "https://api.example.com", "token": TOKEN}))
    cmdline = record.read_text()
    assert "@" in cmdline and TOKEN not in cmdline
    assert TOKEN in (tmp_path / "cmdline.args").read_text()
