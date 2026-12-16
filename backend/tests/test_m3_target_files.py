"""m3: targets the agent passes in files, proxy / DNS-override flags, and the
platform Lictor scope hook."""

import asyncio
import os

import pytest

from _tenancy_harness import make_session
from app.core.config import settings
from app.models.asset import Asset, AssetType
from app.models.organization import Organization
from app.services import platform_audit, target_scope
from app.services.agent import assessment_scope, target_files, tool_target_scope
from app.services.agent.tools import ASMToolsManager, current_organization_id, current_session_id

ORG_A, ORG_B = 1, 2
SESSION = "m3-session"
SEED = "https://app.org-a.test"


@pytest.fixture()
def world(monkeypatch, tmp_path):
    _engine, factory = make_session()
    with factory() as db:
        db.add_all([Organization(id=ORG_A, name="A", is_active=True),
                    Organization(id=ORG_B, name="B", is_active=True)])
        db.flush()
        db.add_all([
            Asset(name="org-a.test", value="org-a.test", asset_type=AssetType.DOMAIN,
                  organization_id=ORG_A, in_scope=True),
            Asset(name="203.0.113.0/28", value="203.0.113.0/28", asset_type=AssetType.IP_RANGE,
                  organization_id=ORG_A, in_scope=True),
            Asset(name="org-b.test", value="org-b.test", asset_type=AssetType.DOMAIN,
                  organization_id=ORG_B, in_scope=True),
        ])
        db.commit()
    monkeypatch.setattr(settings, "AGENT_RUN_ORG_SCOPE", True)
    monkeypatch.setattr(settings, "AGENT_ENFORCE_ORG_SCOPE", True)
    monkeypatch.setattr(settings, "AGENT_WORKSPACE_DIR", str(tmp_path / "ws"))
    monkeypatch.setattr(target_scope, "_session_factory", factory)
    monkeypatch.setattr(platform_audit, "record", lambda action, **kw: None)
    target_scope.invalidate()
    org_token = current_organization_id.set(ORG_A)
    session_token = current_session_id.set(SESSION)
    ws = tmp_path / "ws" / str(ORG_A) / SESSION
    ws.mkdir(parents=True)
    yield type("W", (), {"factory": factory, "ws": ws, "root": tmp_path / "ws"})
    current_organization_id.reset(org_token)
    current_session_id.reset(session_token)
    target_scope.invalidate()


def _manager():
    m = ASMToolsManager.__new__(ASMToolsManager)
    m._engagement_brain = None
    m._assessment_scope = set()
    m._fallback_target = ""
    assessment_scope.register_scope(m, SEED)
    return m


def _write(world, rel, text):
    path = world.ws / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)
    return path


GOOD = "app.org-a.test\nhttps://api.org-a.test/v1\n# comment\n\n203.0.113.5\n"

FILE_CASES = [
    ("execute_nuclei", "-l {f} -severity high"),
    ("execute_nuclei", "-list={f}"),
    ("execute_nuclei", "-u {f}"),
    ("execute_httpx", "-l {f} -json"),
    ("execute_naabu", "-list {f} -p 443"),
    ("execute_nmap", "-sV -iL {f}"),
    ("execute_masscan", "--includefile {f} -p443"),
    ("execute_dnsx", "-l {f} -a"),
    ("execute_subfinder", "-dL {f}"),
    ("execute_katana", "-list {f}"),
    ("execute_sqlmap", "-m {f} --batch"),
    ("execute_testssl", "--file {f}"),
    ("execute_whatweb", "-i {f}"),
    ("execute_dalfox", "file {f}"),
    ("execute_amass", "enum -df {f}"),
]


@pytest.mark.parametrize("tool,template", FILE_CASES)
def test_target_files_are_read_and_every_target_checked(world, tool, template):
    m = _manager()
    _write(world, "hosts.txt", GOOD)
    args = {"args": template.format(f="hosts.txt")}
    assert tool_target_scope.refusal(m, tool, args) is None, tool
    # the call now reads a snapshot of exactly the checked bytes
    snap_dir = target_files.snapshot_dir(ORG_A, SESSION)
    assert snap_dir in args["args"] and "hosts.txt" not in args["args"].split()
    snap = [t for t in args["args"].replace("=", " ").split() if t.startswith(snap_dir)][0]
    assert open(snap).read() == GOOD
    for bad, host in (("unrelated.test", "unrelated.test"),
                      ("http://169.254.169.254/latest/", "169.254.169.254"),
                      ("portal.org-b.test", "portal.org-b.test")):
        _write(world, "hosts.txt", GOOD + bad + "\n")
        result = tool_target_scope.refusal(m, tool, {"args": template.format(f="hosts.txt")})
        assert result and result["error"] == "assessment_scope_denied", (tool, bad)
        assert host in result["output"] and "hosts.txt" in result["output"]


def test_workspace_sections_and_absolute_paths(world):
    m = _manager()
    path = _write(world, "artifacts/targets.lst", "app.org-a.test\n")
    for ref in ("artifacts/targets.lst", str(path)):
        assert tool_target_scope.refusal(m, "execute_nuclei", {"args": f"-l {ref}"}) is None
    _write(world, "sandbox/abc/hosts.txt", "unrelated.test\n")
    result = tool_target_scope.refusal(m, "execute_httpx", {"args": "-l sandbox/abc/hosts.txt"})
    assert result and "unrelated.test" in result["output"]


@pytest.mark.parametrize("ref,why", [
    ("/etc/hosts", "workspace"),
    ("../other-session/hosts.txt", ".."),
    ("~/hosts.txt", "workspace"),
    ("missing.txt", "no such file"),
])
def test_paths_outside_the_workspace_are_refused(world, ref, why):
    result = tool_target_scope.refusal(_manager(), "execute_nuclei", {"args": f"-l {ref}"})
    assert result and result["reason"] == "target_file" and why in result["output"]


def test_other_sessions_and_tenants_files_are_refused(world):
    other = world.root / str(ORG_B) / "s-b"
    other.mkdir(parents=True)
    (other / "hosts.txt").write_text("portal.org-b.test\n")
    result = tool_target_scope.refusal(_manager(), "execute_nuclei",
                                       {"args": f"-l {other / 'hosts.txt'}"})
    assert result and result["reason"] == "target_file"


def test_symlinks_and_hard_links_are_refused(world, tmp_path):
    outside = tmp_path / "outside.txt"
    outside.write_text("unrelated.test\n")
    os.symlink(outside, world.ws / "link.txt")
    result = tool_target_scope.refusal(_manager(), "execute_nuclei", {"args": "-l link.txt"})
    assert result and "symlink" in result["output"]
    os.link(outside, world.ws / "hard.txt")
    result = tool_target_scope.refusal(_manager(), "execute_nuclei", {"args": "-l hard.txt"})
    assert result and "hard-linked" in result["output"]


def test_file_size_and_count_caps_refuse_and_say_so(world, monkeypatch):
    monkeypatch.setattr(settings, "AGENT_TARGET_FILE_MAX_BYTES", 64)
    _write(world, "big.txt", "app.org-a.test\n" * 10)
    result = tool_target_scope.refusal(_manager(), "execute_nuclei", {"args": "-l big.txt"})
    assert result and "cap is 64 bytes" in result["output"]
    monkeypatch.setattr(settings, "AGENT_TARGET_FILE_MAX_BYTES", 1 << 20)
    monkeypatch.setattr(settings, "AGENT_TARGET_FILE_MAX_TARGETS", 3)
    _write(world, "many.txt", "a.org-a.test\nb.org-a.test\nc.org-a.test\nd.org-a.test\n")
    result = tool_target_scope.refusal(_manager(), "execute_nuclei", {"args": "-l many.txt"})
    assert result and "more than 3 targets" in result["output"]


def test_unparsable_and_empty_files_fail_closed(world):
    _write(world, "junk.txt", "app.org-a.test\n10.0.0.1-50 $(id)\n")
    result = tool_target_scope.refusal(_manager(), "execute_nmap", {"args": "-iL junk.txt"})
    assert result and "line 2" in result["output"]
    _write(world, "empty.txt", "\n# nothing\n")
    result = tool_target_scope.refusal(_manager(), "execute_nmap", {"args": "-iL empty.txt"})
    assert result and "empty" in result["output"]


def test_request_files(world):
    m = _manager()
    _write(world, "req.txt", "POST /login HTTP/1.1\r\nHost: app.org-a.test\r\n\r\nuser=a")
    assert tool_target_scope.refusal(m, "execute_sqlmap", {"args": "-r req.txt --batch"}) is None
    assert tool_target_scope.refusal(m, "execute_ffuf", {"args": "-request req.txt -w wl.txt"}) is None
    _write(world, "req.txt", "GET / HTTP/1.1\nHost: 169.254.169.254\n\n")
    result = tool_target_scope.refusal(m, "execute_sqlmap", {"args": "-r req.txt"})
    assert result and "169.254.169.254" in result["output"]
    _write(world, "req.txt", "GET http://unrelated.test/ HTTP/1.1\nHost: app.org-a.test\n\n")
    assert tool_target_scope.refusal(m, "execute_ffuf", {"args": "-request req.txt"})
    _write(world, "req.txt", "GET / HTTP/1.1\nAccept: */*\n\n")
    result = tool_target_scope.refusal(m, "execute_sqlmap", {"args": "-r req.txt"})
    assert result and "names no host" in result["output"]


def test_curl_config_files(world):
    m = _manager()
    _write(world, "c.cfg", 'url = "https://app.org-a.test/x"\nsilent\n')
    assert tool_target_scope.refusal(m, "execute_curl", {"args": "-K c.cfg"}) is None
    _write(world, "c.cfg", 'url = "https://app.org-a.test/x"\nproxy = http://10.9.9.9:3128\n')
    assert tool_target_scope.refusal(m, "execute_curl", {"args": "-K c.cfg"})
    _write(world, "c.cfg", "resolve = app.org-a.test:443:127.0.0.1\n")
    assert tool_target_scope.refusal(m, "execute_curl", {"args": "--config c.cfg"})


def test_random_targets_and_fuzzed_hosts_are_refused(world):
    m = _manager()
    assert tool_target_scope.refusal(m, "execute_nmap", {"args": "-iR 100 -p 22"})
    result = tool_target_scope.refusal(m, "execute_ffuf",
                                       {"args": "-u https://FUZZ.org-a.test/ -w names.txt"})
    assert result and "fuzz keyword" in result["output"]
    assert tool_target_scope.refusal(
        m, "execute_ffuf", {"args": "-u https://app.org-a.test/FUZZ -w /wl/common.txt"}) is None


@pytest.mark.parametrize("args", [
    "-x http://10.9.9.9:3128 https://app.org-a.test/",
    "--proxy=http://unrelated.test:8080 https://app.org-a.test/",
    "--resolve app.org-a.test:443:127.0.0.1 https://app.org-a.test/",
    "--resolve app.org-a.test:443:169.254.169.254 https://app.org-a.test/",
    "--connect-to app.org-a.test:443:portal.org-b.test:443 https://app.org-a.test/",
    "--doh-url https://unrelated.test/dns-query https://app.org-a.test/",
])
def test_proxy_and_dns_override_flags_are_checked(world, args):
    assert tool_target_scope.refusal(_manager(), "execute_curl", {"args": args})


def test_proxy_flags_inside_scope_and_tool_specific_meanings(world):
    m = _manager()
    assert tool_target_scope.refusal(
        m, "execute_curl", {"args": "--resolve app.org-a.test:443:203.0.113.5 https://app.org-a.test/"}) is None
    # httpx -x is the request method list, hydra -x a password generator
    assert tool_target_scope.refusal(m, "execute_httpx", {"args": "-u https://app.org-a.test -x all"}) is None
    assert tool_target_scope.refusal(m, "execute_nuclei", {"args": "-u https://app.org-a.test -p http://10.9.9.9:8080"})


def test_no_session_workspace_refuses_file_references(world):
    current_session_id.set(None)
    result = tool_target_scope.refusal(_manager(), "execute_nuclei", {"args": "-l hosts.txt"})
    assert result and result["reason"] == "target_file"
    current_session_id.set(SESSION)


def test_header_and_wordlist_files_are_not_target_files(world):
    m = _manager()
    args = {"args": "-u https://app.org-a.test/FUZZ -w words.txt -o out.json"}
    assert tool_target_scope.refusal(m, "execute_ffuf", args) is None
    assert args["args"] == "-u https://app.org-a.test/FUZZ -w words.txt -o out.json"


# ---------------------------------------------------------------------------
# platform Lictor hook
# ---------------------------------------------------------------------------

def _ctx(tool, args, org=ORG_A):
    import shlex

    from aegis_praetorium.lictor import HookContext

    parsed = shlex.split(args)
    return HookContext(tool_name=tool, args=args, parsed_args=parsed, command=[tool] + parsed,
                       org_id=org, session_id=SESSION)


def test_lictor_hook_is_installed_in_place_of_enforce_scope():
    from aegis_praetorium.lictor import Lictor, enforce_scope

    from app.services import aegis_bootstrap

    lictor = Lictor()
    names = [h.__name__ for h in lictor._pre]
    assert lictor.replace_pre_hook(enforce_scope, tool_target_scope.lictor_hook)
    assert [h.__name__ for h in lictor._pre] == [
        "lictor_hook" if n == "enforce_scope" else n for n in names]
    assert "install_platform_scope_hook" in dir(aegis_bootstrap)
    assert settings.model_fields["AGENT_ENFORCE_ORG_SCOPE"].default is True


def test_lictor_hook_checks_org_scope(world):
    target_scope.prime(ORG_A)
    hook = tool_target_scope.lictor_hook
    assert hook(_ctx("execute_nuclei", "-u https://app.org-a.test/")).allowed
    # curl data / nmap help are not hosts (the package hook read them as hosts)
    assert hook(_ctx("execute_curl", "-d user=a https://app.org-a.test/login")).allowed
    for args in ("-u https://unrelated.test/", "-u http://169.254.169.254/",
                 "-u https://portal.org-b.test/", "-x http://10.9.9.9:1 https://app.org-a.test/"):
        tool = "execute_curl" if args.startswith("-x") else "execute_nuclei"
        result = hook(_ctx(tool, args))
        assert not result.allowed and "outside" in result.reason, args
    # target files: read and checked (snapshots and workspace files)
    _write(world, "h.txt", "unrelated.test\n")
    assert not hook(_ctx("execute_nuclei", "-l h.txt")).allowed
    assert not hook(_ctx("execute_nuclei", "-l /etc/hosts")).allowed
    # no organization context: the CLI case
    assert hook(_ctx("execute_nuclei", "-u https://unrelated.test/", org=None)).allowed


def test_lictor_hook_accepts_hosts_the_gate_passed_for_this_call(world):
    from app.services.agent import scope_requests

    m = _manager()
    scope_requests.note_grant(m, "partner.test", 9)
    tool_target_scope._call_approved.set(frozenset())
    assert tool_target_scope.refusal(m, "execute_nuclei", {"args": "-u https://partner.test/"}) is None
    target_scope.prime(ORG_A)
    assert tool_target_scope.lictor_hook(_ctx("execute_nuclei", "-u https://partner.test/")).allowed
    tool_target_scope._call_approved.set(frozenset())
    assert not tool_target_scope.lictor_hook(_ctx("execute_nuclei", "-u https://partner.test/")).allowed


def test_lictor_hook_off_switches(world, monkeypatch):
    target_scope.prime(ORG_A)
    monkeypatch.setattr(settings, "AGENT_ENFORCE_ORG_SCOPE", False)
    assert tool_target_scope.lictor_hook(_ctx("execute_nuclei", "-u https://unrelated.test/")).allowed
    monkeypatch.setattr(settings, "AGENT_ENFORCE_ORG_SCOPE", True)
    monkeypatch.setattr(settings, "AGENT_RUN_ORG_SCOPE", False)
    assert tool_target_scope.lictor_hook(_ctx("execute_nuclei", "-u https://unrelated.test/")).allowed


def test_lictor_hook_fails_closed(world, monkeypatch):
    def boom(*a, **k):
        raise RuntimeError("x")

    monkeypatch.setattr(tool_target_scope, "extract_targets", boom)
    result = tool_target_scope.lictor_hook(_ctx("execute_nuclei", "-u https://app.org-a.test/"))
    assert not result.allowed and "failed" in result.reason


def test_mcp_chokepoint_loads_the_scope_before_lictor(world):
    """The hook checks from a cache on the loop; MCPServer.call_tool loads it first."""
    import inspect

    from app.services.mcp import server

    assert "ensure_loaded" in inspect.getsource(server.MCPServer.call_tool)
    target_scope.invalidate()

    async def go():
        await target_scope.ensure_loaded(ORG_A)
        return target_scope.agent_check(ORG_A, "app.org-a.test")

    assert asyncio.run(go())[0] is True
