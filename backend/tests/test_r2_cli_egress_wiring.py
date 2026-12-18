"""r2: every backend-launched CLI is classified, and network CLIs launched in a
scoped job are wired to its pinning proxy (or refused)."""

import ast
import asyncio
import ipaddress
from pathlib import Path

import pytest

from app.core.subprocess_env import scanner_env
from app.services import cli_egress
from app.services.cli_egress import (ADDRESSES, ALL_MODES, ENV, FLAG, LOCAL, NETWORK_MODES, REFUSE,
                                     THIRD_PARTY, TOOLS)
from app.services.cli_egress_proxy import EgressPolicy

BACKEND = Path(__file__).resolve().parents[1]

# -- static: the wrapper table covers every launch ------------------------------------

_LAUNCHERS = {"create_subprocess_exec", "create_subprocess_shell", "Popen", "check_output",
              "call", "check_call", "run"}
# Launch sites whose argv is built in a variable: the tools each file starts.
# A new launch site must be added here, and its tools classified in
# cli_egress.TOOLS. Files that start a ``flag`` tool must wire it
# (cli_egress.wire); files that start an ``addresses`` tool must pin its
# targets (apin_targets / apin_argv / pin_argv / vouch).
LAUNCH_SITES = {
    "app/api/routes/ports.py": {"ping", "naabu", "nmap"},
    "app/api/routes/tools.py": {"nuclei", "subfinder", "httpx", "naabu", "masscan", "nmap", "dnsx",
                                "katana"},
    "app/services/agent/custom_probe.py": {"python"},
    "app/services/agent/scoped_assessment/technology.py": {"node"},
    "app/services/agent/source_leads.py": {"git", "semgrep", "gitleaks", "trufflehog"},
    "app/services/agent/tools.py": {"vulnx"},
    "app/services/astf_service.py": {"astf"},
    "app/services/chaos_service.py": {"chaos"},
    "app/services/commoncrawl_service.py": {"which", "grep", "sgrep"},
    "app/services/custom_template_ai.py": {"nuclei"},
    "app/services/dns_resolution_service.py": {"dnsx", "httpx"},
    "app/services/eyewitness_service.py": {"eyewitness"},
    "app/services/ffuf_service.py": {"ffuf"},
    "app/services/finding_revalidation_service.py": {"nmap"},
    "app/services/graphql_scanner_service.py": {"graphql-cop"},
    "app/services/interactsh_service.py": {"interactsh-client"},
    "app/services/interceptor_recon.py": {"interceptor"},
    "app/services/js_recon_service.py": {"jsluice"},
    "app/services/js_url_secrets_service.py": {"jsluice"},
    "app/services/jsluice_service.py": {"jsluice"},
    "app/services/katana_service.py": {"katana"},
    "app/services/login_portal_service.py": {"subfinder", "httpx", "waybackurls"},
    "app/services/mcp/server.py": set(),  # every execute_*: wired centrally in _run_command
    "app/services/nuclei_service.py": {"nuclei"},
    "app/services/nuclei_template_parser_service.py": {"nuclei"},
    "app/services/paramspider_service.py": {"paramspider"},
    "app/services/port_scanner_service.py": {"naabu", "masscan", "nmap"},
    "app/services/projectdiscovery_service.py": {"subfinder", "httpx", "dnsx", "naabu", "katana"},
    "app/services/retirejs_service.py": {"retire"},
    "app/services/ssl_certificate_service.py": {"tlsx"},
    "app/services/subdomain_service.py": {"subfinder", "subcat", "subfaster"},
    "app/services/takeover_scanner_service.py": {"subjack"},
    "app/services/tldfinder_service.py": {"tldfinder"},
    "app/services/trufflehog_service.py": {"trufflehog"},
    "app/services/uncover_service.py": {"uncover"},
    "app/services/waybackurls_service.py": {"waybackurls"},
    "app/services/whatweb_service.py": {"whatweb"},
    "app/services/wildcard_filter_service.py": {"puredns"},
    "app/services/workflow/script_runner.py": {"python"},
    "app/workers/scanner_worker.py": {"nmap"},
    "app/api/routes/nuclei.py": {"nuclei"},
    "packages/asm_scanner_core/asm_scanner_core/runner.py": {
        "trufflehog", "prowler", "pius", "titus", "gitleaks", "nerva", "zap-baseline.py",
        "zap-full-scan.py", "zap.sh", "docker"},
}
# Files whose network CLI cannot be wired here (another batch owns the file):
# the tool is classified, and the runtime check refuses it in a job.
_WIRING_EXEMPT = {
    "app/services/takeover_scanner_service.py",  # subjack: refuse; launched in an executor
    "app/services/ssl_certificate_service.py",   # tlsx: scan_with_tlsx has no caller
    "app/api/routes/tools.py",                   # wires and pins generically
    "app/services/mcp/server.py",                # wires and pins generically in _run_command
    # held by the launch hook (cli_egress.apply_env): ZAP refused, nerva on
    # checked addresses only, the rest third-party or local
    "packages/asm_scanner_core/asm_scanner_core/runner.py",
}


# Launches that are not held by cli_egress, on purpose and documented
# (docs/parity/r2-cli-pinning.md): the opt-in Vanguard validator modes run a
# whole agent harness (python3 validate_finding.py, or docker run) that needs
# its model provider's API as well as the target.
_KNOWN_GAPS = {"app/workers/scanner_worker.py": "Vanguard validator (AEGIS_VALIDATOR_MODE)"}

# Files that start a network CLI only for help, version, template updates or
# template validation (no target traffic; mode_for treats those runs as local).
_NO_TARGET_TRAFFIC = {
    "app/services/nuclei_template_parser_service.py": "nuclei -update-templates",
    "app/services/custom_template_ai.py": "nuclei -t <file> -validate",
    "app/api/routes/nuclei.py": "nuclei -version / -update-templates",
}


def _launch_calls(tree):
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call) or not isinstance(node.func, ast.Attribute):
            continue
        owner = node.func.value
        if not isinstance(owner, ast.Name) or owner.id not in ("subprocess", "asyncio"):
            continue
        if node.func.attr not in _LAUNCHERS or (owner.id == "asyncio" and node.func.attr == "run"):
            continue
        if node.args:
            yield node


def _literal_tool(node):
    first = node.args[0]
    if isinstance(first, (ast.List, ast.Tuple)) and first.elts:
        first = first.elts[0]
    if isinstance(first, ast.Constant) and isinstance(first.value, str):
        return cli_egress.tool_of([first.value])
    return None


def _sites():
    roots = [BACKEND / "app", BACKEND / "packages" / "asm_scanner_core" / "asm_scanner_core"]
    for root in roots:
        for path in root.rglob("*.py"):
            rel = path.relative_to(BACKEND).as_posix()
            if rel == "app/services/scan_runtime.py":
                continue
            src = path.read_text()
            calls = list(_launch_calls(ast.parse(src)))
            if calls:
                yield rel, src, calls


def test_every_launch_site_is_registered_and_its_tools_classified():
    problems = []
    for rel, _src, calls in _sites():
        literal = {t for t in (_literal_tool(c) for c in calls) if t}
        variable = any(_literal_tool(c) is None for c in calls)
        for tool in literal:
            if tool not in TOOLS:
                problems.append(f"{rel}: {tool} is not classified in cli_egress.TOOLS")
        if variable and rel not in LAUNCH_SITES:
            problems.append(f"{rel}: launches a command built at run time; register its tools "
                            "in LAUNCH_SITES and classify them in cli_egress.TOOLS")
    for rel, tools in LAUNCH_SITES.items():
        for tool in tools:
            if tool not in TOOLS:
                problems.append(f"{rel}: {tool} is not classified in cli_egress.TOOLS")
    assert problems == []


def test_files_launching_network_clis_wire_them():
    problems = []
    for rel, src, calls in _sites():
        tools = set(LAUNCH_SITES.get(rel, set())) | {t for t in (_literal_tool(c) for c in calls) if t}
        if rel in _WIRING_EXEMPT or rel in _NO_TARGET_TRAFFIC:
            continue
        modes = {TOOLS[t].mode for t in tools if t in TOOLS}
        if FLAG in modes and "cli_egress.wire(" not in src:
            problems.append(f"{rel}: starts a proxy-flag tool without cli_egress.wire")
        if ADDRESSES in modes and not any(k in src for k in ("apin_targets", "apin_argv",
                                                              "pin_argv", "vouch(", "scope_job(")):
            problems.append(f"{rel}: starts an address-only scanner without pinning its targets")
    assert problems == []


def test_every_mcp_cli_tool_is_classified():
    from app.services.mcp.server import MCPServer

    missing = sorted(b for b in MCPServer._HANDLER_BINARY.values() if b not in TOOLS)
    assert missing == []


def test_table_modes_and_flags_are_consistent():
    for tool, wiring in TOOLS.items():
        assert wiring.mode in ALL_MODES, tool
        assert (wiring.flags is not None) == (wiring.mode == FLAG), tool
    assert {w["mode"] for w in cli_egress.wiring_table()} <= set(ALL_MODES)


# -- runtime: apply_env and wire ---------------------------------------------------------


def _policy(allowed=("app.example.com",), addresses=("93.184.216.34",)):
    covered = {ipaddress.ip_address(a) for a in addresses}

    def refusal(host):
        if host in allowed:
            return None
        try:
            return None if ipaddress.ip_address(host) in covered else "outside the scope"
        except ValueError:
            return "outside the scope"

    def validator(host, ip):
        return None if ip in covered else f"{ip} is not covered"

    return EgressPolicy(refusal=refusal, validator=validator,
                        resolver=lambda host, port: list(addresses))


def test_no_job_changes_nothing():
    argv = ["nuclei", "-u", "https://app.example.com"]
    assert cli_egress.wire(argv) == argv
    env = scanner_env(argv)
    # No job proxy: only the process's own proxy variables pass through (in
    # tests, the r1 network guard's refusing proxy).
    import os

    assert env.get("HTTP_PROXY", "") == os.environ.get("HTTP_PROXY", "")


def test_flag_tools_get_their_flag_and_env():
    with cli_egress.job(_policy()) as egress:
        argv = cli_egress.wire(["/opt/pd/nuclei", "-u", "https://app.example.com"])
        proxy = egress.started
        assert argv[:5] == ["/opt/pd/nuclei", "-proxy", proxy.http_url(), "-ept",
                            cli_egress.NUCLEI_DIRECT_PROTOCOLS]
        env = scanner_env(argv)
        assert env["HTTPS_PROXY"] == proxy.http_url() and env["NO_PROXY"] == ""
        ww = cli_egress.wire(["whatweb", "--log-json", "/tmp/x", "https://app.example.com"])
        assert ww[1:5] == ["--proxy", f"127.0.0.1:{proxy.port}", "--proxy-user", proxy.credential]
        assert scanner_env(ww)["http_proxy"] == proxy.http_url()
        httpx = cli_egress.wire(["xvfb-run", "-a", "httpx", "-silent"])
        assert httpx[3] == "-http-proxy"


def test_flag_tool_without_wiring_is_refused():
    with cli_egress.job(_policy()):
        with pytest.raises(cli_egress.EgressRefused, match="proxy flag"):
            scanner_env(["katana", "-u", "https://app.example.com"])
        with pytest.raises(cli_egress.EgressRefused, match="full argv"):
            scanner_env("httpx")
        # an env-proxy tool launched by name still gets the proxy
        assert "127.0.0.1" in scanner_env("graphql-cop")["HTTPS_PROXY"]


def test_own_proxy_flags_are_refused():
    with cli_egress.job(_policy()):
        with pytest.raises(cli_egress.EgressRefused, match="own proxy"):
            cli_egress.wire(["ffuf", "-u", "https://app.example.com/FUZZ", "-x", "http://elsewhere:8080"])
        with pytest.raises(cli_egress.EgressRefused, match="own proxy"):
            scanner_env(["curl", "--noproxy", "*", "https://app.example.com"])


def test_refuse_and_unknown_tools_are_refused_in_a_job():
    with cli_egress.job(_policy()):
        for argv in (["nikto", "-h", "app.example.com"], ["mystery-scanner", "app.example.com"],
                     ["amass", "enum", "-d", "app.example.com"]):
            with pytest.raises(cli_egress.EgressRefused, match="sandbox"):
                scanner_env(argv)
        # passive amass, third-party and local tools are fine
        scanner_env(["amass", "enum", "-passive", "-d", "app.example.com"])
        scanner_env(["subfinder", "-d", "app.example.com"])
        scanner_env(["git", "-C", "/tmp", "diff"])
        scanner_env(["nuclei", "-version"])
        scanner_env(["nuclei", "-t", "/tmp/t.yaml", "-validate", "-no-color"])
        with pytest.raises(cli_egress.EgressRefused):
            scanner_env(["nuclei", "-u", "https://app.example.com", "-validate"])


def test_unavailable_scope_refuses_network_tools_only():
    with cli_egress.job(None, unavailable="scope unreadable"):
        with pytest.raises(cli_egress.EgressRefused, match="scope unreadable"):
            scanner_env(["curl", "https://app.example.com"])
        with pytest.raises(cli_egress.EgressRefused, match="scope unreadable"):
            cli_egress.wire(["nuclei", "-u", "https://app.example.com"])
        assert scanner_env(["dnsx", "-l", "x"])["PATH"]


def test_address_tools_need_checked_addresses(tmp_path):
    with cli_egress.job(_policy()):
        scanner_env(["nmap", "-Pn", "-p", "443", "93.184.216.34", "-oX", "-"])
        with pytest.raises(cli_egress.EgressRefused, match="not an address"):
            scanner_env(["nmap", "-Pn", "-p", "443", "app.example.com"])
        with pytest.raises(cli_egress.EgressRefused, match="refused"):
            scanner_env(["nmap", "-p", "80", "--", "127.0.0.1"])
        with pytest.raises(cli_egress.EgressRefused, match="not allowed"):
            scanner_env(["nmap", "--proxies", "socks4://x:1", "93.184.216.34"])
        listed = tmp_path / "t.txt"
        listed.write_text("93.184.216.34\n10.9.9.9\n")
        with pytest.raises(cli_egress.EgressRefused, match="10.9.9.9"):
            scanner_env(["naabu", "-list", str(listed), "-p", "80"])
        with pytest.raises(cli_egress.EgressRefused, match="not an address"):
            scanner_env(["ping", "-c", "1", "-W", "3", "app.example.com"])


def test_pin_argv_replaces_names_with_checked_addresses(tmp_path):
    listed = tmp_path / "hosts.txt"
    listed.write_text("app.example.com\nevil.test\n93.184.216.34\n")
    with cli_egress.job(_policy()):
        pinned = cli_egress.pin_argv(["nmap", "-Pn", "-p", "443", "-oX", "-", "--", "app.example.com"])
        assert pinned.argv[-1] == "93.184.216.34" and pinned.host_for("93.184.216.34") == "app.example.com"
        scanner_env(pinned.argv)  # passes the address check
        pinned = cli_egress.pin_argv(["naabu", "-l", str(listed), "-host", "app.example.com,evil.test"])
        try:
            assert open(pinned.argv[2]).read().split() == ["93.184.216.34"]
            assert pinned.argv[4] == "93.184.216.34"
            assert any(r.startswith("evil.test") for r in pinned.refused)
        finally:
            pinned.cleanup()
        addresses, names, refused = asyncio.run(cli_egress.apin_targets(["app.example.com", "x.test"]))
    assert addresses == ["93.184.216.34"] and names == {"93.184.216.34": ["app.example.com"]}
    assert refused and refused[0].startswith("x.test")


def test_vouch_admits_stored_addresses_of_in_scope_assets():
    with cli_egress.job(_policy(addresses=("93.184.216.34",))) as egress:
        assert cli_egress.vouch("93.184.216.34", "app.example.com")
        assert not cli_egress.vouch("93.184.216.34", "evil.test")
        assert not cli_egress.vouch("127.0.0.1", "app.example.com")
        assert egress.started is not None


def test_org_job_without_organization_refuses_network_tools():
    async def go():
        async with cli_egress.org_job(None) as egress:
            with pytest.raises(cli_egress.EgressRefused, match="no organization"):
                scanner_env(["curl", "https://x"])
            return egress

    assert asyncio.run(go()) is not None


def test_pinning_off_is_a_no_op(monkeypatch):
    from app.core.config import settings

    monkeypatch.setattr(settings, "CLI_EGRESS_PINNING", False)
    with cli_egress.job(_policy()) as egress:
        assert egress is None
        assert cli_egress.wire(["katana", "-u", "x"]) == ["katana", "-u", "x"]


def test_mcp_run_command_wires_and_refuses(monkeypatch):
    from app.services.mcp.server import MCPServer

    seen = {}

    async def fake_pinned(command, *a):
        seen["command"] = command
        seen["env"] = a[-1]
        return {"success": True, "output": "", "error": None, "exit_code": 0}

    monkeypatch.setattr(MCPServer, "_run_command_pinned", staticmethod(fake_pinned))
    server = MCPServer.__new__(MCPServer)

    async def go():
        with cli_egress.job(_policy()) as egress:
            await server._run_command(["katana", "-u", "https://app.example.com"])
            assert seen["command"][1:3] == ["-proxy", egress.started.http_url()]
            await server._run_command(["nmap", "-p", "443", "app.example.com"])
            assert seen["command"][-1] == "93.184.216.34"
            refused = await server._run_command(["nikto", "-h", "app.example.com"])
            assert refused["error"] == "cli_egress_refused"
            # an explicit env with the operator's assessment proxy is kept
            await server._run_command(["xsstrike", "-u", "https://app.example.com"],
                                      env={"PATH": "/bin", "HTTP_PROXY": "http://assess:8080"})
            assert seen["env"]["HTTP_PROXY"] == "http://assess:8080"
            await server._run_command(["xsstrike", "-u", "https://app.example.com"], env={"PATH": "/bin"})
            assert seen["env"]["HTTP_PROXY"] == egress.started.http_url()

    asyncio.run(go())


def test_asm_scanner_core_launches_are_held_by_the_hook():
    from asm_scanner_core import runner

    assert runner._launch_hook is cli_egress.apply_env
    with cli_egress.job(_policy()):
        res = runner.run_command(["zap-baseline.py", "-t", "https://app.example.com"], timeout=5)
        assert res.exit_code == -1 and "refused" in res.stderr
        res = runner.run_command(["nerva", "app.example.com:443"], timeout=5)
        assert res.exit_code == -1 and "not an address" in res.stderr
        res = runner.run_command(["docker", "run", "--rm", "toniblyx/prowler:latest", "-v"], timeout=5)
        assert "refused" not in res.stderr


def test_modes_listed():
    assert TOOLS["curl"].mode == ENV and TOOLS["nmap"].mode == ADDRESSES
    assert TOOLS["subjack"].mode == REFUSE and TOOLS["subfinder"].mode == THIRD_PARTY
    assert TOOLS["jsluice"].mode == LOCAL and set(NETWORK_MODES) == {ENV, FLAG, ADDRESSES, REFUSE}
