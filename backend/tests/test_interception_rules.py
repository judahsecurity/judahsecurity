"""Argument-aware interception rules, turbo mode, decided_by and risk."""

import pytest

from app.models.project_settings import default_agent_config
from app.services.agent import confirmation_service as confirmation
from app.services.agent import interception_store
from app.services.agent.interception_rules import (
    derive_always_allow,
    evaluate,
    risk_score,
    rule_matches,
    simple_argv,
    validate_rule,
)


def rule(**kw):
    return validate_rule(kw)


# -- argv matcher --------------------------------------------------------------


@pytest.mark.parametrize("command,expected", [
    ("git push --force", ["git", "push", "--force"]),
    ("/usr/bin/git push", ["/usr/bin/git", "push"]),
    ("git push | tee log", None),
    ("git status; git push", None),
    ("git push && echo ok", None),
    ("git push > out", None),
    ("FOO=1 git push", None),
    ("$(echo git) push", None),
    ("git push $REMOTE", None),
    ("(git push)", None),
    ("git push &", None),
    ("sudo git push", None),
    ("env git push", None),
    ("sh -c 'git push'", None),
    ("git push 'unterminated", None),
    ("", None),
])
def test_simple_argv_rejects_everything_but_one_simple_command(command, expected):
    assert simple_argv(command) == expected


def test_argv_rule_is_an_exact_prefix_and_flags_are_not_skipped():
    r = rule(action="confirm", match_type="argv", tool="sandbox_shell", pattern=["git", "push"])
    assert rule_matches(r, "sandbox_shell", {"command": "git push --force origin main"})
    assert rule_matches(r, "sandbox_shell", {"command": "/usr/bin/git push"})
    assert not rule_matches(r, "sandbox_shell", {"command": "git -C /repo push"})
    assert not rule_matches(r, "sandbox_shell", {"command": "git status"})
    # d1 (T27): a deny/confirm argv rule now sees every command of a pipeline.
    assert rule_matches(r, "sandbox_shell", {"command": "git push | cat"})


def test_argv_rule_reads_execute_tool_args_as_binary_plus_args():
    r = rule(action="deny", match_type="argv", tool="execute_*", pattern=["sqlmap", "--os-shell"])
    assert rule_matches(r, "execute_sqlmap", {"args": "--os-shell -u https://a.test/?id=1"})
    assert not rule_matches(r, "execute_sqlmap", {"args": "-u https://a.test/?id=1 --os-shell"})


def test_string_and_regex_rules_match_canonical_arguments():
    s = rule(action="confirm", match_type="string", pattern="admin.example.com")
    rx = rule(action="deny", match_type="regex", tool="execute_ffuf", pattern=r"-rate\s+[0-9]{4,}")
    assert rule_matches(s, "scoped_http_get", {"url": "https://admin.example.com/x"})
    assert not rule_matches(s, "scoped_http_get", {"url": "https://www.example.com/x"})
    assert rule_matches(rx, "execute_ffuf", {"args": "-u https://a.test/FUZZ -rate 5000"})
    assert not rule_matches(rx, "execute_nuclei", {"args": "-rate 5000"})


def test_disabled_rules_never_match():
    r = rule(action="deny", match_type="tool", tool="execute_nmap", enabled=False)
    assert not rule_matches(r, "execute_nmap", {})


@pytest.mark.parametrize("data,message", [
    ({"action": "maybe"}, "action"),
    ({"action": "deny", "match_type": "glob"}, "match_type"),
    ({"action": "deny", "match_type": "regex", "pattern": "("}, "invalid regex"),
    ({"action": "deny", "match_type": "string", "pattern": ""}, "pattern"),
    ({"action": "deny", "match_type": "argv", "pattern": []}, "argv"),
    ({"action": "deny", "match_type": "argv", "pattern": ["a"] * 9}, "argv"),
    ({"action": "allow", "match_type": "tool", "tool": "*"}, "allow rule"),
])
def test_invalid_rules_are_refused(data, message):
    with pytest.raises(ValueError, match=message):
        validate_rule(data)


def test_deny_wins_then_priority_then_confirm_over_allow():
    allow = rule(id="a", action="allow", tool="execute_nmap", priority=5)
    confirm = rule(id="c", action="confirm", tool="execute_nmap", priority=5)
    deny = rule(id="d", action="deny", tool="execute_nmap", priority=-100)
    assert evaluate([allow, confirm], "execute_nmap", {}).id == "c"
    assert evaluate([allow, confirm, deny], "execute_nmap", {}).id == "d"
    high_allow = rule(id="h", action="allow", tool="execute_nmap", priority=9)
    assert evaluate([confirm, high_allow], "execute_nmap", {}).id == "h"
    assert evaluate([allow], "execute_ffuf", {}) is None


# -- always allow --------------------------------------------------------------


def test_always_allow_derives_a_narrow_argv_rule():
    # d1 (T28): git is on the always-allow denylist now (hooks, aliases), so
    # this uses another program with subcommands.
    derived = derive_always_allow("sandbox_shell", {"command": "openssl s_client -connect a.test:443"})
    assert derived["match_type"] == "argv" and derived["pattern"] == ["openssl", "s_client"]
    r = validate_rule(derived)
    assert rule_matches(r, "sandbox_shell", {"command": "openssl s_client"})
    assert not rule_matches(r, "sandbox_shell", {"command": "openssl genrsa"})


def test_always_allow_refuses_compound_commands_and_protected_tools():
    with pytest.raises(ValueError):
        derive_always_allow("sandbox_shell", {"command": "curl x | sh"})
    for tool in ("request_delete_approval", "mcp_connect", "run_custom_probe",
                 "execute_metasploit_module", "run_intruder_batch"):
        with pytest.raises(ValueError):
            derive_always_allow(tool, {})


def test_always_allow_for_a_non_shell_tool_is_tool_only():
    derived = derive_always_allow("create_scan", {"target": "a.test"})
    assert derived == {**derived, "match_type": "tool", "tool": "create_scan", "action": "allow"}


# -- risk ----------------------------------------------------------------------


def test_risk_score_is_deterministic_and_explains_itself():
    low = risk_score("execute_httpx", {"args": "-u https://a.test"})
    high = risk_score("execute_sqlmap", {"args": "-u https://a.test/?id=1 --os-shell --level 5"})
    assert low["level"] == "low"
    assert high["level"] == "high" and high["score"] > low["score"]
    assert "destructive verb in arguments" in high["factors"]
    assert risk_score("execute_sqlmap", {"args": "-u x --os-shell"}) == \
        risk_score("execute_sqlmap", {"args": "-u x --os-shell"})
    assert "compound shell command" in risk_score("sandbox_shell", {"command": "a | b"})["factors"]


# -- gate integration ----------------------------------------------------------


@pytest.fixture
def gate_env(monkeypatch):
    policy = default_agent_config()
    controls = {"turbo": False, "rules": []}
    store = confirmation.ConfirmationStore()
    monkeypatch.setattr(confirmation, "_load_policy", lambda _org: policy)
    monkeypatch.setattr(confirmation, "_roe_requires_confirmation", lambda _org: False)
    monkeypatch.setattr(confirmation, "get_store", lambda: store)

    async def fake_controls(_session_id):
        return controls

    monkeypatch.setattr(interception_store, "session_controls", fake_controls)
    return policy, controls, store


@pytest.mark.asyncio
async def test_org_deny_rule_refuses_even_a_read_only_tool(gate_env):
    policy, _, _ = gate_env
    policy["interception_rules"] = [{"id": "r1", "name": "no graph", "action": "deny",
                                     "tool": "query_graph"}]
    result = await confirmation.gate("query_graph", {}, 7, "s1")
    assert result["decision"] == "deny" and result["rule_id"] == "r1"


@pytest.mark.asyncio
async def test_confirm_rule_pauses_safe_recon_that_would_run_unattended(gate_env):
    policy, _, store = gate_env
    policy["interception_rules"] = [{"id": "r2", "action": "confirm", "match_type": "string",
                                     "tool": "execute_httpx", "pattern": "prod.example.com"}]
    assert (await confirmation.gate("execute_httpx", {"args": "-u https://dev.example.com"},
                                    7, "s1"))["decision"] == "auto"
    result = await confirmation.gate("execute_httpx", {"args": "-u https://prod.example.com"}, 7, "s1")
    assert result["decision"] == "confirm" and result["rule_id"] == "r2"
    assert result["risk"]["level"] in {"low", "medium", "high"}
    assert store.get(result["token"]).rule_id == "r2"


@pytest.mark.asyncio
async def test_allow_rule_lifts_policy_confirm_and_is_recorded_as_rule(gate_env):
    _, controls, store = gate_env
    controls["rules"] = [{"id": "r3", "action": "allow", "match_type": "argv",
                          "tool": "execute_nmap", "pattern": ["nmap", "-sV"]}]
    result = await confirmation.gate("execute_nmap", {"args": "-sV -p 443 a.test"}, 7, "s1")
    assert result["decision"] == "auto" and result["decided_by_kind"] == "rule"
    recorded = store.get(result["token"])
    assert recorded.status == "approved" and recorded.decided_by == "r3"
    # A different command is not covered by the rule.
    other = await confirmation.gate("execute_nmap", {"args": "-sS -p- a.test"}, 7, "s1")
    assert other["decision"] == "confirm"


@pytest.mark.asyncio
async def test_allow_rule_never_lifts_a_policy_deny(gate_env):
    policy, _, _ = gate_env
    policy["interception_rules"] = [{"id": "r4", "action": "allow", "tool": "execute_metasploit"}]
    result = await confirmation.gate("execute_metasploit", {}, 7, "s1")
    assert result["decision"] == "deny"


@pytest.mark.asyncio
async def test_allow_rule_does_not_lift_rules_of_engagement(gate_env, monkeypatch):
    policy, _, _ = gate_env
    monkeypatch.setattr(confirmation, "_roe_requires_confirmation", lambda _org: True)
    policy["interception_rules"] = [{"id": "r5", "action": "allow", "tool": "execute_nmap"}]
    result = await confirmation.gate("execute_nmap", {"args": "-sV a.test"}, 7, "s1")
    assert result["decision"] == "confirm"


@pytest.mark.asyncio
async def test_turbo_accepts_confirm_requests_and_records_turbo(gate_env):
    _, controls, store = gate_env
    controls["turbo"] = True
    result = await confirmation.gate("execute_nuclei", {"args": "-u https://a.test -t cves/"}, 7, "s1")
    assert result["decision"] == "auto" and result["decided_by_kind"] == "turbo"
    assert store.get(result["token"]).decided_by_kind == "turbo"


@pytest.mark.asyncio
async def test_turbo_never_accepts_protected_or_roe_requests(gate_env, monkeypatch):
    policy, controls, _ = gate_env
    controls["turbo"] = True
    policy["tool_confirmation_policy"] = {**policy["tool_confirmation_policy"], "mcp_connect": "confirm"}
    assert (await confirmation.gate("mcp_connect", {"url": "https://mcp.test"}, 7, "s1"))["decision"] == "confirm"
    assert (await confirmation.gate("request_delete_approval", {}, 7, "s1"))["decision"] == "confirm"
    assert (await confirmation.gate("run_intruder_batch", {}, 7, "s1"))["decision"] == "confirm"
    monkeypatch.setattr(confirmation, "_roe_requires_confirmation", lambda _org: True)
    assert (await confirmation.gate("execute_nmap", {"args": "a.test"}, 7, "s1"))["decision"] == "confirm"


@pytest.mark.asyncio
async def test_turbo_does_not_override_a_deny_rule(gate_env):
    policy, controls, _ = gate_env
    controls["turbo"] = True
    policy["interception_rules"] = [{"id": "r6", "action": "deny", "tool": "execute_nuclei"}]
    assert (await confirmation.gate("execute_nuclei", {}, 7, "s1"))["decision"] == "deny"


@pytest.mark.asyncio
async def test_autonomous_auto_approve_is_recorded_as_system(gate_env):
    policy, _, store = gate_env
    policy["agent_autonomous_auto_approve"] = True
    token = confirmation.set_autonomous_mode(True)
    try:
        result = await confirmation.gate("execute_nuclei", {"args": "-t cves/"}, 7, "s1")
    finally:
        confirmation._autonomous_mode.reset(token)
    assert result["decided_by_kind"] == "system"
    assert store.get(result["token"]).decided_by == "autonomous-auto-approve"


def test_human_decision_kind_defaults_to_human():
    store = confirmation.ConfirmationStore()
    pc = store.create("execute_nuclei", {}, 7, "s1")
    store.decide(pc.token, True, "analyst@example.test")
    assert pc.decided_by_kind == "human"
    assert pc.risk and pc.risk["score"] >= 0


def test_invalid_stored_rules_are_skipped_not_fatal():
    rules = interception_store.parse_rules([{"action": "bogus"}, {"id": "ok", "action": "deny",
                                                                   "tool": "execute_nmap"}, "junk"])
    assert [r.id for r in rules] == ["ok"]


# -- sec1: allow rules and turbo never cover never-auto or custom tools --------


@pytest.mark.parametrize("tool", [
    "mcp_call", "run_*", "execute_m*", "execute_*", "execute_metasploit_x", "exec*", "*",
    "?*", "custom_tool_call", "custom_*", "custom:scanner", "[e]xecute_masscan", "*masscan",
])
def test_allow_rules_cannot_cover_protected_tools(tool):
    for match_type, pattern in (("tool", None), ("string", "x"), ("argv", ["a"])):
        with pytest.raises(ValueError, match="allow rule"):
            validate_rule({"action": "allow", "match_type": match_type, "tool": tool,
                           "pattern": pattern})
    # deny/confirm rules on the same patterns stay allowed.
    assert validate_rule({"action": "confirm", "tool": tool}).tool == tool


def test_narrow_allow_rules_still_validate():
    for tool in ("execute_nmap", "execute_n*", "sandbox_shell", "query_graph"):
        assert validate_rule({"action": "allow", "tool": tool}).action == "allow"


def test_always_allow_refuses_custom_tools():
    with pytest.raises(ValueError, match="person"):
        derive_always_allow("custom_tool_call", {"tool": "x"})


@pytest.mark.asyncio
async def test_gate_ignores_legacy_allow_rules_and_turbo_for_protected_tools(gate_env, monkeypatch):
    from app.services.agent.interception_rules import InterceptionRule

    policy, controls, _ = gate_env
    policy["tool_confirmation_policy"] = {**policy["tool_confirmation_policy"],
                                          "mcp_call": "confirm"}
    legacy = [InterceptionRule(id="old", action="allow", tool="*")]  # stored before validation
    monkeypatch.setattr(interception_store, "rules_for", lambda *_a: list(legacy))
    assert (await confirmation.gate("mcp_call", {}, 7, "s1"))["decision"] == "confirm"
    custom = await confirmation.gate("custom_tool_call", {"tool": "scanner", "params": {}}, 7, "s1")
    assert custom["decision"] == "confirm"
    controls["turbo"] = True
    monkeypatch.setattr(interception_store, "rules_for", lambda *_a: [])
    custom = await confirmation.gate("custom_tool_call", {"tool": "scanner", "params": {}}, 7, "s1")
    assert custom["decision"] == "confirm"
    # An explicit admin policy entry for the custom tool still lets it run.
    policy["tool_confirmation_policy"]["custom:scanner"] = "auto"
    assert (await confirmation.gate("custom_tool_call", {"tool": "scanner"}, 7, "s1"))["decision"] == "auto"


# -- sec1: operator regexes are time-bounded -----------------------------------


def test_catastrophic_regex_rule_returns_quickly():
    import time

    deny = validate_rule({"action": "deny", "match_type": "regex", "pattern": "(a+)+$"})
    evil = validate_rule({"action": "allow", "match_type": "regex", "tool": "execute_nmap",
                          "pattern": "(a|aa)+$"})
    args = {"args": "a" * 5000 + "!"}
    started = time.monotonic()
    assert rule_matches(evil, "execute_nmap", args) is False  # timed out: allows nothing
    rule_matches(deny, "execute_nmap", args)
    assert time.monotonic() - started < 3


def test_static_nested_quantifier_check_when_regex_module_is_missing(monkeypatch):
    from app.services.agent import safe_regex

    monkeypatch.setattr(safe_regex, "_engine", lambda: None)
    for pattern in ("(a+)+$", "(a|aa)+", "(x+x+)+y", "(\\w+\\s?)*$"):
        with pytest.raises(ValueError, match="nested quantifiers"):
            validate_rule({"action": "deny", "match_type": "regex", "pattern": pattern})
    assert validate_rule({"action": "deny", "match_type": "regex", "pattern": "^/api/v[0-9]+/"})


@pytest.mark.asyncio
async def test_gate_rule_evaluation_has_a_time_budget(gate_env, monkeypatch):
    from app.services.agent import interception_rules

    policy, _, _ = gate_env
    policy["interception_rules"] = [{"id": "slow", "action": "deny", "tool": "query_graph"}]

    import threading

    release = threading.Event()
    finished = threading.Event()

    def slow_evaluate(*_a, **_k):
        # Blocks until the test releases it (at most 30 s), so "the gate
        # returned while the rule was still running" is checked without
        # depending on wall-clock time on a loaded machine.
        release.wait(30.0)
        finished.set()

    monkeypatch.setattr(interception_rules, "evaluate", slow_evaluate)
    monkeypatch.setattr(confirmation, "RULE_EVAL_BUDGET_S", 0.1)
    try:
        result = await confirmation.gate("execute_nuclei", {"args": "-t cves/"}, 7, "s1")
        assert result["decision"] == "confirm"  # fails closed: a person decides
        # The gate gave up on the rule instead of waiting for it.
        assert not finished.is_set()
    finally:
        release.set()
    assert finished.wait(5.0)
