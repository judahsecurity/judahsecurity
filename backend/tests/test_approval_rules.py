"""Argument-level approval rules (approval_rules.py) and their place in the gate."""

import pytest

from app.models.project_settings import default_agent_config
from app.services.agent import approval_rules as ar
from app.services.agent import confirmation_service as confirmation


# -- parsing -------------------------------------------------------------------

def test_validate_accepts_the_documented_examples():
    rules = ar.validate([
        {"id": "no-sqlmap", "tool": "sandbox_shell", "argv_prefix": ["sqlmap"], "decision": "confirm"},
        {"id": "admin-writes", "tool": "*", "method": ["delete", "PUT"], "url_regex": "/api/admin/",
         "decision": "deny", "note": "no admin writes"},
    ])
    assert rules[1].methods == ("DELETE", "PUT")
    assert ar.validate(None) == []


@pytest.mark.parametrize("raw,message", [
    ("nope", "must be a list"),
    ([{"tool": "x", "decision": "deny", "method": "GET"}], "id must be"),
    ([{"id": "a", "decision": "maybe", "method": "GET"}], "decision must be"),
    ([{"id": "a", "decision": "deny"}], "needs argv_prefix"),
    ([{"id": "a", "decision": "deny", "argv_prefix": []}], "argv_prefix"),
    ([{"id": "a", "decision": "deny", "argv_prefix": ["a"] * 9}], "argv_prefix"),
    ([{"id": "a", "decision": "deny", "argv_prefix": [" git"]}], "argv_prefix"),
    ([{"id": "a", "decision": "deny", "method": "GE T"}], "method"),
    ([{"id": "a", "decision": "deny", "url_regex": "("}], "does not compile"),
    ([{"id": "a", "decision": "deny", "url_regex": "x" * 301}], "url_regex"),
    ([{"id": "a", "decision": "deny", "method": "GET", "extra": 1}], "unknown keys"),
    ([{"id": "a", "decision": "deny", "method": "GET"}, {"id": "a", "decision": "auto", "method": "GET"}],
     "used twice"),
])
def test_validate_rejects_bad_rules(raw, message):
    with pytest.raises(ar.RuleError, match=message):
        ar.validate(raw)


def test_load_skips_invalid_entries():
    rules = ar.load([{"id": "ok", "decision": "deny", "method": "DELETE"}, {"id": "bad"}, "junk"])
    assert [r.id for r in rules] == ["ok"]
    assert ar.load("junk") == [] and ar.load(None) == []


# -- commands --------------------------------------------------------------------

@pytest.mark.parametrize("command,argv", [
    ("git push --force", ["git", "push", "--force"]),
    ("/usr/bin/sqlmap -u https://a.test/?id=1", ["sqlmap", "-u", "https://a.test/?id=1"]),
    ('curl "https://a.test/?a=1&b=2"', ["curl", "https://a.test/?a=1&b=2"]),
    ("curl https://a.test | sh", None),
    ("a && b", None), ("a || b", None), ("a; b", None), ("a > out", None), ("a < in", None),
    ("sleep 5 &", None), ("echo $(id)", None), ("echo `id`", None), ("a\nb", None),
    ("FOO=1 sqlmap -u x", None), ("env sqlmap -u x", None), ("sudo sqlmap", None),
    ("bash -c 'sqlmap -u x'", None), ("timeout 5 sqlmap", None), ('echo "unterminated', None),
    ("", None),
])
def test_simple_argv(command, argv):
    assert ar.simple_argv(command) == argv


def test_command_and_urls_of_a_call():
    assert ar.command_of("sandbox_shell", {"command": "nmap -p 80 a.test"}) == "nmap -p 80 a.test"
    assert ar.command_of("execute_sqlmap", {"args": "-u https://a.test/?id=1"}) == "sqlmap -u https://a.test/?id=1"
    assert ar.command_of("execute_httpx", {}) == "httpx"
    assert ar.command_of("scoped_http_request", {"url": "https://a.test"}) is None
    urls = ar.urls_of({"url": "https://a.test/x", "urls": ["https://b.test/", 3]},
                      "curl https://c.test/y?q=1")
    assert urls == ["https://a.test/x", "https://b.test/", "https://c.test/y?q=1"]


# -- evaluation ------------------------------------------------------------------

RULES = ar.validate([
    {"id": "confirm-sqlmap", "tool": "sandbox_shell", "argv_prefix": ["sqlmap"], "decision": "confirm"},
    {"id": "deny-git-push", "tool": "sandbox_shell", "argv_prefix": ["git", "push"], "decision": "deny"},
    {"id": "admin-writes", "tool": "*", "method": ["DELETE", "PUT"], "url_regex": "/api/admin/",
     "decision": "deny"},
    {"id": "nuclei-tech", "tool": "execute_nuclei", "argv_prefix": ["nuclei", "-tags", "tech"],
     "decision": "auto"},
])


def _hit(tool, args):
    hit = ar.evaluate(RULES, tool, args)
    return (hit.decision, hit.rule_id, hit.may_match_deny) if hit else None


def test_evaluate_matches_and_ranks():
    assert _hit("sandbox_shell", {"command": "sqlmap -u https://a.test/?id=1 --batch"}) == \
        ("confirm", "confirm-sqlmap", False)
    assert _hit("sandbox_shell", {"command": "git push --force origin"}) == ("deny", "deny-git-push", False)
    # Flags before the subcommand: not the prefix, so no match.
    assert _hit("sandbox_shell", {"command": "git -C /repo push"}) is None
    assert _hit("sandbox_shell", {"command": "nmap a.test"}) is None
    assert _hit("scoped_http_request", {"method": "delete", "url": "https://a.test/api/admin/users/3"}) == \
        ("deny", "admin-writes", False)
    assert _hit("scoped_http_request", {"method": "GET", "url": "https://a.test/api/admin/users"}) is None
    assert _hit("scoped_http_request", {"url": "https://a.test/api/admin/users"}) is None  # no method
    assert _hit("execute_nuclei", {"args": "-tags tech -u https://a.test"}) == ("auto", "nuclei-tech", False)


def test_complex_command_never_matches_auto_or_confirm_but_may_match_deny():
    # sqlmap behind a pipe: no confirm match, but a deny rule on the tool may match.
    assert _hit("sandbox_shell", {"command": "sqlmap -u x | tee out"}) == ("confirm", "deny-git-push", True)
    rules = ar.validate([{"id": "c", "tool": "sandbox_shell", "argv_prefix": ["sqlmap"], "decision": "confirm"}])
    assert ar.evaluate(rules, "sandbox_shell", {"command": "sqlmap -u x | tee out"}) is None


def test_certain_deny_beats_may_match_and_first_rule_wins_ties():
    rules = ar.validate([
        {"id": "first", "tool": "*", "method": "DELETE", "decision": "confirm"},
        {"id": "second", "tool": "*", "method": "DELETE", "decision": "confirm"},
        {"id": "maybe", "tool": "sandbox_shell", "argv_prefix": ["rm"], "decision": "deny"},
        {"id": "sure", "tool": "*", "url_regex": "danger", "decision": "deny"},
    ])
    assert ar.evaluate(rules, "x", {"method": "DELETE"}).rule_id == "first"
    hit = ar.evaluate(rules, "sandbox_shell", {"command": "rm a; curl https://danger.test"})
    assert (hit.decision, hit.rule_id) == ("deny", "sure")


def test_preview_reports_the_call_facts():
    out = ar.preview([{"id": "r", "tool": "*", "method": "DELETE", "decision": "deny"}],
                     "scoped_http_request", {"method": "DELETE", "url": "https://a.test/x"})
    assert out["hit"]["rule"] == "r" and out["method"] == "DELETE" and out["urls"] == ["https://a.test/x"]
    with pytest.raises(ar.RuleError):
        ar.preview([{"id": "r"}], "x", {})


# -- gate --------------------------------------------------------------------------

@pytest.fixture
def policy(monkeypatch):
    cfg = default_agent_config()
    cfg["tool_confirmation_rules"] = [
        {"id": "curl-delete", "tool": "execute_curl", "argv_prefix": ["curl", "-X", "DELETE"],
         "decision": "confirm"},
        {"id": "no-push", "tool": "execute_git", "argv_prefix": ["git", "push"], "decision": "deny"},
        {"id": "nuclei-tech", "tool": "execute_nuclei", "argv_prefix": ["nuclei", "-tags", "tech"],
         "decision": "auto"},
        {"id": "admin-writes", "tool": "*", "method": "DELETE", "url_regex": "/api/admin/",
         "decision": "deny"},
    ]
    monkeypatch.setattr(confirmation, "_load_policy", lambda _org: cfg)
    monkeypatch.setattr(confirmation, "_roe_requires_confirmation", lambda _org: False)
    store = confirmation.ConfirmationStore()
    monkeypatch.setattr(confirmation, "get_store", lambda: store)
    return cfg


async def _gate(tool, args, autonomous=False):
    token = confirmation.set_autonomous_mode(autonomous)
    try:
        return await confirmation.gate(tool, dict(args), 7, "run")
    finally:
        confirmation._autonomous_mode.reset(token)


@pytest.mark.asyncio
async def test_confirm_rule_tightens_a_safe_recon_tool(policy):
    plain = await _gate("execute_curl", {"args": "-s https://a.test/"})
    assert plain == {"decision": "auto"}
    result = await _gate("execute_curl", {"args": "-X DELETE https://a.test/item/3"})
    assert result["decision"] == "confirm"
    assert (result["rule"], result["decided_by"]) == ("curl-delete", "rule")


@pytest.mark.asyncio
async def test_deny_rule_names_itself(policy):
    result = await _gate("execute_git", {"args": "push origin main"})
    assert result["decision"] == "deny" and "no-push" in result["reason"]
    result = await _gate("scoped_http_request", {"method": "DELETE", "url": "https://a.test/api/admin/u/1"})
    assert result["decision"] == "deny" and result["rule"] == "admin-writes"


@pytest.mark.asyncio
async def test_auto_rule_relaxes_confirm_but_not_deny(policy):
    assert (await _gate("execute_nuclei", {"args": "-u https://a.test -tags cve"}))["decision"] == "confirm"
    relaxed = await _gate("execute_nuclei", {"args": "-tags tech -u https://a.test"})
    assert relaxed == {"decision": "auto", "rule": "nuclei-tech", "decided_by": "rule"}
    policy["tool_confirmation_policy"]["execute_nuclei"] = "deny"
    assert (await _gate("execute_nuclei", {"args": "-tags tech -u https://a.test"}))["decision"] == "deny"


@pytest.mark.asyncio
async def test_may_match_deny_goes_to_a_person_even_when_autonomous(policy):
    policy["agent_autonomous_auto_approve"] = True
    policy["tool_confirmation_reviewer"] = "ai"
    result = await _gate("execute_git", {"args": "push origin main; echo done"}, autonomous=True)
    assert result["decision"] == "confirm"
    assert result["rule"] == "no-push" and result["ai_review"] is False
    # A plain confirm rule still follows the org's autonomous auto-approve.
    auto = await _gate("execute_curl", {"args": "-X DELETE https://a.test/item/3"}, autonomous=True)
    assert auto["decision"] == "auto"


@pytest.mark.asyncio
async def test_rules_apply_when_confirmation_is_switched_off(policy):
    policy["tool_confirmation_enabled"] = False
    assert await _gate("execute_curl", {"args": "-s https://a.test/"}) == {"decision": "auto"}
    assert (await _gate("execute_git", {"args": "push"}))["decision"] == "deny"


@pytest.mark.asyncio
async def test_invalid_saved_rules_are_skipped_not_fatal(policy):
    policy["tool_confirmation_rules"] = [{"id": "broken"}, {"id": "x", "tool": "*", "method": "DELETE",
                                                           "decision": "deny"}]
    assert (await _gate("scoped_http_request", {"method": "DELETE", "url": "https://a.test/"}))["decision"] == "deny"
    assert (await _gate("execute_curl", {"args": "-s https://a.test/"}))["decision"] == "auto"


# -- always allow --------------------------------------------------------------------

@pytest.mark.parametrize("tool,args,prefix", [
    ("execute_nuclei", {"args": "-tags cve -u https://a.test"}, ["nuclei"]),
    ("execute_httpx", {}, ["httpx"]),
    ("sandbox_shell", {"command": "/usr/bin/whatweb https://a.test"}, ["whatweb"]),
    ("sandbox_shell", {"command": "amass enum -d a.test"}, ["amass", "enum"]),
    ("execute_nmap", {"args": "-sV -p 80,443 a.test"}, ["nmap"]),
    ("sandbox_shell", {"command": "ffuf -u https://a.test/FUZZ -w words.txt"}, ["ffuf"]),
    ("sandbox_shell", {"command": "amass -h"}, ["amass"]),
    ("sandbox_shell", {"command": "gh api repos/x/y/issues"}, ["gh", "api", "repos/x/y/issues"]),
])
def test_always_allow_prefix(tool, args, prefix):
    assert ar.always_allow_prefix(tool, args) == prefix


@pytest.mark.parametrize("tool,args,message", [
    ("sandbox_shell", {"command": "bash -c 'id'"}, "not a single simple command"),
    ("sandbox_shell", {"command": "whatweb a.test | tee out"}, "not a single simple command"),
    ("sandbox_shell", {"command": "python3.11 exploit.py"}, "cannot be always allowed"),
    ("sandbox_shell", {"command": "./run.sh"}, "local script"),
    ("sandbox_shell", {"command": "tools/scan a.test"}, "local script"),
    ("sandbox_shell", {"command": "/opt/x/recon.py a.test"}, "local script"),
    ("sandbox_shell", {"command": "mkfs.ext4 /dev/sda"}, "cannot be always allowed"),
    ("sandbox_shell", {"command": "rm -rf /tmp/x"}, "cannot be always allowed"),
    ("execute_sqlmap", {"args": "-u https://a.test/?id=1"}, "always needs a person"),
    ("execute_metasploit_exploit", {}, "always needs a person"),
    ("scoped_http_request", {"url": "https://a.test"}, "runs no command"),
])
def test_always_allow_refuses(tool, args, message):
    with pytest.raises(ar.RuleError, match=message):
        ar.always_allow_prefix(tool, args)


def test_program_name_normalises():
    assert ar.program_name("/usr/bin/Python3.11") == "python"
    assert ar.program_name("sqlmap.py") == "sqlmap"
    assert ar.program_name("mkfs.xfs") == "mkfs"
    assert ar.program_name("2to3") == "2to"  # a version-like tail is still trimmed
    assert ar.program_name("1234") == "1234"


def test_always_allow_rule_is_new_then_reused():
    existing = [{"id": "always-allow-nuclei", "tool": "*", "method": "DELETE", "decision": "deny"}]
    rule, created = ar.always_allow_rule(existing, "execute_nuclei", {"args": "-u https://a.test"},
                                         note="from approval abc by admin")
    assert created and rule == {"id": "always-allow-nuclei-2", "tool": "execute_nuclei",
                                "argv_prefix": ["nuclei"], "decision": "auto",
                                "note": "from approval abc by admin"}
    again, created = ar.always_allow_rule(existing + [rule], "execute_nuclei", {"args": "-tags tech"})
    assert not created and again["id"] == "always-allow-nuclei-2"
    ar.validate(existing + [rule])


def test_always_allow_rule_respects_the_rule_limit():
    full = [{"id": f"r{i}", "tool": "*", "method": "DELETE", "decision": "deny"} for i in range(ar.MAX_RULES)]
    with pytest.raises(ar.RuleError, match="already"):
        ar.always_allow_rule(full, "execute_nuclei", {})


@pytest.mark.asyncio
async def test_always_allow_rule_loses_to_deny(policy):
    policy["tool_confirmation_policy"]["execute_whatweb"] = "deny"
    rule, _ = ar.always_allow_rule(policy["tool_confirmation_rules"], "execute_whatweb", {"args": "a.test"})
    policy["tool_confirmation_rules"].append(rule)
    assert (await _gate("execute_whatweb", {"args": "a.test"}))["decision"] == "deny"
    policy["tool_confirmation_policy"]["execute_whatweb"] = "confirm"
    assert (await _gate("execute_whatweb", {"args": "a.test"}))["decision"] == "auto"


# -- always-allow endpoint ---------------------------------------------------------

class _FakeDB:
    def __init__(self):
        self.commits = self.rollbacks = 0

    def commit(self):
        self.commits += 1

    def rollback(self):
        self.rollbacks += 1


@pytest.fixture
def endpoint(monkeypatch):
    from types import SimpleNamespace

    from app.api.routes import agent_confirmations as route
    from app.models.user import UserRole
    import app.services.platform_audit as platform_audit

    saved = {"agent": {"tool_confirmation_rules": []}}
    monkeypatch.setattr(route.ProjectSettings, "config_version", classmethod(lambda cls, *a, **k: '"v"'))
    monkeypatch.setattr(route.ProjectSettings, "get_config",
                        classmethod(lambda cls, db, org, module: dict(saved[module])))
    monkeypatch.setattr(route.ProjectSettings, "set_config",
                        classmethod(lambda cls, db, org, module, cfg: saved[module].update(cfg)))
    audits = []
    monkeypatch.setattr(platform_audit, "record", lambda action, **kw: audits.append((action, kw)))
    store = confirmation.ConfirmationStore()
    monkeypatch.setattr(route, "get_store", lambda: store)

    def user(role=UserRole.ADMIN, org=7):
        return SimpleNamespace(is_superuser=False, role=role, organization_id=org, id=1,
                               email="admin@acme.test", username="admin")

    return SimpleNamespace(route=route, saved=saved, audits=audits, store=store, user=user)


def test_endpoint_saves_rule_from_the_stored_command(endpoint):
    pc = endpoint.store.create(tool_name="execute_nuclei", tool_args={"args": "-u https://a.test"},
                               organization_id=7, session_id="s")
    db = _FakeDB()
    out = endpoint.route.always_allow_confirmation(pc.token, db=db, current_user=endpoint.user())
    assert out["created"] and out["rule"]["argv_prefix"] == ["nuclei"]
    assert endpoint.saved["agent"]["tool_confirmation_rules"] == [out["rule"]]
    assert db.commits == 1 and endpoint.audits[0][0] == "settings.update"
    assert endpoint.store.get(pc.token).status == "pending"  # still needs its own decision
    again = endpoint.route.always_allow_confirmation(pc.token, db=_FakeDB(), current_user=endpoint.user())
    assert not again["created"] and len(endpoint.saved["agent"]["tool_confirmation_rules"]) == 1


def test_endpoint_refusals(endpoint):
    from fastapi import HTTPException
    from app.models.user import UserRole

    def status_of(token, user):
        with pytest.raises(HTTPException) as exc:
            endpoint.route.always_allow_confirmation(token, db=_FakeDB(), current_user=user)
        return exc.value.status_code

    pc = endpoint.store.create(tool_name="execute_nuclei", tool_args={}, organization_id=7, session_id="s")
    assert status_of("nope", endpoint.user()) == 404
    assert status_of(pc.token, endpoint.user(org=8)) == 403
    assert status_of(pc.token, endpoint.user(role=UserRole.ANALYST)) == 403
    shell = endpoint.store.create(tool_name="sandbox_shell", tool_args={"command": "bash -i"},
                                  organization_id=7, session_id="s")
    assert status_of(shell.token, endpoint.user()) == 422
    risky = endpoint.store.create(tool_name="execute_nuclei", tool_args={}, organization_id=7, session_id="s")
    risky.governance = {"required": True}
    assert status_of(risky.token, endpoint.user()) == 422
    endpoint.store.decide(pc.token, approved=True, decided_by="x", reason="")
    assert status_of(pc.token, endpoint.user()) == 409
    assert endpoint.saved["agent"]["tool_confirmation_rules"] == []
