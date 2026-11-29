from aegis_praetorium.censor import Censor
from aegis_praetorium.config import PraetoriumConfig, get_config, set_config
from aegis_praetorium.lictor import HookContext, enforce_scope
from aegis_praetorium.scope import (
    HostListResolver,
    get_scope_resolver,
    set_scope_resolver,
)


def test_http_payloads_are_data_not_shell_commands():
    censor = Censor()
    payload = "fullname=' OR 1=1 -- &email=test@example.com\nmessage=$probe"

    verdict = censor.validate(
        "send_http_request",
        {
            "method": "POST",
            "url": "http://host.docker.internal:52490/send.php?a=1&b=2",
            "headers_json": '{"Content-Type":"application/x-www-form-urlencoded"}',
            "body": payload,
        },
    )

    assert verdict.ok, verdict.error


def test_sqli_tools_accept_structured_payloads():
    censor = Censor()
    common = {
        "target_url": "http://host.docker.internal:52490/send.php",
        "method": "POST",
    }
    probe = censor.validate(
        "probe_sqli_params",
        {
            **common,
            "body": '{"filter":{"name":"aegis\' OR 1=1 -- "}}',
            "params": "json:filter.name,header:X-Filter",
            "headers_json": '{"Content-Type":"application/json"}',
            "max_params": 50,
        },
    )
    confirm = censor.validate(
        "sql_injection_test",
        {
            **common,
            "data": '{"fullname":"\' OR 1=1 -- "}',
            "param": "json:fullname",
            "headers_json": '{"Content-Type":"application/json"}',
        },
    )

    assert probe.ok, probe.error
    assert confirm.ok, confirm.error


def test_confirm_poc_accepts_raw_attack_evidence_as_structured_data():
    verdict = Censor().validate(
        "confirm_vulnerability_poc",
        {
            "host": "host.docker.internal:52490",
            "finding_title": "SQL Injection in POST /send.php (fullname)",
            "vuln_type": "sqli",
            "endpoint": "http://host.docker.internal:52490/send.php",
            "payload": "fullname=' OR 1=1 -- &email=test@example.com;$probe",
            "request_raw": (
                "POST /send.php HTTP/1.1\r\n"
                "Content-Type: application/x-www-form-urlencoded\r\n\r\n"
                "fullname=' OR 1=1 -- &email=test@example.com"
            ),
            "response_snippet": "SQLSTATE[42000]: syntax error near '<proof>'\n",
            "current_severity": "high",
            "tool": "probe_sqli_params",
        },
    )

    assert verdict.ok, verdict.error


def test_report_accepts_json_containing_attack_evidence():
    evidence = '{"payload":"\u0027 OR 1=1 -- &x=$probe","request":"POST /send.php"}'
    verdict = Censor().validate(
        "generate_report",
        {
            "target_url": "http://host.docker.internal:52490/",
            "scope_domain": "host.docker.internal:52490",
            "pre_recon": "{}",
            "discovery": evidence,
            "vuln_analysis": evidence,
            "exploit_validation": evidence,
        },
    )

    assert verdict.ok, verdict.error


def test_cli_fallback_still_blocks_command_chaining():
    verdict = Censor().validate("unknown_tool", {"args": "safe; whoami"})
    assert not verdict.ok


def test_curl_accepts_inert_xss_and_sqli_query_bytes():
    censor = Censor()
    for url in (
        "https://example.com/catalog?q=%3Cimg%20onerror%3Dalert(1)%3E&a=1",
        "https://example.com/catalog?q='%20OR%201=1--&a=$probe",
    ):
        verdict = censor.validate("execute_curl", {"args": f'-s -i "{url}"'})
        assert verdict.ok, verdict.error


def test_curl_read_only_flags_preserve_scope_and_file_guards():
    censor = Censor()
    rejected = (
        "-s https://example.com/ ; whoami",
        "-s -L https://example.com/",
        "-s --proxy http://example.net:8080 https://example.com/",
        "-s --data x=1 https://example.com/",
        "-s -X POST https://example.com/",
        "-s --config /etc/passwd https://example.com/",
        "-s https://127.0.0.1/",
        "-s https://example.com/ https://other.example/",
    )
    for args in rejected:
        assert not censor.validate("execute_curl", {"args": args}).ok, args


def test_xsstrike_accepts_one_query_input_and_rejects_unbounded_modes():
    censor = Censor()
    args = '-u "https://example.com/catalog?searchTerm=a&category=b" --skip-dom -t 2'
    assert censor.validate("execute_xsstrike", {"args": args}).ok
    for unsafe in (
        args + " --crawl", args + " --proxy", args + " --data x=y",
        args + " -t 20", args + " -u https://other.example/",
        "-u https://127.0.0.1/ --skip",
    ):
        assert not censor.validate("execute_xsstrike", {"args": unsafe}).ok, unsafe


def test_non_shell_agent_data_is_not_treated_as_cli():
    censor = Censor()
    verdicts = [
        censor.validate(
            "run_custom_probe",
            {
                "source": "payload = \"' OR 1=1 -- &x=$probe\"\nprint(payload)",
                "allowed_hosts": "host.docker.internal",
                "timeout_sec": 20,
            },
        ),
        censor.validate("brain_add_note", {"note": "SQLi: ' OR 1=1; $probe"}),
        censor.validate(
            "brain_add_payload",
            {"category": "sqli", "payload": "' UNION SELECT 1,2 -- &x=$probe"},
        ),
        censor.validate(
            "search_prior_art",
            {"query": "SSTI ${7*7}\nSQLi ' OR 1=1; --", "category": "injection", "top_k": 6},
        ),
    ]

    assert all(verdict.ok for verdict in verdicts), [verdict.error for verdict in verdicts]


def test_scan_nuclei_uses_structured_schema():
    verdict = Censor().validate(
        "scan_nuclei",
        {
            "target": "http://host.docker.internal:52490/",
            "templates": "tags=sqli",
            "severity": "medium,high,critical",
            "timeout": 60,
        },
    )
    assert verdict.ok, verdict.error


def test_port_qualified_scope_is_exact_endpoint():
    resolver = HostListResolver(["host.docker.internal:52490"])

    assert resolver.is_in_scope("http://host.docker.internal:52490/send.php")
    assert not resolver.is_in_scope("host.docker.internal")
    assert not resolver.is_in_scope("host.docker.internal:3000")
    assert not resolver.is_in_scope("http://host.docker.internal:8000/")


def test_domain_scope_keeps_subdomain_compatibility():
    resolver = HostListResolver(["example.com"])
    assert resolver.is_in_scope("api.example.com")
    assert resolver.is_in_scope("https://deep.api.example.com:8443/path")
    assert not resolver.is_in_scope("example.net")


def test_lictor_retains_port_when_enforcing_url_scope():
    old_config = get_config()
    old_resolver = get_scope_resolver()
    try:
        set_config(PraetoriumConfig(enforce_scope=True))
        set_scope_resolver(HostListResolver(["host.docker.internal:52490"]))

        allowed = enforce_scope(HookContext(
            tool_name="send_http_request",
            args="",
            parsed_args=["POST", "http://host.docker.internal:52490/send.php"],
            command=["send_http_request"],
        ))
        blocked = enforce_scope(HookContext(
            tool_name="send_http_request",
            args="",
            parsed_args=["GET", "http://host.docker.internal:3000/"],
            command=["send_http_request"],
        ))

        assert allowed.allowed
        assert not blocked.allowed
        assert "host.docker.internal:3000" in (blocked.reason or "")
    finally:
        set_config(old_config)
        set_scope_resolver(old_resolver)


def _rate_ctx(session_id, org_id=7, tool="execute_curl"):
    return HookContext(
        tool_name=tool, args="", parsed_args=[], command=[],
        org_id=org_id, session_id=session_id,
    )


def test_rate_limit_session_scope_isolates_runs():
    from aegis_praetorium import lictor

    old_config = get_config()
    old_buckets = dict(lictor._RATE_BUCKETS)
    try:
        lictor._RATE_BUCKETS.clear()
        set_config(PraetoriumConfig(rate_capacity=2, rate_per_minute=1, rate_scope="session"))
        assert lictor.rate_limit(_rate_ctx("run-a")).allowed
        assert lictor.rate_limit(_rate_ctx("run-a")).allowed
        blocked = lictor.rate_limit(_rate_ctx("run-a"))
        assert not blocked.allowed and "per-session" in blocked.reason
        # Another run in the same org has its own bucket.
        assert lictor.rate_limit(_rate_ctx("run-b")).allowed
    finally:
        lictor._RATE_BUCKETS.clear()
        lictor._RATE_BUCKETS.update(old_buckets)
        set_config(old_config)


def test_rate_limit_org_scope_is_shared_across_runs():
    from aegis_praetorium import lictor

    old_config = get_config()
    old_buckets = dict(lictor._RATE_BUCKETS)
    try:
        lictor._RATE_BUCKETS.clear()
        set_config(PraetoriumConfig(rate_capacity=1, rate_per_minute=1, rate_scope="org"))
        assert lictor.rate_limit(_rate_ctx("run-a")).allowed
        assert not lictor.rate_limit(_rate_ctx("run-b")).allowed
    finally:
        lictor._RATE_BUCKETS.clear()
        lictor._RATE_BUCKETS.update(old_buckets)
        set_config(old_config)


def test_asset_scope_resolver_caches_only_positive_answers(monkeypatch):
    from app.services.aegis_bootstrap import _AssetTableScopeResolver

    resolver = _AssetTableScopeResolver()
    answers = {"in.test": True, "out.test": False}
    calls = []

    def fake_query(hostname, *, org_id=None):
        calls.append(hostname)
        return answers[hostname]

    monkeypatch.setattr(resolver, "_query_in_scope", fake_query)
    assert resolver.is_in_scope("in.test", org_id=1)
    assert resolver.is_in_scope("IN.test", org_id=1)
    assert calls == ["in.test"]
    assert not resolver.is_in_scope("out.test", org_id=1)
    answers["out.test"] = True  # asset registered after the first refusal
    assert resolver.is_in_scope("out.test", org_id=1)
    assert calls == ["in.test", "out.test", "out.test"]
    # Org isolation: a positive answer for one org is not reused for another.
    answers["in.test"] = False
    assert not resolver.is_in_scope("in.test", org_id=2)
