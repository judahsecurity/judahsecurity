"""s4: scope close-out (services with no unscoped fallback, legacy discovery
assets re-checked, nuclei network templates on pinned addresses)."""

import ast
from pathlib import Path

APP = Path(__file__).resolve().parents[1] / "app"


def _calls_inside_with(tree, func_name, ctx_marker):
    """Calls to ``func_name`` and whether each sits inside a ``with`` whose
    context expression mentions ``ctx_marker``."""
    out = []

    def visit(node, held):
        if isinstance(node, (ast.With, ast.AsyncWith)):
            text = " ".join(ast.unparse(i.context_expr) for i in node.items)
            held = held or ctx_marker in text
        if isinstance(node, ast.Call) and getattr(node.func, "id", None) == func_name:
            out.append((node.lineno, held))
        for child in ast.iter_child_nodes(node):
            visit(child, held)

    visit(tree, False)
    return out


def test_worker_llm_red_team_scan_runs_under_the_org_scope():
    tree = ast.parse((APP / "workers" / "scanner_worker.py").read_text())
    handler = next(n for n in ast.walk(tree) if isinstance(n, ast.AsyncFunctionDef)
                   and n.name == "handle_llm_red_team")
    calls = _calls_inside_with(handler, "run_scan", "_org_platform_scope")
    assert calls and all(held for _line, held in calls), calls


def test_agent_llm_red_team_tool_runs_under_the_run_policy():
    tree = ast.parse((APP / "services" / "agent" / "tools.py").read_text())
    tool = next(n for n in ast.walk(tree) if isinstance(n, ast.AsyncFunctionDef)
                and n.name == "execute_llm_red_team")
    calls = _calls_inside_with(tool, "run_scan", "_platform_fetch_policy")
    assert calls and all(held for _line, held in calls), calls


# ---------------------------------------------------------------------------
# item 3: legacy discovery assets re-checked once, never deleted
# ---------------------------------------------------------------------------

import pytest  # noqa: E402

from _tenancy_harness import make_session  # noqa: E402
from app.models.asset import Asset, AssetType  # noqa: E402
from app.models.organization import Organization  # noqa: E402
from app.services import legacy_scope_recheck, platform_audit  # noqa: E402

ORG_A, ORG_B = 1, 2


@pytest.fixture()
def legacy(monkeypatch):
    _engine, factory = make_session()
    db = factory()
    db.add_all([Organization(id=ORG_A, name="A", is_active=True),
                Organization(id=ORG_B, name="B", is_active=True)])
    db.flush()

    def add(value, kind=AssetType.SUBDOMAIN, source=None, org=ORG_A, parent=None, in_scope=True):
        row = Asset(name=value[:255], value=value, asset_type=kind, organization_id=org,
                    discovery_source=source, parent_id=parent, in_scope=in_scope, metadata_={})
        db.add(row)
        db.flush()
        return row

    rows = {
        "root": add("org-a.test", AssetType.DOMAIN),
        "partner": add("partner.net", AssetType.DOMAIN),  # added by a person
        # tldfinder before m3: another TLD nobody approved
        "tld_out": add("org-a.co.uk", AssetType.DOMAIN, "tldfinder"),
        # tldfinder under an in-scope domain: stays
        "tld_in": add("tld.org-a.test", source="tldfinder"),
        # also an in-scope asset a person added (another type): stays
        "tld_shared": add("shared.example", source="tldfinder"),
        "shared_manual": add("shared.example", AssetType.DOMAIN),
        # Android ingest before q3
        "apk_meta": add("metadata.google.internal", source="android_surface"),
        "apk_api": add("https://api.thirdparty.net/v1/login", AssetType.API_ENDPOINT,
                       "android_surface"),
        "apk_in": add("https://api.org-a.test/v2", AssetType.API_ENDPOINT, "android_surface"),
        "org_b_tld": add("org-b.co.uk", AssetType.DOMAIN, "tldfinder", org=ORG_B),
    }
    rows["child_auto"] = add("www.org-a.co.uk", source="subfinder", parent=rows["tld_out"].id)
    rows["grandchild"] = add("api.www.org-a.co.uk", source="dns_enumeration",
                             parent=rows["child_auto"].id)
    rows["child_manual"] = add("mail.org-a.co.uk", parent=rows["tld_out"].id)
    add("org-b.test", AssetType.DOMAIN, org=ORG_B)
    db.commit()
    audits = []
    monkeypatch.setattr(platform_audit, "record", lambda action, **kw: audits.append((action, kw)))
    yield db, factory, rows, audits
    db.close()


def _scope_of(db, rows):
    for row in rows.values():
        db.refresh(row)
    return {k: v.in_scope for k, v in rows.items()}


def test_legacy_assets_outside_the_scope_are_marked_not_deleted(legacy):
    db, factory, rows, audits = legacy
    count = db.query(Asset).count()
    totals = legacy_scope_recheck.run_startup_check(factory)
    assert db.query(Asset).count() == count  # nothing deleted
    state = _scope_of(db, rows)
    assert state["tld_out"] is False and state["apk_meta"] is False and state["apk_api"] is False
    assert state["child_auto"] is False and state["grandchild"] is False
    assert state["org_b_tld"] is False  # org B has no .co.uk either
    for key in ("root", "partner", "tld_in", "tld_shared", "shared_manual", "apk_in",
                "child_manual"):
        assert state[key] is True, key
    note = rows["tld_out"].metadata_["scope_note"]
    assert "tldfinder" in note and "org-a.co.uk" not in rows["tld_in"].metadata_.get("scope_note", "")
    assert rows["tld_in"].metadata_[legacy_scope_recheck.MARKER]["result"] == "kept"
    demoted = sorted(kw["target"] for a, kw in audits
                     if a == "asset.legacy_scope_recheck.marked_out_of_scope")
    assert demoted == sorted(["org-a.co.uk", "metadata.google.internal",
                              "https://api.thirdparty.net/v1/login", "www.org-a.co.uk",
                              "api.www.org-a.co.uk", "org-b.co.uk"])
    assert totals["demoted"] == 6


def test_legacy_recheck_is_idempotent_and_respects_a_person(legacy):
    db, factory, rows, audits = legacy
    legacy_scope_recheck.run_startup_check(factory)
    first = len(audits)
    again = legacy_scope_recheck.run_startup_check(factory)
    assert again["checked"] == 0 and len(audits) == first
    # a person sets one back in scope: the next start leaves it alone
    db.refresh(rows["tld_out"])
    rows["tld_out"].in_scope = True
    db.commit()
    legacy_scope_recheck.run_startup_check(factory)
    db.refresh(rows["tld_out"])
    assert rows["tld_out"].in_scope is True and len(audits) == first


def test_legacy_recheck_defers_on_unreadable_or_transient_scope(legacy, monkeypatch):
    db, factory, rows, audits = legacy
    from app.services import roe_service

    monkeypatch.setattr(roe_service, "load_roe", lambda db, org: {"enabled": True})
    stats = legacy_scope_recheck.run_startup_check(factory)
    assert stats["demoted"] == 0 and stats["deferred"] > 0 and audits == []
    assert all(legacy_scope_recheck.MARKER not in (r.metadata_ or {})
               for r in (db.refresh(x) or x for x in rows.values()))
    from app.services import target_scope

    def boom(*a, **k):
        raise RuntimeError("rules unavailable")

    monkeypatch.setattr(target_scope.OrgTargetScope, "load", classmethod(lambda cls, *a, **k: boom()))
    stats = legacy_scope_recheck.run_startup_check(factory)
    assert stats["demoted"] == 0 and audits == []
    monkeypatch.undo()
    monkeypatch.setattr(platform_audit, "record", lambda action, **kw: audits.append((action, kw)))
    assert legacy_scope_recheck.run_startup_check(factory)["demoted"] == 6


def test_legacy_recheck_is_wired_at_startup_off_the_event_loop():
    source = (APP / "main.py").read_text()
    assert "LEGACY_DISCOVERY_SCOPE_STARTUP_CHECK" in source
    assert "asyncio.to_thread(_legacy_scope_check)" in source


# ---------------------------------------------------------------------------
# item 4: nuclei tcp / ssl templates on checked addresses
# ---------------------------------------------------------------------------

import asyncio  # noqa: E402
import ipaddress  # noqa: E402
import json  # noqa: E402
import sys  # noqa: E402

from app.core.config import settings  # noqa: E402
from app.core.subprocess_env import scanner_env  # noqa: E402
from app.services import cli_egress  # noqa: E402
from app.services.cli_egress_proxy import EgressPolicy  # noqa: E402

CHECKED_IP = "203.0.113.5"


def _nuclei_policy():
    covered = {ipaddress.ip_address("203.0.113.9")}  # an in-scope IP asset
    answers = {"app.example.test": [CHECKED_IP]}

    def refusal(host):
        if host in ("app.example.test", "203.0.113.0/30"):
            return None
        try:
            return None if ipaddress.ip_address(host) in covered else "outside the scope"
        except ValueError:
            return "outside the scope"

    def validator(host, ip):
        return None if str(ip) in (CHECKED_IP, "203.0.113.9") else f"{ip} is not covered"

    def resolver(host, port):
        if host in answers:
            return list(answers[host])
        raise OSError("NXDOMAIN")

    return EgressPolicy(refusal=refusal, validator=validator, resolver=resolver)


def _ept(argv):
    return [argv[i + 1] for i, t in enumerate(argv) if t == "-ept"]


def test_nuclei_wire_keeps_tcp_ssl_out_for_names_and_in_for_checked_addresses():
    with cli_egress.job(_nuclei_policy()) as egress:
        names = cli_egress.wire(["nuclei", "-u", "https://app.example.test"])
        assert _ept(names) == [cli_egress.NUCLEI_DIRECT_PROTOCOLS]
        scanner_env(names)  # allowed: no direct protocol left
        # a name pinned in this job, then given as its address (with a port)
        cli_egress.pin_network_targets(["app.example.test"])
        addrs = cli_egress.wire(["nuclei", "-u", f"{CHECKED_IP}:8443,203.0.113.9", "-pt", "tcp"])
        assert _ept(addrs) == ["websocket,javascript"]
        scanner_env(addrs)
        # an unrelated address is not "checked": tcp/ssl stay excluded
        other = cli_egress.wire(["nuclei", "-u", "198.51.100.7"])
        assert _ept(other) == [cli_egress.NUCLEI_DIRECT_PROTOCOLS]
        assert egress is not None


def test_nuclei_wire_merges_a_callers_exclusions_into_one_flag():
    with cli_egress.job(_nuclei_policy()):
        argv = cli_egress.wire(["nuclei", "-u", "https://app.example.test", "-ept", "dns",
                                "-exclude-type=headless"])
        assert _ept(argv) == ["tcp,ssl,websocket,javascript,dns,headless"]
        assert "-exclude-type=headless" not in argv
        scanner_env(argv)


def test_nuclei_launch_refuses_direct_protocols_it_cannot_hold():
    with cli_egress.job(_nuclei_policy()) as egress:
        proxy = egress.proxy()
        base = ["nuclei", "-proxy", proxy.http_url()]
        for bad in (base + ["-u", "https://app.example.test"],                      # no -ept
                    base + ["-u", "https://app.example.test", "-ept", "javascript"],
                    base + ["-u", CHECKED_IP, "-ept", "websocket"],                   # javascript
                    # repeated flags read pessimistically: tcp is not in every -ept
                    base + ["-u", "https://app.example.test", "-ept", "tcp,ssl,websocket,javascript",
                            "-ept", "websocket,javascript"]):
            try:
                scanner_env(bad)
            except cli_egress.EgressRefused:
                continue
            raise AssertionError(f"not refused: {bad}")
        # tcp/ssl on a name: refused; on an address this job never checked: refused
        for target in ("https://app.example.test", "198.51.100.7"):
            try:
                scanner_env(base + ["-u", target, "-ept", "websocket,javascript"])
            except cli_egress.EgressRefused as exc:
                assert "tcp / ssl" in str(exc)
            else:
                raise AssertionError(target)


def test_nuclei_network_templates_off_restores_r2(monkeypatch):
    monkeypatch.setattr(settings, "CLI_EGRESS_NUCLEI_NETWORK_TEMPLATES", False)
    with cli_egress.job(_nuclei_policy()):
        argv = cli_egress.wire(["nuclei", "-u", "203.0.113.9"])
        assert _ept(argv) == [cli_egress.NUCLEI_DIRECT_PROTOCOLS]


def test_pin_network_targets_keeps_ports_and_maps_names():
    with cli_egress.job(_nuclei_policy()):
        out, names, refused = cli_egress.pin_network_targets(
            ["https://app.example.test:8443/x", "app.example.test", "203.0.113.9",
             "evil.example.net", "203.0.113.0/30", "http://169.254.169.254/"])
    assert out == [f"{CHECKED_IP}:8443", CHECKED_IP, "203.0.113.9", "203.0.113.0/30"]
    assert names == {CHECKED_IP: ["app.example.test"]}
    assert len(refused) == 2


def _fake_nuclei(tmp_path):
    log = tmp_path / "calls.jsonl"
    script = tmp_path / "nuclei"
    script.write_text(f"""#!{sys.executable}
import json, sys
argv = sys.argv[1:]
lst = argv[argv.index("-list") + 1]
out = argv[argv.index("-jle") + 1]
targets = [t.strip() for t in open(lst) if t.strip()]
with open({str(log)!r}, "a") as fh:
    fh.write(json.dumps({{"argv": argv, "targets": targets}}) + "\\n")
with open(out, "w") as fh:
    if "-pt" in argv:
        for t in targets:
            fh.write(json.dumps({{"template-id": "ssh-detect", "info": {{"name": "SSH",
                     "severity": "info"}}, "host": t.split(":")[0] + ":22",
                     "matched-at": t.split(":")[0] + ":22", "ip": t.split(":")[0]}}) + "\\n")
    else:
        fh.write(json.dumps({{"template-id": "tech", "info": {{"name": "Tech",
                 "severity": "info"}}, "host": "https://app.example.test",
                 "matched-at": "https://app.example.test/"}}) + "\\n")
""")
    script.chmod(0o755)
    return script, log


def test_platform_nuclei_scan_adds_a_tcp_ssl_pass_on_pinned_addresses(tmp_path):
    from app.services.nuclei_service import NucleiService

    script, log = _fake_nuclei(tmp_path)
    svc = NucleiService(nuclei_path=str(script), output_dir=str(tmp_path))
    with cli_egress.job(_nuclei_policy()):
        result = asyncio.run(svc.scan_targets(["https://app.example.test", "evil.example.net"],
                                              interactsh=False))
    calls = [json.loads(line) for line in log.read_text().splitlines()]
    assert len(calls) == 2
    main, net = calls
    assert _ept(main["argv"]) == [cli_egress.NUCLEI_DIRECT_PROTOCOLS]
    assert main["targets"] == ["https://app.example.test", "evil.example.net"]
    assert "-pt" in net["argv"] and net["argv"][net["argv"].index("-pt") + 1] == "tcp,ssl"
    assert _ept(net["argv"]) == ["websocket,javascript"]
    assert net["targets"] == [CHECKED_IP]  # the refused name is not scanned at all
    hosts = sorted(f.host for f in result.findings)
    assert hosts == ["app.example.test:22", "https://app.example.test"]
    ssh = next(f for f in result.findings if f.template_id == "ssh-detect")
    assert ssh.ip == CHECKED_IP and ssh.matched_at == f"{CHECKED_IP}:22"
    note = result.summary["network_templates_pass"]
    assert note["targets"] == 1 and note["findings"] == 1 and len(note["refused"]) == 1


def test_platform_nuclei_scan_on_addresses_runs_once_with_tcp_ssl(tmp_path):
    from app.services.nuclei_service import NucleiService

    script, log = _fake_nuclei(tmp_path)
    svc = NucleiService(nuclei_path=str(script), output_dir=str(tmp_path))
    with cli_egress.job(_nuclei_policy()):
        asyncio.run(svc.scan_targets(["203.0.113.9"], interactsh=False))
    calls = [json.loads(line) for line in log.read_text().splitlines()]
    assert len(calls) == 1 and _ept(calls[0]["argv"]) == ["websocket,javascript"]


def test_nuclei_without_a_job_is_unchanged(tmp_path):
    from app.services.nuclei_service import NucleiService

    script, log = _fake_nuclei(tmp_path)
    svc = NucleiService(nuclei_path=str(script), output_dir=str(tmp_path))
    asyncio.run(svc.scan_targets(["https://app.example.test"], interactsh=False))
    calls = [json.loads(line) for line in log.read_text().splitlines()]
    assert len(calls) == 1 and "-ept" not in calls[0]["argv"] and "-proxy" not in calls[0]["argv"]
