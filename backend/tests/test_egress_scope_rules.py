"""probe-egress exact scope rules (sent by David, whose scope is narrower than allowed_hosts)."""

import importlib.util
from pathlib import Path

import pytest

_EGRESS_PATH = Path(__file__).resolve().parents[1] / "probe_sandbox" / "egress.py"
_spec = importlib.util.spec_from_file_location("probe_egress_rules", _EGRESS_PATH)
egress = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(egress)

OOB = ["oast.fun"]


def rules(**kw):
    return egress.parse_scope_rules(kw)


def test_exact_host_does_not_widen_to_subdomains():
    r = rules(exact=["app.example.com"])
    assert egress.host_in_scope("app.example.com", ["app.example.com"], OOB, r)
    assert egress.host_in_scope("APP.example.com.", [], OOB, r)
    assert not egress.host_in_scope("x.app.example.com", ["app.example.com"], OOB, r)
    # Without rules the relay keeps its old, wider matching.
    assert egress.host_in_scope("x.app.example.com", ["app.example.com"], OOB)


def test_subdomain_rule_excludes_the_apex():
    r = rules(subdomains=["example.com"])
    assert egress.host_in_scope("a.example.com", ["example.com"], OOB, r)
    assert egress.host_in_scope("a.b.example.com", ["example.com"], OOB, r)
    assert not egress.host_in_scope("example.com", ["example.com"], OOB, r)
    assert not egress.host_in_scope("evilexample.com", ["example.com"], OOB, r)


def test_exclusions_win():
    r = rules(subdomains=["example.com"], exclude_exact=["vpn.example.com"],
              exclude_subdomains=["corp.example.com"])
    assert not egress.host_in_scope("vpn.example.com", ["example.com"], OOB, r)
    assert not egress.host_in_scope("x.corp.example.com", ["example.com"], OOB, r)
    assert egress.host_in_scope("corp.example.com", ["example.com"], OOB, r)
    assert egress.host_in_scope("www.example.com", ["example.com"], OOB, r)


def test_oob_callbacks_still_allowed_with_rules():
    r = rules(exact=["app.example.com"])
    assert egress.host_in_scope("abc.oast.fun", ["app.example.com"], OOB, r)
    assert not egress.host_in_scope("other.com", ["other.com"], OOB, r), "allowed_hosts is ignored under rules"


@pytest.mark.parametrize("raw", [
    "not-an-object",
    {"exact": "app.example.com"},
    {"exact": ["*.example.com"]},
    {"exact": ["a.com/x"]},
    {"exact": ["user@a.com"]},
    {"exact": ["a.com"] * (egress.MAX_SCOPE_RULES + 1)},
    {"exclude_exact": ["a.com"]},
    {},
])
def test_bad_rules_are_refused(raw):
    with pytest.raises(ValueError):
        egress.parse_scope_rules(raw)


def test_no_rules_means_none():
    assert egress.parse_scope_rules(None) is None


def test_healthz_advertises_scope_rules():
    handler = egress.RelayHandler.__new__(egress.RelayHandler)
    sent = {}
    handler.path = "/healthz"
    handler._json = lambda code, body: sent.update(code=code, body=body)
    handler.do_GET()
    assert sent["code"] == 200
    assert "scope_rules" in sent["body"]["features"]
    assert "host_pacing" in sent["body"]["features"]
