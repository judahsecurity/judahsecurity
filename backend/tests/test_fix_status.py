"""Fix availability per finding: Wiz fixed version, then OSV package data."""

from datetime import datetime, timezone
from types import SimpleNamespace

import pytest

from app.services.analyst_view import break_points, build_view, checklist
from app.services.fix_status import fix_status, load_affected


def vuln(title="pillow", meta=None, oracle=None, asset=None):
    m = dict(meta or {})
    m["oracle"] = {"affected_component": "Pillow ImageMath", **(oracle or {})}
    return SimpleNamespace(cve_id="CVE-2026-137940", title=title, affected_component=None, metadata_=m, asset=asset)


def pkg(name, *, fixed=(), last=(), unfixed=False, eco="PyPI", source="GHSA-x"):
    return {"source": source, "ecosystem": eco, "name": name, "fixed": list(fixed),
            "last_affected": list(last), "unfixed": unfixed}


# ── fix_status ──────────────────────────────────────────────────────────────

def test_wiz_fixed_version_is_decisive():
    v = vuln(meta={"source": "wiz", "fixed_version": "13.0.1", "version": "13.0.0"})
    assert fix_status(v, [pkg("pillow", unfixed=True)]) == {
        "state": "available", "package": "pillow", "versions": ["13.0.1"], "installed_version": "13.0.0",
        "sources": ["wiz"]}


def test_empty_wiz_fixed_version_proves_nothing():
    v = vuln(meta={"source": "wiz", "fixed_version": None})
    assert fix_status(v, [pkg("pillow", unfixed=True)])["state"] == "none"


def test_open_range_with_no_fix_is_none():
    got = fix_status(vuln(), [pkg("pillow", unfixed=True, source="GHSA-a,PYSEC-1")])
    assert (got["state"], got["package"], got["sources"]) == ("none", "pillow", ["GHSA-a", "PYSEC-1"])


def test_fixed_line_plus_open_line_is_partial():
    got = fix_status(vuln(), [pkg("pillow", fixed=["9.5.1"], unfixed=True)])
    assert (got["state"], got["versions"]) == ("partial", ["9.5.1"])


def test_last_affected_means_a_later_release_fixes_it():
    got = fix_status(vuln(), [pkg("pillow", last=["12.9.0"])])
    assert (got["state"], got["versions"]) == ("available", ["after 12.9.0"])


@pytest.mark.parametrize("affected,reason", [
    (None, "No advisory package data for this CVE yet"),
    ([], "The advisory lists no package versions"),
])
def test_missing_data_never_reads_as_no_fix(affected, reason):
    assert fix_status(vuln(), affected) == {"state": "unknown", "reason": reason}


def test_the_finding_picks_its_package_when_packages_disagree():
    affected = [pkg("pillow", unfixed=True), pkg("pillow-simd", fixed=["10.0.0"])]
    assert fix_status(vuln(title="pillow"), affected)["state"] == "none"
    assert fix_status(vuln(title="pillow-simd", oracle={"affected_component": ""}), affected)["state"] == "available"


def test_disagreeing_packages_with_no_match_stay_unknown():
    affected = [pkg("libfoo", unfixed=True), pkg("libbar", fixed=["2.0"])]
    got = fix_status(vuln(title="RCE in image decoder", oracle={"affected_component": ""}), affected)
    assert got["state"] == "unknown" and got["packages"] == ["libbar", "libfoo"]


def test_same_package_in_several_ecosystems_takes_the_least_fixed():
    affected = [pkg("pillow", fixed=["9.4.0-1+deb12u1"], eco="Debian:12"), pkg("pillow", unfixed=True)]
    assert fix_status(vuln(), affected)["state"] == "none"


def test_load_affected_is_none_off_postgres():
    from sqlalchemy import create_engine
    from sqlalchemy.orm import Session

    with Session(create_engine("sqlite://")) as db:
        assert load_affected(db, "CVE-2026-1") is None


# ── Break points ────────────────────────────────────────────────────────────

def _eval(pid, desc, status, signal):
    return {"precondition": {"id": pid, "description": desc, "severity": "blocker", "verification_signal": signal},
            "status": status, "evidence": []}


EVALS = [_eval("img", "Pillow is used to decode attacker images", "satisfied", "components.pillow.used")]
TRIGGER = {"input_source": "an uploaded 32-bit TIFF image", "affected_component": "ImageMath integer division",
           "attacker_influence": "pixel values", "recommendation_text": "Upgrade Pillow"}


def _view_vuln(asset=None):
    return vuln(oracle={**TRIGGER, "preconditions_evaluated": EVALS}, asset=asset)


def test_no_fix_drops_the_patch_and_leads_with_other_break_points():
    v = _view_vuln()
    view = build_view(v, graph_path=None, fix=fix_status(v, [pkg("pillow", unfixed=True)]))

    assert [o["effort"] for o in view["break_points"]] == ["config", "input"]
    guard = view["break_points"][1]
    assert guard["action"] == ("Validate or reject an uploaded 32-bit TIFF image before it reaches "
                               "ImageMath integer division")
    assert guard["certain"] is False and "confirm which input triggers the bug" in guard["caveat"]
    assert view["fix"]["state"] == "none"
    assert view["verdict"].endswith("No patched release of pillow exists yet: break the attack at one of the "
                                    "points below.")


def test_available_fix_names_the_version():
    v = _view_vuln()
    options = break_points(checklist(v), None, v, fix_status(v, [pkg("pillow", fixed=["13.0.1"])]))
    assert options[-1] == {"effort": "patch", "action": "Upgrade pillow to 13.0.1 or later",
                           "breaks": "Removes the vulnerability itself", "certain": True}


def test_unknown_fix_keeps_oracles_advice_but_does_not_vouch_for_it():
    v = _view_vuln()
    patch = break_points(checklist(v), None, v, fix_status(v, None))[-1]
    assert (patch["action"], patch["certain"]) == ("Upgrade Pillow", False)
    assert patch["caveat"] == "No advisory package data for this CVE yet"


def test_runtime_agent_turns_remove_into_a_certain_cheap_fix():
    asset = SimpleNamespace(metadata_={"verified_signals": {"components.pillow.used": {
        "value": "false", "source": "runtime_agent", "observed_at": datetime.now(timezone.utc).isoformat(),
        "evidence": "web-01: Not loaded by any process since eBPF tracing began"}}})
    v = _view_vuln(asset)
    first = break_points(checklist(v), None, v, {"state": "none"})[0]
    assert first["action"] == "Remove pillow: installed, but not loaded by any process for at least 24 hours"
    assert first["certain"] is True and first["evidence"].startswith("web-01:")


def test_without_a_trigger_there_is_no_input_guard():
    v = vuln(oracle={"preconditions_evaluated": EVALS})
    assert "input" not in [o["effort"] for o in break_points(checklist(v), None, v, {"state": "unknown"})]
