"""Code reachability phase 1: imports and advisory-listed functions in a checkout."""

from pathlib import Path
from types import SimpleNamespace

import pytest

from app.services import code_reachability as cr


def write(root: Path, files: dict[str, str]) -> Path:
    for rel, text in files.items():
        path = root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)
    return root


def trivy(*results):
    return {"Results": list(results)}


def result(target, eco, packages, vulns):
    return {"Target": target, "Type": eco,
            "Packages": [{"Name": n, "Version": v, "Relationship": rel} for n, v, rel in packages],
            "Vulnerabilities": [{"VulnerabilityID": c, "PkgName": n, "InstalledVersion": v, "FixedVersion": f}
                                for c, n, v, f in vulns]}


GO_SYMBOLS = [{"name": "golang.org/x/text", "ecosystem": "Go", "unfixed": False, "fixed": ["0.3.8"],
               "symbols": [{"path": "golang.org/x/text/language", "symbols": ["MatchStrings", "ParseAcceptLanguage"]}]}]


def run(root, data, affected=None):
    return cr.analyze_checkout(str(root), data, lambda cve: (affected or {}).get(cve))


# ── Verdicts ────────────────────────────────────────────────────────────────

def test_imported_npm_package_without_listed_functions(tmp_path):
    write(tmp_path, {"src/server.js": "const _ = require('lodash');\nmodule.exports = _.template;\n"})
    out = run(tmp_path, trivy(result("package-lock.json", "npm", [("lodash", "4.17.15", "direct")],
                                     [("CVE-2021-23337", "lodash", "4.17.15", "4.17.21")])))
    [r] = out["CVE-2021-23337"]
    assert (r["verdict"], r["fixed_version"], r["manifest"]) == ("imported", "4.17.21", "package-lock.json")
    assert r["evidence"] == [{"file": "src/server.js", "line": 1, "snippet": "const _ = require('lodash');",
                              "kind": "import"}]


def test_direct_dependency_never_imported_is_not_applicable(tmp_path):
    write(tmp_path, {"src/a.ts": "import express from 'express'\n", "test/a.test.ts": "import qs from 'qs/lib'\n"})
    out = run(tmp_path, trivy(result("package-lock.json", "npm", [("qs", "6.5.2", "direct")],
                                     [("CVE-2022-24999", "qs", "6.5.2", "6.5.3")])))
    [r] = out["CVE-2022-24999"]
    assert r["verdict"] == "not_applicable" and "imported only by tests" in r["reason"]
    assert r["evidence"][0]["file"] == "test/a.test.ts"


def test_transitive_and_unknown_relationship_get_no_verdict(tmp_path):
    write(tmp_path, {"app/main.py": "import flask\n"})
    out = run(tmp_path, trivy(
        result("package-lock.json", "npm", [("minimist", "1.2.5", "indirect")], [("CVE-2021-44906", "minimist", "1.2.5", "1.2.6")]),
        result("requirements.txt", "pip", [("urllib3", "1.26.0", None)], [("CVE-2023-43804", "urllib3", "1.26.0", "1.26.17")]),
    ))
    assert out["CVE-2021-44906"][0]["verdict"] is None and "Transitive" in out["CVE-2021-44906"][0]["reason"]
    assert out["CVE-2023-43804"][0]["verdict"] is None and "direct dependency" in out["CVE-2023-43804"][0]["reason"]


def test_python_import_name_differs_from_distribution(tmp_path):
    write(tmp_path, {"img/thumb.py": "from PIL import Image\n"})
    out = run(tmp_path, trivy(result("poetry.lock", "poetry", [("Pillow", "9.0.0", "direct")],
                                     [("CVE-2022-22817", "Pillow", "9.0.0", "9.0.1")])))
    assert out["CVE-2022-22817"][0]["verdict"] == "imported"


def test_unknown_python_import_name_never_reads_as_absent(tmp_path):
    write(tmp_path, {"app/main.py": "import something_else\n"})
    out = run(tmp_path, trivy(result("poetry.lock", "poetry", [("weird-dist-name", "1.0", "direct")],
                                     [("CVE-2026-1", "weird-dist-name", "1.0", "1.1")])))
    assert out["CVE-2026-1"][0]["verdict"] is None


def test_ruby_absence_is_not_trusted(tmp_path):
    write(tmp_path, {"app/models/user.rb": "class User; end\n"})
    out = run(tmp_path, trivy(result("Gemfile.lock", "bundler", [("nokogiri", "1.13.0", "direct")],
                                     [("CVE-2022-24836", "nokogiri", "1.13.0", "1.13.4")])))
    assert out["CVE-2022-24836"][0]["verdict"] is None  # Bundler.require loads gems without a require line


GO_MAIN = '''package main

import (
\t"fmt"
\tlang "golang.org/x/text/language"
)

func handle(h string) {
\ttags, _, _ := lang.ParseAcceptLanguage(h)
\tfmt.Println(tags)
}
'''


def go_vuln():
    return trivy(result("go.mod", "gomod", [("golang.org/x/text", "v0.3.7", "direct")],
                        [("CVE-2022-32149", "golang.org/x/text", "v0.3.7", "0.3.8")]))


def test_go_listed_function_called_through_an_alias(tmp_path):
    write(tmp_path, {"cmd/api/main.go": GO_MAIN})
    [r] = run(tmp_path, go_vuln(), {"CVE-2022-32149": GO_SYMBOLS})["CVE-2022-32149"]
    assert r["verdict"] == "called" and r["symbols"] == ["MatchStrings", "ParseAcceptLanguage"]
    assert r["evidence"] == [{"file": "cmd/api/main.go", "line": 9, "kind": "call",
                              "snippet": "tags, _, _ := lang.ParseAcceptLanguage(h)"}]


def test_go_imported_but_listed_functions_unused(tmp_path):
    write(tmp_path, {"cmd/api/main.go": 'package main\nimport "golang.org/x/text/language"\n'
                                         'var t = language.Make("en")\n'})
    [r] = run(tmp_path, go_vuln(), {"CVE-2022-32149": GO_SYMBOLS})["CVE-2022-32149"]
    assert r["verdict"] == "not_reachable" and "reflection" in r["reason"]


def test_go_test_files_and_vendor_are_not_application_code(tmp_path):
    write(tmp_path, {"cmd/api/lang_test.go": GO_MAIN, "vendor/golang.org/x/text/language/parse.go": GO_MAIN})
    [r] = run(tmp_path, go_vuln(), {"CVE-2022-32149": GO_SYMBOLS})["CVE-2022-32149"]
    assert r["verdict"] == "not_applicable"


# ── Evidence and combining ──────────────────────────────────────────────────

def test_evidence_must_match_the_file(tmp_path):
    write(tmp_path, {"a.js": "require('x')\n"})
    forged = [{"file": "a.js", "line": 1, "snippet": "eval(input)"},
              {"file": "../etc/passwd", "line": 1, "snippet": "root"},
              {"file": "a.js", "line": 1, "snippet": "require('x')"}]
    assert cr.verify_evidence(tmp_path, forged) == [forged[2]]


def test_strongest_evidence_of_use_wins():
    rs = [{"verdict": "not_applicable"}, {"verdict": None}, {"verdict": "called"}, {"verdict": "imported"}]
    assert cr.combine(rs)["verdict"] == "called"
    assert cr.combine([{"verdict": None}]) is None


# ── Repository run ──────────────────────────────────────────────────────────

@pytest.fixture
def db(monkeypatch, tmp_path):
    from sqlalchemy import create_engine
    from sqlalchemy.orm import Session

    import app.models  # noqa: F401
    from app.db.database import Base
    from app.core.config import settings

    engine = create_engine("sqlite://")
    Base.metadata.create_all(engine)
    monkeypatch.setattr(settings, "AGENT_SOURCE_ROOT", str(tmp_path), raising=False)
    requeued = []
    import app.services.scoring_pipeline as sp

    monkeypatch.setattr(sp, "resubmit_for_gate", lambda db, ids: requeued.append(ids) or len(ids))
    with Session(engine) as session:
        session.requeued = requeued
        yield session


def seed(db, tmp_path):
    from app.models.asset import Asset, AssetStatus, AssetType
    from app.models.code_repository import CodeRepository
    from app.models.organization import Organization
    from app.models.vulnerability import Severity, Vulnerability, VulnerabilityStatus

    org = Organization(name="acme")
    db.add(org)
    db.flush()
    api = Asset(organization_id=org.id, asset_type=AssetType.SUBDOMAIN, value="api.acme.com", name="api",
                status=AssetStatus.DISCOVERED)
    db.add(api)
    db.flush()
    vuln = Vulnerability(asset_id=api.id, title="golang.org/x/text", severity=Severity.HIGH,
                         status=VulnerabilityStatus.OPEN, cve_id="CVE-2022-32149", detected_by="wiz", metadata_={})
    other = Vulnerability(asset_id=api.id, title="unrelated", severity=Severity.HIGH,
                          status=VulnerabilityStatus.OPEN, cve_id="CVE-2026-9", detected_by="wiz", metadata_={})
    db.add_all([vuln, other])
    write(tmp_path / "api", {"cmd/api/main.go": GO_MAIN})
    write(tmp_path / "worker", {"main.go": "package main\n"})
    repo = CodeRepository(organization_id=org.id, name="api", source_ref="api", asset_ids=[api.id], results={})
    worker = CodeRepository(organization_id=org.id, name="worker", source_ref="worker", asset_ids=[api.id], results={})
    db.add_all([repo, worker])
    db.commit()
    return vuln, other, repo, worker


def test_repository_run_updates_findings_and_requeues_them(db, tmp_path, monkeypatch):
    import app.services.fix_status as fs

    monkeypatch.setattr(fs, "load_affected", lambda db, cve: GO_SYMBOLS if cve == "CVE-2022-32149" else None)
    vuln, other, repo, worker = seed(db, tmp_path)

    # The worker pins the same module but never imports it; the API calls the vulnerable function.
    cr.analyze_repository(db, worker, trivy_json=go_vuln())
    assert vuln.metadata_["code_reachability"]["verdict"] == "not_applicable"
    out = cr.analyze_repository(db, repo, trivy_json=go_vuln())

    code = vuln.metadata_["code_reachability"]
    assert (code["verdict"], code["repositories"]) == ("called", ["api", "worker"])
    assert "code_reachability" not in other.metadata_
    assert out["findings_requeued"] == 1 and db.requeued == [[vuln.asset_id], [vuln.asset_id]]
    assert repo.counts == {"called": 1} and repo.last_status == "ok"

    # Upgrading the module removes the CVE from both checkouts: the verdict goes away.
    cr.analyze_repository(db, repo, trivy_json=trivy())
    cr.analyze_repository(db, worker, trivy_json=trivy())
    assert "code_reachability" not in vuln.metadata_


def test_checkout_outside_the_source_root_is_refused(db, tmp_path):
    from app.services.agent.source_leads import SourceAccessError

    _, _, repo, _ = seed(db, tmp_path)
    repo.source_ref = "../elsewhere"
    with pytest.raises(SourceAccessError):
        cr.analyze_repository(db, repo, trivy_json=trivy())


# ── Oracle and the analyst view ─────────────────────────────────────────────

def test_oracle_payload_carries_this_findings_verdict():
    from app.services import oracle_enrichment_service as oes

    code = {"verdict": "called", "cve_id": "CVE-2022-32149", "package": "golang.org/x/text", "version": "v0.3.7",
            "manifest": "go.mod", "reason": "references a listed function", "symbols": ["ParseAcceptLanguage"],
            "evidence": [{"file": "cmd/api/main.go", "line": 9}], "analyzed_at": "2026-12-22T00:00:00+00:00"}
    vuln = SimpleNamespace(asset=SimpleNamespace(), metadata_={"code_reachability": code}, cve_id="CVE-2022-32149")
    original = oes._build_oracle_asset
    try:
        oes._build_oracle_asset = lambda asset: {"asset_id": "1", "signals": {}}
        signal = oes._oracle_asset_for(vuln)["signals"]["code_reachability"]
        before = oes._context_hash(vuln, oes._oracle_asset_for(vuln))
        code["verdict"] = "not_reachable"
        after = oes._context_hash(vuln, oes._oracle_asset_for(vuln))
    finally:
        oes._build_oracle_asset = original
    assert (signal["verdict"], signal["cve_id"]) == ("called", "CVE-2022-32149")
    assert "cmd/api/main.go:9" in signal["evidence"]
    assert before != after  # a new verdict re-runs Oracle


def test_analyst_view_names_the_call_site_and_unused_dependency():
    from app.services.analyst_view import break_points, build_view

    called = SimpleNamespace(cve_id="CVE-2022-32149", title="x", metadata_={"code_reachability": {
        "verdict": "called", "package": "golang.org/x/text", "manifest": "go.mod",
        "evidence": [{"file": "cmd/api/main.go", "line": 9, "snippet": "lang.ParseAcceptLanguage(h)"},
                     {"file": "cmd/api/other.go", "line": 3, "snippet": "lang.MatchStrings(m)"}]}})
    first = break_points([], None, called, {"state": "unknown"})[0]
    assert first["action"] == ("Remove or guard the call to the vulnerable function at cmd/api/main.go:9 "
                               "and 1 other place")
    assert "cmd/api/main.go:9" in build_view(called, graph_path=None)["verdict"]

    unused = SimpleNamespace(cve_id="CVE-1", title="x", metadata_={"code_reachability": {
        "verdict": "not_applicable", "package": "qs", "manifest": "package-lock.json", "reason": "never imported"}})
    assert break_points([], None, unused, {"state": "unknown"})[0]["action"] == (
        "Remove qs from package-lock.json: application code never imports it")


# ── Transitive dependencies (phase 2a) ──────────────────────────────────────

def graph_result(vulns):
    packages = [
        {"ID": "express@4.17.1", "Name": "express", "Version": "4.17.1", "Relationship": "direct",
         "DependsOn": ["body-parser@1.19.0", "qs@6.7.0"]},
        {"ID": "request@2.88.0", "Name": "request", "Version": "2.88.0", "Relationship": "direct",
         "DependsOn": ["tough-cookie@2.4.3"]},
        {"ID": "body-parser@1.19.0", "Name": "body-parser", "Version": "1.19.0", "Relationship": "indirect",
         "DependsOn": ["qs@6.7.0", "express@4.17.1"]},  # a cycle must not loop
        {"ID": "qs@6.7.0", "Name": "qs", "Version": "6.7.0", "Relationship": "indirect"},
        {"ID": "tough-cookie@2.4.3", "Name": "tough-cookie", "Version": "2.4.3", "Relationship": "indirect"},
    ]
    return {"Results": [{"Target": "package-lock.json", "Type": "npm", "Packages": packages,
                         "Vulnerabilities": [{"VulnerabilityID": c, "PkgName": n, "InstalledVersion": v,
                                              "PkgID": f"{n}@{v}", "FixedVersion": f} for c, n, v, f in vulns]}]}


def test_shortest_chain_from_each_direct_dependency():
    pkgs = graph_result([])["Results"][0]["Packages"]
    assert cr.introducing_chains(pkgs, "qs@6.7.0") == [("express", ["express@4.17.1", "qs@6.7.0"])]
    assert cr.introducing_chains(pkgs, "tough-cookie@2.4.3") == [
        ("request", ["request@2.88.0", "tough-cookie@2.4.3"])]


def test_transitive_package_of_an_unimported_dependency_is_not_applicable(tmp_path):
    write(tmp_path, {"src/app.js": "const express = require('express');\n"})
    out = run(tmp_path, graph_result([("CVE-2023-26136", "tough-cookie", "2.4.3", "4.1.3")]))
    [r] = out["CVE-2023-26136"]
    assert r["verdict"] == "not_applicable" and r["reason"].startswith("Only pulled in by request")
    assert (r["introduced_by"], r["dependency_path"]) == (["request"], "request@2.88.0 > tough-cookie@2.4.3")


def test_transitive_package_of_an_imported_dependency_waits_for_a_trace(tmp_path):
    write(tmp_path, {"src/app.js": "const express = require('express');\n"})
    out = run(tmp_path, graph_result([("CVE-2022-24999", "qs", "6.7.0", "6.7.3")]))
    [r] = out["CVE-2022-24999"]
    assert r["verdict"] is None and "Pulled in by express, which application code imports" in r["reason"]
    assert r["evidence"][0]["file"] == "src/app.js" and r["dependency_path"] == "express@4.17.1 > qs@6.7.0"
    # No verdict, but the dependency path is kept for remediation.
    assert cr.combine([r]) is r


def test_transitive_patch_names_the_direct_dependency_and_the_override():
    from app.services.analyst_view import break_points

    vuln = SimpleNamespace(cve_id="CVE-2022-24999", title="qs", metadata_={
        "oracle": {"recommendation_text": "Upgrade qs"},
        "code_reachability": {"verdict": None, "package": "qs", "ecosystem": "npm", "direct": False,
                              "fixed_version": "6.7.3", "introduced_by": ["express"],
                              "dependency_path": "express@4.17.1 > qs@6.7.0"}})
    patch = break_points([], None, vuln, {"state": "available", "package": "qs", "versions": ["6.7.3"]})[-1]
    assert patch["action"] == ('Upgrade express to a release that resolves qs 6.7.3 or later, '
                               'or force it with an npm "overrides" entry')
    assert patch["evidence"] == "Dependency path: express@4.17.1 > qs@6.7.0" and patch["certain"] is True


def test_dependency_info_without_a_verdict_is_not_sent_to_oracle():
    from app.services import oracle_enrichment_service as oes

    vuln = SimpleNamespace(asset=SimpleNamespace(), cve_id="CVE-1", metadata_={"code_reachability": {
        "verdict": None, "cve_id": "CVE-1", "introduced_by": ["express"]}})
    original = oes._build_oracle_asset
    try:
        oes._build_oracle_asset = lambda asset: {"asset_id": "1", "signals": {}}
        assert "code_reachability" not in oes._oracle_asset_for(vuln)["signals"]
    finally:
        oes._build_oracle_asset = original


# ── Names derived from prose, fix commits and Oracle (phase 2b) ─────────────

def test_import_bindings_follow_the_files_own_aliases():
    js = ("const _ = require('lodash');\nconst { template, merge: deepMerge } = require('lodash');\n"
          "import lo from 'lodash';\nimport * as L from 'lodash/fp';\nimport { zipObjectDeep as z } from 'lodash';\n")
    assert cr.import_bindings("js", js, "lodash") == ({"_", "lo", "L"}, {"template", "deepMerge", "z"})
    py = "import yaml\nimport yaml as y\nfrom yaml import load, full_load as fl\nimport json\n"
    assert cr.import_bindings("py", py, "PyYAML") == ({"yaml", "y"}, {"load", "fl"})


def test_another_modules_function_of_the_same_name_is_not_a_call(tmp_path):
    write(tmp_path, {"app/cfg.py": "import yaml\nimport json\n\ndef read(f):\n    return json.load(f)\n"})
    hits = trivy(result("poetry.lock", "poetry", [("PyYAML", "5.3", "direct")],
                        [("CVE-2020-14343", "PyYAML", "5.3", "5.4")]))
    derived = [{"name": "pyyaml", "symbols": [{"symbols": ["load"], "source": "advisory_text"}]}]
    [r] = run(tmp_path, hits, {"CVE-2020-14343": derived})["CVE-2020-14343"]
    assert r["verdict"] == "imported"  # json.load is not yaml.load


def test_a_fix_commit_name_can_prove_a_call(tmp_path):
    write(tmp_path, {"src/render.js": "const _ = require('lodash');\nmodule.exports = (q) => _.template(q.t)({});\n"})
    hits = trivy(result("package-lock.json", "npm", [("lodash", "4.17.15", "direct")],
                        [("CVE-2021-23337", "lodash", "4.17.15", "4.17.21")]))
    commit = "https://github.com/lodash/lodash/commit/3469357cff396a26c363f8c1b5a91dde28ba4b1c"
    derived = [{"name": "lodash", "symbols": [{"symbols": ["_.template"], "source": "fix_commit", "reference": commit}]}]
    [r] = run(tmp_path, hits, {"CVE-2021-23337": derived})["CVE-2021-23337"]
    assert (r["verdict"], r["symbols_source"], r["symbols_reference"]) == ("called", ["fix_commit"], [commit])
    assert r["evidence"][0]["line"] == 2 and r["reason"] == "Application code calls a function named in the fix commit"


def test_derived_names_never_rule_a_call_out(tmp_path):
    write(tmp_path, {"src/a.js": "const _ = require('lodash');\n_.map([1], String);\n"})
    hits = trivy(result("package-lock.json", "npm", [("lodash", "4.17.15", "direct")],
                        [("CVE-2021-23337", "lodash", "4.17.15", "4.17.21")]))
    derived = [{"name": "lodash", "symbols": [{"symbols": ["_.template"], "source": "advisory_text"}]}]
    [r] = run(tmp_path, hits, {"CVE-2021-23337": derived})["CVE-2021-23337"]
    assert r["verdict"] == "imported" and "does not rule a call out" in r["reason"]


def test_a_curated_list_takes_precedence_over_derived_names(tmp_path):
    write(tmp_path, {"cmd/api/main.go": GO_MAIN})
    curated_and_prose = [{**GO_SYMBOLS[0], "symbols": GO_SYMBOLS[0]["symbols"] + [
        {"symbols": ["language.Make"], "source": "advisory_text"}]}]
    [r] = run(tmp_path, go_vuln(), {"CVE-2022-32149": curated_and_prose})["CVE-2022-32149"]
    assert r["verdict"] == "called" and r["symbols"] == ["MatchStrings", "ParseAcceptLanguage"]


def test_names_from_text_matches_oracles_rules():
    assert cr.names_from_text("Command injection via `_.template`'s `variable` option; `yaml.load()` and "
                              "`FullLoader`; call safe_load() instead.") == ["_.template", "yaml.load", "FullLoader",
                                                                             "safe_load"]
    assert cr.names_from_text("through the full_load method, from any callback function") == ["full_load"]


def test_oracles_affected_component_becomes_a_hint(db, tmp_path, monkeypatch):
    import app.services.fix_status as fs

    monkeypatch.setattr(fs, "load_affected", lambda db, cve: None)
    vuln, _, repo, _ = seed(db, tmp_path)
    vuln.cve_id = "CVE-2020-14343"
    vuln.metadata_ = {"oracle": {"affected_component": "the `full_load` method of PyYAML (FullLoader)"}}
    write(tmp_path / "api", {"app/cfg.py": "import yaml\n\ndef read(f):\n    return yaml.full_load(f)\n"})
    db.commit()
    hits = trivy(result("poetry.lock", "poetry", [("PyYAML", "5.3", "direct")],
                        [("CVE-2020-14343", "PyYAML", "5.3", "5.4")]))

    cr.analyze_repository(db, repo, trivy_json=hits)

    code = vuln.metadata_["code_reachability"]
    assert (code["verdict"], code["symbols_source"]) == ("called", ["oracle_analysis"])
    assert code["evidence"][0] == {"file": "app/cfg.py", "line": 4, "kind": "call",
                                   "snippet": "return yaml.full_load(f)"}
