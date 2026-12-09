"""Remediation plans over attack paths."""

from app.services.attack_path_campaign import FindingView, campaigns_from_views
from app.services.attack_path_remediation import (
    _port_label,
    candidate_actions,
    remediation_plans,
)


def _row(**kwargs) -> FindingView:
    defaults = dict(id=1, title="Finding", host="app.example.com", severity="high", status="open", env="Production")
    defaults.update(kwargs)
    return FindingView(**defaults)


def _no_playbook(_row):
    return None


def _paths(*groups):
    return [
        {"id": f"p{i}", "finding_ids": [r.id for r in g], "priority": {"score": 50}}
        for i, g in enumerate(groups)
    ]


def test_port_label_merges_ranges():
    assert _port_label([8057, 8056]) == "ports 8056-8057"
    assert _port_label([22]) == "port 22"
    assert _port_label([22, 8056, 8057, 9200]) == "ports 22, 8056-8057, 9200"


def test_one_shared_control_breaks_every_path():
    a = _row(id=1, title="SQL injection in search", host="a.example.com", cwe_id="89")
    b = _row(id=2, title="Blind SQLi in login", host="b.example.com")
    c = _row(id=3, title="Reflected XSS", host="c.example.com", cwe_id="CWE-79")
    out = remediation_plans(_paths([a], [b], [c]), [a, b, c], _no_playbook)

    assert out["paths_total"] == 3
    best = out["plans"][0]
    assert best["label"] == "Plan A" and best["recommended"]
    assert best["paths_broken"] == 3
    assert [x["id"] for x in best["actions"]] == ["comp-waf"]
    assert best["actions"][0]["path_ids"] == ["p0", "p1", "p2"]


def test_path_only_breaks_when_every_open_finding_is_covered():
    secret = _row(id=1, title="Hardcoded API key in JS bundle")
    other = _row(id=2, title="Insecure deserialization")
    out = remediation_plans(_paths([secret, other]), [secret, other], _no_playbook)
    contain = next(p for p in out["plans"] if p["strategy"] == "contain")
    assert contain["paths_broken"] == 0
    assert contain["remaining_path_ids"] == ["p0"]
    # Patching does break it, so it ranks above the containment plan.
    assert out["plans"][0]["paths_broken"] == 1
    assert out["plans"][-1]["strategy"] == "contain"


def test_resolved_findings_and_closed_paths_are_ignored():
    done = _row(id=1, status="resolved", title="SQL injection")
    live = _row(id=2, title="Exposed Elasticsearch", port=9200)
    out = remediation_plans(_paths([done], [live]), [done, live], _no_playbook)
    assert out["paths_total"] == 1
    fastest = out["plans"][0]
    assert fastest["actions"][0]["title"] == "Block port 9200 on app.example.com"
    assert fastest["actions"][0]["finding_ids"] == [2]


def test_no_port_block_on_serving_ports_and_no_isolation_of_production():
    web = _row(id=1, port=443, title="Weak TLS")
    actions = candidate_actions([web], _no_playbook)
    assert all(a.kind == "patch" for a in actions)

    qa = _row(id=2, host="qa.example.com", env="QA", title="Debug console")
    actions = candidate_actions([qa], _no_playbook)
    assert any(a.id == "net-isolate-qa.example.com" for a in actions)


def test_patches_group_by_playbook_and_host():
    a = _row(id=1, title="Missing HSTS")
    b = _row(id=2, title="Missing CSP")
    pb = lambda _r: {"id": "security-headers", "title": "Set security headers", "effort": "minimal"}
    patches = [x for x in candidate_actions([a, b], pb) if x.kind == "patch"]
    assert len(patches) == 1
    assert patches[0].finding_ids == {1, 2}
    assert patches[0].effort == "minimal"


def test_identical_plans_are_deduplicated():
    row = _row(id=1, title="Some bug")
    out = remediation_plans(_paths([row]), [row], _no_playbook)
    # No network or compensating control applies: only the patch plan survives.
    assert [p["strategy"] for p in out["plans"]] == ["fastest"]


def test_no_open_paths_gives_no_plans():
    out = remediation_plans([], [], _no_playbook)
    assert out["paths_total"] == 0 and out["plans"] == [] and out["existing_controls"] == []


def test_works_on_real_campaigns():
    rows = [
        _row(id=1, session_id="s1", has_chain=True, title="Hardcoded HMAC signing secret", host="qa.example.com", env="QA"),
        _row(id=2, session_id="s1", has_chain=True, title="Request integrity bypass", host="glms.example.com"),
    ]
    out = remediation_plans(campaigns_from_views(rows), rows, _no_playbook)
    assert out["paths_total"] == 1
    assert out["plans"][0]["paths_broken"] == 1


def test_filtered_port_is_an_existing_control_not_a_new_action():
    es = _row(id=1, title="Exposed Elasticsearch", host="search.example.com", port=9200, port_state="filtered", port_verified=True)
    sqli = _row(id=2, title="SQL injection", host="app.example.com", cwe_id="89")
    out = remediation_plans(_paths([es], [sqli]), [es, sqli], _no_playbook)

    assert out["paths_total"] == 1
    assert out["paths_contained"] == 1 and out["contained_path_ids"] == ["p0"]
    [ctl] = out["existing_controls"]
    assert ctl["title"] == "Port 9200 filtered on search.example.com"
    assert ctl["verified"] and ctl["path_ids"] == ["p0"]
    titles = [a["title"] for p in out["plans"] for a in p["actions"]]
    assert not any("9200" in t for t in titles)


def test_partly_filtered_path_still_needs_the_rest_fixed():
    es = _row(id=1, title="Exposed Elasticsearch", port=9200, port_state="filtered")
    sqli = _row(id=2, title="SQL injection", cwe_id="89")
    out = remediation_plans(_paths([es, sqli]), [es, sqli], _no_playbook)
    assert out["paths_total"] == 1 and out["paths_contained"] == 0
    assert out["plans"][0]["actions"][0]["finding_ids"] == [2]
