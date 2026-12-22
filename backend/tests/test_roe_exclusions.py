"""RoE scope_out rules refuse agent calls naming an excluded host."""

from app.services.agent import roe_exclusions


class Manager:
    pass


def test_excluded_hosts_and_cidrs():
    rules = ["payments.shop.test", "*.corp.shop.test", "10.20.0.0/16"]
    hit = roe_exclusions.excluded(Manager(), 1, {"url": "https://payments.shop.test/api"}, rules)
    assert hit == ("payments.shop.test", "payments.shop.test")
    assert roe_exclusions.excluded(Manager(), 1, {"args": "-u https://hr.corp.shop.test"}, rules)
    assert roe_exclusions.excluded(Manager(), 1, {"target": "10.20.3.4"}, rules)
    assert roe_exclusions.excluded(Manager(), 1, {"url": "https://shop.test/"}, rules) is None
    refusal = roe_exclusions.refusal("execute_nuclei", hit)
    assert refusal["error"] == "roe_excluded" and "never tested" in refusal["output"]


def test_no_org_or_no_rules_changes_nothing():
    assert roe_exclusions.excluded(Manager(), None, {"url": "https://x.test"}) is None
    assert roe_exclusions.excluded(Manager(), 1, {"url": "https://x.test"}, []) is None
