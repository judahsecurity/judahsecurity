"""m1 (G10): external-surface methodology cards."""

from app.services.agent.methodology_catalog import (
    methodologies_from_capability_map,
    methodologies_to_hunt_queue,
)


def _ids(cmap):
    return {m.id: m for m in methodologies_from_capability_map(cmap)}


def test_error_layer_card_needs_pages_and_apis():
    assert "error_layer_attribution" not in _ids(
        {"target": "https://app.test", "pages_visited": ["https://app.test/"]})
    cards = _ids({"target": "https://app.test", "pages_visited": ["https://app.test/"],
                  "api_endpoints": [{"method": "GET", "path": "/api/v1/items"}]})
    card = cards["error_layer_attribution"]
    assert card.priority == "low" and "CWE-209" in card.cwe_ids
    assert "did not" in card.test


def test_redirect_card_is_medium_when_an_internal_host_is_seen():
    cards = _ids({"target": "https://app.test", "pages_visited": ["https://app.test/"],
                  "js_endpoints": ["http://orders.default.svc.cluster.local:8080/api"]})
    card = cards["redirect_internal_host_leak"]
    assert card.priority == "medium" and "svc.cluster.local" in card.evidence
    low = _ids({"target": "https://app.test", "pages_visited": ["https://app.test/login"],
                "has_login_form": True})
    assert low["redirect_internal_host_leak"].priority == "low"
    assert "redirect_internal_host_leak" not in _ids(
        {"target": "https://app.test", "pages_visited": ["https://app.test/"]})


def test_existence_oracle_card_from_file_handlers():
    cards = _ids({"target": "https://app.test",
                  "pages_visited": ["https://app.test/view.php?file=report.pdf"]})
    card = cards["handler_file_existence_oracle"]
    assert card.priority == "medium" and "CWE-204" in card.cwe_ids
    assert "random" in card.test
    assert "handler_file_existence_oracle" not in _ids(
        {"target": "https://app.test", "pages_visited": ["https://app.test/about"]})


def test_monitoring_console_card_and_hunt_queue():
    cards = _ids({"target": "https://kibana.app.test", "pages_visited": ["https://kibana.app.test/"]})
    card = cards["monitoring_console_unauth_config"]
    assert card.priority == "high" and "NAMES" in card.test and "never write" in card.test.lower()
    queue = methodologies_to_hunt_queue(list(cards.values()))
    assert any(row["hunt"] == "monitoring_console_unauth_config" for row in queue)
