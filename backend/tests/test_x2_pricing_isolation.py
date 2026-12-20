"""x2 (audit security 2): profile prices never leak across organizations."""

from types import SimpleNamespace

import pytest

from app.services.agent import observability as obs
from app.services.agent.observability import (
    RESPONSE_PRICING_KEY,
    clear_custom_pricing,
    estimate_cost_usd,
    pricing_from_llm,
    pricing_from_response,
    record_llm_usage,
    register_model_pricing,
)

MODEL = "claude-sonnet-4-5"


@pytest.fixture(autouse=True)
def _clean():
    clear_custom_pricing()
    yield
    clear_custom_pricing()


def _response(inp=1_000_000, out=1_000_000, prices=None):
    meta = {}
    if prices is not None:
        meta[RESPONSE_PRICING_KEY] = {"profile_id": 1, "prices": prices}
    return SimpleNamespace(usage_metadata={"input_tokens": inp, "output_tokens": out},
                           response_metadata=meta)


def test_one_org_zero_price_profile_does_not_change_another_orgs_cost():
    builtin = estimate_cost_usd(MODEL, 1_000_000, 1_000_000)
    assert builtin > 0
    # Org 1 registers a free profile for the same model name.
    register_model_pricing(MODEL, {"input": 0.0, "output": 0.0}, profile_id=11,
                           organization_id=1)
    # Every bare-name caller (orchestrator model_id, hunt meter) keeps built-ins.
    assert estimate_cost_usd(MODEL, 1_000_000, 1_000_000) == builtin
    assert estimate_cost_usd(f"anthropic:{MODEL}", 1_000_000, 1_000_000) == builtin
    # Org 2 naming org 1's profile label gets built-ins, not org 1's prices.
    assert estimate_cost_usd(f"profile:11:{MODEL}", 1_000_000, 1_000_000,
                             organization_id=2) == builtin
    # Org 1 itself gets its own prices.
    assert estimate_cost_usd(f"profile:11:{MODEL}", 1_000_000, 1_000_000,
                             organization_id=1) == 0.0


def test_record_llm_usage_prices_from_the_serving_member_stamp():
    builtin = estimate_cost_usd(MODEL, 1_000_000, 1_000_000)
    register_model_pricing(MODEL, {"input": 0.0, "output": 0.0}, profile_id=11,
                           organization_id=1)
    other_org = {}
    usage = record_llm_usage(other_org, _response(), task="planner", model=MODEL)
    assert usage["cost_usd"] == pytest.approx(builtin)
    own = {}
    usage = record_llm_usage(own, _response(prices={"input": 1.0, "output": 2.0}),
                             task="planner", model=MODEL)
    assert usage["cost_usd"] == pytest.approx(3.0)
    explicit = {}
    usage = record_llm_usage(explicit, _response(), model=MODEL,
                             prices={"input": 0.5, "output": 0.5})
    assert usage["cost_usd"] == pytest.approx(1.0)


def test_hunt_meter_uses_serving_prices_not_shared_table():
    from app.services.agent import live_hunt

    register_model_pricing(MODEL, {"input": 0.0, "output": 0.0}, profile_id=11,
                           organization_id=1)
    meter = {"usd": 0.0}
    token = live_hunt.hunt_spend_meter.set(meter)
    try:
        llm = SimpleNamespace(model=MODEL)
        live_hunt.record_llm_spend(llm, _response())
        assert meter["usd"] == pytest.approx(estimate_cost_usd(MODEL, 1_000_000, 1_000_000))
        meter["usd"] = 0.0
        live_hunt.record_llm_spend(llm, _response(prices={"input": 2.0, "output": 0.0}))
        assert meter["usd"] == pytest.approx(2.0)
    finally:
        live_hunt.hunt_spend_meter.reset(token)


def test_registration_needs_org_and_profile_and_is_bounded(monkeypatch):
    register_model_pricing(MODEL, {"input": 0.0, "output": 0.0})
    register_model_pricing(MODEL, {"input": 0.0, "output": 0.0}, profile_id=5)
    register_model_pricing(MODEL, {"input": 0.0, "output": 0.0}, organization_id=5)
    assert obs._CUSTOM_PRICING == {}
    monkeypatch.setattr(obs, "_CUSTOM_PRICING_MAX", 3)
    for pid in range(6):
        register_model_pricing(MODEL, {"input": 1.0, "output": 1.0}, profile_id=pid,
                               organization_id=1)
    assert len(obs._CUSTOM_PRICING) <= 3


def test_router_stamps_member_prices_on_the_response():
    from app.services.agent.model_router import _stamp_member_pricing

    message = SimpleNamespace(response_metadata={})
    result = SimpleNamespace(generations=[SimpleNamespace(message=message)])
    _stamp_member_pricing(result, {"profile_id": 7, "prices": {"input": 1.0, "output": 4.0}})
    assert pricing_from_response(message) == {"input": 1.0, "output": 4.0}
    chain = SimpleNamespace(member_meta=[{"prices": {"input": 2.0, "output": 3.0}}])
    assert pricing_from_llm(chain) == {"input": 2.0, "output": 3.0}
    assert pricing_from_llm(SimpleNamespace(model=MODEL)) is None
