"""Host mutation lease across specialists, and JS bot-challenge detection."""

import asyncio

import httpx
import pytest

from app.services.agent import bot_checkpoint, host_lease
from app.services.agent.governance.hooks import current_worker


class Manager:
    pass


def test_read_only_calls_never_take_a_lease():
    assert host_lease.mutating_hosts("replay_http_request", {"url": "https://s.test/x"}) == []
    assert host_lease.mutating_hosts("replay_http_request",
                                     {"url": "https://s.test/x", "method": "PATCH"}) == ["s.test"]


def test_second_writer_to_a_host_waits_then_runs(monkeypatch):
    manager, order = Manager(), []
    monkeypatch.setattr(host_lease, "POLL_SECONDS", 0.01)

    async def worker(name, hold):
        token = current_worker.set(name)
        try:
            async with host_lease.mutation_lease(
                    manager, "replay_http_request",
                    {"url": "https://shop.test/cart", "method": "POST"}) as refusal:
                assert refusal is None
                order.append(f"{name}-start")
                await asyncio.sleep(hold)
                order.append(f"{name}-end")
        finally:
            current_worker.reset(token)

    async def go():
        await asyncio.gather(worker("a", 0.1), worker("b", 0.0))

    asyncio.run(go())
    assert order in (["a-start", "a-end", "b-start", "b-end"],
                     ["b-start", "b-end", "a-start", "a-end"])
    assert manager._host_mutation_leases == {}


def test_writer_is_refused_after_the_wait_and_nothing_runs(monkeypatch):
    manager = Manager()
    monkeypatch.setattr(host_lease, "WAIT_SECONDS", 0.05)
    monkeypatch.setattr(host_lease, "POLL_SECONDS", 0.01)
    manager._host_mutation_leases = {"shop.test": ("other-worker", float("inf"))}

    async def go():
        async with host_lease.mutation_lease(
                manager, "sandbox_shell", {"command": "curl -X DELETE https://shop.test/x"}) as refusal:
            return refusal

    refusal = asyncio.run(go())
    assert refusal["error"] == "host_mutation_lease_busy" and "shop.test" in refusal["output"]
    # Other hosts and read-only calls are unaffected.
    async def other():
        async with host_lease.mutation_lease(
                manager, "replay_http_request", {"url": "https://other.test/x", "method": "POST"}) as r:
            return r
    assert asyncio.run(other()) is None


def test_expired_lease_does_not_block(monkeypatch):
    manager = Manager()
    manager._host_mutation_leases = {"shop.test": ("dead-worker", 0.0)}

    async def go():
        async with host_lease.mutation_lease(
                manager, "test_race_condition", {"url": "https://shop.test/redeem"}) as refusal:
            return refusal

    assert asyncio.run(go()) is None


@pytest.mark.parametrize("status, headers, body, vendor", [
    (403, {"cf-mitigated": "challenge", "server": "cloudflare"}, "", "cloudflare"),
    (503, {"server": "cloudflare"}, "<title>Just a moment...</title>", "cloudflare"),
    (429, {"x-vercel-mitigated": "challenge"}, "", "vercel"),
    (202, {"x-amzn-waf-action": "challenge"}, "", "aws_waf"),
    (403, {"x-datadome": "protected"}, "", "datadome"),
    (403, {}, "<div id='px-captcha'>", "perimeterx"),
    (403, {"server": "cloudflare"}, "Forbidden", ""),        # plain 403 is a result, not a challenge
    (200, {}, "<html>welcome</html>", ""),
])
def test_detection(status, headers, body, vendor):
    assert bot_checkpoint.detect(status, headers, body) == vendor


def test_challenge_seen_by_a_client_is_reported_on_the_tool_result():
    from app.services.agent.assessment_proxy import assessment_httpx_options

    def handler(request):
        return httpx.Response(403, headers={"cf-mitigated": "challenge", "server": "cloudflare"},
                              text="<html>challenge</html>")

    hooks = assessment_httpx_options(governed=False)["event_hooks"]

    async def call():
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler), event_hooks=hooks) as c:
            await c.get("https://shop.test/")

    with bot_checkpoint.collect() as seen:
        asyncio.run(call())
    result = bot_checkpoint.annotate({"success": False, "output": "HTTP 403"}, seen)
    assert result["bot_checkpoint"]["vendors"] == ["cloudflare"]
    assert "BOT CHALLENGE" in result["output"] and "sandbox_browser" in result["output"]
    # Outside a tool call nothing is collected or read.
    asyncio.run(call())
    assert bot_checkpoint.annotate({"output": "x"}, []) == {"output": "x"}
