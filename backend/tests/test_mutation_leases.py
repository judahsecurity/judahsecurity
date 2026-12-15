"""Per-host mutation leases (E29): state changes on one host run one at a time."""

import asyncio

import pytest

from app.core.config import settings
from app.services.agent import mutation_leases
from app.services.agent.mutation_leases import (
    LeaseBusy,
    current_specialist,
    format_lease_brief,
    is_mutation,
    lease_status,
    mutation_hosts,
    mutation_lease,
)


@pytest.fixture(autouse=True)
def _leases_on(monkeypatch):
    monkeypatch.setattr(settings, "AGENT_MUTATION_LEASES", True, raising=False)
    mutation_leases.reset()
    yield
    mutation_leases.reset()


def test_mutation_classification():
    assert is_mutation("replay_http_request", {"url": "https://h.test/a", "method": "POST"})
    assert not is_mutation("replay_http_request", {"url": "https://h.test/a", "method": "GET"})
    assert not is_mutation("replay_http_request", {"url": "https://h.test/a"})
    assert is_mutation("sandbox_shell", {"command": "curl -X DELETE https://h.test/a/1"})
    assert not is_mutation("sandbox_shell", {"command": "curl https://h.test/a"})
    assert is_mutation("run_intruder_batch", {"url": "https://h.test/login"})
    assert not is_mutation("mutate_captured_request", {"method": "GET", "url": "https://h.test/a"})
    assert is_mutation("mutate_captured_request", {"capture_id": "c1"})
    assert is_mutation("scoped_assessment_probe", {"body": {"method": "PUT", "url": "https://h.test/x"}})
    assert is_mutation("run_custom_probe", {"code": "requests.post('https://h.test/a')"})
    assert not is_mutation("read_evidence", {"method": "POST"})


def test_hosts_are_scheme_host_port():
    assert mutation_hosts({"url": "https://H.test/a", "method": "POST"}) == ["https://h.test:443"]


def _run(coro):
    return asyncio.run(coro)


def test_two_specialists_on_one_host_are_serialized():
    order = []

    async def worker(name, delay):
        current_specialist.set(name)
        async with mutation_lease("replay_http_request",
                                  {"url": "https://h.test/a", "method": "POST"}) as hosts:
            order.append(("in", name, tuple(hosts)))
            await asyncio.sleep(delay)
            order.append(("out", name))

    async def main():
        await asyncio.gather(worker("alpha", 0.05), worker("beta", 0.0))

    _run(main())
    assert [o[0] for o in order] == ["in", "out", "in", "out"]
    assert order[0][2] == ("https://h.test:443",)


def test_reads_and_other_hosts_do_not_wait():
    async def main():
        current_specialist.set("alpha")
        async with mutation_lease("replay_http_request",
                                  {"url": "https://h.test/a", "method": "POST"}):
            async def other():
                current_specialist.set("beta")
                async with mutation_lease("replay_http_request",
                                          {"url": "https://h.test/a", "method": "GET"}) as a, \
                        mutation_lease("replay_http_request",
                                       {"url": "https://other.test/a", "method": "POST"}) as b:
                    return a, b
            return await asyncio.wait_for(asyncio.create_task(other()), timeout=1)

    a, b = _run(main())
    assert a == [] and b == ["https://other.test:443"]


def test_busy_lease_times_out_with_holder_named():
    async def main():
        current_specialist.set("alpha")
        async with mutation_lease("run_intruder_batch", {"url": "https://h.test/login"}):
            async def other():
                current_specialist.set("beta")
                async with mutation_lease("replay_http_request",
                                          {"url": "https://h.test/x", "method": "DELETE"},
                                          wait_seconds=0.05):
                    return "acquired"
            try:
                return await asyncio.create_task(other())
            except LeaseBusy as busy:
                return busy.refusal("replay_http_request")

    refusal = _run(main())
    assert refusal["error"] == "mutation_lease_busy"
    assert "alpha (run_intruder_batch" in refusal["output"]


def test_nested_calls_are_reentrant_and_status_lists_holders():
    async def main():
        current_specialist.set("alpha")
        async with mutation_lease("replay_http_request",
                                  {"url": "https://h.test/a", "method": "POST"}):
            async with mutation_lease("replay_http_request",
                                      {"url": "https://h.test/b", "method": "PUT"},
                                      wait_seconds=0.05) as inner:
                rows = lease_status()
                brief_for_beta = format_lease_brief(exclude_holder="beta")
                brief_for_alpha = format_lease_brief(exclude_holder="alpha")
                return inner, rows, brief_for_beta, brief_for_alpha

    inner, rows, brief_beta, brief_alpha = _run(main())
    assert inner == []
    assert rows[0]["holder"] == "alpha" and rows[0]["tool"] == "replay_http_request"
    assert "alpha via replay_http_request" in brief_beta
    assert brief_alpha == ""
    assert lease_status() == []  # released


def test_released_on_error():
    async def main():
        current_specialist.set("alpha")
        with pytest.raises(RuntimeError):
            async with mutation_lease("replay_http_request",
                                      {"url": "https://h.test/a", "method": "POST"}):
                raise RuntimeError("boom")
        async with mutation_lease("replay_http_request",
                                  {"url": "https://h.test/a", "method": "POST"},
                                  wait_seconds=0.05) as hosts:
            return hosts

    assert _run(main()) == ["https://h.test:443"]


def test_flag_off_disables_leases(monkeypatch):
    monkeypatch.setattr(settings, "AGENT_MUTATION_LEASES", False, raising=False)

    async def main():
        async with mutation_lease("replay_http_request",
                                  {"url": "https://h.test/a", "method": "POST"}) as hosts:
            return hosts, lease_status()

    assert _run(main()) == ([], [])


def test_tools_manager_execute_refuses_when_busy(monkeypatch):
    from app.services.agent.tools import ASMToolsManager

    manager = ASMToolsManager.__new__(ASMToolsManager)
    calls = []

    async def shared(tool_name, tool_args):
        calls.append(tool_name)
        await asyncio.sleep(0.05)
        return {"success": True, "output": "sent"}

    manager._execute_shared = shared
    monkeypatch.setattr(settings, "AGENT_MUTATION_LEASE_WAIT_SECONDS", 0.01, raising=False)
    # f2: the baseline gate is on by default; this test is about the lease.
    monkeypatch.setattr(settings, "AGENT_MUTATION_BASELINE_GATE", False, raising=False)
    args = {"url": "https://h.test/a", "method": "POST"}

    async def main():
        async def as_(name):
            current_specialist.set(name)
            return await manager.execute("replay_http_request", dict(args))
        return await asyncio.gather(as_("alpha"), as_("beta"))

    results = _run(main())
    assert sorted(r.get("error") or "ok" for r in results) == ["mutation_lease_busy", "ok"]
    assert len(calls) == 1
