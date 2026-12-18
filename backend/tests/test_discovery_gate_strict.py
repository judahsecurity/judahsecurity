"""Strict discovery gate (parity j1, G6): per host, all five checks, and the
lazy-chunk harvest must be complete; lazy chunks page past 60 with a cap."""

import asyncio
import json
from types import SimpleNamespace

import httpx
import pytest

from app.core.config import settings
from app.services.agent import discovery_gate as dg
from app.services.agent import lazy_chunks

CLAIM = "No more API routes on https://a.test: route space exhausted"


@pytest.fixture(autouse=True)
def _strict(monkeypatch):
    monkeypatch.setattr(settings, "AGENT_DISCOVERY_GATE", True)
    monkeypatch.setattr(settings, "AGENT_DISCOVERY_GATE_STRICT", True)


def _full(manager, host):
    calls = (
        ("execute_ffuf", {"args": f"-u https://{host}/FUZZ -w /opt/wordlists/common.txt"}, ""),
        ("execute_ffuf", {"args": f"-u https://{host}/api/FUZZ -w /opt/wordlists/api.txt"}, ""),
        ("discover_parameters", {"url": f"https://{host}/search"}, ""),
        ("execute_curl", {"args": f"-X OPTIONS https://{host}/api"}, ""),
        ("fetch_lazy_chunks", {"bundle_url": f"https://{host}/main.js"},
         json.dumps({"ok": True, "remaining": 0, "next_offset": None})),
    )
    for tool, args, out in calls:
        dg.observe_tool_call(manager, tool, args, True, out)


def test_all_five_on_the_claimed_host_clear_the_claim():
    manager = SimpleNamespace()
    _full(manager, "a.test")
    assert dg.refusal_for_claim(manager, CLAIM) == ""


def test_a_single_big_wordlist_is_no_longer_enough():
    manager = SimpleNamespace()
    dg.observe_tool_call(manager, "execute_ffuf",
                         {"args": "-u https://a.test/FUZZ -w /opt/wordlists/common.txt"}, True, "")
    reason = dg.refusal_for_claim(manager, CLAIM)
    assert "nested wordlist" in reason and "parameter discovery" in reason


def test_discovery_on_another_host_does_not_clear_this_one():
    manager = SimpleNamespace()
    _full(manager, "b.test")
    reason = dg.refusal_for_claim(manager, CLAIM)
    assert reason.startswith("discovery_gate") and "a.test:" in reason
    assert dg.refusal_for_claim(manager, "route space exhausted on b.test") == ""


def test_hostless_claim_uses_the_primary_host():
    manager = SimpleNamespace(_fallback_target="https://a.test")
    _full(manager, "b.test")
    assert dg.refusal_for_claim(manager, "coverage is complete")
    _full(manager, "a.test")
    assert dg.refusal_for_claim(manager, "coverage is complete") == ""


def test_unfinished_lazy_chunk_harvest_keeps_js_review_open():
    manager = SimpleNamespace()
    _full(manager, "a.test")
    dg.observe_tool_call(manager, "fetch_lazy_chunks", {"bundle_url": "https://a.test/main.js"},
                         True, json.dumps({"ok": True, "remaining": 140, "next_offset": 60}))
    assert "140 chunk(s) not fetched" in dg.refusal_for_claim(manager, CLAIM)
    dg.observe_tool_call(manager, "fetch_lazy_chunks",
                         {"bundle_url": "https://a.test/main.js", "offset": 60},
                         True, json.dumps({"ok": True, "remaining": 0, "next_offset": None}))
    assert dg.refusal_for_claim(manager, CLAIM) == ""


def test_root_wordlist_is_not_nested():
    assert not dg._nested('{"args": "-u https://a.test/FUZZ -w x"}')
    assert dg._nested('{"args": "-u https://a.test/api/v1/FUZZ -w x"}')


def _bundle(n):
    names = ",".join(f'{i}:"{i:04d}abcd"' for i in range(n))
    return ('__webpack_require__.u=function(e){return "static/js/"+e+"."+{' + names
            + '}[e]+".chunk.js"}')


def test_lazy_chunks_page_beyond_sixty_with_a_hard_cap(monkeypatch):
    body = _bundle(700)
    seen = []

    def handler(request):
        seen.append(str(request.url))
        if request.url.path.endswith("main.js"):
            return httpx.Response(200, text=body)
        return httpx.Response(200, text="x" * 64)

    real = httpx.AsyncClient

    def client(**kwargs):
        kwargs.pop("verify", None)
        kwargs.pop("transport", None)  # q1: the pinned assessment transport
        return real(transport=httpx.MockTransport(handler), **kwargs)

    monkeypatch.setattr(lazy_chunks.httpx, "AsyncClient", client)
    first = asyncio.run(lazy_chunks.fetch_lazy_chunks(bundle_url="https://a.test/main.js",
                                                      base_url="https://a.test"))
    assert first["fetched_ok"] == 60 and first["next_offset"] == 60
    assert first["in_scope_total"] == lazy_chunks.MAX_DISCOVER
    assert first["remaining"] == lazy_chunks.MAX_DISCOVER - 60
    assert "truncation_note" in first and first["discovered"] == 700
    last = asyncio.run(lazy_chunks.fetch_lazy_chunks(
        bundle_url="https://a.test/main.js", base_url="https://a.test",
        offset=lazy_chunks.MAX_DISCOVER - 30))
    assert last["fetched_ok"] == 30 and last["next_offset"] is None and last["remaining"] == 0
