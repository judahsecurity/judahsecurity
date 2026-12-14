import asyncio
import math
from types import SimpleNamespace

import pytest

from app.core.config import settings
from app.services.agent import decision_triage as dt
from app.services.agent.decision_triage import (
    FindingBrief,
    RawReply,
    ask_closed,
    duplicate_of,
    duplicate_second_opinion,
    is_in_scope,
    parse_reply,
    rank_existing,
)


def _transport(text, tops=(), fail=None, delay=0.0, seen=None):
    async def send(system, user, labels):
        if seen is not None:
            seen.append((system, user, list(labels)))
        if delay:
            await asyncio.sleep(delay)
        if fail:
            raise fail
        return RawReply(text=text, top_logprobs=tuple(tops), model="fake:tiny")
    return send


@pytest.fixture(autouse=True)
def _reset():
    dt.reset_triage_state()
    yield
    dt.reset_triage_state()


def test_parse_is_strict():
    labels = ["A", "B", "C"]
    assert parse_reply(RawReply("B"), labels) == ("B", None)
    assert parse_reply(RawReply(" (c). "), labels) == ("C", None)
    assert parse_reply(RawReply("D"), labels) is None
    assert parse_reply(RawReply("B because"), labels) is None
    assert parse_reply(RawReply(""), labels) is None
    label, conf = parse_reply(RawReply("A", ((" A", math.log(0.6)), ("A", math.log(0.2)),
                                             ("B", math.log(0.2)))), labels)
    assert label == "A" and abs(conf - 0.8) < 1e-9


@pytest.mark.asyncio
async def test_errors_timeouts_and_ambiguity_return_none():
    opts = [("yes", "yes"), ("no", "no")]
    assert await ask_closed("q", opts, transport=_transport("A", fail=RuntimeError("x"))) is None
    assert await ask_closed("q", opts, transport=_transport("A", delay=0.5), timeout=0.05) is None
    assert await ask_closed("q", opts, transport=_transport("maybe")) is None
    assert await ask_closed("q", [], transport=_transport("A")) is None


@pytest.mark.asyncio
async def test_duplicate_maps_letters_back_to_ids():
    seen = []
    existing = [FindingBrief(7, "IDOR on /api/orders"), FindingBrief(9, "XSS on /search")]
    v = await duplicate_of(FindingBrief(0, "IDOR /api/orders/{id}"), existing,
                           transport=_transport("B", [("B", math.log(0.9))], seen=seen))
    assert v.duplicate_of == 7 and abs(v.confidence - 0.9) < 1e-9
    assert "A) distinct" in seen[0][1] and "B) #7 IDOR" in seen[0][1]
    v = await duplicate_of(FindingBrief(0, "x"), existing, transport=_transport("A"))
    assert v.duplicate_of is None and v.confidence is None
    assert await duplicate_of(FindingBrief(0, "x"), [], transport=_transport("A")) is None


@pytest.mark.asyncio
async def test_in_scope_is_advisory_tuple():
    assert await is_in_scope("https://a.example.com", "*.example.com",
                             transport=_transport("A")) == (True, None)
    assert await is_in_scope("", "x", transport=_transport("A")) is None


def test_rank_prefers_class_and_path():
    cand = FindingBrief(0, "SQLi", vulnerability_class="sqli", endpoint="/api/items")
    rows = [FindingBrief(i, f"f{i}") for i in range(1, 15)]
    rows.append(FindingBrief(2, "other", vulnerability_class="sqli", endpoint="/api/items"))
    ranked = rank_existing(cand, rows, limit=10)
    assert len(ranked) == 10 and ranked[0].title == "other"


class _Query:
    def __init__(self, rows):
        self.rows = rows

    def filter(self, *a, **k):
        return self

    def order_by(self, *a, **k):
        return self

    def limit(self, *a, **k):
        return self

    def all(self):
        return self.rows


def _db(rows):
    return SimpleNamespace(query=lambda *_a, **_k: _Query(rows))


def _row(id_, title, status="open", fp=None):
    return SimpleNamespace(id=id_, title=title, description="desc /api/orders", status=status,
                           severity="high", affected_component="/api/orders", cve_id=None,
                           metadata_={"fingerprint": fp})


@pytest.mark.asyncio
async def test_second_opinion_modes(monkeypatch):
    rows = [_row(5, "IDOR on orders"), _row(6, "closed one", status="resolved")]
    confident = _transport("B", [("B", math.log(0.95))])
    kwargs = dict(asset_id=1, title="Order IDOR", target="https://a.example.com/api/orders/3",
                  session_id="s1", transport=confident)

    monkeypatch.setattr(settings, "AGENT_DECISION_TRIAGE", "off", raising=False)
    assert await duplicate_second_opinion(_db(rows), **kwargs) is None

    # shadow: answer logged in the background, filing unchanged
    monkeypatch.setattr(settings, "AGENT_DECISION_TRIAGE", "shadow", raising=False)
    seen = []
    kw = dict(kwargs, transport=_transport("B", [("B", math.log(0.95))], seen=seen))
    assert await duplicate_second_opinion(_db(rows), **kw) is None
    await asyncio.gather(*list(dt._BACKGROUND))
    assert len(seen) == 1 and "closed one" not in seen[0][1]

    # enforce: confident duplicate blocks once, then the re-filing goes through
    monkeypatch.setattr(settings, "AGENT_DECISION_TRIAGE", "enforce", raising=False)
    msg = await duplicate_second_opinion(_db(rows), **kwargs)
    assert msg and "#5" in msg and "LIKELY DUPLICATE" in msg
    assert await duplicate_second_opinion(_db(rows), **kwargs) is None

    # enforce without logprobs or below threshold never acts
    dt.reset_triage_state()
    assert await duplicate_second_opinion(_db(rows), **dict(kwargs, transport=_transport("B"))) is None
    low = _transport("B", [("B", math.log(0.4))])
    assert await duplicate_second_opinion(_db(rows), **dict(kwargs, transport=low)) is None
    # errors fail open
    bad = _transport("B", fail=RuntimeError("down"))
    assert await duplicate_second_opinion(_db(rows), **dict(kwargs, transport=bad)) is None
    # variant parent and same-fingerprint rows are not offered
    assert await duplicate_second_opinion(_db(rows), **dict(kwargs, skip_ids=[5])) is None
    fp_rows = [_row(5, "IDOR on orders", fp="abc")]
    assert await duplicate_second_opinion(_db(fp_rows), **dict(kwargs, fingerprint="abc")) is None


@pytest.mark.asyncio
async def test_local_transport_reads_openai_logprobs(monkeypatch):
    import httpx

    payload = {"model": "qwen", "choices": [{"message": {"content": "A"}, "logprobs": {
        "content": [{"token": "A", "logprob": math.log(0.8),
                     "top_logprobs": [{"token": "A", "logprob": math.log(0.8)},
                                      {"token": "B", "logprob": math.log(0.2)}]}]}}]}
    captured = {}

    def handler(request):
        captured["url"] = str(request.url)
        captured["body"] = request.read()
        return httpx.Response(200, json=payload)

    real = httpx.AsyncClient
    monkeypatch.setattr(httpx, "AsyncClient",
                        lambda **kw: real(transport=httpx.MockTransport(handler)))
    send = dt.local_transport("http://llm.local:8080/v1/", "qwen")
    ans = await ask_closed("q", [("yes", "y"), ("no", "n")], transport=send)
    assert ans.key == "yes" and abs(ans.confidence - 0.8) < 1e-9
    assert captured["url"] == "http://llm.local:8080/v1/chat/completions"
    assert b'"max_tokens":5' in captured["body"].replace(b" ", b"")
