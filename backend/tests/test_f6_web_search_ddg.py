"""f6: keyless DuckDuckGo HTML search backend (P63). Hand-written fixture HTML; no network."""

from __future__ import annotations

import asyncio
from urllib.parse import quote

import httpx
import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

import app.models  # noqa: F401
import app.models.agent_traffic_shaping  # noqa: F401
from app.core.config import settings
from app.db.database import Base
from app.models.organization import Organization
from app.services.agent import traffic_shaping_store as store
from app.services.agent import web_search


def _redirect(url: str) -> str:
    return "//duckduckgo.com/l/?uddg=" + quote(url, safe="") + "&rut=abc"


FIXTURE = f"""<!DOCTYPE html><html><body>
<div class="results">
 <div class="result results_links result--ad">
  <div class="links_main"><h2 class="result__title">
   <a class="result__a" href="https://duckduckgo.com/y.js?ad_provider=x&u3=1">Sponsored thing</a></h2>
   <a class="result__snippet" href="#">Buy now</a></div>
 </div>
 <div class="result results_links results_links_deep web-result">
  <div class="links_main"><h2 class="result__title">
   <a rel="nofollow" class="result__a" href="{_redirect('https://docs.example.org/guide?a=1&b=2')}">Example <b>Guide</b></a>
  </h2>
  <a class="result__snippet" href="#">The <b>guide</b> covers<br>setup &amp; usage.</a></div>
 </div>
 <div class="result web-result"><div class="links_main">
   <a class="result__a" href="https://direct.example.net/page">Direct link</a>
   <div class="result__snippet">Direct snippet</div></div></div>
 <div class="result web-result"><div class="links_main">
   <a class="result__a" href="{_redirect('https://docs.example.org/guide?a=1&b=2')}">Duplicate</a></div></div>
 <div class="result web-result"><div class="links_main">
   <a class="result__a" href="{_redirect('javascript:alert(1)')}">Bad scheme</a></div></div>
 <div class="result web-result"><div class="links_main">
   <a class="result__a" href="https://other.example.com/x">Third <span>result
"""


def test_parse_fixture():
    hits = web_search.parse_duckduckgo_html(FIXTURE, 10)
    assert [h.url for h in hits] == ["https://docs.example.org/guide?a=1&b=2",
                                     "https://direct.example.net/page", "https://other.example.com/x"]
    assert hits[0].title == "Example Guide"
    assert hits[0].content == "The guide covers setup & usage."
    assert hits[1].content == "Direct snippet"
    assert hits[2].title.startswith("Third")  # truncated markup still parses
    assert len(web_search.parse_duckduckgo_html(FIXTURE, 1)) == 1


@pytest.mark.parametrize("html", ["", "<<<>>>", "<a class='result__a' href='%%%'>x", "\x00" * 50,
                                  "<div>" * 5000])
def test_parse_never_raises(html):
    assert web_search.parse_duckduckgo_html(html) == []


def test_parse_caps_lengths():
    html = ('<a class="result__a" href="https://a.example.com/">' + "t" * 5000 + "</a>"
            '<div class="result__snippet">' + "s" * 5000 + "</div>")
    hit = web_search.parse_duckduckgo_html(html)[0]
    assert len(hit.title) == web_search.MAX_TITLE and len(hit.content) == web_search.MAX_SNIPPET


def test_resolve_keyless_only_when_chosen(monkeypatch):
    monkeypatch.setattr(settings, "TAVILY_API_KEY", "", raising=False)
    monkeypatch.setattr(settings, "BRAVE_SEARCH_API_KEY", "", raising=False)
    backend, key, proxy = web_search.resolve({"backend": "duckduckgo", "keys": {},
                                              "proxy": "http://proxy.example:3128"})
    assert backend.name == "duckduckgo" and key == "" and proxy == "http://proxy.example:3128"
    assert web_search.resolve({"backend": "", "keys": {}})[0] is None
    assert web_search.resolve({"backend": "tavily", "keys": {}})[0] is None
    assert web_search.env_configured() is False
    backend, key, _ = web_search.resolve({"backend": "", "keys": {"brave": "k-123"}})
    assert backend.name == "brave" and key == "k-123"


def _run(handler, monkeypatch, proxy=""):
    captured = {}
    real = httpx.AsyncClient

    def client(p):
        captured["proxy"] = p
        return real(transport=httpx.MockTransport(handler))

    monkeypatch.setattr(web_search, "_client", client)
    out = asyncio.run(web_search.run_search(web_search.BACKENDS["duckduckgo"], "", "q x", 5,
                                            proxy=proxy))
    return out, captured


def test_backend_search_posts_form(monkeypatch):
    seen = {}

    def handler(request):
        seen["url"] = str(request.url)
        seen["body"] = request.content.decode()
        return httpx.Response(200, text=FIXTURE)

    hits, captured = _run(handler, monkeypatch, proxy="http://proxy.example:3128")
    assert seen["url"] == web_search.DDG_HTML_URL and "q=q+x" in seen["body"]
    assert len(hits) == 3 and captured["proxy"] == "http://proxy.example:3128"


@pytest.mark.parametrize("status,text", [(202, ""), (429, "slow down"),
                                         (200, "<html>anomaly detected</html>")])
def test_backend_errors(monkeypatch, status, text):
    with pytest.raises(web_search.SearchError):
        _run(lambda request: httpx.Response(status, text=text), monkeypatch)


def test_backend_empty_page_is_no_results(monkeypatch):
    hits, _ = _run(lambda request: httpx.Response(200, text="<html>No results.</html>"), monkeypatch)
    assert hits == []


def test_org_search_uses_duckduckgo_without_key(monkeypatch):
    async def config(org):
        return {"backend": "duckduckgo", "keys": {}, "proxy": ""}

    monkeypatch.setattr(web_search, "org_config", config)
    monkeypatch.setattr(web_search, "_client", lambda p: httpx.AsyncClient(
        transport=httpx.MockTransport(lambda r: httpx.Response(200, text=FIXTURE))))
    name, hits = asyncio.run(web_search.search(1, "x", 2))
    assert name == "duckduckgo" and len(hits) == 2
    assert asyncio.run(web_search.available(1)) is True


def test_traffic_settings_accept_duckduckgo_without_key():
    engine = create_engine("sqlite://", connect_args={"check_same_thread": False},
                           poolclass=StaticPool)
    Base.metadata.create_all(engine)
    factory = sessionmaker(bind=engine)
    with factory() as db:
        db.add(Organization(id=1, name="Acme"))
        db.commit()
        store.save_settings(db, 1, {"search_backend": "duckduckgo",
                                    "search_keys": {"duckduckgo": "ignored"}}, by="a")
        out = store.settings_dict(db, 1)
        assert out["search_backend"] == "duckduckgo"
        assert "duckduckgo" not in out["search_keys"]
    engine.dispose()
