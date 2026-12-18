"""q1: blind_diff gives no boolean verdict and no body reflections on partial bodies.

Before q1 a truncated preview was noted under limitations but the boolean
oracle still compared the previews, and reflections were scanned (and stems
suppressed) on bodies whose missing part was unknown.
"""

import json

from tests.test_g1_traffic_analyzers import PAGE, rec, store  # noqa: F401 - fixture

URL = "https://b.test/items?id=1"


def _rec_partial(store, body, total):  # noqa: F811
    payload = {"request": {"method": "GET", "url": URL, "headers": {}, "body": ""},
               "response": {"status": 200, "headers": {"Content-Type": "text/html"},
                            "body_preview": body, "length": total, "elapsed_s": 0.1}}
    return store.record("http_exchange", payload, target=URL)


def test_boolean_verdict_omitted_when_a_body_is_partial(store):  # noqa: F811
    from app.services.agent.blind_diff import blind_diff

    full = lambda extra="": rec(store, "GET", URL, body=PAGE.format(extra),  # noqa: E731
                                resp_headers={"Content-Type": "text/html"})
    b1, b2 = full(), full()
    t1 = full()
    f1 = _rec_partial(store, "<html><body><p>No results</p>", 50_000)
    out = blind_diff(store, [b1, b2], [t1], [f1])
    assert out["ok"] is True
    assert out["boolean"] is None
    assert any("boolean oracle omitted" in note for note in out["limitations"])
    # all complete: the verdict is there again
    assert blind_diff(store, [b1, b2], [t1])["boolean"] is not None


def test_body_reflections_skipped_on_partial_bodies(store):  # noqa: F811
    from app.services.agent.blind_diff import blind_diff

    canary = "zq81kq'\"<>"
    base = [rec(store, "GET", URL, body=PAGE.format(""), resp_headers={"Content-Type": "text/html"})
            for _ in range(2)]
    payload = {"request": {"method": "GET", "url": URL, "headers": {}, "body": ""},
               "response": {"status": 200, "headers": {"Content-Type": "text/html",
                                                       "X-Echo": canary},
                            "body_preview": f"<p>{canary}</p>", "length": 90_000,
                            "elapsed_s": 0.1}}
    probe = store.record("http_exchange", payload, target=URL)
    out = blind_diff(store, base, [probe], canary=canary)["reflection"]
    contexts = {h["context"] for h in out["hits"]}
    assert contexts == {"response_header"}
    assert not any(h["transformed"] for h in out["hits"])
    assert "truncated preview" in out["note"]
    assert json.dumps(out)
