"""Every recorded exchange is searchable (traffic_index.py), not only the
records still in memory: substring search, filters, pages, persistence."""

from app.services.agent import proof_receipt
from app.services.agent.evidence_store import EvidenceStore, purge_session_evidence
from app.services.agent.traffic_index import INDEX_FILE, TrafficIndex

T = "https://shop.test"


def _exchange(store, url, body="", status=200, method="GET", headers=None, req_body=""):
    return store.record("http_exchange", {
        "request": {"method": method, "url": url, "body": req_body},
        "response": {"status": status, "body": body, "headers": headers or {}},
    }, target=url)


def test_evicted_exchanges_stay_searchable(tmp_path, monkeypatch):
    monkeypatch.setenv("AEGIS_EVIDENCE_DIR", str(tmp_path))
    store = EvidenceStore(max_records=5, namespace="session_traffic_1")
    first = _exchange(store, T + "/catalog?category=Gin'",
                      "You have an error in your SQL syntax near ''Gin''", status=500)
    for n in range(30):
        _exchange(store, f"{T}/product?id={n}", f"product {n}")
    assert first not in store._records  # evicted from memory
    hits = store.search("SQL syntax")
    assert [h["evidence_id"] for h in hits] == [first]
    assert hits[0]["status"] == 500 and "SQL syntax" in hits[0]["excerpt"]
    assert hits[0]["offset"] is not None
    assert store.read(first, hits[0]["offset"], 200)["content"]


def test_substrings_filters_and_pages():
    store = EvidenceStore(max_records=100)
    _exchange(store, T + "/blog?search=zq7canary", "<b>zq7canary</b>")
    _exchange(store, T + "/blog?search=other", "nothing")
    _exchange(store, T + "/login", "", method="POST", req_body="user=admin&pw=x", status=302,
              headers={"Location": "/account"})
    for n in range(12):
        _exchange(store, f"{T}/product?id={n}", "ok")
    assert len(store.search("q7can")) == 1  # any 3+ character substring of the URL
    assert store.search("Location /account")[0]["method"] == "POST"  # headers are indexed
    assert store.search("user=admin")[0]["url"] == T + "/login"  # request body too
    page = store.search_page("", path="/product", limit=5)
    assert page["total"] == 12 and len(page["matches"]) == 5
    assert len(store.search_page("", path="/product", limit=5, page=3)["matches"]) == 2
    assert store.search_page("", status=302)["total"] == 1
    assert store.search_page("", host="other.test")["total"] == 0
    assert store.search_page("", method="post")["total"] == 1


def test_needs_a_term_or_filter():
    store = EvidenceStore()
    try:
        store.search_page("")
    except ValueError as exc:
        assert "filter" in str(exc)
    else:
        raise AssertionError("expected ValueError")


def test_index_persists_and_back_fills(tmp_path, monkeypatch):
    monkeypatch.setenv("AEGIS_EVIDENCE_DIR", str(tmp_path))
    store = EvidenceStore(namespace="session_traffic_2")
    ev = _exchange(store, T + "/api/orders/42", '{"owner": "alice-77x"}')
    assert (tmp_path / "session_traffic_2" / INDEX_FILE).exists()
    store.index().close()
    assert EvidenceStore(namespace="session_traffic_2").search("alice-77x")[0]["evidence_id"] == ev
    # An index lost or made before this change is rebuilt from the evidence.
    for path in (tmp_path / "session_traffic_2").glob(f"{INDEX_FILE}*"):
        path.unlink()
    rebuilt = EvidenceStore(namespace="session_traffic_2")
    assert rebuilt.search("alice-77x")[0]["evidence_id"] == ev
    rebuilt.clear()
    assert not (tmp_path / "session_traffic_2").exists()


def test_purge_removes_index(tmp_path, monkeypatch):
    import hashlib

    monkeypatch.setenv("AEGIS_EVIDENCE_DIR", str(tmp_path))
    namespace = hashlib.sha256(b"7:s1").hexdigest()[:32]
    store = EvidenceStore(namespace=namespace)
    _exchange(store, T + "/x", "y")
    purge_session_evidence(7, "s1")
    assert not (tmp_path / namespace).exists()


def test_add_is_idempotent_and_like_fallback_works():
    index = TrafficIndex(None)
    record = {"id": "a" * 32, "created_at": 1.0, "payload": {
        "request": {"method": "GET", "url": T + "/a"}, "response": {"status": 200, "body": "hello"}}}
    index.add(record)
    index.add(record)
    assert index.count() == 1
    assert index.search("hello")["total"] == 1  # body: whole words
    assert index.search("ell")["total"] == 0  # not a substring of the body
    index.meta_fts = index.body_fts = False  # force the LIKE path (meta only)
    assert index.search("test/a")["total"] == 1
    assert index.search("100%_")["total"] == 0


def test_identical_bodies_are_indexed_once():
    index = TrafficIndex(None)
    for n in range(5):
        index.add({"id": f"{n:032d}", "created_at": float(n), "payload": {
            "request": {"url": f"{T}/p?id={n}"},
            "response": {"status": 200, "body": "Same page zq9word"}}})
    assert index._db.execute("SELECT COUNT(*) FROM body_rows").fetchone()[0] == 1
    assert index.search("zq9word")["total"] == 5
    assert index.search("page zq9word")["total"] == 5  # phrase
    assert index.search("zq9word page")["total"] == 5  # every term, any order


def test_receipt_found_after_eviction(tmp_path, monkeypatch):
    monkeypatch.setenv("AEGIS_EVIDENCE_DIR", str(tmp_path))
    store = EvidenceStore(max_records=5, namespace="session_traffic_3")
    hit = _exchange(store, T + "/blog?search=prowlk9mark", "<p>prowlk9mark</p>")
    for n in range(40):
        _exchange(store, f"{T}/blog?search=x{n}", "no")
    receipt = proof_receipt.find_receipt(store, vulnerability_class="xss", target=T + "/blog",
                                         proof_marker="prowlk9mark")
    assert receipt["evidence_id"] == hit and receipt["source"] == "recorded_traffic"
