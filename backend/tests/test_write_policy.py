"""The write rule for agent runs: writes in scope, DELETE only on what the run created."""

from app.services.agent.write_policy import (
    cleanup_permitted, delete_permitted, is_under, method_permitted, request_path,
)


def test_request_path_from_url_or_path():
    assert request_path("https://a.test/api/items?x=1#f") == "/api/items"
    assert request_path("api/items") == "/api/items"
    assert request_path("") == "/"


def test_is_under_is_strict_and_never_root():
    assert is_under("/api/items/1", "/api/items")
    assert is_under("/api/items/1", "/api/items/")
    assert not is_under("/api/items", "/api/items")
    assert not is_under("/api/itemsX", "/api/items")
    assert not is_under("/anything", "/")
    assert not is_under("/anything", "")


def test_reads_and_writes_always_allowed():
    for method in ("GET", "head", "OPTIONS", "POST", "put", "PATCH"):
        assert method_permitted(method, "/any/path", ()) == (True, "")


def test_delete_only_under_written_paths():
    written = {"/api/carts"}
    assert delete_permitted("/api/carts/7", written)
    assert method_permitted("DELETE", "https://a.test/api/carts/7", written)[0]
    ok, why = method_permitted("DELETE", "/api/carts", written)
    assert not ok and "objects this run created" in why
    assert not method_permitted("DELETE", "/api/users/1", written)[0]
    assert not method_permitted("DELETE", "/api/users/1", ())[0]


def test_other_methods_refused():
    for method in ("TRACE", "CONNECT", "PROPFIND", "PURGE"):
        ok, why = method_permitted(method, "/", {"/"})
        assert not ok and "not an assessment method" in why


def test_cleanup_must_target_what_the_action_wrote():
    assert cleanup_permitted("https://a.test/comments/__PROWL_NONCE__", "https://a.test/comments")
    assert not cleanup_permitted("https://a.test/admin/purge?m=__PROWL_NONCE__", "/comments")
    assert not cleanup_permitted("/comments", "/comments")
