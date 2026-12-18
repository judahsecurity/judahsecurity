"""q1: agent definition saves and deletes carry the loaded version (409 on a stale one).

Before q1 the editor's save was last-write-wins: switching agents and saving
before the new read returned could write agent A's prompt and tool list into
agent B, and two admins silently overwrote each other.
"""

from tests.test_f5_agent_routes import _as, env  # noqa: F401 - fixture


def _create(client, key="graphql_hunter"):
    r = client.post("/agent/definitions", json={
        "key": key, "display_name": "GraphQL hunter", "description": "Maps GraphQL", "prompt_text": "Version one prompt."})
    assert r.status_code == 201, r.text
    return r.json()["definition"]["version"]


def test_stale_save_is_refused_with_409(env):  # noqa: F811
    client = _as(env, "admin")
    v1 = _create(client)
    ok = client.put("/agent/definitions/graphql_hunter", json={
        "display_name": "GraphQL hunter", "description": "Maps GraphQL", "prompt_text": "Second.", "base_version": v1})
    assert ok.status_code == 200, ok.text
    v2 = ok.json()["definition"]["version"]
    assert v2 == v1 + 1
    stale = client.put("/agent/definitions/graphql_hunter", json={
        "display_name": "GraphQL hunter", "description": "Maps GraphQL", "prompt_text": "Stale overwrite.", "base_version": v1})
    assert stale.status_code == 409
    assert "changed since it was loaded" in stale.json()["detail"]
    view = client.get("/agent/definitions/graphql_hunter").json()
    assert view["definition"]["prompt_text"] == "Second."


def test_builtin_never_customised_has_base_version_zero(env):  # noqa: F811
    client = _as(env, "admin")
    assert client.put("/agent/definitions/web_recon", json={"base_version": 3}).status_code == 409
    r = client.put("/agent/definitions/web_recon", json={"description": "d", "base_version": 0})
    assert r.status_code == 200, r.text


def test_stale_delete_is_refused(env):  # noqa: F811
    client = _as(env, "admin")
    v1 = _create(client, "temp_agent")
    client.put("/agent/definitions/temp_agent", json={"description": "d", "prompt_text": "Two.", "base_version": v1})
    assert client.delete(f"/agent/definitions/temp_agent?base_version={v1}").status_code == 409
    assert client.delete(f"/agent/definitions/temp_agent?base_version={v1 + 1}").status_code == 204


def test_save_without_base_version_still_works(env):  # noqa: F811
    client = _as(env, "admin")
    _create(client, "legacy_client")
    r = client.put("/agent/definitions/legacy_client", json={"description": "d", "prompt_text": "No version sent."})
    assert r.status_code == 200
