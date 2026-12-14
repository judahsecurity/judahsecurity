"""G3: retarget maps saved test identities explicitly; secrets never follow silently."""

from app.models.agent_operator_control import AgentSessionCredential
from app.models.project_settings import ProjectSettings
from app.services.agent import session_credentials as creds
from tests import test_run_objects as _run_objects

_client = _run_objects._client
env = _run_objects.env  # shared fixture

RETARGET = {"app.example.com": "staging.example.com"}


def _setup(env):
    with env.factory() as db:
        creds.add_credential(7, "sess-a", name="alice", target="https://app.example.com",
                             secret={"username": "alice", "password": "old-secret"}, role="user", db=db)
        creds.add_credential(7, "sess-a", name="bob", target="https://app.example.com",
                             secret={"headers": {"Authorization": "Bearer bob-old"}}, db=db)
        creds.add_credential(7, "sess-other", name="stg-admin", target="https://staging.example.com",
                             secret={"username": "admin", "password": "stg-secret"}, role="admin", db=db)
        # Another org's identity for the same host must never be offered or usable.
        creds.add_credential(8, "sess-o", name="foreign", target="https://staging.example.com",
                             secret={"username": "x", "password": "y"}, db=db)


def _new_identities(env, sid):
    with env.factory() as db:
        rows = db.query(AgentSessionCredential).filter_by(session_id=sid).all()
        return {r.name: (r, creds.unseal(7, sid, r.id, r.secret_blob)) for r in rows}


def test_default_drops_all_identities(env, monkeypatch):
    _setup(env)
    client = _client(env, monkeypatch)
    resp = client.post("/agent/sessions/sess-a/retarget", json={"host_map": RETARGET})
    assert resp.status_code == 201, resp.text
    body = resp.json()
    assert {i["action"] for i in body["identities"]} == {"drop"}
    assert _new_identities(env, body["session_id"]) == {}


def test_identity_options_are_masked_and_org_scoped(env, monkeypatch):
    _setup(env)
    client = _client(env, monkeypatch)
    out = client.post("/agent/sessions/sess-a/retarget/identity-options", json={"host_map": RETARGET})
    assert out.status_code == 200, out.text
    text = out.text
    assert "old-secret" not in text and "stg-secret" not in text and "bob-old" not in text
    rows = {r["identity"]["name"]: r for r in out.json()["identities"]}
    assert rows["alice"]["new_target"] == "https://staging.example.com"
    assert [e["name"] for e in rows["alice"]["existing"]] == ["stg-admin"]  # not the other org's


def test_explicit_mapping_reenter_existing_copy(env, monkeypatch):
    _setup(env)
    client = _client(env, monkeypatch)
    with env.factory() as db:
        stg = db.query(AgentSessionCredential).filter_by(name="stg-admin").one().id
        foreign = db.query(AgentSessionCredential).filter_by(name="foreign").one().id
    # copy without acknowledgement is refused and audited
    refused = client.post("/agent/sessions/sess-a/retarget", json={
        "host_map": RETARGET, "identity_map": {"bob": {"action": "copy"}}})
    assert refused.status_code == 422 and "acknowledge_secret_copy" in refused.json()["detail"]
    assert env.audits[-1][1]["outcome"] == "refused"
    # another org's identity cannot be borrowed
    other_org = client.post("/agent/sessions/sess-a/retarget", json={
        "host_map": RETARGET, "identity_map": {"alice": {"action": "existing", "credential_id": foreign}}})
    assert other_org.status_code == 422
    # unknown source identity
    assert client.post("/agent/sessions/sess-a/retarget", json={
        "host_map": RETARGET, "identity_map": {"nobody": {"action": "drop"}}}).status_code == 422
    # re-entered target outside scope is refused even though the host map is fine
    oos = client.post("/agent/sessions/sess-a/retarget", json={
        "host_map": RETARGET, "identity_map": {"alice": {
            "action": "reenter", "target": "https://legacy.example.com",
            "secret": {"username": "a", "password": "b"}}}})
    assert oos.status_code == 422 and "identity 'alice'" in oos.json()["detail"]

    resp = client.post("/agent/sessions/sess-a/retarget", json={
        "host_map": RETARGET, "identity_map": {
            "alice": {"action": "reenter", "secret": {"username": "alice", "password": "new-secret"}},
            "bob": {"action": "copy", "acknowledge_secret_copy": True},
        }})
    assert resp.status_code == 201, resp.text
    assert "new-secret" not in resp.text and "bob-old" not in resp.text
    sid = resp.json()["session_id"]
    got = _new_identities(env, sid)
    assert got["alice"][1]["password"] == "new-secret"
    assert got["alice"][0].target == "https://staging.example.com"
    assert got["bob"][1]["headers"] == {"Authorization": "Bearer bob-old"}
    assert env.audits[-1][0] == "agent.run.retarget"
    assert "new-secret" not in repr(env.audits) and "bob-old" not in repr(env.audits)

    resp2 = client.post("/agent/sessions/sess-a/retarget", json={
        "host_map": RETARGET, "identity_map": {"alice": {"action": "existing", "credential_id": stg}}})
    assert resp2.status_code == 201, resp2.text
    got2 = _new_identities(env, resp2.json()["session_id"])
    assert set(got2) == {"alice"} and got2["alice"][1]["password"] == "stg-secret"
    assert got2["alice"][0].role == "admin"


def test_roe_exclusion_blocks_identity_target(env, monkeypatch):
    _setup(env)
    client = _client(env, monkeypatch)
    with env.factory() as db:
        ProjectSettings.set_config(db, 7, "rules_of_engagement", {
            "enabled": True, "document_hash": "h", "scope_in": ["*.example.com"],
            "scope_out": ["app.example.com"]})
        db.commit()
    resp = client.post("/agent/sessions/sess-a/retarget", json={
        "host_map": RETARGET, "identity_map": {"alice": {
            "action": "reenter", "target": "https://app.example.com",
            "secret": {"username": "a", "password": "b"}}}})
    assert resp.status_code == 422
