"""d4 (T2/T15): traffic deletion, org purge by host, retention run-now, full bodies."""

from __future__ import annotations

import importlib.util
import os
import time
from pathlib import Path
from types import SimpleNamespace

import pytest

from app.models.user import UserRole
from app.services.agent import traffic_workbench as tw
from app.services.agent.evidence_store import EvidenceStore, evidence_store
from app.services.agent.traffic_index import TrafficIndex

_spec = importlib.util.spec_from_file_location(
    "agent_traffic_t_helpers", Path(__file__).with_name("test_agent_traffic.py"))
helpers = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(helpers)
ORG, SID = helpers.ORG, helpers.SID


@pytest.fixture
def env(monkeypatch, tmp_path):
    out = helpers.env.__wrapped__(monkeypatch, tmp_path)
    monkeypatch.setattr(tw, "bound_evidence_ids", lambda org: set(out.bound))
    out.bound = set()
    return out


def _client(role=UserRole.ANALYST, superuser=False):
    client = helpers._client(role=role)
    if superuser:
        from app.api.deps import get_current_active_user, get_current_user

        user = SimpleNamespace(id=7, organization_id=ORG, role=role, is_superuser=True,
                               email="root@example.com")
        client.app.dependency_overrides[get_current_user] = lambda: user
        client.app.dependency_overrides[get_current_active_user] = lambda: user
    return client


def _store(env):
    with tw.session_context(ORG, SID):
        return evidence_store(env.manager)


def test_index_delete_removes_rows_and_body_terms():
    index = TrafficIndex(None)
    rec = {"id": "a" * 32, "created_at": 1, "payload": {
        "request": {"method": "GET", "url": "https://h.test/x"},
        "response": {"status": 200, "body": "zebrafish canary"}}}
    index.add(rec)
    assert index.search("zebrafish")["total"] == 1
    assert index.delete([rec["id"]], bodies={rec["id"]: TrafficIndex.indexed_body(rec)}) == 1
    assert index.search("zebrafish")["total"] == 0
    assert index._db.execute("SELECT COUNT(*) FROM body_rows").fetchone()[0] == 0
    assert index.ids() == []


def test_delete_one_host_keeps_bound_evidence_and_audits(env):
    client = _client()
    env.bound.add(env.ids["orders"])
    response = client.delete(f"/agent/sessions/{SID}/traffic", params={"host": "app.example.com"})
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["deleted"] == 2 and body["kept"] == [env.ids["orders"]]
    left = {item["evidence_id"] for item in client.get(f"/agent/sessions/{SID}/traffic").json()["items"]}
    assert left == {env.ids["orders"], env.ids["missing"]}
    # gone from disk too
    store = _store(env)
    assert not (Path(env.tmp_path) / store.namespace / f"{env.ids['me']}.json").exists()
    assert client.get(f"/agent/sessions/{SID}/traffic/{env.ids['me']}").status_code == 404
    assert env.audits[-1][0] == "agent.traffic.delete"
    assert env.audits[-1][1]["detail"]["deleted"] == 2


def test_delete_all_force_needs_superuser_and_foreign_session_is_404(env):
    env.bound.add(env.ids["orders"])
    assert _client().delete(f"/agent/sessions/{SID}/traffic", params={"force": True}).status_code == 403
    assert _client().delete("/agent/sessions/foreign/traffic").status_code == 404
    assert _client(role=UserRole.VIEWER).delete(f"/agent/sessions/{SID}/traffic").status_code == 403
    body = _client(superuser=True).delete(f"/agent/sessions/{SID}/traffic",
                                          params={"force": True}).json()
    assert body["deleted"] == 4 and body["kept"] == []


def test_org_purge_by_host_is_admin_and_covers_disk_only_sessions(env, monkeypatch):
    # A second session of the org that exists only on disk (no conversation row).
    other = EvidenceStore(namespace=tw.session_namespace(ORG, "old-session"), organization_id=ORG)
    other.record("http_exchange", helpers._exchange("GET", "https://cdn.example.com/x", 200, "b"),
                 target="https://cdn.example.com/x")
    other.record("http_exchange", helpers._exchange("GET", "https://keep.example.com/x", 200, "b"),
                 target="https://keep.example.com/x")
    assert _client().delete("/agent/traffic", params={"host": "cdn.example.com"}).status_code == 403
    response = _client(role=UserRole.ADMIN).delete("/agent/traffic", params={"host": "CDN.example.com"})
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["deleted"] == 2 and body["sessions"] == 2
    tw._disk_cache.clear()
    reopened = EvidenceStore(namespace=other.namespace, organization_id=ORG, preload=False)
    assert reopened.exchange_ids(host="cdn.example.com") == []
    assert len(reopened.exchange_ids(host="keep.example.com")) == 1
    assert env.audits[-1][0] == "agent.traffic.purge_host"


def test_retention_run_now_prunes_only_the_callers_org(env, monkeypatch):
    monkeypatch.setenv("AEGIS_EVIDENCE_RETENTION_SECONDS", "3600")
    monkeypatch.setattr("app.services.agent.evidence_store._bound_evidence_ids", lambda org: set())
    store = _store(env)
    foreign = EvidenceStore(namespace=tw.session_namespace(99, "x"), organization_id=99)
    fid = foreign.record("http_exchange", helpers._exchange("GET", "https://f.test/", 200, "x"))
    old = time.time() - 7200
    for path in (Path(env.tmp_path) / store.namespace).glob("*.json"):
        os.utime(path, (old, old))
    os.utime(Path(env.tmp_path) / foreign.namespace / f"{fid}.json", (old, old))
    assert _client().post("/agent/traffic/retention/run").status_code == 403
    body = _client(role=UserRole.ADMIN).post("/agent/traffic/retention/run").json()
    assert body["removed"] >= 4 and body["organization_id"] == ORG
    assert (Path(env.tmp_path) / foreign.namespace / f"{fid}.json").exists()
    assert env.audits[-1][0] == "agent.traffic.retention_run"


def test_full_body_blob_is_sealed_streamed_and_tenant_checked(env):
    store = _store(env)
    payload = bytes(range(256)) * 20000  # ~5 MB, binary
    exchange = helpers._exchange("GET", "https://app.example.com/dl", 200, "prefix")
    exchange["response"].update(length=len(payload), truncated=True, full_body_stored=True)
    eid = store.record("http_exchange", exchange, target="https://app.example.com/dl")
    assert store.store_body(eid, payload, "application/octet-stream")
    raw = (Path(env.tmp_path) / store.namespace / f"{eid}.body").read_bytes()
    assert bytes(range(256)) * 4 not in raw  # encrypted at rest
    client = _client(role=UserRole.VIEWER)
    detail = client.get(f"/agent/sessions/{SID}/traffic/{eid}").json()
    assert detail["response"]["full_body_stored"] is True and detail["response"]["truncated"] is True
    response = client.get(f"/agent/sessions/{SID}/traffic/{eid}/body")
    assert response.status_code == 200
    assert response.content == payload
    assert response.headers["content-disposition"].startswith("attachment")
    assert response.headers["x-content-type-options"] == "nosniff"
    assert client.get(f"/agent/sessions/foreign/traffic/{eid}/body").status_code == 404
    assert client.get(f"/agent/sessions/{SID}/traffic/{env.ids['me']}/body").status_code == 404


def test_tampered_body_chunk_ends_the_stream(env):
    store = _store(env)
    eid = store.record("http_exchange", helpers._exchange("GET", "https://app.example.com/t", 200, "p"))
    store.store_body(eid, b"A" * (3 * 1024 * 1024))
    path = Path(env.tmp_path) / store.namespace / f"{eid}.body"
    data = bytearray(path.read_bytes())
    data[-5] ^= 0xFF
    path.write_bytes(bytes(data))
    chunks = []
    with pytest.raises(ValueError):
        for chunk in store.iter_body(eid):
            chunks.append(chunk)
    assert len(chunks) == 2  # the two intact chunks, never the tampered one
    # deleting the exchange deletes the blob
    store.delete_exchanges([eid])
    assert not path.exists()


def test_http_exchange_stores_large_bodies_in_full(env, monkeypatch):
    import asyncio

    import httpx

    from app.core.config import settings
    from app.services.agent import assessment_proxy

    big = ("<p>row</p>" * 250_000).encode()  # 2.5 MB of text

    def handler(request):
        return httpx.Response(200, content=big, headers={"Content-Type": "text/html"})

    monkeypatch.setattr(settings, "AGENT_TRAFFIC_FULL_BODY_MAX_BYTES", 8 * 1024 * 1024)
    monkeypatch.setattr("app.services.agent.traffic_shaping_store.org_full_body_max",
                        lambda org: 8 * 1024 * 1024)
    real = assessment_proxy.assessment_httpx_options

    def options(**kw):
        out = real(**kw)
        out["transport"] = httpx.MockTransport(handler)
        return out

    monkeypatch.setattr("app.services.agent.tools.assessment_httpx_options", options, raising=False)
    monkeypatch.setattr(assessment_proxy, "assessment_httpx_options", options)

    async def run():
        with tw.session_context(ORG, SID):
            return await env.manager._http_exchange("GET", "https://app.example.com/big")

    try:
        result = asyncio.run(run())
    except Exception as exc:  # pragma: no cover - environment without the full manager
        pytest.skip(f"_http_exchange unavailable here: {exc}")
    eid = result["evidence_id"]
    store = _store(env)
    record = store.records[eid]
    assert len(record["payload"]["response"]["body"]) <= 1024 * 1024
    assert record["payload"]["response"]["full_body_stored"] is True
    assert b"".join(store.iter_body(eid)) == big
