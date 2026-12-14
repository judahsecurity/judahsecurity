"""g2: SECRET_KEY rotation. Data written under an old key reads with
SECRET_KEY_PREVIOUS, ``rekey`` moves it to the new key, and it then reads
with the new key alone. Archives signed with an old key verify through the
key history (server and offline CLI) and can be re-signed."""

import json
import os
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

import app.models  # noqa: F401
from app.core.config import settings
from app.db.database import Base

OLD = "old-secret-" + "o" * 40
NEW = "new-secret-" + "n" * 40
BACKEND = Path(__file__).resolve().parents[1]

from tests import test_run_objects as _run_objects  # noqa: E402

env = _run_objects.env  # sqlite StaticPool with org 7 and a finished run sess-a


def use_keys(monkeypatch, current, previous=""):
    """Run as a deployment with SECRET_KEY=current, SECRET_KEY_PREVIOUS=previous."""
    monkeypatch.delenv("API_KEY_ENCRYPTION_KEY", raising=False)
    monkeypatch.delenv("API_KEY_ENCRYPTION_KEY_PREVIOUS", raising=False)
    monkeypatch.setattr(settings, "SECRET_KEY", current)
    monkeypatch.setenv("SECRET_KEY", current)
    monkeypatch.setattr(settings, "SECRET_KEY_PREVIOUS", previous)
    monkeypatch.setenv("SECRET_KEY_PREVIOUS", previous)


@pytest.fixture
def db_factory(monkeypatch, tmp_path):
    from app.models.agent_operator_control import AgentSessionCredential
    from app.models.asset import Asset
    from app.models.llm_profile import LLMProfile
    from app.models.notification_channel import NotificationChannel
    from app.models.organization import Organization
    from app.models.user import User
    from app.models.vulnerability import Vulnerability

    engine = create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    Base.metadata.create_all(engine, tables=[
        Organization.__table__, User.__table__, Asset.__table__, Vulnerability.__table__,
        LLMProfile.__table__, NotificationChannel.__table__, AgentSessionCredential.__table__])
    factory = sessionmaker(bind=engine)
    with factory() as db:
        db.add(Organization(id=7, name="Acme"))
        db.commit()
    return factory


# -- key ring ------------------------------------------------------------------

def test_key_ring_orders_current_first_and_drops_repeats(monkeypatch):
    from app.core import key_ring

    use_keys(monkeypatch, NEW, f" {OLD}, {NEW},,{OLD}x ")
    assert key_ring.secret_keys() == [NEW, OLD, OLD + "x"]
    assert key_ring.current_secret() == NEW
    assert key_ring.rotation_active()
    use_keys(monkeypatch, NEW)
    assert key_ring.secret_keys() == [NEW] and not key_ring.rotation_active()


def test_dedicated_fernet_key_has_its_own_previous_list(monkeypatch):
    from app.core import key_ring
    from app.models.api_config import get_cipher

    use_keys(monkeypatch, NEW, OLD)
    monkeypatch.setenv("API_KEY_ENCRYPTION_KEY", "fernet-old-" + "f" * 30)
    token = get_cipher().encrypt(b"vendor-key")
    monkeypatch.setenv("API_KEY_ENCRYPTION_KEY", "fernet-new-" + "g" * 30)
    monkeypatch.setenv("API_KEY_ENCRYPTION_KEY_PREVIOUS", "fernet-old-" + "f" * 30)
    assert key_ring.fernet_secrets()[0].startswith("fernet-new")
    assert get_cipher().decrypt(token) == b"vendor-key"


# -- the full cycle for stored secrets ----------------------------------------------

def test_old_key_data_reads_with_previous_then_rekey_then_new_key_only(monkeypatch, db_factory, tmp_path):
    from app.models.agent_operator_control import AgentSessionCredential
    from app.models.llm_profile import LLMProfile
    from app.models.notification_channel import NotificationChannel
    from app.models.vulnerability import Vulnerability
    from app.services import rekey_service, secret_box
    from app.services.agent import replay_vault, session_credentials

    use_keys(monkeypatch, OLD)
    with db_factory() as db:
        profile = LLMProfile(organization_id=7, name="p", provider_format="openai", model="gpt")
        profile.set_api_key("sk-old-1234567890")
        profile.set_extra_headers({"X-Team": "red"})
        db.add(profile)
        db.add(NotificationChannel(id=1, organization_id=7, type="webhook", name="hook",
                                   config_encrypted=secret_box.encrypt_json({"url": "https://h.example"})))
        blob = session_credentials.seal(7, "sess-1", "cred1", {"headers": {"Authorization": "Bearer t"}})
        db.add(AgentSessionCredential(id="cred1", organization_id=7, session_id="sess-1", name="admin",
                                      target="https://app.example", secret_blob=blob, masked={}))
        sealed = replay_vault.seal({"method": "GET", "url": "https://app.example/x"}, "ab" * 32)
        from app.models.asset import Asset, AssetType
        from app.models.vulnerability import Severity

        db.add(Asset(id=1, organization_id=7, name="app", value="app.example", asset_type=AssetType.SUBDOMAIN,
                     in_scope=True, root_domain="app.example"))
        db.add(Vulnerability(id=1, title="t", severity=Severity.HIGH, asset_id=1,
                             metadata_={"evidence": {"bindings": [
            {"role": "proof", "snapshot": {"sha256": "ab" * 32}, "replay": sealed}]}}))
        db.commit()

    # Rotate: the new key is current, the old one is only a previous key.
    use_keys(monkeypatch, NEW, OLD)
    with db_factory() as db:
        assert db.query(LLMProfile).one().get_api_key() == "sk-old-1234567890"
        assert secret_box.decrypt_json(db.query(NotificationChannel).one().config_encrypted) == {
            "url": "https://h.example"}
        cred = db.query(AgentSessionCredential).one()
        assert session_credentials.unseal(7, "sess-1", "cred1", cred.secret_blob)["headers"]
        meta = db.query(Vulnerability).one().metadata_
        assert replay_vault.unseal(meta["evidence"]["bindings"][0]["replay"], "ab" * 32)["url"]

        dry = rekey_service.run(db, dry_run=True, batch=1)
    assert dry["totals"]["rekeyed"] == 5 and dry["totals"]["unreadable"] == 0
    assert dry["remaining_on_previous_keys"] == 5
    with db_factory() as db:  # the dry run wrote nothing
        assert rekey_service.run(db, dry_run=True)["totals"]["rekeyed"] == 5

    state = {}
    with db_factory() as db:
        report = rekey_service.run(db, dry_run=False, batch=1, state=state)
    assert report["totals"]["rekeyed"] == 5 and report["done"] is True
    assert state["fernet:llm_profiles"] >= 1  # resume cursor per table
    with db_factory() as db:  # a second pass finds everything current
        again = rekey_service.run(db, dry_run=False)
    assert again["totals"]["rekeyed"] == 0 and again["totals"]["current"] == 5

    # The previous key is gone: everything still reads with the new key alone.
    use_keys(monkeypatch, NEW)
    with db_factory() as db:
        profile = db.query(LLMProfile).one()
        assert profile.get_api_key() == "sk-old-1234567890"
        assert profile.get_extra_headers() == {"X-Team": "red"}
        assert secret_box.decrypt_json(db.query(NotificationChannel).one().config_encrypted)
        cred = db.query(AgentSessionCredential).one()
        assert session_credentials.unseal(7, "sess-1", "cred1", cred.secret_blob)["headers"]
        meta = db.query(Vulnerability).one().metadata_
        assert replay_vault.unseal(meta["evidence"]["bindings"][0]["replay"], "ab" * 32)["url"]


def test_without_previous_key_old_data_is_unreadable_and_reported(monkeypatch, db_factory):
    from app.models.llm_profile import LLMProfile
    from app.services import rekey_service

    use_keys(monkeypatch, OLD)
    with db_factory() as db:
        profile = LLMProfile(organization_id=7, name="p", provider_format="openai", model="gpt")
        profile.set_api_key("sk-old")
        db.add(profile)
        db.commit()
    use_keys(monkeypatch, NEW)
    with db_factory() as db:
        report = rekey_service.run(db, dry_run=False, targets=["fernet_columns"])
    assert report["totals"]["unreadable"] == 1 and report["done"] is False
    assert report["unreadable_examples"] == ["llm_profiles.api_key_encrypted id=1"]


def test_evidence_index_and_capture_files_are_resealed(monkeypatch, tmp_path):
    from app.services import rekey_service
    from app.services.agent import evidence_crypto, operator_capture, private_capture_store
    from app.services.agent.evidence_store import OWNER_FILE

    root = tmp_path / "evidence"
    monkeypatch.setenv("AEGIS_EVIDENCE_DIR", str(root))
    namespace = "a" * 32
    ns = root / namespace
    ns.mkdir(parents=True)
    (ns / OWNER_FILE).write_text(json.dumps({"organization_id": 7}))
    rid = "b" * 32

    use_keys(monkeypatch, OLD)
    envelope = evidence_crypto.seal_record({"id": rid, "kind": "http_exchange"}, organization_id=7,
                                           namespace=namespace)
    (ns / f"{rid}.json").write_text(json.dumps(envelope))
    import sqlite3

    index = sqlite3.connect(str(ns / "_traffic.sqlite"))
    index.execute("CREATE TABLE exchanges (id TEXT PRIMARY KEY, url TEXT)")
    index.execute("INSERT INTO exchanges VALUES (?, ?)",
                  (rid, evidence_crypto.FieldCipher(7, namespace).seal(rid, "https://app.example/a")))
    index.commit()
    index.close()
    private_capture_store.persist_capture(namespace, rid, {"identity": "admin", "private": b"cookie"})
    operator_capture.enqueue(7, "sess-1", identity="admin", role="", tenant="",
                             entries=[{"url": "https://app.example"}], source="har")

    use_keys(monkeypatch, NEW, OLD)
    assert evidence_crypto.open_record(json.loads((ns / f"{rid}.json").read_text()), organization_id=7,
                                       namespace=namespace, artifact_id=rid)["kind"] == "http_exchange"
    report = rekey_service.run(None, targets=["evidence"], dry_run=False)
    parts = report["targets"]["evidence"]
    assert parts["records"]["rekeyed"] == 1 and parts["traffic_index"]["rekeyed"] == 1
    assert parts["private_captures"]["rekeyed"] == 1 and parts["operator_inbox"]["rekeyed"] == 1

    use_keys(monkeypatch, NEW)
    record = evidence_crypto.open_record(json.loads((ns / f"{rid}.json").read_text()), organization_id=7,
                                         namespace=namespace, artifact_id=rid)
    assert record["kind"] == "http_exchange"
    index = sqlite3.connect(str(ns / "_traffic.sqlite"))
    stored = index.execute("SELECT url FROM exchanges").fetchone()[0]
    assert evidence_crypto.FieldCipher(7, namespace).open(rid, stored) == "https://app.example/a"
    assert private_capture_store.load_capture(namespace, rid)["private"] == b"cookie"
    assert operator_capture.drain(7, "sess-1")[0]["entries"] == [{"url": "https://app.example"}]


def test_signatures_and_tokens_verify_with_previous_keys(monkeypatch):
    from app.core.security import create_access_token, decode_token
    from app.services.agent import operator_capture, probe_provenance

    use_keys(monkeypatch, OLD)
    token = operator_capture.issue_token(organization_id=7, session_id="sess-1", user_id=1,
                                         identity="admin")["token"]
    receipt = probe_provenance.build_receipt(run_id="r", session_id="s", user_id=1, organization_id=7,
                                             kind="script", command="id", scope_hosts=[],
                                             runner_identity=None)
    jwt_token = create_access_token({"sub": "1"})

    use_keys(monkeypatch, NEW, OLD)
    assert operator_capture.verify_token(token)["identity"] == "admin"
    assert probe_provenance.verify_receipt(receipt)
    # Login tokens: a rotation ends old sessions unless the operator opts in.
    assert decode_token(jwt_token) is None
    monkeypatch.setattr(settings, "SECRET_KEY_PREVIOUS_ACCEPT_TOKENS", True)
    assert decode_token(jwt_token)["sub"] == "1"

    use_keys(monkeypatch, NEW)
    assert not probe_provenance.verify_receipt(receipt)
    with pytest.raises(operator_capture.CaptureError):
        operator_capture.verify_token(token)


# -- archives -------------------------------------------------------------------

def _signed_package(tmp_path):
    from app.services.agent import run_archive
    from app.services.agent.run_archive_package import build_package

    package, _manifest = build_package([("conversation.json", b'{"messages": []}')], {
        "session_id": "sess-a", "organization_id": 7, "created_at": "2026-01-01T00:00:00Z",
        "created_by": "t", "counts": {}}, signer=run_archive.signer)
    path = tmp_path / "old.tar.gz"
    path.write_bytes(package)
    return path


def _cli(*args):
    script = BACKEND / "scripts" / "verify_run_archive.py"
    return subprocess.run([sys.executable, "-I", str(script), *map(str, args)],
                          capture_output=True, text=True,
                          env={"PATH": "/usr/bin:/bin", "ARCHIVE_SECRETS": f"{NEW},{OLD}"})


def test_archive_signed_with_old_key_verifies_through_key_history(monkeypatch, tmp_path):
    from app.services.agent import run_archive
    from app.services.agent.run_archive_package import ArchiveError, verify_package

    use_keys(monkeypatch, OLD)
    path = _signed_package(tmp_path)
    old_public = run_archive.public_key_info()["ed25519"]["public_key_b64"]

    use_keys(monkeypatch, NEW, OLD)
    info = run_archive.public_key_info()
    assert info["ed25519"]["public_key_b64"] != old_public
    assert [h["ed25519"]["public_key_b64"] for h in info["history"]] == [old_public]
    assert OLD not in json.dumps(info) and NEW not in json.dumps(info)
    # Server side: the history verifies the old signature (not just "unknown_key").
    result = verify_package(str(path), **run_archive._verify_kwargs())
    assert result["signature"]["hmac"] == "valid" and result["signature"]["ed25519"] == "valid"

    # Offline: only the current key fails strict checking; the key history passes.
    current = tmp_path / "current.pub"
    current.write_text(info["ed25519"]["public_key_pem"])
    assert _cli(path, "--public-key", current, "--require-signature").returncode == 1
    history = tmp_path / "keys.json"
    history.write_text(json.dumps(info))
    ok = _cli(path, "--key-history", history, "--require-signature")
    assert ok.returncode == 0, ok.stdout + ok.stderr
    assert _cli(path, "--hmac-secret-env", "ARCHIVE_SECRETS", "--require-signature").returncode == 0

    # Without the previous key the server reports the key as unknown.
    use_keys(monkeypatch, NEW)
    result = verify_package(str(path), **run_archive._verify_kwargs())
    assert result["signature"]["hmac"] == "unknown_key"
    with pytest.raises(ArchiveError):
        verify_package(str(path), strict_signature=True, **run_archive._verify_kwargs())


def test_rekey_cli_exports_history_usable_offline(monkeypatch, tmp_path):
    from app.services.agent import run_archive

    use_keys(monkeypatch, OLD)
    path = _signed_package(tmp_path)
    use_keys(monkeypatch, NEW, OLD)
    sys.path.insert(0, str(BACKEND / "scripts"))
    try:
        import rekey
    finally:
        sys.path.pop(0)
    out = tmp_path / "history.json"
    assert rekey.main(["--export-key-history", str(out)]) == 0
    data = json.loads(out.read_text())
    assert [k["current"] for k in data["keys"]] == [True, False]
    assert data["keys"] == run_archive.public_key_history()
    assert _cli(path, "--key-history", out, "--require-signature").returncode == 0


def test_archives_are_resigned_with_the_current_key(env, monkeypatch, tmp_path):
    from app.models.agent_run_objects import AgentRunArchive
    from app.services import rekey_service
    from app.services.agent import run_archive
    from app.services.agent.run_archive_package import read_package, verify_package

    use_keys(monkeypatch, OLD)
    client = _run_objects._client(env, monkeypatch)
    archive = client.post("/agent/sessions/sess-a/archive", json={}).json()
    old_manifest_sha = archive["manifest_sha256"]

    use_keys(monkeypatch, NEW, OLD)
    with env.factory() as db:
        dry = rekey_service.run(db, targets=["archives"], dry_run=True)
        assert dry["targets"]["archives"]["_"]["rekeyed"] == 1
        report = rekey_service.run(db, targets=["archives"], dry_run=False)
    assert report["targets"]["archives"]["_"]["rekeyed"] == 1, report

    use_keys(monkeypatch, NEW)
    with env.factory() as db:
        row = db.query(AgentRunArchive).one()
        keys = run_archive.signing_keys()
        assert row.manifest["signature"]["hmac_key_id"] == keys["hmac_key_id"]
        assert row.manifest["resigned_from"]["sha256"] == archive["sha256"]
        result = verify_package(row.location, expect_sha256=row.sha256,
                                expect_manifest_sha256=old_manifest_sha, strict_signature=True,
                                **run_archive._verify_kwargs())
        assert result["signature"]["ed25519"] == "valid"
        manifest, members = read_package(row.location)
        assert manifest["_manifest_sha256"] == old_manifest_sha
    assert not Path(archive["location"]).exists()
    # The server route verifies the re-signed package.
    verified = client.post(f"/agent/archives/{archive['id']}/verify").json()
    assert verified["ok"] is True and verified["signature"]["hmac"] == "valid"


# -- admin route -----------------------------------------------------------------

def test_admin_rekey_route_is_superuser_only(monkeypatch, db_factory):
    from app.api.deps import get_current_superuser, get_current_user
    from app.api.routes import admin_key_rotation
    import app.db.database as database
    import app.services.platform_audit as platform_audit

    monkeypatch.setattr(database, "SessionLocal", db_factory)
    audits = []
    monkeypatch.setattr(platform_audit, "record", lambda action, **kw: audits.append((action, kw)))
    use_keys(monkeypatch, NEW, OLD)
    app = FastAPI()
    app.include_router(admin_key_rotation.router)
    regular = SimpleNamespace(id=2, is_superuser=False, is_active=True, organization_id=7)
    app.dependency_overrides[get_current_user] = lambda: regular
    client = TestClient(app)
    assert client.post("/admin/key-rotation/rekey", json={}).status_code == 403
    app.dependency_overrides[get_current_superuser] = lambda: SimpleNamespace(id=1, is_superuser=True)
    status = client.get("/admin/key-rotation").json()
    assert status["previous_keys"] == 1 and len(status["archive_keys"]) == 2
    resp = client.post("/admin/key-rotation/rekey", json={"dry_run": True})
    assert resp.status_code == 200 and resp.json()["dry_run"] is True
    assert client.post("/admin/key-rotation/rekey", json={"targets": ["nope"]}).status_code == 422
    assert audits and audits[0][0] == "platform.rekey"
    assert os.environ.get("SECRET_KEY") == NEW
