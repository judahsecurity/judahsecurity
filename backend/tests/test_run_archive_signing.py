"""P38 follow-ups (P14b): signed archive manifests, offline verify with a public
key, scheduled archiving with a lease, and the S3 store against a fake client."""

import base64
import hashlib
import json
import subprocess
import sys
import tarfile
from datetime import datetime, timedelta
from pathlib import Path

import pytest

from app.core.config import settings
from app.db.database import Base
from app.models.agent_conversation import AgentConversation
from app.models.agent_run_objects import AgentRunArchive, AgentRunArchiveSchedule
from app.services.agent import run_archive, run_archive_package as pkg, run_archive_schedule
from app.services.agent.run_archive_package import ArchiveError, build_package, verify_package
from tests import test_run_objects as _run_objects
from tests.test_run_objects import _client, _rewrite_member

env = _run_objects.env  # reuse the P9 fixture (sqlite StaticPool, org 7, run sess-a)

BACKEND = Path(__file__).resolve().parents[1]
SCRIPT = BACKEND / "scripts" / "verify_run_archive.py"


def _forge(path: Path) -> None:
    """Rewrite a data file AND its manifest entry so the package is self-consistent
    (the signature document is pointed at the new manifest too; only the
    signature values, which need the key, stay stale)."""
    with tarfile.open(path, "r:gz") as tar:
        manifest = json.loads(tar.extractfile("manifest.json").read())
        names = tar.getnames()
        signature = json.loads(tar.extractfile("manifest.sig.json").read()) if "manifest.sig.json" in names else None
    forged = b'{"messages": []}'
    for entry in manifest["files"]:
        if entry["path"] == "data/conversation.json":
            entry.update(sha256=hashlib.sha256(forged).hexdigest(), size=len(forged))
    manifest_bytes = json.dumps(manifest, sort_keys=True, indent=1).encode()
    _rewrite_member(path, "data/conversation.json", forged)
    _rewrite_member(path, "manifest.json", manifest_bytes)
    if signature is not None:
        signature["manifest_sha256"] = hashlib.sha256(manifest_bytes).hexdigest()
        _rewrite_member(path, "manifest.sig.json", json.dumps(signature).encode())


def _cli(*args):
    return subprocess.run([sys.executable, "-I", str(SCRIPT), *map(str, args)],
                          capture_output=True, text=True, env={"PATH": "/usr/bin:/bin", "ARCHIVE_SECRET": settings.SECRET_KEY})


# -- signing ------------------------------------------------------------------

def test_hkdf_matches_rfc5869_vector():
    # RFC 5869 test case 1.
    ikm = bytes.fromhex("0b" * 22)
    salt = bytes.fromhex("000102030405060708090a0b0c")
    info = bytes.fromhex("f0f1f2f3f4f5f6f7f8f9")
    okm = pkg.hkdf_sha256(ikm, info, 42, salt)
    assert okm.hex() == ("3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf"
                         "34007208d5b887185865")


def test_archive_is_signed_and_public_key_endpoint(env, monkeypatch):
    client = _client(env, monkeypatch)
    archive = client.post("/agent/sessions/sess-a/archive", json={}).json()
    assert archive["signed"] is True
    keys = run_archive.signing_keys()
    assert archive["signature_key_ids"] == {"hmac_key_id": keys["hmac_key_id"],
                                            "ed25519_key_id": keys["ed25519_key_id"]}
    with tarfile.open(archive["location"], "r:gz") as tar:
        names = tar.getnames()
        signature = json.loads(tar.extractfile("manifest.sig.json").read())
    assert names[:2] == ["manifest.json", "manifest.sig.json"]
    assert signature["hmac"]["key_id"] == keys["hmac_key_id"]
    assert "value" in signature["hmac"] and "signature" in signature["ed25519"]
    # The secret never appears in the package or the key endpoint.
    info = client.get("/agent/archives/signing-key").json()
    assert settings.SECRET_KEY not in json.dumps(info) and settings.SECRET_KEY not in json.dumps(signature)
    assert info["ed25519"]["key_id"] == keys["ed25519_key_id"]
    assert "BEGIN PUBLIC KEY" in info["ed25519"]["public_key_pem"]
    assert pkg.load_public_key(info["ed25519"]["public_key_pem"]) == keys["ed25519_public"]
    assert pkg.load_public_key(info["ed25519"]["public_key_b64"]) == keys["ed25519_public"]
    verified = client.post(f"/agent/archives/{archive['id']}/verify").json()
    assert verified["ok"] and verified["signature"]["hmac"] == "valid"
    assert verified["signature"]["ed25519"] == "valid"


def test_signing_key_endpoint_needs_admin(env, monkeypatch):
    from fastapi import HTTPException

    from app.api.deps import require_admin
    from app.models.user import UserRole

    client = _client(env, monkeypatch, role=UserRole.VIEWER)

    def deny():
        raise HTTPException(status_code=403, detail="admin only")

    client.app.dependency_overrides[require_admin] = deny
    assert client.get("/agent/archives/signing-key").status_code == 403


def test_forged_consistent_manifest_fails_signature_alone(env, monkeypatch, tmp_path):
    client = _client(env, monkeypatch)
    archive = client.post("/agent/sessions/sess-a/archive", json={}).json()
    path = Path(archive["location"])
    pem = tmp_path / "prowl-archive.pub"
    pem.write_text(client.get("/agent/archives/signing-key").json()["ed25519"]["public_key_pem"])

    ok = _cli(path, "--public-key", pem, "--json")
    assert ok.returncode == 0, ok.stdout + ok.stderr
    out = json.loads(ok.stdout)
    assert out["signature"]["ed25519"] == "valid" and out["authenticated"] is True
    assert _cli(path, "--hmac-secret-env", "ARCHIVE_SECRET", "--require-signature").returncode == 0

    original = path.read_bytes()
    _forge(path)
    verify_package(str(path))  # internally consistent on its own ...
    # ... but no digest is passed: the signature alone catches it.
    bad = _cli(path, "--public-key", pem)
    assert bad.returncode == 1 and "ed25519 signature is not valid" in bad.stdout
    assert _cli(path, "--hmac-secret-env", "ARCHIVE_SECRET").returncode == 1
    no_key = _cli(path, "--json")
    assert no_key.returncode == 0 and json.loads(no_key.stdout)["authenticated"] is False

    # Stripping the signature does not help when a key is given.
    path.write_bytes(original)
    _forge(path)
    with tarfile.open(path, "r:gz") as tar:
        members = [(m, tar.extractfile(m).read()) for m in tar.getmembers() if m.name != "manifest.sig.json"]
    import gzip
    import io

    raw = io.BytesIO()
    with gzip.GzipFile(fileobj=raw, mode="wb", mtime=0) as gz, tarfile.open(fileobj=gz, mode="w") as tar:
        for info, data in members:
            tar.addfile(info, io.BytesIO(data))
    path.write_bytes(raw.getvalue())
    stripped = _cli(path, "--public-key", pem)
    assert stripped.returncode == 1 and "missing" in stripped.stdout

    # A package signed by another key (attacker's own Ed25519 key) is refused.
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

    other = Ed25519PrivateKey.generate()
    other_pub = other.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    package, _ = build_package([("a.json", b"{}")], {"session_id": "s", "organization_id": 7},
                               signer=lambda m: {"ed25519": {"key_id": pkg.key_id(other_pub),
                                                             "public_key": base64.b64encode(other_pub).decode(),
                                                             "signature": base64.b64encode(other.sign(m)).decode()}})
    foreign = tmp_path / "foreign.tar.gz"
    foreign.write_bytes(package)
    refused = _cli(foreign, "--public-key", pem)
    assert refused.returncode == 1 and "different key" in refused.stdout


def test_cli_usage_errors(tmp_path):
    package, _ = build_package([("a.json", b"{}")], {"session_id": "s", "organization_id": 1})
    path = tmp_path / "p.tar.gz"
    path.write_bytes(package)
    assert _cli(path, "--require-signature").returncode == 2
    assert _cli(path, "--public-key", "not-a-key").returncode == 2
    assert _cli(path, "--hmac-secret-env", "NOT_SET_ANYWHERE").returncode == 2


def test_signature_must_refer_to_the_manifest(tmp_path):
    key = pkg.derive_hmac_key("s" * 40)
    package, _ = build_package([("a.json", b"{}")], {"session_id": "s", "organization_id": 1},
                               signer=lambda m: {"hmac": {"key_id": pkg.key_id(key),
                                                          "value": pkg.hmac_manifest(m, key)}})
    path = tmp_path / "p.tar.gz"
    path.write_bytes(package)
    assert verify_package(str(path), hmac_key=key)["signature"]["hmac"] == "valid"
    with tarfile.open(path, "r:gz") as tar:
        sig = json.loads(tar.extractfile("manifest.sig.json").read())
    sig["manifest_sha256"] = "0" * 64
    _rewrite_member(path, "manifest.sig.json", json.dumps(sig).encode())
    with pytest.raises(ArchiveError, match="does not refer"):
        verify_package(str(path), hmac_key=key)


def test_rotated_secret_reads_as_unknown_key_on_server(env, monkeypatch):
    client = _client(env, monkeypatch)
    archive = client.post("/agent/sessions/sess-a/archive", json={}).json()
    monkeypatch.setattr(settings, "SECRET_KEY", "rotated-secret-" + "x" * 32)
    result = client.post(f"/agent/archives/{archive['id']}/verify").json()
    # The recorded digests still bind the bytes; the old signature is reported, not trusted.
    assert result["ok"] is True and result["signature"]["hmac"] == "unknown_key"


def test_signing_can_be_turned_off(env, monkeypatch):
    monkeypatch.setattr(settings, "AGENT_RUN_ARCHIVE_SIGNING", False)
    client = _client(env, monkeypatch)
    archive = client.post("/agent/sessions/sess-a/archive", json={}).json()
    assert archive["signed"] is False
    with tarfile.open(archive["location"], "r:gz") as tar:
        assert "manifest.sig.json" not in tar.getnames()
    assert client.post(f"/agent/archives/{archive['id']}/verify").json()["ok"] is True


# -- scheduled archiving -------------------------------------------------------

@pytest.fixture
def sched(env):
    engine = env.factory.kw["bind"]
    Base.metadata.create_all(engine, tables=[AgentRunArchiveSchedule.__table__])
    return env


def test_schedule_defaults_off_and_admin_saves(sched, monkeypatch):
    client = _client(sched, monkeypatch)
    view = client.get("/agent/archives/schedule").json()
    assert view["enabled"] is False and view["worker_enabled"] is False
    assert run_archive_schedule.due_organizations() == []
    saved = client.put("/agent/archives/schedule", json={"enabled": True, "older_than_days": 30,
                                                          "trim": True}).json()
    assert saved["enabled"] and saved["trim"] and saved["next_run_at"]
    assert client.put("/agent/archives/schedule", json={"interval_hours": 0}).status_code == 422
    assert any(a[0] == "agent.run.archive_schedule" for a in sched.audits)


def test_scheduled_pass_is_lease_guarded_and_audited(sched, monkeypatch):
    client = _client(sched, monkeypatch)
    client.put("/agent/archives/schedule", json={"enabled": True, "older_than_days": 30, "trim": True})
    now = datetime.utcnow()
    # Another worker holds the lease: this one does nothing.
    assert run_archive_schedule.acquire(7, now, worker_id="other") is not None
    assert run_archive_schedule.run_org(7, now=now, worker_id="me") is None
    assert run_archive_schedule.due_organizations(now) == []
    # The lease expires; the next worker runs the pass.
    later = now + timedelta(seconds=run_archive_schedule.LEASE_SECONDS + 1)
    summary = run_archive_schedule.run_org(7, now=later, worker_id="me")
    assert summary["archived"] == 1 and summary["archived_sessions"] == ["sess-a"]
    with sched.factory() as db:
        row = db.get(AgentRunArchiveSchedule, 7)
        assert row.lease_owner is None and row.next_run_at > later
        archive = db.query(AgentRunArchive).filter_by(session_id="sess-a").one()
        assert archive.status == "verified" and archive.trimmed and archive.created_by == "system:archive-scheduler"
        conv = db.query(AgentConversation).filter_by(session_id="sess-a").one()
        assert conv.archived_at is not None
    audit = [a for a in sched.audits if a[0] == "agent.run.archive_scheduled"]
    assert audit and audit[0][1]["actor"] == "system:archive-scheduler" and audit[0][1]["detail"]["archived"] == 1
    # Not due again until next_run_at.
    assert run_archive_schedule.run_org(7, now=later + timedelta(minutes=5), worker_id="me") is None
    # A stale worker cannot release someone else's lease.
    assert run_archive_schedule.release(7, {}, interval_hours=1, worker_id="ghost") is False


def test_scheduled_pass_never_trims_without_verification(sched, monkeypatch):
    client = _client(sched, monkeypatch)
    client.put("/agent/archives/schedule", json={"enabled": True, "older_than_days": 30, "trim": True})

    def broken_verify(*args, **kwargs):
        raise ArchiveError("read-back mismatch")

    monkeypatch.setattr(run_archive, "_verify_stored", broken_verify)
    summary = run_archive_schedule.run_org(7, worker_id="me")
    assert summary["archived"] == 0 and summary["failed"] == 1
    with sched.factory() as db:
        conv = db.query(AgentConversation).filter_by(session_id="sess-a").one()
        assert conv.archived_at is None and len(conv.messages) == 7
        assert db.query(AgentRunArchive).filter_by(session_id="sess-a").one().status == "failed"


def test_scheduled_pass_skips_live_run(sched, monkeypatch):
    from app.services.agent import run_control

    client = _client(sched, monkeypatch)
    client.put("/agent/archives/schedule", json={"enabled": True, "older_than_days": 30})
    monkeypatch.setattr(run_control, "has_running_task", lambda sid: sid == "sess-a")
    summary = run_archive_schedule.run_org(7, worker_id="me")
    assert summary["archived"] == 0 and summary["skipped"] == 1


# -- S3 store with a fake client ---------------------------------------------------

class FakeS3:
    """The four S3 calls the store uses, kept in memory."""

    def __init__(self, sse_echo=True):
        self.objects = {}
        self.sse_echo = sse_echo
        self.calls = []

    def put_object(self, Bucket, Key, Body, ServerSideEncryption, ContentType):
        self.calls.append(("put", Bucket, Key, ServerSideEncryption))
        self.objects[(Bucket, Key)] = (bytes(Body), ServerSideEncryption)

    def head_object(self, Bucket, Key):
        body, sse = self.objects[(Bucket, Key)]
        return {"ContentLength": len(body), "ServerSideEncryption": sse if self.sse_echo else None}

    def download_file(self, Bucket, Key, Filename):
        self.calls.append(("get", Bucket, Key))
        Path(Filename).write_bytes(self.objects[(Bucket, Key)][0])

    def delete_object(self, Bucket, Key):
        self.objects.pop((Bucket, Key), None)


@pytest.fixture
def s3(monkeypatch):
    import types

    if "boto3" not in sys.modules:
        try:
            import boto3  # noqa: F401
        except ImportError:
            monkeypatch.setitem(sys.modules, "boto3", types.ModuleType("boto3"))
    fake = FakeS3()
    monkeypatch.setattr(settings, "AGENT_RUN_ARCHIVE_STORAGE", "s3")
    monkeypatch.setattr(settings, "AGENT_RUN_ARCHIVE_S3_BUCKET", "prowl-archives")
    monkeypatch.setattr(settings, "AGENT_RUN_ARCHIVE_S3_PREFIX", "runs/")
    monkeypatch.setattr(settings, "AGENT_RUN_ARCHIVE_S3_SSE", "aws:kms")
    monkeypatch.setattr(run_archive.S3Store, "_client", lambda self: fake)
    return fake


def test_s3_archive_verify_restore_round_trip(env, monkeypatch, s3):
    client = _client(env, monkeypatch)
    archive = client.post("/agent/sessions/sess-a/archive", json={"trim": True}).json()
    assert archive["storage"] == "s3" and archive["status"] == "verified" and archive["trimmed"]
    assert archive["location"].startswith("s3://prowl-archives/runs/7/sess-a-")
    key = archive["location"][len("s3://prowl-archives/"):]
    assert s3.calls[0] == ("put", "prowl-archives", key, "aws:kms")
    assert ("get", "prowl-archives", key) in s3.calls  # read back before trim
    assert client.post(f"/agent/archives/{archive['id']}/verify").json()["ok"] is True
    restored = client.post(f"/agent/archives/{archive['id']}/restore").json()
    assert restored["restored"]["conversation"] == "refilled"
    # Tamper with the stored object: verify and restore refuse it.
    body, sse = s3.objects[("prowl-archives", key)]
    s3.objects[("prowl-archives", key)] = (body[:-10] + b"0" * 10, sse)
    assert client.post(f"/agent/archives/{archive['id']}/verify").json()["ok"] is False
    assert client.post(f"/agent/archives/{archive['id']}/restore").status_code == 422


def test_s3_store_refuses_unconfirmed_encryption_and_other_buckets(env, monkeypatch, s3):
    s3.sse_echo = False
    client = _client(env, monkeypatch)
    resp = client.post("/agent/sessions/sess-a/archive", json={"trim": True})
    assert resp.status_code == 422 and "server-side encryption" in resp.json()["detail"]
    with env.factory() as db:
        assert db.query(AgentConversation).filter_by(session_id="sess-a").one().archived_at is None
    store = run_archive.S3Store()
    with pytest.raises(ArchiveError, match="different bucket"):
        store.fetch("s3://someone-else/runs/x.tar.gz")
    monkeypatch.setattr(settings, "AGENT_RUN_ARCHIVE_S3_SSE", "none")
    with pytest.raises(ArchiveError, match="AES256 or aws:kms"):
        run_archive.S3Store()
    monkeypatch.setattr(settings, "AGENT_RUN_ARCHIVE_S3_BUCKET", "")
    with pytest.raises(ArchiveError, match="BUCKET is required"):
        run_archive.S3Store()


def test_s3_keys_are_confined_to_the_configured_prefix(env, monkeypatch, s3):
    store = run_archive.S3Store()
    assert store.prefix == "runs"
    assert store._key("s3://prowl-archives/runs/7/a.tar.gz") == "runs/7/a.tar.gz"
    for bad in ("s3://prowl-archives/other/7/a.tar.gz",       # another prefix
                "s3://prowl-archives/runsX/7/a.tar.gz",       # prefix lookalike
                "s3://prowl-archives/runs/../secrets/a",      # climbs out
                "s3://prowl-archives/runs/7/./a",
                "s3://prowl-archives/runs//a",
                "s3://prowl-archives//runs/7/a",
                "s3://prowl-archives/runs/7\\a",
                "s3://prowl-archives/runs/7/a\nb"):
        with pytest.raises(ArchiveError):
            store.fetch(bad)
        with pytest.raises(ArchiveError):
            store.delete(bad)
    assert not any(c[0] == "get" for c in s3.calls)
    with pytest.raises(ArchiveError):
        store.put("../escape.tar.gz", b"x")
    assert store.put("7/ok.tar.gz", b"x") == "s3://prowl-archives/runs/7/ok.tar.gz"


@pytest.mark.parametrize("prefix", ["/runs", "runs/../x", "..", "a//b", "./runs", "a\\b", "runs//"])
def test_s3_prefix_is_validated_at_init(monkeypatch, s3, prefix):
    monkeypatch.setattr(settings, "AGENT_RUN_ARCHIVE_S3_PREFIX", prefix)
    with pytest.raises(ArchiveError, match="AGENT_RUN_ARCHIVE_S3_PREFIX"):
        run_archive.S3Store()


def test_s3_empty_and_nested_prefixes(monkeypatch, s3):
    monkeypatch.setattr(settings, "AGENT_RUN_ARCHIVE_S3_PREFIX", "")
    store = run_archive.S3Store()
    assert store._key("s3://prowl-archives/7/a.tar.gz") == "7/a.tar.gz"
    with pytest.raises(ArchiveError, match="malformed"):
        store._key("s3://prowl-archives/../a")
    monkeypatch.setattr(settings, "AGENT_RUN_ARCHIVE_S3_PREFIX", "prod/prowl/")
    assert run_archive.S3Store().prefix == "prod/prowl"
