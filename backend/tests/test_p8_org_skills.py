"""Org skills (P25): zip validation, merge with bundled packs, routes, usage and gaps (P26)."""

import io
import stat
import zipfile
from types import SimpleNamespace

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.api.deps import get_db, require_admin, require_analyst
from app.api.routes import agent_skill_library
from app.models.agent_skill_library import AgentOrgSkill, AgentSkillEvent
from app.models.organization import Organization  # noqa: F401 - FK metadata
from app.services.agent import org_skills, skill_usage

SKILL_MD = "---\nname: graphql-batching\ndescription: Abuse GraphQL batching for rate limits\n---\n\nSend aliases.\n"


def make_zip(entries, *, symlink=None):
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as archive:
        for name, data in entries.items():
            archive.writestr(name, data)
        if symlink:
            info = zipfile.ZipInfo(symlink)
            info.external_attr = (stat.S_IFLNK | 0o777) << 16
            archive.writestr(info, "/etc/passwd")
    return buffer.getvalue()


# -- zip validation -------------------------------------------------------------


def test_zip_import_accepts_root_or_single_folder_pack():
    parsed = org_skills.import_zip(make_zip({"SKILL.md": SKILL_MD, "references/howto.md": "# steps"}))
    assert parsed["name"] == "graphql-batching"
    assert parsed["files"] == {"references/howto.md": "# steps"}
    nested = org_skills.import_zip(make_zip({"pack/SKILL.md": SKILL_MD, "pack/notes.txt": "x"}))
    assert nested["files"] == {"notes.txt": "x"} and nested["body"] == "Send aliases."


@pytest.mark.parametrize("name", ["../evil.md", "pack/../../evil.md", "/abs.md", "a\\b.md"])
def test_zip_import_refuses_path_traversal(name):
    with pytest.raises(org_skills.SkillError):
        org_skills.import_zip(make_zip({"SKILL.md": SKILL_MD, name: "x"}))


def test_zip_import_refuses_symlinks():
    with pytest.raises(org_skills.SkillError, match="symlink"):
        org_skills.import_zip(make_zip({"SKILL.md": SKILL_MD}, symlink="link.md"))


def test_zip_import_enforces_caps_and_text_only(monkeypatch):
    many = {"SKILL.md": SKILL_MD, **{f"f{i}.md": "x" for i in range(org_skills.MAX_FILES + 1)}}
    with pytest.raises(org_skills.SkillError, match="more than"):
        org_skills.import_zip(make_zip(many))
    with pytest.raises(org_skills.SkillError, match="exceeds"):
        org_skills.import_zip(make_zip({"SKILL.md": SKILL_MD,
                                        "big.md": "a" * (org_skills.MAX_FILE_BYTES + 1)}))
    with pytest.raises(org_skills.SkillError, match="zip exceeds"):
        org_skills.import_zip(b"0" * (org_skills.MAX_ZIP_BYTES + 1))
    with pytest.raises(org_skills.SkillError, match="text"):
        org_skills.import_zip(make_zip({"SKILL.md": SKILL_MD, "tool.bin": b"\x00\x01"}))
    with pytest.raises(org_skills.SkillError, match="text"):
        org_skills.import_zip(make_zip({"SKILL.md": SKILL_MD, "notes.md": b"a\x00b"}))
    monkeypatch.setattr(org_skills, "MAX_UNCOMPRESSED_BYTES", 10)
    with pytest.raises(org_skills.SkillError, match="total size"):
        org_skills.import_zip(make_zip({"SKILL.md": SKILL_MD}))


def test_zip_import_requires_skill_md_with_frontmatter():
    with pytest.raises(org_skills.SkillError, match="SKILL.md"):
        org_skills.import_zip(make_zip({"README.md": "x"}))
    with pytest.raises(org_skills.SkillError, match="frontmatter"):
        org_skills.import_zip(make_zip({"SKILL.md": "just text"}))
    with pytest.raises(org_skills.SkillError, match="description"):
        org_skills.import_zip(make_zip({"SKILL.md": "---\nname: x1\n---\nbody"}))
    with pytest.raises(org_skills.SkillError):
        org_skills.import_zip(b"not a zip")


def test_export_round_trips():
    data = org_skills.export_zip("my-skill", "Does a thing", "Body", {"references/a.md": "A"})
    parsed = org_skills.import_zip(data)
    assert (parsed["name"], parsed["description"], parsed["body"]) == ("my-skill", "Does a thing", "Body")
    assert parsed["files"] == {"references/a.md": "A"}


# -- merge with bundled packs ------------------------------------------------------


def _skills(monkeypatch, rows):
    monkeypatch.setattr(org_skills, "org_skills", lambda org: rows if org == 7 else [])


def test_bundled_pack_wins_unless_override(monkeypatch):
    bundled = org_skills.resolve_skill("idor", None)
    assert bundled and bundled["source"] == "bundled"
    row = {"name": "idor", "description": "ours", "body": "ORG BODY", "files": {},
           "override_bundled": False, "visibility": ["*"], "enabled": True}
    _skills(monkeypatch, [row])
    assert org_skills.resolve_skill("idor", 7)["source"] == "bundled"
    row["override_bundled"] = True
    assert org_skills.resolve_skill("idor", 7)["body"] == "ORG BODY"


def test_org_skill_visibility(monkeypatch):
    row = {"name": "acme-sso", "description": "SSO", "body": "B", "files": {"r.md": "R"},
           "override_bundled": False, "visibility": ["commander", "auth_logic"], "enabled": True}
    _skills(monkeypatch, [row])
    assert org_skills.resolve_skill("acme-sso", 7, "commander")["source"] == "org"
    assert org_skills.resolve_skill("acme-sso", 7, "xss") is None
    assert org_skills.resolve_skill("acme-sso", 8) is None
    assert org_skills.specialist_org_bodies(7, "auth_logic") == [("acme-sso", "B")]
    assert "acme-sso" in org_skills.org_index_for_prompt(7, "commander")


def test_specialist_skill_pack_records_loads(monkeypatch):
    from app.services.agent import specialist_skills

    row = {"name": "acme-authz", "description": "d", "body": "ACME AUTHZ STEPS", "files": {},
           "override_bundled": False, "visibility": ["api_authz"], "enabled": True}
    _skills(monkeypatch, [row])
    recorded = []
    monkeypatch.setattr(skill_usage, "record", lambda *a, **k: recorded.append((a, k)))
    text = specialist_skills.skill_pack_for("api_authz", 7, "s1")
    assert "ACME AUTHZ STEPS" in text
    names = {a[1] for a, _ in recorded}
    assert {"idor", "acme-authz"} <= names
    assert all(k["kind"] == "load" and k["agent"] == "api_authz" for _, k in recorded)
    # Without an org, behavior is unchanged and nothing is recorded.
    recorded.clear()
    assert "ACME AUTHZ STEPS" not in specialist_skills.skill_pack_for("api_authz")
    assert recorded == []


# -- routes ------------------------------------------------------------------------


@pytest.fixture
def env(monkeypatch):
    engine = create_engine("sqlite://", connect_args={"check_same_thread": False},
                           poolclass=StaticPool)
    for model in (Organization, AgentOrgSkill, AgentSkillEvent):
        model.__table__.create(engine)
    factory = sessionmaker(bind=engine)
    import app.services.platform_audit as platform_audit
    audits = []
    monkeypatch.setattr(platform_audit, "record", lambda action, **k: audits.append(action))
    user = SimpleNamespace(id=1, email="admin@example.test", username="admin",
                           organization_id=7, is_superuser=False)
    app = FastAPI()
    app.include_router(agent_skill_library.router)

    def db_dep():
        db = factory()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = db_dep
    app.dependency_overrides[require_analyst] = lambda: user
    app.dependency_overrides[require_admin] = lambda: user
    return SimpleNamespace(client=TestClient(app), user=user, factory=factory, audits=audits)


def test_crud_import_export_and_tenant_isolation(env):
    created = env.client.post("/agent/skill-library", json={
        "name": "acme-flow", "description": "Checkout flow", "body": "Do X",
        "files": {"references/a.md": "A"}, "visibility": ["commander", "api_authz"],
    })
    assert created.status_code == 201, created.text
    skill_id = created.json()["id"]
    assert env.client.post("/agent/skill-library", json={
        "name": "acme-flow", "description": "d", "body": "b"}).status_code == 409
    bad = env.client.post("/agent/skill-library", json={
        "name": "x2", "description": "d", "body": "b", "files": {"../x.md": "y"}})
    assert bad.status_code == 422
    listing = env.client.get("/agent/skill-library").json()
    assert [s["name"] for s in listing["org_skills"]] == ["acme-flow"]
    assert any(b["name"] == "idor" for b in listing["bundled"])

    exported = env.client.get(f"/agent/skill-library/{skill_id}/export")
    assert exported.status_code == 200
    upload = env.client.post("/agent/skill-library/import",
                             files={"file": ("s.zip", exported.content, "application/zip")})
    assert upload.status_code == 409
    upload = env.client.post("/agent/skill-library/import?replace=true",
                             files={"file": ("s.zip", exported.content, "application/zip")})
    assert upload.status_code == 201 and upload.json()["files"] == {"references/a.md": "A"}
    evil = env.client.post("/agent/skill-library/import",
                           files={"file": ("e.zip", make_zip({"SKILL.md": SKILL_MD, "../x.md": "x"}),
                                           "application/zip")})
    assert evil.status_code == 422

    # Another org sees nothing and cannot read, edit or delete it.
    env.user.organization_id = 8
    assert env.client.get("/agent/skill-library").json()["org_skills"] == []
    assert env.client.get(f"/agent/skill-library/{skill_id}").status_code == 404
    assert env.client.put(f"/agent/skill-library/{skill_id}", json={
        "name": "acme-flow", "description": "d", "body": "b"}).status_code == 404
    assert env.client.delete(f"/agent/skill-library/{skill_id}").status_code == 404
    env.user.organization_id = 7
    assert env.client.delete(f"/agent/skill-library/{skill_id}").status_code == 204
    assert "agent.skill.create" in env.audits and "agent.skill.delete" in env.audits


def test_usage_and_gaps_reports(env):
    for name in ("graphql-batching", "graphql-batching", "saml-replay"):
        skill_usage.record(7, name, kind="miss", category="skill", agent="api_authz",
                           session_id="s1", db_factory=env.factory)
    skill_usage.record(7, "idor", kind="load", agent="api_authz", source="bundled",
                       db_factory=env.factory)
    skill_usage.record(8, "other-org-gap", kind="miss", db_factory=env.factory)
    skill_usage.record(None, "ignored", kind="miss", db_factory=env.factory)
    gaps = env.client.get("/agent/skill-library/gaps").json()["gaps"]
    assert [(g["skill_name"], g["misses"]) for g in gaps] == [("graphql-batching", 2), ("saml-replay", 1)]
    assert gaps[0]["agents"] == ["api_authz"]
    usage = env.client.get("/agent/skill-library/usage").json()["skills"]
    assert usage[0]["skill_name"] == "idor" and usage[0]["loads"] == 1


@pytest.mark.asyncio
async def test_load_skill_tool_records_misses(monkeypatch):
    from app.services.agent import tools as tools_module

    recorded = []
    monkeypatch.setattr(skill_usage, "record", lambda *a, **k: recorded.append((a, k)))
    monkeypatch.setattr(org_skills, "org_skills", lambda org: [])
    monkeypatch.setattr(tools_module, "get_tenant_context", lambda: (1, 7))
    manager = SimpleNamespace()
    out = await tools_module.ASMToolsManager.load_skill(manager, name="no-such-skill")
    assert "no skill named" in out
    assert recorded[-1][1]["kind"] == "miss" and recorded[-1][0][1] == "no-such-skill"
    out = await tools_module.ASMToolsManager.load_skill(manager, name="idor")
    assert '"source": "bundled"' in out and recorded[-1][1]["kind"] == "load"
