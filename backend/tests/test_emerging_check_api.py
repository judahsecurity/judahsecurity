from datetime import datetime
from types import SimpleNamespace

import pytest
from app.api.routes import custom_templates, emerging_checks
from app.core.permissions import route_permission
from app.models.custom_nuclei_template import CustomNucleiTemplate
from app.services import roe_service
from fastapi import HTTPException


class FakeQuery:
    def __init__(self, item):
        self.item = item

    def filter(self, *args):
        return self

    def first(self):
        return self.item


class FakeDB:
    def __init__(self, item):
        self.item = item
        self.added = None

    def query(self, model):
        return FakeQuery(self.item)

    def add(self, item):
        self.added = item

    def commit(self):
        pass

    def refresh(self, item):
        item.id = 4
        item.created_at = datetime.utcnow()


def test_check_rejects_cross_tenant_and_out_of_scope(monkeypatch):
    asset = SimpleNamespace(id=7, organization_id=2, in_scope=True)
    db = FakeDB(asset)
    user = SimpleNamespace(id=1, organization_id=1, is_superuser=False)
    monkeypatch.setattr(emerging_checks.oracle24shell, "assess_asset", lambda *args, **kwargs: pytest.fail("probe ran"))
    with pytest.raises(HTTPException) as error:
        emerging_checks.run_oracle24shell(emerging_checks.RunRequest(asset_id=7), db, user)
    assert error.value.status_code == 403

    user.organization_id = 2
    asset.in_scope = False
    with pytest.raises(HTTPException) as error:
        emerging_checks.run_oracle24shell(emerging_checks.RunRequest(asset_id=7), db, user)
    assert error.value.status_code == 403


def test_check_persists_qualified_result(monkeypatch):
    monkeypatch.setattr(roe_service, "load_roe", lambda _db, _org: {"enabled": False})
    asset = SimpleNamespace(id=7, organization_id=2, in_scope=True, value="db.example.com")
    db = FakeDB(asset)
    user = SimpleNamespace(id=1, organization_id=2, is_superuser=False)
    monkeypatch.setattr(emerging_checks.oracle24shell, "assess_asset", lambda *args, **kwargs: {
        "status": "potential_exposure", "observations": [{"vector": "tns_http"}],
    })
    result = emerging_checks.run_oracle24shell(emerging_checks.RunRequest(asset_id=7), db, user)
    assert result["status"] == "potential_exposure"
    assert result["result"]["observations"][0]["vector"] == "tns_http"
    assert db.added.organization_id == 2


def _template(tags="cve"):
    return CustomNucleiTemplate(id=9, organization_id=2, template_id="example",
        name="Example", template_yaml=f"id: example\ninfo:\n  tags: {tags}\n", status="draft", validated=True)


@pytest.mark.asyncio
async def test_activation_fails_closed_when_validator_unavailable(monkeypatch):
    template = _template()
    db = FakeDB(template)
    user = SimpleNamespace(id=1, organization_id=2, is_superuser=False)

    async def no_validator(_yaml):
        return {"ran": False, "valid": None, "error": "nuclei_not_installed"}

    monkeypatch.setattr(custom_templates.ai, "validate_template_yaml", no_validator)
    with pytest.raises(HTTPException) as error:
        await custom_templates.activate_template(9, db, user)
    assert error.value.status_code == 422
    assert template.status == "draft"


@pytest.mark.asyncio
async def test_intrusive_template_cannot_enter_routine_scan(monkeypatch):
    template = _template("cve,intrusive")
    db = FakeDB(template)
    user = SimpleNamespace(id=1, organization_id=2, is_superuser=False)
    monkeypatch.setattr(custom_templates.ai, "validate_template_yaml", lambda _yaml: pytest.fail("validator ran"))
    with pytest.raises(HTTPException) as error:
        await custom_templates.activate_template(9, db, user)
    assert error.value.status_code == 422
    assert template.status == "draft"


def test_status_update_cannot_bypass_activation():
    template = _template()
    db = FakeDB(template)
    user = SimpleNamespace(id=1, organization_id=2, is_superuser=False)
    with pytest.raises(HTTPException) as error:
        custom_templates.update_template(9, custom_templates.TemplateUpdate(status="active"), db, user)
    assert error.value.status_code == 422
    assert template.status == "draft"


def test_manual_create_cannot_start_active():
    db = FakeDB(None)
    user = SimpleNamespace(id=1, organization_id=2, is_superuser=False)
    payload = custom_templates.TemplateCreate(organization_id=2, template_id="example",
        name="Example", template_yaml="id: example", status="active")
    with pytest.raises(HTTPException) as error:
        custom_templates.create_template(payload, db, user)
    assert error.value.status_code == 422
    assert db.added is None


def test_yaml_edit_resets_review_and_deactivates(monkeypatch):
    template = _template()
    template.status = "active"
    db = FakeDB(template)
    user = SimpleNamespace(id=1, organization_id=2, is_superuser=False)
    monkeypatch.setattr(custom_templates, "sync_template_file", lambda item: None)
    custom_templates.update_template(9, custom_templates.TemplateUpdate(template_yaml="id: revised"), db, user)
    assert template.status == "draft"
    assert template.validated is False


@pytest.mark.asyncio
async def test_reviewed_safe_template_activates_after_nuclei_validation(monkeypatch):
    template = _template()
    db = FakeDB(template)
    user = SimpleNamespace(id=1, organization_id=2, is_superuser=False)

    async def valid(_yaml):
        return {"ran": True, "valid": True, "output": ""}

    monkeypatch.setattr(custom_templates.ai, "validate_template_yaml", valid)
    monkeypatch.setattr(custom_templates, "sync_template_file", lambda item: None)
    result = await custom_templates.activate_template(9, db, user)
    assert result == {"status": "active"}
    assert template.status == "active"


@pytest.mark.asyncio
async def test_oracle24shell_generation_uses_external_check():
    user = SimpleNamespace(id=1, organization_id=2, is_superuser=False)
    request = custom_templates.GenerateRequest(organization_id=2, cve_id="CVE-2026-127507", force=True)
    with pytest.raises(HTTPException) as error:
        await custom_templates.generate_template(request, FakeDB(None), user)
    assert error.value.status_code == 409
    assert error.value.detail["error"] == "external_check_available"


def test_custom_role_requires_scan_permission_for_new_check_and_templates():
    assert route_permission("POST", "/api/v1/emerging-checks/oracle24shell/run", "/api/v1") == "scans.run"
    assert route_permission("POST", "/api/v1/nuclei-templates/generate", "/api/v1") == "scans.run"
