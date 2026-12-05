from types import SimpleNamespace

import dns.exception
import dns.resolver
import pytest

from app.services.email_dns_health import inspect_email_dns, mail_provider


def txt(*parts):
    return SimpleNamespace(strings=[value.encode() for value in parts])


def mx(preference, exchange):
    return SimpleNamespace(preference=preference, exchange=exchange)


class Resolver:
    def __init__(self, answers):
        self.answers = answers
        self.requests = []

    async def resolve(self, name, kind, *, search, lifetime):
        assert search is False and lifetime <= 2
        self.requests.append((name, kind))
        answer = self.answers.get((name, kind), dns.resolver.NoAnswer)
        if isinstance(answer, type) and issubclass(answer, Exception):
            raise answer
        return answer


@pytest.mark.asyncio
async def test_provider_and_spf_are_separate_and_all_mx_are_listed():
    result = await inspect_email_dns("office.example.test", Resolver({
        ("office.example.test", "MX"): [mx(20, "not-resolving.example.test."), mx(10, "mx1.ppe-hosted.com.")],
        ("office.example.test", "TXT"): [txt("v=spf1 a include:", "ppe-hosted.com ?all")],
        ("_dmarc.example.test", "TXT"): [txt("v=DMARC1; p=reject; sp=quarantine")],
        ("mx1.ppe-hosted.com", "A"): ["192.0.2.1"],
    }))
    assert result["spf"]["status"] == "neutral"
    assert result["spf"]["includes"] == ["ppe-hosted.com"]
    assert result["mx"][0]["provider"] == "Proofpoint"
    assert result["mx"][1]["resolution"] == "no_address"
    assert result["dmarc"]["status"] == "quarantine" and result["dmarc"]["inherited"] is True
    assert result["dmarc"]["source"] == "example.test"
    assert mail_provider("corp.mail.protection.outlook.com") == "Microsoft 365"
    assert mail_provider("ppe-hosted.com.example.test") is None


@pytest.mark.asyncio
async def test_missing_timeout_and_intentional_no_mail_are_different():
    result = await inspect_email_dns("no-mail.example.test", Resolver({
        ("no-mail.example.test", "MX"): [mx(0, ".")],
        ("no-mail.example.test", "TXT"): dns.exception.Timeout,
    }))
    assert result["mx_status"] == "null"
    assert result["spf"]["status"] == "unknown"
    assert result["dmarc"]["status"] == "missing"


@pytest.mark.asyncio
async def test_duplicate_spf_and_direct_monitoring_policy():
    result = await inspect_email_dns("example.test", Resolver({
        ("example.test", "TXT"): [txt("v=spf1 ~all"), txt("v=spf1 -all")],
        ("_dmarc.example.test", "TXT"): [txt("v=DMARC1;p=none")],
    }))
    assert result["mx_status"] == "no_data"
    assert result["spf"]["status"] == "multiple"
    assert result["dmarc"]["status"] == "none"


@pytest.mark.asyncio
async def test_nonexistent_domain_can_inherit_np_not_sp():
    result = await inspect_email_dns("gone.example.test", Resolver({
        ("gone.example.test", "MX"): dns.resolver.NXDOMAIN,
        ("_dmarc.example.test", "TXT"): [txt("v=DMARC1; p=none; sp=quarantine; np=reject")],
    }))
    assert result["mx_status"] == "nxdomain"
    assert result["dmarc"]["status"] == "reject"


@pytest.mark.asyncio
async def test_invalid_inventory_values_never_query_dns():
    resolver = Resolver({})
    result = await inspect_email_dns("https://example.test/path", resolver)
    assert result["mx_status"] == "invalid_domain"
    assert resolver.requests == []


@pytest.mark.asyncio
async def test_refresh_keeps_inventory_scope_and_caches_without_queueing(monkeypatch):
    from datetime import datetime, timezone
    from fastapi import HTTPException
    from unittest.mock import AsyncMock, Mock
    from app.api.routes.assets import EmailDnsHealthRequest, refresh_email_dns_health

    snapshots = {"checked_at": datetime.now(timezone.utc).isoformat(), "mx_status": "null"}
    collector = AsyncMock(return_value=snapshots)
    monkeypatch.setattr("app.services.email_dns_health.inspect_email_dns", collector)
    asset = SimpleNamespace(id=42, value="example.test", metadata_={"existing_evidence": True})
    db = Mock()
    query = db.query.return_value.filter.return_value
    query.all.return_value = [asset]
    query.order_by.return_value.with_for_update.return_value.all.return_value = [asset]
    analyst = SimpleNamespace(organization_id=7, is_superuser=False)
    payload = EmailDnsHealthRequest(organization_id=7, asset_ids=[42])
    assert (await refresh_email_dns_health(payload, db, analyst))["snapshots"][42] == snapshots
    assert asset.metadata_ == {"existing_evidence": True, "email_dns_health": snapshots}
    assert (await refresh_email_dns_health(payload, db, analyst))["snapshots"][42] == snapshots
    collector.assert_awaited_once_with("example.test")
    db.commit.assert_called_once()
    with pytest.raises(HTTPException) as forbidden:
        await refresh_email_dns_health(payload, db, SimpleNamespace(organization_id=1, is_superuser=False))
    assert forbidden.value.status_code == 403
    query.all.return_value = []
    with pytest.raises(HTTPException) as missing:
        await refresh_email_dns_health(payload, db, analyst)
    assert missing.value.status_code == 404
    collector.assert_awaited_once()
