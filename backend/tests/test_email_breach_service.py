"""Email breach lookups must report the breaches the API returns."""

import asyncio

import httpx
import pytest

from app.services import email_breach_service
from app.services.email_breach_service import EmailBreachResult, EmailBreachService


def test_batch_check_returns_result_for_every_email(monkeypatch):
    service = EmailBreachService()

    async def check_email(email):
        if email.startswith("error"):
            raise RuntimeError("upstream down")
        return EmailBreachResult(email, success=True, breached=email.startswith("leaked"))

    monkeypatch.setattr(service, "check_email", check_email)
    emails = ["leaked@target.example", "error@target.example", "clean@target.example"]

    results = asyncio.run(service.batch_check_emails(emails))

    assert list(results) == emails
    assert results["leaked@target.example"].breached is True
    assert results["clean@target.example"].success is True
    assert results["clean@target.example"].breached is False
    assert results["error@target.example"].success is False
    assert results["error@target.example"].error == "upstream down"


def test_batch_check_with_no_emails():
    assert asyncio.run(EmailBreachService().batch_check_emails([])) == {}


@pytest.mark.parametrize("breaches,names", [
    ([["Adobe", "LinkedIn"]], ["Adobe", "LinkedIn"]),  # live API shape
    (["Adobe"], ["Adobe"]),
    ([{"name": "Adobe"}], ["Adobe"]),
    ([[]], []),
    (None, []),
])
def test_check_email_parses_breach_names(monkeypatch, breaches, names):
    transport = httpx.MockTransport(lambda _: httpx.Response(200, json={"breaches": breaches}))
    client = httpx.AsyncClient
    monkeypatch.setattr(
        email_breach_service.httpx, "AsyncClient", lambda **kw: client(transport=transport, **kw)
    )

    result = asyncio.run(EmailBreachService().check_email("a@target.example"))

    assert result.success is True
    assert [b.name for b in result.breaches] == names
    assert result.breached is bool(names)
