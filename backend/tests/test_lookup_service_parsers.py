"""URLhaus and XposedOrNot response parsing, against their real JSON shapes.

Shapes follow XposedOrNot's published server code and the sample responses in
open-source URLhaus clients.
"""

import asyncio
import socket

import httpx
import pytest

from app.services.dns_threat_service import DnsThreatService
from app.services.email_breach_service import EmailBreachService
from app.services.ripestat_service import RIPEstatService
from app.services.urlhaus_lookup_service import URLhausLookupService


@pytest.fixture
def reply(monkeypatch):
    """Answer every HTTP request with one response; returns the requests seen."""
    real_client = httpx.AsyncClient

    def _reply(body, status=200):
        seen = []

        def handler(request):
            seen.append(request)
            return httpx.Response(status, json=body)

        monkeypatch.setattr(
            httpx, "AsyncClient",
            lambda **kw: real_client(transport=httpx.MockTransport(handler), **kw),
        )
        return seen

    return _reply


def urlhaus(target):
    return asyncio.run(URLhausLookupService(api_key="k").lookup(target))


def test_urlhaus_listed_url(reply):
    reply({
        "query_status": "ok", "url_status": "online", "threat": "malware_download",
        "tags": ["emotet"], "payloads": [{"file_type": "doc"}],
    })
    result = urlhaus("http://bad.example.com/x.doc")
    assert result["type"] == "url"
    assert result["success"] and result["is_malicious"]
    assert result["threat"] == "malware_download"


def test_urlhaus_listed_host_with_string_count(reply):
    reply({
        "query_status": "ok", "url_count": "120",
        "urls": [{"url": "http://bad.example.com/x", "url_status": "offline", "tags": None}],
    })
    result = urlhaus("bad.example.com")
    assert result["is_malicious"]
    assert result["urls_count"] == 120
    assert result["recent_urls"][0]["url"] == "http://bad.example.com/x"


def test_urlhaus_listed_hash(reply):
    vt = {"result": "16 / 58", "percent": "27.59", "link": "https://example.com"}
    reply({"query_status": "ok", "file_type": "exe", "file_size": "241664", "virustotal": vt, "urls": []})
    result = urlhaus("a" * 64)
    assert result["type"] == "hash"
    assert result["is_malicious"]
    assert result["file_size"] == 241664
    assert result["virustotal_result"] == vt


@pytest.mark.parametrize("target", ["http://example.com/", "example.com", "a" * 32])
def test_urlhaus_unlisted_is_clean(reply, target):
    reply({"query_status": "no_results"})
    result = urlhaus(target)
    assert result["success"] and not result["is_malicious"]


@pytest.mark.parametrize("body", [{"query_status": "invalid_host"}, {}])
def test_urlhaus_other_statuses_are_errors(reply, body):
    reply(body)
    result = urlhaus("example.com")
    assert not result["success"] and not result["is_malicious"]
    assert result["error"]


def email():
    return asyncio.run(EmailBreachService().check_email("user@example.com"))


def test_xon_email_nested_breach_names(reply):
    reply({"breaches": [["Adobe", "LinkedIn"]], "email": "user@example.com", "status": "success"})
    result = email()
    assert result.success and result.breached
    assert result.breach_count == 2
    assert [b.name for b in result.breaches] == ["Adobe", "LinkedIn"]


@pytest.mark.parametrize("status", [200, 404])
def test_xon_email_not_found_is_clean(reply, status):
    reply({"Error": "Not found", "email": None}, status)
    result = email()
    assert result.success and not result.breached


def test_xon_email_unrecognised_body_is_an_error(reply):
    reply({"message": "maintenance"})
    result = email()
    assert not result.success and result.error


def domain():
    return asyncio.run(EmailBreachService().check_domain_breach_exposure("example.com"))


def _domain_body(**counts):
    return {
        "sendDomains": {"breaches_details": [{"domain": "example.com", **counts}]},
        "SearchStatus": "Success",
    }


def test_xon_domain_summary(reply):
    seen = reply(_domain_body(
        breach_pastes=1, breach_emails=42, breach_total=90, breach_count=7,
        breach_last_seen="01-Feb-2024", truncated=True,
    ))
    result = domain()
    assert str(seen[0].url) == "https://api.xposedornot.com/v1/domain-breach-summary?d=example.com"
    assert result.success and result.truncated
    assert result.total_breached_accounts == 42
    assert result.breach_count == 7
    assert result.last_breach_date == "01-Feb-2024"


def test_xon_domain_without_breaches(reply):
    reply(_domain_body(breach_emails=0, breach_count=0, breach_last_seen=None, truncated=False))
    result = domain()
    assert result.success and result.total_breached_accounts == 0


def test_xon_domain_404_is_not_reported_as_clean(reply):
    reply({"detail": "Not found"}, 404)
    result = domain()
    assert not result.success and "404" in result.error


def _resolver(monkeypatch, answer):
    def gethostbyname_ex(name):
        result = answer(name)
        if isinstance(result, Exception):
            raise result
        return name, [], result

    monkeypatch.setattr(socket, "gethostbyname_ex", gethostbyname_ex)


NXDOMAIN = socket.gaierror(socket.EAI_NONAME, "Name or service not known")
NO_RESOLVER = socket.gaierror(socket.EAI_AGAIN, "Temporary failure in name resolution")


def test_dnsbl_nxdomain_is_clean(monkeypatch):
    _resolver(monkeypatch, lambda name: NXDOMAIN)
    result = asyncio.run(DnsThreatService().check_ip("192.0.2.1"))
    assert result.success and not result.is_listed


def test_dnsbl_hit_survives_other_lists_failing(monkeypatch):
    _resolver(monkeypatch, lambda name: ["127.0.0.2"] if "zen.spamhaus" in name else NO_RESOLVER)
    result = asyncio.run(DnsThreatService().check_ip("192.0.2.1"))
    assert result.success and result.is_listed and result.severity == "high"


def test_dnsbl_resolver_failure_is_an_error_and_is_retried(monkeypatch):
    service = DnsThreatService()
    _resolver(monkeypatch, lambda name: NO_RESOLVER)
    result = asyncio.run(service.check_domain("example.com"))
    assert not result.success and "No DNSBL could be queried" in result.error

    _resolver(monkeypatch, lambda name: NXDOMAIN)
    assert asyncio.run(service.check_domain("example.com")).success


def test_urlhaus_failure_is_not_cached(reply):
    service = URLhausLookupService(api_key="k")
    reply({"query_status": "unknown_auth_key"})
    assert not asyncio.run(service.lookup_host("example.com")).success
    reply({"query_status": "no_results"})
    assert asyncio.run(service.lookup_host("example.com")).success


def test_ripestat_asn_without_data_is_an_error(reply):
    reply({}, 503)
    result = asyncio.run(RIPEstatService().lookup_asn("AS64500"))
    assert not result.success and result.error
