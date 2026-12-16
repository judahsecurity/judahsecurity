"""Transport variants and in-band SSRF/XXE (parity j1, G4)."""

import asyncio
import json

import pytest

from app.services.agent import transport_variant as tv
from app.services.agent.evidence_store import evidence_store
from app.services.agent.tools import ASMToolsManager

T = "https://api.shop.test"


def _json_request():
    return {"method": "POST", "url": T + "/api/profile",
            "headers": {"Content-Type": "application/json"},
            "body": json.dumps({"name": "ann", "city": "Oslo", "age": 3})}


def test_json_converts_to_xml_and_form_and_back():
    variants = {v["format"]: v for v in tv.variant_requests(_json_request(), ["xml", "form", "json"])}
    assert set(variants) == {"xml", "form"}
    assert variants["xml"]["headers"]["Content-Type"] == "application/xml"
    assert "<name>ann</name>" in variants["xml"]["body"]
    assert variants["form"]["body"] == "name=ann&city=Oslo&age=3"
    back = tv.variant_requests({**variants["form"]}, ["json"])[0]
    assert json.loads(back["body"]) == {"name": "ann", "city": "Oslo", "age": "3"}
    xml_back = tv.variant_requests({**variants["xml"]}, ["json"])[0]
    assert json.loads(xml_back["body"])["city"] == "Oslo"


def test_get_and_dtd_bodies_are_not_converted():
    assert tv.variant_requests({**_json_request(), "method": "GET"}, ["xml"]) == []
    dtd = {"method": "POST", "url": T + "/x", "headers": {"Content-Type": "application/xml"},
           "body": '<!DOCTYPE a [<!ENTITY b "c">]><a><b>1</b></a>'}
    assert tv.variant_requests(dtd, ["json"]) == []


def test_acceptance_needs_2xx_and_a_response_unlike_the_reject_page():
    base = {"status": 200, "body": "saved"}
    assert tv.accepted(base, {"status": 200, "body": "saved"}, {"status": 400, "body": "bad"})
    assert not tv.accepted(base, {"status": 415, "body": "unsupported"})
    assert not tv.accepted(base, {"status": 200, "body": "ok"}, {"status": 200, "body": "ok"})


def test_xxe_documents_use_allowlisted_files_only():
    docs = tv.xxe_documents(_json_request(), "/etc/passwd")
    assert 'SYSTEM "file:///etc/passwd"' in docs["attack"] and "&prowl;" in docs["attack"]
    assert "prowl-absent-" in docs["missing"] and "DOCTYPE" not in docs["plain"]
    assert tv.xxe_documents(_json_request(), "/proc/self/environ") is None


@pytest.mark.parametrize("url", [
    "http://169.254.169.254/latest/", "http://metadata.google.internal/", "http://127.0.0.1/",
    "http://localhost:8080/", "http://[::1]/", "http://2852039166/", "http://0x7f000001/",
    "http://[fd00:ec2::254]/", "http://100.100.100.200/", "http://169.254.170.2/v2/creds",
    "gopher://intranet.shop.test/", "http://[::ffff:169.254.169.254]/"])
def test_ssrf_targets_never_include_metadata_or_never_list(url):
    assert tv.ssrf_target_refusal(url) is not None


def test_ssrf_target_must_be_in_scope_with_a_manager(monkeypatch):
    import app.services.agent.assessment_scope as scope

    def fake(manager, url):
        if "intranet" not in url:
            raise ValueError("Out-of-scope network destination blocked")
        return "intranet.shop.test"

    monkeypatch.setattr(scope, "assert_url_in_scope", fake)
    assert tv.ssrf_target_refusal("http://intranet.shop.test/", object()) is None
    assert "Out-of-scope" in tv.ssrf_target_refusal("http://evil.example/", object())


def test_embedded_refusal_allows_invalid_control_and_file_ids():
    ok = {"url": T + "/f?u=http%3A%2F%2Fprowl-1.invalid%2F", "body": "<!ENTITY a SYSTEM \"file:///etc/passwd\">"}
    assert tv.embedded_refusal(ok) is None
    bad = {"url": T + "/f", "body": json.dumps({"u": "http://169.254.169.254/"})}
    assert "metadata" in tv.embedded_refusal(bad)


def test_distinct_quotes_exclude_controls_and_request():
    quotes = tv.distinct_quotes("<p>root:x:0:0:root:/root:/bin/bash</p><p>hello ann</p>",
                                ["<p>hello ann</p>"], "name=root")
    assert quotes == ["root:x:0:0:root:/root:/bin/bash"]


def _manager(responder, sent):
    manager = ASMToolsManager()
    manager._engagement_brain = {}

    async def exchange(method, url, headers=None, body=None, identity=None, **kwargs):
        sent.append({"method": method, "url": url, "headers": dict(headers or {}), "body": body})
        status, text = responder(method, url, dict(headers or {}), body)
        eid = evidence_store(manager).record("http_exchange", {
            "request": {"method": method, "url": url, "headers": dict(headers or {}), "body": body},
            "response": {"status": status, "body": text, "url": url, "headers": {}}},
            target=url, identity=identity or "anonymous")
        return {"evidence_id": eid, "response": {"status": status}, "_body_text": text}

    manager._http_exchange = exchange
    return manager


def _record(manager, request):
    return evidence_store(manager).record("http_exchange", {
        "request": request, "response": {"status": 200, "body": "saved", "url": request["url"]}},
        target=request["url"])


def test_transport_variant_probe_reports_xml_acceptance():
    sent = []

    def responder(method, url, headers, body):
        ctype = headers.get("Content-Type", "")
        if "prowl_unmapped" in (body or ""):
            return 400, "missing field name"
        if "xml" in ctype and "<name>" in body:
            return 200, "saved"
        if "json" in ctype:
            return 200, "saved"
        return 415, "unsupported media type"

    manager = _manager(responder, sent)
    eid = _record(manager, _json_request())
    out = json.loads(asyncio.run(manager.transport_variant_probe(eid, "xml,form")))
    rows = {r["format"]: r for r in out["variants"]}
    assert rows["xml"]["accepted"] is True and rows["form"]["accepted"] is False
    assert "inband_xxe_probe" in out["next"]


def test_inband_xxe_probe_finds_file_quotes():
    sent = []

    def responder(method, url, headers, body):
        if 'SYSTEM "file:///etc/passwd"' in body:
            return 200, "<p>Hello root:x:0:0:root:/root:/bin/bash</p>"
        if "prowl-absent" in body:
            return 200, "<p>Hello </p><p>failed to load external entity</p>"
        return 200, "<p>Hello prowlplain</p>"

    manager = _manager(responder, sent)
    eid = _record(manager, _json_request())
    out = json.loads(asyncio.run(manager.inband_xxe_probe(eid, "/etc/passwd")))
    assert out["ok"] and any("root:x:0:0" in q for q in out["reflected_quotes"])
    assert out["error_oracle"]["missing_file"] == "failed to load external entity"
    assert len(sent) == 3 and all(r["headers"]["Content-Type"] == "application/xml" for r in sent)


def test_inband_ssrf_probe_refuses_metadata_before_sending():
    sent = []
    manager = _manager(lambda *a: (200, "x"), sent)
    eid = _record(manager, {"method": "GET", "url": T + "/fetch?url=http%3A%2F%2Fa.shop.test%2F",
                            "headers": {}})
    out = json.loads(asyncio.run(manager.inband_ssrf_probe(
        eid, "url", "http://169.254.169.254/latest/meta-data/")))
    assert out["ok"] is False and not sent


def test_inband_ssrf_probe_pairs_internal_and_invalid_control(monkeypatch):
    import app.services.agent.assessment_scope as scope

    monkeypatch.setattr(scope, "assert_url_in_scope", lambda m, u: "ok")
    sent = []

    def responder(method, url, headers, body):
        if "intranet" in url:
            return 200, "<h1>Intranet build console v3</h1>"
        return 502, "<h1>upstream fetch failed</h1>"

    manager = _manager(responder, sent)
    eid = _record(manager, {"method": "GET", "url": T + "/fetch?url=http%3A%2F%2Fa.shop.test%2F",
                            "headers": {}})
    out = json.loads(asyncio.run(manager.inband_ssrf_probe(
        eid, "url", "http://intranet.shop.test/")))
    assert out["ok"] and out["reflected_quotes"] == ["Intranet build console v3"]
    assert len(sent) == 4 and sum(".invalid" in r["url"] for r in sent) == 2
    assert out["error_oracle"] is True
