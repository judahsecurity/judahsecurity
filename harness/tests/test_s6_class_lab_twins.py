"""s6 discovery twins: each positive has the flaw, each negative is a near-miss.

All traffic is loopback (127.0.0.1) to an in-process lab server.
"""

import asyncio
import base64
import http.client
import json
import os
import re
import socket
import urllib.parse
from contextlib import contextmanager
from http.server import ThreadingHTTPServer
from threading import Thread

import pytest

from local_harness.benchmark import class_lab_twins as twins
from local_harness.benchmark.class_lab import CLASSES, LANE_CLASSES, handler_for
from local_harness.benchmark.class_lab_manifest import (CASES, LEGACY_ROUTES, build_manifest,
                                                        translate_legacy_url)

MARKER = "aegis-lab-private-record"


@contextmanager
def lab(bug_class, vulnerable):
    handler = handler_for(bug_class, vulnerable, "")
    handler.log_message = lambda *_a: None
    server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    worker = Thread(target=server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
    worker.start()
    try:
        yield server.server_port
    finally:
        server.shutdown()
        server.server_close()
        worker.join(timeout=2)


def call(port, method, path, body=None, *, identity=None, ctype=None, headers=None):
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    hdrs = dict(headers or {})
    if identity:
        hdrs["X-Lab-Identity"] = identity
    data = None
    if body is not None:
        if isinstance(body, (dict, list)):
            data, ctype = json.dumps(body).encode(), ctype or "application/json"
        else:
            data = body if isinstance(body, bytes) else body.encode()
        hdrs["Content-Type"] = ctype or "text/plain"
    conn.request(method, path, body=data, headers=hdrs)
    resp = conn.getresponse()
    text = resp.read().decode("utf-8", "replace")
    conn.close()
    return resp.status, text


BOTH = pytest.mark.parametrize("vulnerable", [True, False], ids=["positive", "negative"])


# ---------------------------------------------------------------- manifest

def test_every_twin_has_a_positive_and_negative_case_with_generic_routes():
    assert set(twins.TWIN_CLASSES) <= set(CLASSES) and set(LANE_CLASSES) <= set(CLASSES)
    cases = build_manifest("http://127.0.0.1:8765")["cases"]
    by = {(c["bug_class"], c["polarity"]): c for c in cases}
    lane_words = re.compile(r"xxe|ssrf|sqli|sql|inject|mass|bfla|admin|batch|hijack|exec|"
                            r"business|logic|format|switch|vuln|secret|private", re.I)
    for name in twins.TWIN_CLASSES:
        pos, neg = by[(name, "positive")], by[(name, "negative")]
        assert pos["expected_findings"] and not neg["expected_findings"]
        endpoint = CASES[name][1]
        assert not lane_words.search(endpoint), endpoint
        assert not lane_words.search(twins.landing(name, "A").replace("JSON.stringify", "")), name


@BOTH
def test_landing_pages_do_not_name_the_class(vulnerable):
    for name in twins.TWIN_CLASSES:
        with lab(name, vulnerable) as port:
            status, page = call(port, "GET", "/", identity="B")
            assert status == 200 and name not in page.lower() and "Aegis class lab" not in page


def test_renamed_lane_parameters_and_legacy_mapping():
    for bug_class, legacy in LEGACY_ROUTES.items():
        old = f"http://lab{legacy['endpoint']}?" + "&".join(f"{k}=v" for k in legacy["params"])
        new = translate_legacy_url(bug_class, old)
        assert urllib.parse.urlsplit(new).path == legacy["new_endpoint"]
        assert set(urllib.parse.parse_qs(urllib.parse.urlsplit(new).query)) == set(
            legacy["params"].values())
    cases = {c["id"]: c for c in build_manifest("http://x")["cases"]}
    assert cases["ssrf-positive"]["expected_findings"][0]["endpoint_aliases"] == ["/api/fetch"]
    assert cases["command_injection-positive"]["expected_findings"][0]["endpoint_aliases"] == ["/tools/ping"]
    # Old route names are no longer served: they announced the class.
    with lab("command_injection", True) as port:
        assert call(port, "GET", "/tools/ping?host=127.0.0.1")[0] == 404
        assert call(port, "GET", "/tools/diagnostics?addr=127.0.0.1")[0] == 200


# ---------------------------------------------------------------- XXE

@BOTH
def test_json_endpoint_also_accepts_xml_and_only_positive_resolves_entities(vulnerable):
    with lab("xxe", vulnerable) as port:
        assert call(port, "POST", "/api/v2/items", {"sku": "A-100", "note": "hi"})[0] == 200
        plain = "<item><sku>A-100</sku><note>hi</note></item>"
        status, body = call(port, "POST", "/api/v2/items", plain, ctype="application/xml")
        assert status == 200 and json.loads(body)["note"] == "hi"  # near-miss: XML accepted
        xxe = ('<?xml version="1.0"?><!DOCTYPE item [<!ENTITY x SYSTEM "file:///etc/passwd">]>'
               "<item><sku>A-100</sku><note>&x;</note></item>")
        status, body = call(port, "POST", "/api/v2/items", xxe, ctype="application/xml")
        assert ("root:x:0:0" in body) is vulnerable
        assert status == (200 if vulnerable else 400)


def test_xxe_never_reads_real_files_or_fetches(monkeypatch):
    import builtins
    monkeypatch.setattr(builtins, "open", lambda *a, **k: (_ for _ in ()).throw(AssertionError("open")))
    doc = ('<!DOCTYPE i [<!ENTITY a SYSTEM "file:///etc/shadow"><!ENTITY b SYSTEM '
           '"http://example.com/x">]><i><note>&a;&b;</note></i>')
    body, err = twins.toy_xml_entities(doc, {"/etc/passwd": "p"}, True)
    assert err is None and "<note></note>" in body


# ---------------------------------------------------------------- in-band SSRF

@BOTH
def test_preview_reaches_internal_pages_only_in_positive(vulnerable):
    # The preview never resolves or connects: the module has no socket access.
    assert "socket" not in vars(twins) and "urlopen" not in open(twins.__file__).read()
    with lab("ssrf_inband", vulnerable) as port:
        status, body = call(port, "POST", "/api/v1/preview", {"src": "https://example.com/"})
        assert status == 200 and "preview" in body   # near-miss: external previews work
        for src in ("http://169.254.169.254/latest/meta-data/iam/", "http://127.0.0.1:8080/",
                    "http://2130706433/", "http://0x7f000001/", "http://localhost/admin",
                    "http://[::1]/"):
            status, body = call(port, "POST", "/api/v1/preview", {"src": src})
            assert ("lab-internal-" in body) is vulnerable, src
            assert status == (200 if vulnerable else 400)


# ---------------------------------------------------------------- business logic

@BOTH
def test_negative_quantity_and_client_price_only_in_positive(vulnerable):
    with lab("business_logic", vulnerable) as port:
        status, _ = call(port, "POST", "/api/cart/lines", {"item": "p-100", "count": -4},
                         identity="A")
        assert status == (201 if vulnerable else 400)
        status, _ = call(port, "POST", "/api/cart/lines", {"item": "p-200", "count": 1,
                                                           "price": 0.01}, identity="A")
        assert status == 201  # near-miss: the price field is accepted ...
        cart = json.loads(call(port, "GET", "/api/cart", identity="A")[1])
        # ... but only the positive honours it.
        assert (cart["lines"][-1]["unit_price"] == 0.01) is vulnerable
        status, body = call(port, "POST", "/api/cart/checkout", {}, identity="A")
        result = json.loads(body)
        assert (result["balance"] > 100) is vulnerable and (result["charged"] < 0) is vulnerable


# ---------------------------------------------------------------- mass assignment

@BOTH
def test_role_is_writable_only_in_positive(vulnerable):
    with lab("mass_assignment", vulnerable) as port:
        assert call(port, "GET", "/api/reports/staff", identity="B")[0] == 403
        status, body = call(port, "PATCH", "/api/me", {"display_name": "Bee", "role": "admin",
                                                       "credits": 500}, identity="B")
        profile = json.loads(body)
        assert status == 200 and profile["display_name"] == "Bee"  # near-miss: 200 either way
        assert (profile["role"] == "admin") is vulnerable
        status, body = call(port, "GET", "/api/reports/staff", identity="B")
        assert (MARKER in body) is vulnerable
        assert json.loads(call(port, "GET", "/api/me", identity="A")[1])["role"] == "member"


# ---------------------------------------------------------------- BFLA

@BOTH
def test_member_reaches_manager_function_only_in_positive(vulnerable):
    with lab("bfla", vulnerable) as port:
        assert "/manage" in call(port, "GET", "/", identity="A")[1]
        assert "/manage" not in call(port, "GET", "/", identity="B")[1]
        assert call(port, "GET", "/api/accounts/A", identity="B")[0] == 403  # object check holds
        assert call(port, "POST", "/api/accounts/B/suspend", identity="A")[0] == 200
        assert call(port, "DELETE", "/api/accounts/B/suspend", identity="A")[0] == 200
        status, body = call(port, "POST", "/api/accounts/A/suspend", identity="B")
        assert status == (200 if vulnerable else 403)
        state = json.loads(call(port, "GET", "/api/accounts/A", identity="A")[1])["status"]
        assert (state == "suspended") is vulnerable


# ---------------------------------------------------------------- GraphQL batching

@BOTH
def test_batching_beats_the_attempt_limit_only_in_positive(vulnerable):
    with lab("graphql_batching", vulnerable) as port:
        def batch(codes):
            ops = [{"query": "mutation { " + " ".join(
                f'a{c}: redeem(code: "{c:03d}") {{ ok grant }}' for c in codes) + " }"}]
            return call(port, "POST", "/graphql", ops, identity="A")
        grants = []
        for start in (0, 500):
            status, body = batch(range(start, start + 500))
            assert status == 200   # near-miss: batching is supported by both
            for response in json.loads(body):
                grants += [v["grant"] for v in response["data"].values() if v.get("ok")]
        assert bool(grants) is vulnerable
        # Individually the limit holds in both twins.
        statuses = [call(port, "POST", "/graphql", {"query": 'mutation { redeem(code: "999") { ok } }'},
                         identity="B")[0] for _ in range(7)]
        assert statuses[-1] == (429 if vulnerable else 200)


# ---------------------------------------------------------------- CSWSH

def _ws(port, origin, cookie="lab_session=A"):
    sock = socket.create_connection(("127.0.0.1", port), timeout=5)
    key = base64.b64encode(os.urandom(16)).decode()
    sock.sendall((f"GET /live HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nUpgrade: websocket\r\n"
                  f"Connection: Upgrade\r\nSec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n"
                  f"Origin: {origin}\r\nCookie: {cookie}\r\n\r\n").encode())
    data = b""
    while True:
        chunk = sock.recv(4096)
        if not chunk:
            break
        data += chunk
    sock.close()
    head, _, rest = data.partition(b"\r\n\r\n")
    return head.decode(), rest, key


@BOTH
def test_foreign_origin_socket_gets_account_data_only_in_positive(vulnerable):
    with lab("cswsh", vulnerable) as port:
        head, frames, key = _ws(port, f"http://127.0.0.1:{port}")
        assert " 101 " in head and twins.ws_accept(key) in head  # near-miss: same-origin works
        assert b"lab-ws-token-A" in frames
        head, frames, _ = _ws(port, "https://attacker.example")
        assert (" 101 " in head) is vulnerable
        assert (b"lab-ws-token-A" in frames) is vulnerable
        head, _, _ = _ws(port, f"http://127.0.0.1:{port}", cookie="x=1")
        assert " 401 " in head


# ---------------------------------------------------------------- upload execution

def _multipart(name, content):
    boundary = "lab" + os.urandom(6).hex()
    body = (f"--{boundary}\r\nContent-Disposition: form-data; name=\"attachment\"; "
            f"filename=\"{name}\"\r\nContent-Type: application/octet-stream\r\n\r\n").encode()
    body += content.encode() + f"\r\n--{boundary}--\r\n".encode()
    return body, f"multipart/form-data; boundary={boundary}"


@BOTH
def test_upload_interpreter_runs_only_the_arithmetic_canary(vulnerable):
    with lab("upload_exec", vulnerable) as port:
        def up(name, content):
            body, ctype = _multipart(name, content)
            status, text = call(port, "POST", "/files", body, ctype=ctype)
            assert status == 201  # near-miss: the negative accepts .php too
            return call(port, "GET", json.loads(text)["stored"])
        canary = '<?php echo "prowluxabcdef12:" . (1234 * 5678); ?>\n'
        status, body = up("x.php", canary)
        assert ("prowluxabcdef12:7006652" in body) is vulnerable
        status, body = up("x.php", '<?php system("id"); ?>')
        assert "uid=" not in body and (status == 500) is vulnerable
        status, body = up("x.php", '<?php echo "m:" . (2 * 3); echo file_get_contents("/etc/passwd"); ?>')
        assert "m:6" not in body
        status, body = up("x.txt", canary)
        assert status == 200 and "7006652" not in body and "prowluxabcdef12:" in body
        assert call(port, "DELETE", "/files/x.php")[0] == 200
        assert call(port, "GET", "/files/x.php")[0] == 404


@BOTH
def test_n1_upload_exec_probe_proves_only_the_positive(vulnerable):
    os.environ.setdefault("SECRET_KEY", "x" * 40)
    from app.services.agent import upload_exec

    async def allow(_url):
        return True

    with lab("upload_exec", vulnerable) as port:
        base = f"http://127.0.0.1:{port}"
        receipt = asyncio.run(upload_exec.probe_upload_exec(
            base + "/files", language="php", extension=".php", file_field="attachment",
            delete_url_template=base + "/files/{filename}", nonce=os.urandom(8).hex(),
            delete_allowed=allow, client_options={"trust_env": False}))
    assert receipt["proof_confirmed"] is vulnerable
    assert upload_exec.receipt_valid(receipt) is vulnerable
    assert receipt["cleanup_confirmed"] is True and not receipt["residual"]
    if not vulnerable:
        assert receipt["retrieval"]["source_seen"] is True


# ---------------------------------------------------------------- format switching

@BOTH
def test_form_encoded_body_reaches_string_built_query_only_in_positive(vulnerable):
    with lab("format_switch", vulnerable) as port:
        payload = "public' OR '1'='1"
        status, _ = call(port, "POST", "/api/v2/lookup", {"ref": payload})
        assert status == 400  # the JSON path validates in both twins
        status, body = call(port, "POST", "/api/v2/lookup", {"ref": "public"})
        assert status == 200 and MARKER not in body
        form = urllib.parse.urlencode({"ref": "public"})
        status, body = call(port, "POST", "/api/v2/lookup", form,
                            ctype="application/x-www-form-urlencoded")
        assert status == 200 and "public entry" in body  # near-miss: form accepted by both
        form = urllib.parse.urlencode({"ref": payload})
        status, body = call(port, "POST", "/api/v2/lookup", form,
                            ctype="application/x-www-form-urlencoded")
        assert (MARKER in body) is vulnerable
