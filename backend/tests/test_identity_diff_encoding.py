"""Upstream #1470: identity diff compares gzip/deflate bodies after decoding them."""

import base64
import gzip
import json
import zlib

from app.services.agent import identity_diff
from app.services.agent.finding_evidence import decode_stored_body
from app.services.agent.identity_diff import diff_records

BODY = json.dumps({"id": 7, "owner": "alice", "items": list(range(20))})


def _raw_deflate(data: bytes) -> bytes:
    c = zlib.compressobj(wbits=-zlib.MAX_WBITS)
    return c.compress(data) + c.flush()


def _record(body, encoding="", identity="alice", stored="latin1"):
    if isinstance(body, bytes):
        body = base64.b64encode(body).decode() if stored == "b64" else body.decode("latin-1")
    headers = {"Content-Type": "application/json"}
    if encoding:
        headers["Content-Encoding"] = encoding
    return {"kind": "http_exchange", "payload": {
        "request": {"method": "GET", "url": "https://t.example/api/7", "identity": identity},
        "response": {"status": 200, "headers": headers, "body": body},
    }}


def test_gzip_vs_plain_compares_equal():
    out = diff_records(_record(gzip.compress(BODY.encode()), "gzip"), _record(BODY, identity="bob"))
    assert out["body_equal"] is True
    assert out["decoded_encodings"] == ["gzip"]


def test_zlib_deflate_vs_raw_deflate_compare_equal():
    a = _record(zlib.compress(BODY.encode()), "deflate")
    b = _record(_raw_deflate(BODY.encode()), "deflate", identity="bob", stored="b64")
    out = diff_records(a, b)
    assert out["body_equal"] is True
    assert out["changed_json_fields"] == []


def test_raw_deflate_difference_is_reported():
    other = json.dumps({"id": 7, "owner": "bob", "items": list(range(20))})
    out = diff_records(_record(_raw_deflate(BODY.encode()), "deflate"),
                       _record(_raw_deflate(other.encode()), "deflate", identity="bob"))
    assert out["body_equal"] is False
    assert out["changed_json_fields"] == ["owner"]


def test_header_says_gzip_but_body_stored_decoded():
    out = diff_records(_record(BODY, "gzip"), _record(BODY, "gzip", identity="bob"))
    assert out["body_equal"] is True
    assert "decoded_encodings" not in out


def test_decoder_is_bounded(monkeypatch):
    bomb = gzip.compress(b"A" * (3 * 1024 * 1024))
    text, note, complete = decode_stored_body(bomb.decode("latin-1"), {"Content-Encoding": "gzip"},
                                              max_bytes=64 * 1024)
    assert len(text) == 64 * 1024 and complete is False and "size cap" in note
    monkeypatch.setattr(identity_diff, "MAX_DECODED_BYTES", 1024)
    out = diff_records(_record(bomb, "gzip"), _record(bomb, "gzip", identity="bob"))
    assert "body_equal" not in out
    assert any("inflates past" in item for item in out["limitations"])


def test_binary_body_is_not_compared():
    out = diff_records(_record(gzip.compress(b"\x00\x01\x02"), "gzip"),
                       _record(gzip.compress(b"\x00\x01\x02"), "gzip", identity="bob"))
    assert "body_equal" not in out
    assert any("binary" in item for item in out["limitations"])


def test_finding_evidence_still_decodes_the_same():
    from app.services.agent.finding_evidence import decoded_response_body

    snapshot = {"content": {"kind": "http", "request": {}, "response": {
        "headers": {"Content-Encoding": "deflate"},
        "body": _raw_deflate(b"hello world").decode("latin-1")}}}
    assert decoded_response_body(snapshot) == ("hello world", "deflate decoded")
