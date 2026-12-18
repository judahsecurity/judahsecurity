"""q1: Brotli bodies are decoded for evidence checks (bounded).

Before q1 a ``Content-Encoding: br`` body was "not decoded; checked as
stored", so indicator and quote checks failed on recorded Brotli responses.
"""

import base64

import pytest

from app.services.agent import finding_evidence
from app.services.agent.finding_evidence import decode_stored_body

brotli = pytest.importorskip("brotli")

HTML = "<html><body><h1>Order 4242 for alice@example.test</h1></body></html>"


def test_brotli_body_stored_as_latin1_or_base64_is_decoded():
    raw = brotli.compress(HTML.encode())
    for stored in (raw.decode("latin-1"), base64.b64encode(raw).decode()):
        text, note, complete = decode_stored_body(stored, {"Content-Encoding": "br"})
        assert text == HTML and note == "br decoded" and complete is True


def test_decoded_text_with_a_br_header_is_used_as_stored():
    text, note, complete = decode_stored_body(HTML, {"content-encoding": "br"})
    assert text == HTML and note == "stored decoded" and complete is True


def test_brotli_output_is_capped():
    bomb = brotli.compress(b"A" * (2 * 1024 * 1024))
    text, note, complete = decode_stored_body(bomb.decode("latin-1"), {"Content-Encoding": "br"},
                                              max_bytes=64 * 1024)
    assert len(text) == 64 * 1024 and complete is False and "cut at the size cap" in note


def test_truncated_brotli_stream_is_not_taken_as_the_body():
    raw = brotli.compress((HTML * 200).encode())
    out, complete = finding_evidence._unbrotli_bounded(raw[: len(raw) // 2])
    assert out is None and complete is False
