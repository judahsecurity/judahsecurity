"""The benchmark findings sink carries each finding's bound evidence."""

import json

from app.services.agent.finding_evidence import bind_evidence
from app.services.agent.tools import _emit_finding_to_sink, _sink_evidence


def _record(rid, body, *, status=200):
    url = "http://localhost:8080/admin"
    return {
        "id": rid, "kind": "http_exchange", "target": url, "identity": "anonymous",
        "created_at": 1700000000.0, "sha256": "f" * 64, "truncated": False,
        "payload": {
            "request": {"method": "GET", "url": url, "headers": {}, "body": ""},
            "response": {"status": status, "url": url,
                         "headers": {"Content-Type": "text/plain"}, "body": body},
        },
    }


def _metadata():
    records = {"ev1": _record("ev1", "welcome FLAG{abc}"), "ev0": _record("ev0", "login page")}
    meta, added, errors = bind_evidence(
        {}, records,
        [{"evidence_id": "ev0", "role": "baseline", "note": "", "indicator": ""},
         {"evidence_id": "ev1", "role": "proof", "note": "", "indicator": ""}],
    )
    assert added == 2 and not errors
    return meta


def test_sink_evidence_keeps_role_hash_and_recorded_response():
    entries = _sink_evidence(_metadata())
    assert [e["role"] for e in entries] == ["baseline", "proof"]
    proof = entries[1]
    assert proof["evidence_id"] == "ev1"
    assert len(proof["snapshot_sha256"]) == 64
    assert proof["response"].startswith("HTTP/1.1 200")
    assert "FLAG{abc}" in proof["response"]
    assert _sink_evidence(None) == []


def test_sink_evidence_is_capped_per_finding(monkeypatch):
    import app.services.agent.tools as tools

    monkeypatch.setattr(tools, "_SINK_EVIDENCE_MAX_CHARS", 40)
    entries = _sink_evidence(_metadata())
    assert sum(len(e["response"]) for e in entries) <= 40


def test_emit_writes_finding_id_and_evidence(tmp_path, monkeypatch):
    sink = tmp_path / "findings.jsonl"
    monkeypatch.setenv("AEGIS_FINDINGS_SINK", str(sink))
    _emit_finding_to_sink(
        title="Admin panel exposed", description="no auth", severity="high",
        target="http://localhost:8080/admin", host="localhost", finding_id=7,
        evidence_metadata=_metadata(),
    )
    row = json.loads(sink.read_text().strip())
    assert row["finding_id"] == 7
    assert [e["role"] for e in row["evidence"]] == ["baseline", "proof"]


def test_emit_without_evidence_still_writes(tmp_path, monkeypatch):
    sink = tmp_path / "findings.jsonl"
    monkeypatch.setenv("AEGIS_FINDINGS_SINK", str(sink))
    _emit_finding_to_sink(title="t", description="d", severity="low",
                          target="http://localhost/", host="localhost")
    row = json.loads(sink.read_text().strip())
    assert row["evidence"] == [] and row["finding_id"] is None
