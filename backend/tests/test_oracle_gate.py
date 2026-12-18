"""Delphi → Oracle hand-off: the Oracle gate (Decision 1) and Delphi's
exploitation facts sent to Oracle as hints."""

import json
from types import SimpleNamespace

import httpx
import pytest

from app.services import oracle_enrichment_service as oracle
from app.services.oracle_enrichment_service import _context_hash, enrich_many, gate_passes
from app.services.oracle_gate import decide, exploitation_hints


def _delphi(priority, *signals):
    return {"delphi": {"priority": priority, "priority_signals": ["cvss_7.5", *signals]}}


def _vuln(cve="CVE-2026-1234", meta=None, app_level=None, **kw):
    app = SimpleNamespace(criticality_level=app_level) if app_level else None
    values = dict(
        id=1, cve_id=cve, title="t", description="d", severity="high", affected_component=None,
        evidence=None, proof_of_concept=None, detection_confidence=None, asset=None,
        business_app_id=None, business_app=app, metadata_=meta or {},
    )
    values.update(kw)
    return SimpleNamespace(**values)


@pytest.mark.parametrize("vuln, run, reason", [
    (_vuln(cve=None), True, "No CVE: deterministic finding analysis"),
    (_vuln(meta={}), True, "Delphi has not scored this finding"),
    (_vuln(meta=_delphi("elevated")), True, "Delphi tier elevated"),
    (_vuln(meta=_delphi("critical")), True, "Delphi tier critical"),
    (_vuln(meta=_delphi("low", "cisa_kev")), True, "Confirmed exploitation: cisa_kev"),
    (_vuln(meta=_delphi("moderate", "mandiant_mtrends")), True, "Confirmed exploitation: mandiant_mtrends"),
    (_vuln(meta=_delphi("low"), app_level=2), True, "Business application tier 2"),
    (_vuln(meta=_delphi("moderate"), app_level=3), False,
     "Delphi tier moderate, no confirmed exploitation, business tier 3"),
    (_vuln(meta=_delphi("none")), False,
     "Delphi tier none, no confirmed exploitation, no business application (assumed tier 3)"),
])
def test_gate_follows_decision_1(vuln, run, reason):
    decision = decide(vuln)
    assert decision.run is run
    assert reason in decision.reasons


def test_gate_lists_every_reason_it_ran():
    decision = decide(_vuln(meta=_delphi("high", "vulncheck_kev", "ransomware_campaign"), app_level=1))
    assert decision.reasons == [
        "Delphi tier high",
        "Confirmed exploitation: ransomware_campaign, vulncheck_kev",
        "Business application tier 1",
    ]
    assert (decision.delphi_tier, decision.business_tier) == ("high", 1)


def test_business_tier_comes_from_the_asset_when_the_finding_has_no_link():
    class Q:
        def __init__(self, app):
            self.app = app

        def filter(self, *_):
            return self

        def first(self):
            return self.app

    db = SimpleNamespace(query=lambda _model: Q(SimpleNamespace(criticality_level=1)))
    vuln = _vuln(meta=_delphi("low"), business_app=None, asset=SimpleNamespace(business_app_id=7))
    assert decide(vuln, db).run is True
    assert decide(_vuln(meta=_delphi("low"), business_app=None, asset=SimpleNamespace(business_app_id=None)), db).run is False


def test_hints_map_delphi_signals_to_oracle_fields():
    vuln = _vuln(meta=_delphi("critical", "cisa_kev", "vulncheck_kev", "ransomware_campaign",
                              "shadowserver_exploited", "kevintel", "fire_insurance_loss",
                              "crowdstrike_gtr", "cvss_9.8"))
    assert exploitation_hints(vuln) == {
        "source": "delphi",
        "in_kev_sources": ["cisa_kev", "vulncheck_kev"],
        "observation_sources": ["kevintel", "shadowserver"],
        "ransomware_associated": True,
        "fire_linked": True,
        "mandiant_mtrends": False,
        "crowdstrike_gtr": True,
    }
    assert exploitation_hints(_vuln(meta=_delphi("high"))) is None  # no confirmed facts
    assert exploitation_hints(_vuln(meta={})) is None


def test_a_new_delphi_fact_invalidates_the_oracle_cache():
    before = _context_hash(_vuln(meta=_delphi("high")), None)
    after = _context_hash(_vuln(meta=_delphi("critical", "cisa_kev")), None)
    tier_only = _context_hash(_vuln(meta=_delphi("critical")), None)
    assert before != after
    assert before == tier_only  # tier alone is not an Oracle input


class _Db:
    def __init__(self):
        self.commits = 0

    def add(self, _obj):
        pass

    def commit(self):
        self.commits += 1

    def refresh(self, _obj):
        pass

    def query(self, _model):  # no business app rows
        return SimpleNamespace(filter=lambda *_: SimpleNamespace(first=lambda: None))


def test_skipped_findings_record_why_and_never_call_oracle(monkeypatch):
    monkeypatch.setattr(oracle, "enrich_vulnerability", lambda *a, **k: pytest.fail("Oracle called"))
    db = _Db()
    low = _vuln(meta=_delphi("low"))
    counts = enrich_many(db, [low], gated=True)
    assert counts["skipped_gate"] == 1
    gate = low.metadata_["oracle_gate"]
    assert gate["ran"] is False and gate["delphi_tier"] == "low"
    assert db.commits == 1  # the skip is saved; nothing else will save it
    assert low.metadata_["delphi"]["priority"] == "low"  # Delphi result kept


def test_ungated_batch_and_passing_findings_reach_oracle(monkeypatch):
    calls = []
    monkeypatch.setattr(oracle, "enrich_vulnerability", lambda db, v, force=False: calls.append(v.id) or {})
    high = _vuln(id=2, meta=_delphi("high"))
    low = _vuln(id=3, meta=_delphi("low"))
    assert enrich_many(_Db(), [high, low], gated=True)["skipped_gate"] == 1
    assert calls == [2]
    assert gate_passes(_Db(), high) is True and high.metadata_["oracle_gate"]["ran"] is True
    calls.clear()
    assert enrich_many(_Db(), [low])["skipped_gate"] == 0  # include_gated / analyst path
    assert calls == [3]


def test_analyze_request_carries_delphi_hints(monkeypatch):
    sent = []

    def handler(request):
        sent.append(json.loads(request.content))
        return httpx.Response(200, json={"finding": {"opes": {"score": 9.0}}, "analysis_status": "complete",
                                         "exploitation": {"hinted_by": ["delphi:cisa_kev"]}})

    real_client = httpx.Client
    monkeypatch.setattr(oracle.httpx, "Client",
                        lambda **kw: real_client(transport=httpx.MockTransport(handler), **kw))
    hints = exploitation_hints(_vuln(meta=_delphi("critical", "cisa_kev")))
    payload = oracle._call_analyze("CVE-2026-1234", {"asset_id": "asm-1"}, hints)
    assert sent[0]["exploitation_hints"]["in_kev_sources"] == ["cisa_kev"]
    assert payload["exploitation_evidence"]["hinted_by"] == ["delphi:cisa_kev"]

    sent.clear()
    oracle._call_analyze("CVE-2026-1234", {"asset_id": "asm-1"})
    assert "exploitation_hints" not in sent[0]


def test_scoring_pipeline_gates_new_findings_but_not_forced_ones(monkeypatch):
    import time

    import app.db.database as database
    from app.services import delphi_enrichment_service, scoring_pipeline

    vulns = {
        10: _vuln(id=10, meta=_delphi("low")),
        11: _vuln(id=11, meta=_delphi("elevated")),
        12: _vuln(id=12, meta=_delphi("low")),
    }

    class Session(_Db):
        def query(self, model):
            if model.__name__ == "Vulnerability":
                holder = {}

                class Q:
                    def filter(self, criterion):
                        holder["id"] = criterion.right.value
                        return self

                    def first(self):
                        return vulns.get(holder["id"])

                return Q()
            return super().query(model)

        def close(self):
            pass

    analyzed = []
    monkeypatch.setattr(database, "SessionLocal", Session)
    monkeypatch.setattr(oracle, "enrich_vulnerability", lambda db, v, force=False: analyzed.append((v.id, force)))
    monkeypatch.setattr(delphi_enrichment_service, "get_delphi_service",
                        lambda: SimpleNamespace(enrich_vulnerability=lambda v: None))

    pipeline = scoring_pipeline.ScoringPipeline(workers=1)
    pipeline.start()
    try:
        pipeline.submit(10)
        pipeline.submit(11)
        pipeline.submit(12, force=True)  # analyst "Analyze" click
        deadline = time.time() + 5
        while len(analyzed) < 2 and time.time() < deadline:
            time.sleep(0.02)
        pipeline._q.join()
    finally:
        pipeline.stop()

    assert sorted(analyzed) == [(11, False), (12, True)]
    assert vulns[10].metadata_["oracle_gate"]["ran"] is False
    assert "oracle_gate" not in vulns[12].metadata_  # forced runs bypass the gate
    assert pipeline.stats()["skipped_gate"] == 1
