"""Negative claims wider than the check behind them are kept, but scoped."""

import pytest

from app.services.agent.hunt_engine import HuntEngine
from app.services.agent.negation_audit import SCOPE_NOTE, audit_negation, scoped_summary


@pytest.mark.parametrize("text, risk_class", [
    ("No SQL injection anywhere in the app", "sqli"),
    ("The application is not vulnerable to XSS", "xss"),
    ("No SSRF found.", "ssrf"),
    ("SQLi is not possible on any parameter", "sqli"),
    ("IDOR was ruled out across the API", "idor"),
    ("Target appears immune to template injection", "ssti"),
])
def test_flags_universal_or_unlocated_negatives(text, risk_class):
    audit = audit_negation(text)
    assert audit.overbroad, text
    assert audit.risk_class == risk_class


@pytest.mark.parametrize("text", [
    "No SQL injection on /catalog parameter category (boolean and time probes)",
    "category= is not vulnerable to SQLi: true/false pages identical",
    "No CSRF token on the login form",            # observation about a defence
    "No SQL error returned for a single quote",   # artefact, not a claim
    "Reflected XSS confirmed on q",               # positive
    "",
])
def test_leaves_located_or_non_claims_alone(text):
    assert not audit_negation(text).overbroad, text


def test_scope_note_is_added_once():
    once = scoped_summary("No XSS")
    assert once.endswith(SCOPE_NOTE)
    assert scoped_summary(once) == once


def _engine():
    async def nothing(*_a, **_k):
        return ""

    return HuntEngine(plan=nothing, run_worker=nothing, overview=lambda _i: "",
                      in_scope=lambda _u: True, specialists=["sqli"], scope_label="s",
                      objective="o")


def test_hunt_keeps_an_overbroad_negative_as_inferred_and_scoped():
    engine = _engine()
    fact = engine.add_fact(summary="No SQL injection anywhere", source="task",
                           confidence="observed", negative=True)
    assert fact.confidence == "inferred"
    assert fact.summary.endswith(SCOPE_NOTE)
    assert engine.summary()["negations_scoped"] == 1


def test_hunt_keeps_a_located_negative_as_observed():
    engine = _engine()
    fact = engine.add_fact(summary="No SQL injection on /catalog parameter category",
                           source="task", confidence="observed", negative=True)
    assert fact.confidence == "observed"
    assert SCOPE_NOTE not in fact.summary
    # Positive facts are never audited.
    positive = engine.add_fact(summary="SQL injection anywhere we looked", source="task",
                               confidence="observed")
    assert positive.confidence == "observed"
