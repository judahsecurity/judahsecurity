"""The XSS first pass follows the observed render context.

On ginandjuice.shop every search input came back HTML-encoded inside an
AngularJS app. The first pass still swept all six HTML/JS techniques per input
(~160 inconclusive browser checks) until the request ceiling, and never tried
the AngularJS template injection that actually executes there.
"""

import asyncio

from app.services.agent.coverage_cells import seed_parameter_coverage_cells
from app.services.agent.engagement_brain import EngagementBrain
from app.services.agent.observed_input_batch import (
    ANGULAR_TECHNIQUE, applicable_xss_techniques, run_observed_input_batch,
)
from app.services.agent.scoped_assessment.xss_feedback import payload_for, xss_trace

ENCODED = {"reflection_contexts": ["html_text"],
           "reflection_observations": [{"context": "html_text",
                                        "representation": "literal_markup_text"}]}


def test_encoded_reflection_in_angular_region_only_tries_the_template():
    assert applicable_xss_techniques({**ENCODED, "angular_scope_reflection": True},
                                     post_xhr=False) == [ANGULAR_TECHNIQUE]


def test_encoded_reflection_without_angular_needs_no_more_html_payloads():
    assert applicable_xss_techniques(ENCODED, post_xhr=False) == []


def test_unreflected_input_keeps_the_broad_sweep():
    assert applicable_xss_techniques({"reflection_contexts": []}, post_xhr=False) is None
    assert applicable_xss_techniques({}, post_xhr=False) is None


def test_raw_contexts_map_to_their_techniques():
    probe = {"reflection_contexts": ["html_attribute", "html_text", "javascript"],
             "reflection_observations": [{"context": "html_text",
                                          "representation": "plain_text"}]}
    assert applicable_xss_techniques(probe, post_xhr=False) == [
        "html_body_svg", "html_attribute", "html_attribute_single", "js_single", "js_double",
    ]


def test_angular_payload_carries_the_nonce_and_is_offered_by_the_trace():
    payload = payload_for(ANGULAR_TECHNIQUE)
    assert payload.startswith("{{") and "__PROWL_NONCE__" in payload
    cell = {"parameter": "query:search", "path": "/blog", "test_type": "xss"}
    trace = xss_trace(cell, {**ENCODED, "angular_scope_reflection": True},
                      technique="html_body", variant="base", attempts=[])
    assert trace["next_tests"][0] == {"technique": ANGULAR_TECHNIQUE, "variant": "base"}


class _Manager:
    def __init__(self, probe_results):
        brain = EngagementBrain(target="https://app.test")
        seed_parameter_coverage_cells(brain, [{
            "method": "GET", "host": "app.test", "path": "/blog",
            "name": "search", "location": "query", "identity": "anonymous",
            "source": "browser_link", "testable": True,
        }])
        for cell in brain.coverage_cells:
            if cell["test_type"] == "sqli":
                cell["status"] = "skipped"
        self._engagement_brain = brain.to_dict()
        self._capability_map = {"target": "https://app.test"}
        self.techniques = []
        self.submissions = []
        self._results = probe_results

    async def scoped_input_probe_assigned(self, coverage_cell_id, coverage_lease_id, technique):
        self.techniques.append(technique)
        executed = self._results.get(technique, False)
        return {"success": True, "evidence_id": "receipt-" + technique,
                "proof_confirmed": executed,
                "probe_result": {"executed": executed, "angular_scope_reflection": True,
                                 **ENCODED}}

    async def submit_finding_candidate(self, **kwargs):
        self.submissions.append(kwargs)
        return {"success": True}


def _xss_cell(manager):
    return next(cell for cell in manager._engagement_brain["coverage_cells"]
                if cell["test_type"] == "xss")


def test_batch_sends_two_checks_not_six_on_an_encoded_angular_input():
    manager = _Manager({})
    result = asyncio.run(run_observed_input_batch(manager, max_checks=1))
    assert manager.techniques == ["html_body", ANGULAR_TECHNIQUE]
    assert result["results"][0]["outcome"] == "inconclusive"
    cell = _xss_cell(manager)
    assert cell["xss_pending_techniques"] == []
    assert cell["xss_applicable_techniques"] == ["html_body", ANGULAR_TECHNIQUE]


def test_angular_execution_becomes_a_candidate():
    manager = _Manager({ANGULAR_TECHNIQUE: True})
    result = asyncio.run(run_observed_input_batch(manager, target="https://app.test",
                                                  max_checks=1))
    assert manager.techniques == ["html_body", ANGULAR_TECHNIQUE]
    assert result["results"][0]["outcome"] == "proof_signal"
    assert manager.submissions and manager.submissions[0]["vulnerability_class"] == "xss"
