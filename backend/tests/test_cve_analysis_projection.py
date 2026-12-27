"""The CVE intel record must retain the same structured facts as Quick Lookup."""

import unittest

from app.services.cve_analysis_projection import normalize_oracle_cve_analysis


class CveAnalysisProjectionTests(unittest.TestCase):
    def test_preserves_exploitability_brief_and_verification_conditions(self):
        result = normalize_oracle_cve_analysis("CVE-2026-105519", {
            "analysis_status": "complete",
            "analysis": {
                "attack_path_class": "exploit_public_facing",
                "analyst_brief": {
                    "what_is_it": "IIS can misinterpret a path.",
                    "real_world_likelihood": "Depends on application configuration.",
                    "affected_if": "A protected endpoint uses the affected authorization path.",
                    "exploitability_score": 3.0,
                    "exploitability_tier": "moderate",
                },
                "preconditions": [{
                    "id": "url-authorization",
                    "description": "A protected endpoint uses configuration-based authorization",
                    "severity": "blocker",
                    "verification_method": "Inspect effective application configuration",
                }],
            },
            "exploitation": {"in_kev_sources": ["cisa_kev"], "metasploit_available": False},
        })

        self.assertEqual(result["analyst_brief"]["exploitability_score"], 3.0)
        self.assertEqual(result["preconditions"][0]["severity"], "blocker")
        self.assertEqual(result["preconditions"][0]["verification_method"], "Inspect effective application configuration")
        self.assertEqual(result["exploitation_evidence"]["in_kev_sources"], ["cisa_kev"])

    def test_does_not_turn_missing_configuration_into_a_verdict(self):
        result = normalize_oracle_cve_analysis("CVE-2026-105519", {
            "analysis": {"analyst_brief": {"exploitability_score": 0, "affected_if": []},
                         "preconditions": [{"id": "missing-description"}]},
            "exploitation": {},
        })

        self.assertIsNone(result["analyst_brief"])
        self.assertEqual(result["preconditions"], [])
        self.assertNotIn("applicability", result)


if __name__ == "__main__":
    unittest.main()
