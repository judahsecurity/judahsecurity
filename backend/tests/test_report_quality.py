"""Report quality block: verification, retest, bound evidence; CSV and Markdown exports."""

import csv
import io
from types import SimpleNamespace

from app.services.report_service import findings_csv, findings_markdown, finding_quality


def _finding(**kw):
    base = dict(verification_level="exploit_verified", metadata_={
        "retest_status": "reproduced", "retested_at": "2026-12-20",
        "evidence": {"bindings": [{"role": "proof"}, {"role": "baseline"}, {"role": "proof"}]}})
    base.update(kw)
    return SimpleNamespace(**base)


def test_quality_block():
    q = finding_quality(_finding())
    assert q["verification_label"] == "Exploited and independently verified"
    assert q["machine_verified"] and q["evidence_bound"] == 3
    assert q["evidence_roles"] == {"proof": 2, "baseline": 1}
    assert q["retest_status"] == "reproduced"
    bare = finding_quality(SimpleNamespace(verification_level=None, metadata_=None))
    assert bare["verification_label"] == "Not recorded" and bare["evidence_bound"] == 0


def test_csv_escapes_formulas_and_markdown_renders():
    rows = [{"id": 1, "title": '=HYPERLINK("http://x")', "severity": "high", "status": "open",
             "asset": {"value": "shop.test"}, "verification_label": "Unverified candidate",
             "evidence_bound": 0, "description": "d", "proof_of_concept": "curl x"}]
    text = findings_csv(rows)
    parsed = list(csv.reader(io.StringIO(text)))
    assert parsed[0][0] == "id" and parsed[1][1].startswith("'=")
    assert parsed[1][4] == "shop.test"
    md = findings_markdown(rows, "Report")
    assert md.startswith("# Report") and "## [HIGH]" in md and "```\ncurl x\n```" in md
    assert "**Verification:** Unverified candidate" in md
