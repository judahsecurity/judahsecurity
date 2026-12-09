"""The severity worker must not stall on findings whose metadata holds NULs."""

from sqlalchemy.dialects import postgresql

from app.models.vulnerability import _contains_nul, scrub_nul


def test_scrub_nul_removes_nuls_everywhere():
    raw = {"http_response": "mode=block\n\nPK\x03\x04\x00\x00", "list": ["a\x00b", {"k\x00": 1}], "n": 3}
    clean = scrub_nul(raw)
    assert clean == {"http_response": "mode=block\n\nPK\x03\x04", "list": ["ab", {"k": 1}], "n": 3}
    assert not _contains_nul(clean)
    assert scrub_nul("plain") == "plain"


def test_worker_selection_never_parses_metadata_json(monkeypatch):
    """Postgres 15 decodes every JSON string on -> / ->>, so a single \\u0000
    anywhere failed the whole selection. The query must only text-cast metadata."""
    import app.services.severity_evaluation as se

    captured = {}

    class FakeQuery:
        def __init__(self, *a):
            pass

        def filter(self, *clauses):
            captured["sql"] = " AND ".join(
                str(c.compile(dialect=postgresql.dialect(), compile_kwargs={"literal_binds": True})) for c in clauses
            )
            return self

        def order_by(self, *a):
            return self

        def limit(self, *a):
            return self

        def all(self):
            return []

    class FakeSession:
        def query(self, *a):
            return FakeQuery()

        def close(self):
            pass

    se.run_dirty_batch(lambda: FakeSession(), 10)
    sql = captured["sql"]
    assert "->" not in sql, sql
    assert "CAST(vulnerabilities.metadata AS TEXT)" in sql
    assert se.EVALUATOR_VERSION in sql
    assert "sev_evaluated_at IS NULL" in sql
