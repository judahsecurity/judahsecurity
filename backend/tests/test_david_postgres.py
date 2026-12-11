"""David on real Postgres: the migration, JSONB payloads, constraints, and
concurrent lease claims. SQLite (test_david.py) cannot show any of these.

Skipped unless DAVID_PG_TEST_URL points at a disposable database, e.g.
    DAVID_PG_TEST_URL=postgresql://postgres@localhost:55432/david_test
The test drops and recreates the David tables and two stub tables there.
"""

import os
import threading
from datetime import datetime, timedelta
from pathlib import Path

import pytest
from sqlalchemy import create_engine, inspect, text
from sqlalchemy.orm import sessionmaker

PG_URL = os.environ.get("DAVID_PG_TEST_URL")
pytestmark = pytest.mark.skipif(not PG_URL, reason="set DAVID_PG_TEST_URL to run")

MIGRATION = Path(__file__).resolve().parents[2] / "db" / "migrations" / "add_david_exploration.sql"


@pytest.fixture(scope="module")
def engine():
    eng = create_engine(PG_URL, pool_size=12, max_overflow=4)
    with eng.begin() as c:
        c.execute(text(
            "DROP TABLE IF EXISTS david_anchors, david_edges, david_nodes, david_runs CASCADE"
        ))
        # Stand-ins for the platform tables the migration references.
        c.execute(text("CREATE TABLE IF NOT EXISTS organizations (id SERIAL PRIMARY KEY)"))
        c.execute(text("CREATE TABLE IF NOT EXISTS users (id SERIAL PRIMARY KEY)"))
        c.execute(text("INSERT INTO organizations (id) VALUES (1) ON CONFLICT DO NOTHING"))
        c.execute(text("INSERT INTO users (id) VALUES (1) ON CONFLICT DO NOTHING"))
    sql = MIGRATION.read_text()
    for _ in range(2):  # the migration must be safe to re-run
        with eng.begin() as c:
            c.exec_driver_sql(sql)
    yield eng
    eng.dispose()


@pytest.fixture
def Session(engine):
    return sessionmaker(bind=engine)


def test_migration_covers_every_model_column(engine):
    from app.models.david_exploration import DavidAnchor, DavidEdge, DavidNode, DavidRun

    insp = inspect(engine)
    for model in (DavidRun, DavidNode, DavidEdge, DavidAnchor):
        table = model.__table__.name
        have = {c["name"] for c in insp.get_columns(table)}
        want = {c.name for c in model.__table__.columns}
        assert want <= have, f"{table} missing {sorted(want - have)}"
    payload = next(c for c in insp.get_columns("david_nodes") if c["name"] == "payload")
    assert "JSONB" in str(payload["type"]).upper()


def test_graph_store_round_trip_on_postgres(Session):
    from app.services.agent.david import graph_store as gs
    from app.services.agent.david import state as S

    db = Session()
    try:
        run = gs.create_run(db, session_id="pg-s", organization_id=1, user_id=1, objective="x")
        run_id = run.id
        goal = gs.add_node(db, run_id, kind=S.KIND_GOAL,
                           payload={"statement": "Prove IDOR on https://shop.test", "n": 1})
        fact = gs.add_node(db, run_id, kind=S.KIND_FACT, state="confirmed",
                           payload={"summary": "ünïcode ✓", "nested": {"a": [1, 2]}},
                           parents=[goal.id], parent_edge=S.EDGE_DERIVED_FROM)
        # Same edge twice: the unique constraint must not surface as an error.
        gs.add_edge(db, run_id, goal.id, fact.id, S.EDGE_YIELDS)
        gs.add_edge(db, run_id, goal.id, fact.id, S.EDGE_YIELDS)
        gs.anchor_node(db, run_id, fact.id, 42)
        gs.anchor_node(db, run_id, fact.id, 42)
        gs.update_node_state(db, run_id, goal.id, S.GOAL_MET,
                             payload_updates={"proven_by_node_id": fact.id})
        goal_id, fact_id = goal.id, fact.id
    finally:
        db.close()

    db = Session()
    try:
        g = gs.get_node(db, run_id, goal_id)
        assert g.state == S.GOAL_MET
        assert g.payload["proven_by_node_id"] == fact_id and g.payload["n"] == 1
        f = gs.get_node(db, run_id, fact_id)
        assert f.payload["nested"] == {"a": [1, 2]}
        assert f.payload["summary"] == "ünïcode ✓"
        assert gs.anchored_asset_ids(db, run_id) == [42]
        snap = gs.graph_snapshot(db, run_id)
        yields = [e for e in snap["edges"] if e["type"] == S.EDGE_YIELDS]
        assert len(yields) == 1
    finally:
        db.close()


def test_concurrent_claims_never_double_lease(Session):
    from app.services.agent.david import graph_store as gs
    from app.services.agent.david import state as S

    db = Session()
    try:
        run = gs.create_run(db, session_id="pg-race", organization_id=1, user_id=1, objective="x")
        run_id = run.id
        intents = [gs.add_node(db, run_id, kind=S.KIND_INTENT, payload={"summary": f"i{i}"}).id
                   for i in range(3)]
    finally:
        db.close()

    workers = 10
    barrier = threading.Barrier(workers)
    claims, errors = [], []
    lock = threading.Lock()

    def worker(n):
        s = Session()
        try:
            barrier.wait()
            while True:
                node = gs.claim_next_intent(s, run_id, owner=f"w{n}")
                if node is None:
                    return
                with lock:
                    claims.append((node.id, f"w{n}", node.unclaim_token))
        except Exception as exc:  # pragma: no cover - surfaced below
            errors.append(exc)
        finally:
            s.close()

    threads = [threading.Thread(target=worker, args=(n,)) for n in range(workers)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(30)

    assert not errors, errors
    assert sorted(c[0] for c in claims) == sorted(intents)  # each exactly once

    db = Session()
    try:
        for node_id, owner, token in claims:
            row = gs.get_node(db, run_id, node_id)
            assert row.owner == owner and row.unclaim_token == token
            assert row.state == S.INTENT_RUNNING
    finally:
        db.close()


def test_expired_lease_is_reclaimed_and_stale_owner_rejected(Session):
    from app.services.agent.david import graph_store as gs
    from app.services.agent.david import state as S

    db = Session()
    try:
        run = gs.create_run(db, session_id="pg-exp", organization_id=1, user_id=1, objective="x")
        run_id = run.id
        gs.add_node(db, run_id, kind=S.KIND_INTENT, payload={"summary": "i"})
        first = gs.claim_next_intent(db, run_id, owner="dead")
        old_token = first.unclaim_token
        first.heartbeat = datetime.utcnow() - timedelta(seconds=gs.LEASE_TTL_SECONDS + 5)
        db.commit()

        second = gs.claim_next_intent(db, run_id, owner="alive")
        assert second is not None and second.id == first.id and second.owner == "alive"
        assert not gs.finish_intent(db, run_id, first.id, old_token, state=S.INTENT_DONE)
        assert gs.finish_intent(db, run_id, second.id, second.unclaim_token, state=S.INTENT_DONE)
    finally:
        db.close()
