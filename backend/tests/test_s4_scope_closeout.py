"""s4: scope close-out (services with no unscoped fallback, legacy discovery
assets re-checked, nuclei network templates on pinned addresses)."""

import ast
from pathlib import Path

APP = Path(__file__).resolve().parents[1] / "app"


def _calls_inside_with(tree, func_name, ctx_marker):
    """Calls to ``func_name`` and whether each sits inside a ``with`` whose
    context expression mentions ``ctx_marker``."""
    out = []

    def visit(node, held):
        if isinstance(node, (ast.With, ast.AsyncWith)):
            text = " ".join(ast.unparse(i.context_expr) for i in node.items)
            held = held or ctx_marker in text
        if isinstance(node, ast.Call) and getattr(node.func, "id", None) == func_name:
            out.append((node.lineno, held))
        for child in ast.iter_child_nodes(node):
            visit(child, held)

    visit(tree, False)
    return out


def test_worker_llm_red_team_scan_runs_under_the_org_scope():
    tree = ast.parse((APP / "workers" / "scanner_worker.py").read_text())
    handler = next(n for n in ast.walk(tree) if isinstance(n, ast.AsyncFunctionDef)
                   and n.name == "handle_llm_red_team")
    calls = _calls_inside_with(handler, "run_scan", "_org_platform_scope")
    assert calls and all(held for _line, held in calls), calls


def test_agent_llm_red_team_tool_runs_under_the_run_policy():
    tree = ast.parse((APP / "services" / "agent" / "tools.py").read_text())
    tool = next(n for n in ast.walk(tree) if isinstance(n, ast.AsyncFunctionDef)
                and n.name == "execute_llm_red_team")
    calls = _calls_inside_with(tool, "run_scan", "_platform_fetch_policy")
    assert calls and all(held for _line, held in calls), calls


# ---------------------------------------------------------------------------
# item 3: legacy discovery assets re-checked once, never deleted
# ---------------------------------------------------------------------------

import pytest  # noqa: E402

from _tenancy_harness import make_session  # noqa: E402
from app.models.asset import Asset, AssetType  # noqa: E402
from app.models.organization import Organization  # noqa: E402
from app.services import legacy_scope_recheck, platform_audit  # noqa: E402

ORG_A, ORG_B = 1, 2


@pytest.fixture()
def legacy(monkeypatch):
    _engine, factory = make_session()
    db = factory()
    db.add_all([Organization(id=ORG_A, name="A", is_active=True),
                Organization(id=ORG_B, name="B", is_active=True)])
    db.flush()

    def add(value, kind=AssetType.SUBDOMAIN, source=None, org=ORG_A, parent=None, in_scope=True):
        row = Asset(name=value[:255], value=value, asset_type=kind, organization_id=org,
                    discovery_source=source, parent_id=parent, in_scope=in_scope, metadata_={})
        db.add(row)
        db.flush()
        return row

    rows = {
        "root": add("org-a.test", AssetType.DOMAIN),
        "partner": add("partner.net", AssetType.DOMAIN),  # added by a person
        # tldfinder before m3: another TLD nobody approved
        "tld_out": add("org-a.co.uk", AssetType.DOMAIN, "tldfinder"),
        # tldfinder under an in-scope domain: stays
        "tld_in": add("tld.org-a.test", source="tldfinder"),
        # also an in-scope asset a person added (another type): stays
        "tld_shared": add("shared.example", source="tldfinder"),
        "shared_manual": add("shared.example", AssetType.DOMAIN),
        # Android ingest before q3
        "apk_meta": add("metadata.google.internal", source="android_surface"),
        "apk_api": add("https://api.thirdparty.net/v1/login", AssetType.API_ENDPOINT,
                       "android_surface"),
        "apk_in": add("https://api.org-a.test/v2", AssetType.API_ENDPOINT, "android_surface"),
        "org_b_tld": add("org-b.co.uk", AssetType.DOMAIN, "tldfinder", org=ORG_B),
    }
    rows["child_auto"] = add("www.org-a.co.uk", source="subfinder", parent=rows["tld_out"].id)
    rows["grandchild"] = add("api.www.org-a.co.uk", source="dns_enumeration",
                             parent=rows["child_auto"].id)
    rows["child_manual"] = add("mail.org-a.co.uk", parent=rows["tld_out"].id)
    add("org-b.test", AssetType.DOMAIN, org=ORG_B)
    db.commit()
    audits = []
    monkeypatch.setattr(platform_audit, "record", lambda action, **kw: audits.append((action, kw)))
    yield db, factory, rows, audits
    db.close()


def _scope_of(db, rows):
    for row in rows.values():
        db.refresh(row)
    return {k: v.in_scope for k, v in rows.items()}


def test_legacy_assets_outside_the_scope_are_marked_not_deleted(legacy):
    db, factory, rows, audits = legacy
    count = db.query(Asset).count()
    totals = legacy_scope_recheck.run_startup_check(factory)
    assert db.query(Asset).count() == count  # nothing deleted
    state = _scope_of(db, rows)
    assert state["tld_out"] is False and state["apk_meta"] is False and state["apk_api"] is False
    assert state["child_auto"] is False and state["grandchild"] is False
    assert state["org_b_tld"] is False  # org B has no .co.uk either
    for key in ("root", "partner", "tld_in", "tld_shared", "shared_manual", "apk_in",
                "child_manual"):
        assert state[key] is True, key
    note = rows["tld_out"].metadata_["scope_note"]
    assert "tldfinder" in note and "org-a.co.uk" not in rows["tld_in"].metadata_.get("scope_note", "")
    assert rows["tld_in"].metadata_[legacy_scope_recheck.MARKER]["result"] == "kept"
    demoted = sorted(kw["target"] for a, kw in audits
                     if a == "asset.legacy_scope_recheck.marked_out_of_scope")
    assert demoted == sorted(["org-a.co.uk", "metadata.google.internal",
                              "https://api.thirdparty.net/v1/login", "www.org-a.co.uk",
                              "api.www.org-a.co.uk", "org-b.co.uk"])
    assert totals["demoted"] == 6


def test_legacy_recheck_is_idempotent_and_respects_a_person(legacy):
    db, factory, rows, audits = legacy
    legacy_scope_recheck.run_startup_check(factory)
    first = len(audits)
    again = legacy_scope_recheck.run_startup_check(factory)
    assert again["checked"] == 0 and len(audits) == first
    # a person sets one back in scope: the next start leaves it alone
    db.refresh(rows["tld_out"])
    rows["tld_out"].in_scope = True
    db.commit()
    legacy_scope_recheck.run_startup_check(factory)
    db.refresh(rows["tld_out"])
    assert rows["tld_out"].in_scope is True and len(audits) == first


def test_legacy_recheck_defers_on_unreadable_or_transient_scope(legacy, monkeypatch):
    db, factory, rows, audits = legacy
    from app.services import roe_service

    monkeypatch.setattr(roe_service, "load_roe", lambda db, org: {"enabled": True})
    stats = legacy_scope_recheck.run_startup_check(factory)
    assert stats["demoted"] == 0 and stats["deferred"] > 0 and audits == []
    assert all(legacy_scope_recheck.MARKER not in (r.metadata_ or {})
               for r in (db.refresh(x) or x for x in rows.values()))
    from app.services import target_scope

    def boom(*a, **k):
        raise RuntimeError("rules unavailable")

    monkeypatch.setattr(target_scope.OrgTargetScope, "load", classmethod(lambda cls, *a, **k: boom()))
    stats = legacy_scope_recheck.run_startup_check(factory)
    assert stats["demoted"] == 0 and audits == []
    monkeypatch.undo()
    monkeypatch.setattr(platform_audit, "record", lambda action, **kw: audits.append((action, kw)))
    assert legacy_scope_recheck.run_startup_check(factory)["demoted"] == 6


def test_legacy_recheck_is_wired_at_startup_off_the_event_loop():
    source = (APP / "main.py").read_text()
    assert "LEGACY_DISCOVERY_SCOPE_STARTUP_CHECK" in source
    assert "asyncio.to_thread(_legacy_scope_check)" in source
