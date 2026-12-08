"""Automatic screenshot sweep: new live assets first, weekly refresh, no pile-ups."""

from datetime import datetime, timedelta

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.models.asset import Asset, AssetStatus, AssetType
from app.models.organization import Organization
from app.models.project_settings import MODULE_SCREENSHOTS, ProjectSettings
from app.models.scan import Scan, ScanStatus, ScanType
from app.models.screenshot import Screenshot, ScreenshotStatus
from app.services import screenshot_automation as auto

NOW = datetime(2026, 12, 8, 12, 0, 0)


@pytest.fixture
def db():
    engine = create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    for model in (Organization, Asset, Screenshot, Scan, ProjectSettings):
        model.__table__.create(engine)
    session = sessionmaker(bind=engine)()
    session.add(Organization(id=1, name="Acme", is_active=True))
    session.commit()
    yield session
    session.close()


def _asset(db, value, *, live=True, in_scope=True, asset_type=AssetType.SUBDOMAIN,
           live_url=None, status=AssetStatus.DISCOVERED):
    asset = Asset(organization_id=1, name=value, value=value, asset_type=asset_type,
                  is_live=live, in_scope=in_scope, live_url=live_url, status=status)
    db.add(asset)
    db.flush()
    return asset


def _shot(db, asset, age, ok=True):
    shot = Screenshot(asset_id=asset.id, url=f"https://{asset.value}",
                      status=ScreenshotStatus.SUCCESS if ok else ScreenshotStatus.FAILED,
                      captured_at=NOW - age)
    db.add(shot)
    db.flush()
    if ok:
        asset.latest_screenshot_id = shot.id
    return shot


def _sweep(db):
    sent = []
    org = db.query(Organization).get(1)
    scan = auto.queue_org_sweep(db, org, lambda s: sent.append(s.id) or True, now=NOW)
    return scan, sent


def test_new_assets_and_weekly_refresh_are_queued(db):
    _asset(db, "new.acme.com", live_url="https://new.acme.com/login")
    _shot(db, _asset(db, "stale.acme.com"), timedelta(days=8))
    _shot(db, _asset(db, "fresh.acme.com"), timedelta(days=2))
    _shot(db, _asset(db, "tried.acme.com"), timedelta(hours=3), ok=False)  # down: retry tomorrow
    _shot(db, _asset(db, "retry.acme.com"), timedelta(hours=30), ok=False)  # down yesterday: retry
    _asset(db, "dead.acme.com", live=False)
    _asset(db, "oos.acme.com", in_scope=False)
    _asset(db, "old.acme.com", status=AssetStatus.ARCHIVED)
    db.commit()

    scan, sent = _sweep(db)

    assert scan is not None and sent == [scan.id]
    assert scan.scan_type == ScanType.SCREENSHOT and scan.status == ScanStatus.PENDING
    assert set(scan.targets) == {
        "https://new.acme.com/login", "https://retry.acme.com", "https://stale.acme.com",
    }
    assert scan.targets[-1] == "https://stale.acme.com"  # new assets before refreshes
    assert scan.config["new_assets"] == 2 and scan.config["refresh_assets"] == 1
    assert scan.config["triggered_by"] == auto.TRIGGERED_BY


def test_does_not_pile_up_behind_an_active_run(db):
    _asset(db, "new.acme.com")
    db.add(Scan(name="running", scan_type=ScanType.SCREENSHOT, organization_id=1,
                status=ScanStatus.RUNNING, targets=[]))
    db.commit()
    assert _sweep(db) == (None, [])


def test_settings_turn_it_off_cap_it_and_disable_refresh(db):
    for i in range(5):
        _asset(db, f"n{i}.acme.com")
    _shot(db, _asset(db, "stale.acme.com"), timedelta(days=30))
    db.commit()

    ProjectSettings.set_config(db, 1, MODULE_SCREENSHOTS, {"enabled": False})
    db.commit()
    assert _sweep(db) == (None, [])

    ProjectSettings.set_config(db, 1, MODULE_SCREENSHOTS, {"enabled": True, "max_per_run": 3})
    db.commit()
    scan, _ = _sweep(db)
    assert len(scan.targets) == 3 and "https://stale.acme.com" not in scan.targets

    scan.status = ScanStatus.COMPLETED
    ProjectSettings.set_config(db, 1, MODULE_SCREENSHOTS, {"max_per_run": 50, "refresh_days": 0})
    db.commit()
    scan, _ = _sweep(db)
    assert "https://stale.acme.com" not in scan.targets


def test_rules_of_engagement_exclusions_are_dropped(db, monkeypatch):
    from app.services import roe_service

    _asset(db, "in.acme.com")
    _asset(db, "excluded.acme.com")
    db.commit()
    monkeypatch.setattr(roe_service, "check_targets", lambda _db, _org, targets, scan_type=None: (
        False, "excluded", [t for t in targets if "excluded" in t]))

    scan, _ = _sweep(db)
    assert scan.targets == ["https://in.acme.com"]
    assert scan.config["out_of_scope_skipped"] == 1


def test_nothing_due_queues_nothing(db):
    _shot(db, _asset(db, "fresh.acme.com"), timedelta(days=1))
    db.commit()
    assert _sweep(db) == (None, [])


def test_sweep_covers_every_active_org(db):
    db.add(Organization(id=2, name="Globex", is_active=True))
    db.add(Organization(id=3, name="Inactive", is_active=False))
    db.flush()
    _asset(db, "a.acme.com")
    db.add(Asset(organization_id=2, name="b.globex.com", value="b.globex.com",
                 asset_type=AssetType.DOMAIN, is_live=True, in_scope=True))
    db.add(Asset(organization_id=3, name="c.ini.com", value="c.ini.com",
                 asset_type=AssetType.DOMAIN, is_live=True, in_scope=True))
    db.commit()

    orgs, urls = auto.run_screenshot_sweep(db, lambda s: True, now=NOW)
    assert (orgs, urls) == (2, 2)
