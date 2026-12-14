"""Mobile application assets (T56).

An ``APP`` asset is a coverage-only scope root: it names an application
(platform + bundle id) whose static surface was or will be reviewed, and it
grants no network egress. Its ``value`` is always ``<platform>:<bundle id>``
(``android:com.example.shop``). That form is never a hostname, so host-based
scope checks (session scope, ``in_scope_host``, import scope, egress) can not
mistake a bundle id such as ``com.example.shop`` for a domain.
"""

from __future__ import annotations

import re
from typing import Any, Optional, Tuple

PLATFORMS = ("android", "ios")
_BUNDLE_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_]*(?:[.-][A-Za-z0-9_]+)+$")


class AppAssetError(ValueError):
    pass


def normalize_platform(platform: Any) -> str:
    text = str(platform or "android").strip().lower()
    if text not in PLATFORMS:
        raise AppAssetError(f"platform must be one of {', '.join(PLATFORMS)}")
    return text


def normalize_bundle_id(bundle_id: Any) -> str:
    text = str(bundle_id or "").strip()
    for platform in PLATFORMS:
        if text.lower().startswith(platform + ":"):
            text = text[len(platform) + 1:]
    if not text or len(text) > 255 or not _BUNDLE_RE.match(text):
        raise AppAssetError("bundle_id must look like com.example.app")
    return text


def app_asset_value(platform: Any, bundle_id: Any) -> str:
    return f"{normalize_platform(platform)}:{normalize_bundle_id(bundle_id)}"


def split_app_value(value: Any) -> Tuple[str, str]:
    """``(platform, bundle_id)`` of an app asset value; ``("", "")`` when not one."""
    text = str(value or "").strip()
    head, sep, tail = text.partition(":")
    if not sep or head.lower() not in PLATFORMS:
        return "", ""
    try:
        return head.lower(), normalize_bundle_id(tail)
    except AppAssetError:
        return "", ""


def is_app_asset(asset: Any) -> bool:
    kind = getattr(getattr(asset, "asset_type", None), "value", getattr(asset, "asset_type", None))
    return str(kind or "").upper() == "APP"


def upsert_app_asset(db: Any, organization_id: int, *, bundle_id: str, platform: str = "android",
                     app_name: Optional[str] = None, metadata: Optional[dict] = None,
                     discovery_source: str = "android_surface") -> Tuple[Any, bool]:
    """Create or refresh the org's app asset; returns ``(asset, created)``. Caller commits."""
    from app.models.asset import Asset, AssetStatus, AssetType

    platform = normalize_platform(platform)
    bundle_id = normalize_bundle_id(bundle_id)
    value = f"{platform}:{bundle_id}"
    row = (db.query(Asset)
           .filter(Asset.organization_id == int(organization_id),
                   Asset.asset_type == AssetType.APP, Asset.value == value)
           .first())
    created = row is None
    app_meta = {"bundle_id": bundle_id, "platform": platform, "app_name": app_name or None,
                "coverage_only": True}
    if created:
        row = Asset(organization_id=int(organization_id), asset_type=AssetType.APP, value=value,
                    name=(app_name or bundle_id)[:255], status=AssetStatus.DISCOVERED,
                    discovery_source=discovery_source, is_public=False, is_live=False,
                    tags=["mobile_app", platform], metadata_={})
        db.add(row)
    row.bundle_id = bundle_id
    row.platform = platform
    if app_name:
        row.app_name = str(app_name)[:255]
    meta = dict(row.metadata_ or {})
    meta["app"] = {**(meta.get("app") or {}), **{k: v for k, v in app_meta.items() if v is not None}}
    if metadata:
        meta.update(metadata)
    row.metadata_ = meta
    db.flush()
    return row, created


__all__ = ["AppAssetError", "PLATFORMS", "app_asset_value", "is_app_asset", "normalize_bundle_id",
           "normalize_platform", "split_app_value", "upsert_app_asset"]
