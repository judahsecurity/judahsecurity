"""Label management API routes.

Every route is scoped to the caller's organization (superusers may pass an
explicit ``organization_id`` where the route takes one). Labels and assets of
another organization answer 404.
"""

import random
from typing import List, Optional

from fastapi import APIRouter, Depends, HTTPException, status, Query
from sqlalchemy.orm import Session

from app.db.database import get_db
from app.api.deps import get_current_user
from app.api.tenancy import get_scoped_or_404, is_superuser, resolve_org_id
from app.models.user import User
from app.models.label import Label
from app.models.asset import Asset
from app.schemas.label import (
    LabelCreate,
    LabelUpdate,
    LabelResponse,
    LabelWithAssets,
    BulkLabelRequest,
    LABEL_COLORS,
)

router = APIRouter(prefix="/labels", tags=["labels"])


def _label_dict(label: Label, *, with_assets: bool = False) -> dict:
    data = {
        "id": label.id,
        "name": label.name,
        "color": label.color,
        "description": label.description,
        "organization_id": label.organization_id,
        "asset_count": len(label.assets),
        "created_at": label.created_at,
        "updated_at": label.updated_at,
    }
    if with_assets:
        data["asset_ids"] = [a.id for a in label.assets]
    return data


def _get_label(db: Session, label_id: int, user: User) -> Label:
    return get_scoped_or_404(db, Label, label_id, user, detail="Label not found")


def _scoped_assets(db: Session, asset_ids: List[int], org_id: int) -> List[Asset]:
    """Assets by id, refusing (404) any id that is missing or in another org."""
    wanted = set(asset_ids or [])
    if not wanted:
        return []
    assets = db.query(Asset).filter(Asset.id.in_(wanted), Asset.organization_id == org_id).all()
    if {a.id for a in assets} != wanted:
        raise HTTPException(status_code=404, detail="Asset not found")
    return assets


def _scoped_labels(db: Session, label_ids: List[int], org_id: int) -> List[Label]:
    wanted = set(label_ids or [])
    if not wanted:
        return []
    labels = db.query(Label).filter(Label.id.in_(wanted), Label.organization_id == org_id).all()
    if {label.id for label in labels} != wanted:
        raise HTTPException(status_code=404, detail="Label not found")
    return labels


@router.get("/", response_model=List[LabelResponse])
def list_labels(
    organization_id: Optional[int] = None,
    search: Optional[str] = None,
    skip: int = 0,
    limit: int = 100,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """List the caller organization's labels (superusers: any or all orgs)."""
    query = db.query(Label)
    org_id = resolve_org_id(current_user, organization_id, required=False)
    if org_id is not None:
        query = query.filter(Label.organization_id == org_id)

    if search:
        query = query.filter(Label.name.ilike(f"%{search}%"))

    labels = query.order_by(Label.name).offset(skip).limit(limit).all()
    return [_label_dict(label) for label in labels]


@router.get("/colors")
def get_label_colors():
    """Get list of predefined label colors."""
    return {"colors": LABEL_COLORS}


@router.get("/search-assets")
def search_assets_by_labels(
    label_ids: List[int] = Query(...),
    match_all: bool = Query(False, description="If true, assets must have ALL specified labels"),
    organization_id: Optional[int] = None,
    skip: int = 0,
    limit: int = 100,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """Search the caller organization's assets that have specific labels.

    Registered before ``/{label_id}`` so the literal path is reachable.
    """
    org_id = resolve_org_id(current_user, organization_id, required=False)
    query = db.query(Asset)
    if org_id is not None:
        query = query.filter(Asset.organization_id == org_id)

    if match_all:
        for label_id in label_ids:
            query = query.filter(Asset.labels.any(Label.id == label_id))
        assets = query.offset(skip).limit(limit).all()
    else:
        query = query.filter(Asset.labels.any(Label.id.in_(label_ids)))
        assets = query.distinct().offset(skip).limit(limit).all()

    return {
        "total": len(assets),
        "assets": [
            {
                "id": a.id,
                "name": a.name,
                "value": a.value,
                "asset_type": a.asset_type.value,
                "labels": [
                    {"id": lbl.id, "name": lbl.name, "color": lbl.color}
                    for lbl in a.labels
                    if lbl.organization_id == a.organization_id
                ],
            }
            for a in assets
        ]
    }


@router.get("/by-asset/{asset_id}", response_model=List[LabelResponse])
def get_labels_for_asset(
    asset_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """Get all labels assigned to an asset of the caller's organization."""
    asset = get_scoped_or_404(db, Asset, asset_id, current_user, detail="Asset not found")
    return [_label_dict(label) for label in asset.labels
            if label.organization_id == asset.organization_id]


@router.get("/{label_id}", response_model=LabelWithAssets)
def get_label(
    label_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """Get a single label with its assets."""
    return _label_dict(_get_label(db, label_id, current_user), with_assets=True)


@router.post("/", response_model=LabelResponse, status_code=status.HTTP_201_CREATED)
def create_label(
    label_in: LabelCreate,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """Create a new label in the caller's organization."""
    org_id = resolve_org_id(current_user, label_in.organization_id)
    existing = db.query(Label).filter(
        Label.organization_id == org_id,
        Label.name == label_in.name
    ).first()

    if existing:
        raise HTTPException(
            status_code=400,
            detail=f"Label '{label_in.name}' already exists in this organization"
        )

    label = Label(
        name=label_in.name,
        color=label_in.color,
        description=label_in.description,
        organization_id=org_id,
    )
    db.add(label)
    db.commit()
    db.refresh(label)
    return _label_dict(label)


@router.post("/quick-create", response_model=LabelResponse)
def quick_create_label(
    name: str = Query(..., min_length=1, max_length=100),
    organization_id: Optional[int] = Query(None),
    color: Optional[str] = Query(None, pattern="^#[0-9a-fA-F]{6}$"),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """Quick create a label with just a name (for inline creation in UI)."""
    org_id = resolve_org_id(current_user, organization_id)
    existing = db.query(Label).filter(
        Label.organization_id == org_id,
        Label.name == name
    ).first()

    if existing:
        # Return existing label instead of error
        return _label_dict(existing)

    label = Label(
        name=name,
        color=color or random.choice(LABEL_COLORS),
        organization_id=org_id,
    )
    db.add(label)
    db.commit()
    db.refresh(label)
    return _label_dict(label)


@router.put("/{label_id}", response_model=LabelResponse)
def update_label(
    label_id: int,
    label_in: LabelUpdate,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """Update a label."""
    label = _get_label(db, label_id, current_user)

    if label_in.name and label_in.name != label.name:
        existing = db.query(Label).filter(
            Label.organization_id == label.organization_id,
            Label.name == label_in.name
        ).first()
        if existing:
            raise HTTPException(
                status_code=400,
                detail=f"Label '{label_in.name}' already exists"
            )

    if label_in.name is not None:
        label.name = label_in.name
    if label_in.color is not None:
        label.color = label_in.color
    if label_in.description is not None:
        label.description = label_in.description

    db.commit()
    db.refresh(label)
    return _label_dict(label)


@router.delete("/{label_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_label(
    label_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """Delete a label."""
    label = _get_label(db, label_id, current_user)
    db.delete(label)
    db.commit()


@router.post("/{label_id}/assets", response_model=LabelWithAssets)
def assign_assets_to_label(
    label_id: int,
    asset_ids: List[int],
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """Assign assets to a label. Every asset must belong to the label's organization."""
    label = _get_label(db, label_id, current_user)
    assets = _scoped_assets(db, asset_ids, label.organization_id)

    for asset in assets:
        if asset not in label.assets:
            label.assets.append(asset)

    db.commit()
    db.refresh(label)
    return _label_dict(label, with_assets=True)


@router.delete("/{label_id}/assets", response_model=LabelWithAssets)
def remove_assets_from_label(
    label_id: int,
    asset_ids: List[int] = Query(...),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """Remove assets from a label."""
    label = _get_label(db, label_id, current_user)
    label.assets = [a for a in label.assets if a.id not in asset_ids]
    db.commit()
    db.refresh(label)
    return _label_dict(label, with_assets=True)


@router.post("/bulk-assign")
def bulk_assign_labels(
    request: BulkLabelRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """Bulk assign or remove labels from multiple assets.

    All assets and labels must belong to one organization the caller may
    reach; any missing or foreign id refuses the whole request (404).
    """
    wanted = set(request.asset_ids or [])
    if not wanted:
        return {"success": True, "assets_updated": 0, "labels_added": 0, "labels_removed": 0}
    if is_superuser(current_user):
        orgs = {org for (org,) in db.query(Asset.organization_id).filter(Asset.id.in_(wanted)).distinct()}
        if len(orgs) > 1:
            raise HTTPException(status_code=400, detail="Assets must belong to one organization")
        org_id = next(iter(orgs), None)
    else:
        org_id = resolve_org_id(current_user)
    if org_id is None:
        raise HTTPException(status_code=404, detail="Asset not found")

    assets = _scoped_assets(db, request.asset_ids, org_id)
    add_labels = _scoped_labels(db, request.add_labels, org_id)
    remove_labels = _scoped_labels(db, request.remove_labels, org_id)

    for asset in assets:
        for label in add_labels:
            if label not in asset.labels:
                asset.labels.append(label)
        for label in remove_labels:
            if label in asset.labels:
                asset.labels.remove(label)

    db.commit()

    return {
        "success": True,
        "assets_updated": len(assets),
        "labels_added": len(add_labels),
        "labels_removed": len(remove_labels),
    }
