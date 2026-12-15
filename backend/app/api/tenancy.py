"""Organization scoping helpers shared by API routes.

Every user belongs to one organization and may only reach that
organization's rows. Superusers may pass an explicit ``organization_id`` on
routes that already offered that override; everyone else is pinned to their
own organization.

Cross-organization ids answer 404, the same as a missing id, so a caller can
not probe which ids exist in other tenants.
"""

from __future__ import annotations

from typing import Optional

from fastapi import HTTPException, status

NOT_FOUND = "Not found"


def is_superuser(user) -> bool:
    return bool(getattr(user, "is_superuser", False))


def resolve_org_id(user, requested: Optional[int] = None, *, required: bool = True) -> Optional[int]:
    """Return the organization a request acts on.

    - Superuser: ``requested`` if given, else their own organization. With
      neither and ``required=False`` this returns None, meaning "all
      organizations" for list routes that already allowed it.
    - Anyone else: their own organization. A different ``requested`` id is
      refused with 403, and a user with no organization gets 400.
    """
    if is_superuser(user):
        if requested:
            return int(requested)
        own = getattr(user, "organization_id", None)
        if own:
            return own
        if required:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST,
                                detail="Select an organization (organization_id)")
        return None
    own = getattr(user, "organization_id", None)
    if not own:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST,
                            detail="User must belong to an organization")
    if requested and int(requested) != own:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Access denied")
    return own


def can_access_org(user, org_id: Optional[int]) -> bool:
    """True when ``user`` may read or change a row owned by ``org_id``."""
    if is_superuser(user):
        return True
    own = getattr(user, "organization_id", None)
    return own is not None and org_id is not None and own == org_id


def ensure_org_access(user, org_id: Optional[int], detail: str = NOT_FOUND) -> None:
    """404 unless ``user`` may reach a row owned by ``org_id``."""
    if not can_access_org(user, org_id):
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=detail)


def get_scoped_or_404(db, model, obj_id, user, *, org_attr: str = "organization_id",
                      detail: str = NOT_FOUND):
    """Load ``model`` by primary key and 404 unless it belongs to the caller's org."""
    row = db.query(model).filter(model.id == obj_id).first()
    if row is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=detail)
    ensure_org_access(user, getattr(row, org_attr, None), detail)
    return row


def scope_query(query, column, user, requested: Optional[int] = None):
    """Filter ``query`` on ``column`` to the caller's org (superusers: optional)."""
    org_id = resolve_org_id(user, requested, required=False)
    if org_id is None:
        return query
    return query.filter(column == org_id)
