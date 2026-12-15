"""David's notification events (sent through chat_notifier's channels).

* ``needs_input``: a worker asked the operator something, handed the live
  browser over (CAPTCHA, one-time code), or a tool call waits for approval.
* ``findings``: a verified finding when the run does not publish to the
  platform (publishing already notifies through the platform's own path).

Messages carry summaries only (no evidence, request bodies or secrets).
Nothing here may break a run: every failure is logged and swallowed.
"""

from __future__ import annotations

import logging
from typing import Any, Dict, Optional

from sqlalchemy.orm import Session

logger = logging.getLogger(__name__)

DETAIL_CHARS = 300


def _run_info(db: Session, run_id: str) -> Optional[Dict[str, Any]]:
    from app.services.agent.david import graph_store as gs

    run = gs.get_run(db, run_id)
    if run is None:
        return None
    return {"org": run.organization_id, "objective": run.objective or "", "run_id": run.id,
            "session_id": run.session_id}


def needs_input(db: Session, run_id: str, *, kind: str, detail: str = "") -> None:
    try:
        from app.services.chat_notifier import any_channel_possible, notify_needs_input

        if not any_channel_possible():
            return
        info = _run_info(db, run_id)
        if info is None:
            return
        notify_needs_input(info["org"], objective=info["objective"], kind=kind,
                           detail=" ".join(str(detail or "").split())[:DETAIL_CHARS], agent="David")
    except Exception:
        logger.warning("david: needs-input notification failed", exc_info=True)


def verified_finding(db: Session, run_id: str, *, node_id: str, title: str, severity: str,
                     target: str) -> None:
    try:
        from app.services.chat_notifier import any_channel_possible, notify_finding

        if not any_channel_possible():
            return
        info = _run_info(db, run_id)
        if info is None:
            return
        notify_finding(info["org"], finding_id=node_id, title=title, severity=severity,
                       asset=target, verified=True, proof="verified against recorded traffic")
    except Exception:
        logger.warning("david: finding notification failed", exc_info=True)
