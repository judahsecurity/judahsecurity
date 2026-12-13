"""Skill usage and gap recording (parity P26 / E47).

Every time an agent loads a skill (bundled or org SKILL.md, or a methodology
procedure pack) a ``load`` event is written; every time it asks for one that
does not exist (``load_skill`` / ``lookup_methodology_procedure`` misses, an
unknown ``/skill`` name in chat) a ``miss`` event is written. The gaps report
groups misses by name so admins see which skills the agent keeps reaching for.

Writes are blocking: async callers use ``asyncio.to_thread``. Recording never
raises and is a no-op without an organization or when
``AGENT_SKILL_USAGE_ENABLED`` is off.
"""

from __future__ import annotations

import logging
import re
from datetime import datetime, timedelta
from typing import Any, Dict, List, Optional

logger = logging.getLogger(__name__)

CATEGORIES = ("skill", "methodology", "chat_skill")
_NAME_CLEAN = re.compile(r"[^a-z0-9_.:/-]+")


def _enabled() -> bool:
    from app.core.config import settings

    return bool(getattr(settings, "AGENT_SKILL_USAGE_ENABLED", True))


def normalize_name(name: Any) -> str:
    text = _NAME_CLEAN.sub("-", str(name or "").strip().lower()).strip("-")
    return text[:128]


def record(organization_id: Optional[int], skill_name: Any, *, kind: str,
           category: str = "skill", agent: str = "commander", session_id: str = "",
           source: str = "", db_factory=None) -> None:
    """Write one load/miss event. Never raises."""
    if not organization_id or kind not in ("load", "miss") or not _enabled():
        return
    name = normalize_name(skill_name)
    if not name:
        return
    category = category if category in CATEGORIES else "skill"
    try:
        from app.models.agent_skill_library import AgentSkillEvent

        if db_factory is None:
            from app.db.database import SessionLocal as db_factory  # noqa: N813
        with db_factory() as db:
            db.add(AgentSkillEvent(
                organization_id=int(organization_id), session_id=str(session_id or "")[:64],
                agent=str(agent or "commander")[:64], skill_name=name, category=category,
                kind=kind, source=str(source or "")[:16],
            ))
            db.commit()
    except Exception:
        logger.debug("skill usage event not recorded", exc_info=True)


def record_many(organization_id: Optional[int], names: List[Any], **kwargs: Any) -> None:
    for name in list(dict.fromkeys(names))[:20]:
        record(organization_id, name, **kwargs)


def _since(days: int) -> datetime:
    return datetime.utcnow() - timedelta(days=max(1, min(int(days or 30), 365)))


def usage_report(db, organization_id: int, *, days: int = 30, limit: int = 50) -> List[Dict[str, Any]]:
    """Loads per skill, newest first by count."""
    from sqlalchemy import func

    from app.models.agent_skill_library import AgentSkillEvent as E

    rows = (db.query(E.skill_name, E.category, E.source, func.count(E.id), func.max(E.created_at),
                     func.count(func.distinct(E.session_id)))
            .filter(E.organization_id == organization_id, E.kind == "load",
                    E.created_at >= _since(days))
            .group_by(E.skill_name, E.category, E.source)
            .order_by(func.count(E.id).desc()).limit(max(1, min(limit, 500))).all())
    by_agent = _agents(db, organization_id, "load", days)
    return [{"skill_name": name, "category": category, "source": source, "loads": int(count),
             "sessions": int(sessions), "last_at": last.isoformat() + "Z" if last else None,
             "agents": by_agent.get((name, category), [])}
            for name, category, source, count, last, sessions in rows]


def gaps_report(db, organization_id: int, *, days: int = 30, limit: int = 50) -> List[Dict[str, Any]]:
    """Most-requested skills that do not exist, grouped by name and category."""
    from sqlalchemy import func

    from app.models.agent_skill_library import AgentSkillEvent as E

    rows = (db.query(E.skill_name, E.category, func.count(E.id), func.max(E.created_at),
                     func.count(func.distinct(E.session_id)))
            .filter(E.organization_id == organization_id, E.kind == "miss",
                    E.created_at >= _since(days))
            .group_by(E.skill_name, E.category)
            .order_by(func.count(E.id).desc()).limit(max(1, min(limit, 500))).all())
    by_agent = _agents(db, organization_id, "miss", days)
    return [{"skill_name": name, "category": category, "misses": int(count),
             "sessions": int(sessions), "last_at": last.isoformat() + "Z" if last else None,
             "agents": by_agent.get((name, category), [])}
            for name, category, count, last, sessions in rows]


def _agents(db, organization_id: int, kind: str, days: int) -> Dict[tuple, List[str]]:
    from app.models.agent_skill_library import AgentSkillEvent as E

    out: Dict[tuple, List[str]] = {}
    rows = (db.query(E.skill_name, E.category, E.agent).distinct()
            .filter(E.organization_id == organization_id, E.kind == kind,
                    E.created_at >= _since(days)).limit(5000).all())
    for name, category, agent in rows:
        bucket = out.setdefault((name, category), [])
        if agent not in bucket and len(bucket) < 12:
            bucket.append(agent)
    return out
