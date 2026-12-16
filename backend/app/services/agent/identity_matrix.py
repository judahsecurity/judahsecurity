"""Identity x operation authorization cells, materialized automatically (parity k1, G3).

Before this, Prowl created authorization coverage cells only for identities an
operation was observed with. Testing the same operation as anonymous or as a
second account (the differential that finds IDOR, BOLA and missing function
level checks) happened only when the model chose to build that matrix.

Here, once the run has at least one registered test identity, every
authorization-relevant operation gets one ``authz`` cell per actor: anonymous
plus each registered identity. The cells are plain coverage cells, so the
existing completion gate, ``claim_coverage_cell_leases``, the fireteam lead
packet and stall recovery see them with no special casing.

Rules:

* **Actors come only from the run's registry.** The roster on the engagement
  brain is written from ``IdentityRegistry`` (operator-saved credentials for
  this organization and session, or ``register_test_identity`` in this run).
  Identities an operation merely mentions are never actors.
* **Relevant operations.** Writes (POST/PUT/PATCH/DELETE, GraphQL mutations),
  routes with an object id in the path or an object-like parameter,
  tenant-bearing routes, and admin-like routes. Static and read-only public
  routes get nothing.
* **Baseline.** Each cell names the identity whose request the actor's replay
  is compared with: one the operation was observed with, else another
  registered identity, else anonymous. An actor that is the only named
  observer of an operation is its owner, so it gets no cell there.
* **Bounded.** At most ``AGENT_IDENTITY_MATRIX_MAX_CELLS`` matrix cells, and
  never past the ledger's ``MAX_COVERAGE_CELLS``. Writes and object-id routes
  are kept first. Anything dropped is counted in a truncation note the planner
  sees; nothing is dropped silently.
* **Blocked identities.** An identity whose login check failed is marked
  blocked on the roster. It gets no new cells, and its untouched open matrix
  cells are closed as ``skipped`` with one reason. One note names it. When a
  later check succeeds, those cells reopen.
* **Not applicable.** A cell closes as ``skipped`` only with a reason (for
  example: the route needs a role no identity has); ``skip_reason_error``
  enforces that in ``record_surface_coverage``.
"""

from __future__ import annotations

import re
from typing import Any, Dict, Iterable, List, Optional, Tuple
from urllib.parse import urlsplit

SOURCE = "identity_matrix"
TEST_TYPE = "authz"
DEFAULT_MAX_CELLS = 400
BLOCKED_PREFIX = "identity_blocked: "
_WRITE_METHODS = frozenset({"POST", "PUT", "PATCH", "DELETE"})
_ID_SEGMENT = re.compile(
    r"^(?:\d{1,20}|[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"
    r"|[0-9a-f]{16,64}|\{[^/{}]{1,40}\}|:[A-Za-z_][A-Za-z0-9_]{0,40}|<[^/<>]{1,40}>)$",
    re.IGNORECASE,
)
_TENANT = re.compile(r"(?:^|[^a-z])(?:tenants?|orgs?|organi[sz]ations?|accounts?|workspaces?|teams?|"
                     r"compan(?:y|ies)|customers?)(?:$|[^a-z])", re.IGNORECASE)
_ADMIN = re.compile(r"(?:^|[^a-z])(?:admin\w*|manage\w*|management|internal|staff|superuser|"
                    r"settings|config\w*|roles?|permissions?|privileges?|billing|impersonat\w*|"
                    r"invite\w*|members?)(?:$|[^a-z])", re.IGNORECASE)
_ANON = frozenset({"", "anonymous", "unspecified", "legacy", "authenticated"})


def enabled() -> bool:
    try:
        from app.core.config import settings

        return bool(getattr(settings, "AGENT_IDENTITY_MATRIX", True))
    except Exception:  # pragma: no cover - settings import never fails in the app
        return True


def max_cells() -> int:
    try:
        from app.core.config import settings

        return max(0, int(getattr(settings, "AGENT_IDENTITY_MATRIX_MAX_CELLS", DEFAULT_MAX_CELLS)))
    except Exception:  # pragma: no cover
        return DEFAULT_MAX_CELLS


def _text(value: Any) -> str:
    return str(value or "").strip()


# ---------------------------------------------------------------------------
# Roster: the run's own identities, written from the registry
# ---------------------------------------------------------------------------

def _state(brain: Any) -> Dict[str, Any]:
    if isinstance(brain, dict):
        raw = brain.get("identity_matrix")
    else:
        raw = getattr(brain, "identity_matrix", None)
    return raw if isinstance(raw, dict) else {}


def _set_state(brain: Any, state: Dict[str, Any]) -> None:
    if isinstance(brain, dict):
        brain["identity_matrix"] = state
    else:
        brain.identity_matrix = state


def roster_from_registry(registry: Any) -> List[Dict[str, Any]]:
    """Registered identities with their login state; never secrets.

    Pending operator identities (waiting for their origin to be in scope) are
    not actors yet: they join when they register.
    """
    rows = []
    for name, session in sorted((getattr(registry, "identities", None) or {}).items()):
        if not name or name in _ANON or not isinstance(session, dict):
            continue
        failed = _text(session.get("login_failed"))
        target = _text(session.get("target"))
        rows.append({
            "name": str(name)[:80],
            "host": (urlsplit(target).hostname or "").lower() if target else "",
            "role": _text(session.get("role"))[:80],
            "tenant": _text(session.get("tenant"))[:80],
            "status": "blocked" if failed else "active",
            "reason": failed[:240],
        })
    return rows


def sync_roster(manager: Any) -> Optional[Dict[str, Any]]:
    """Copy the run's registry onto its engagement brain; returns the new state.

    Called whenever an identity registers or its login state changes, and
    before a fireteam dispatch. Cells follow on the next coverage migration.
    """
    registry = getattr(manager, "_identity_registry", None)
    if registry is None:
        return None
    from app.services.agent.engagement_brain import engagement_brain_from_dict

    raw = getattr(manager, "_engagement_brain", None)
    brain = engagement_brain_from_dict(raw if isinstance(raw, dict) else None)
    state = dict(_state(brain))
    roster = roster_from_registry(registry)
    if state.get("identities") == roster:
        return state
    state["identities"] = roster
    brain.identity_matrix = state
    if enabled():
        from app.services.agent.coverage_cells import migrate_coverage_cells

        migrate_coverage_cells(brain)
    manager._engagement_brain = brain.to_dict()
    return brain.identity_matrix


def roster(brain: Any) -> List[Dict[str, Any]]:
    return [row for row in (_state(brain).get("identities") or [])
            if isinstance(row, dict) and _text(row.get("name")) and row["name"] not in _ANON]


# ---------------------------------------------------------------------------
# Which operations are authorization relevant
# ---------------------------------------------------------------------------

def relevance(operation: Dict[str, Any]) -> List[str]:
    """Why an operation needs a cross-identity check; [] when it does not."""
    from app.services.agent.authorization_leads import _OBJECT_NAME, _STATIC
    from app.services.agent.static_assets import is_static_asset

    path = _text(operation.get("path")) or urlsplit(_text(operation.get("url"))).path or "/"
    if is_static_asset(path):
        return []
    method = _text(operation.get("method")).upper() or "GET"
    reasons: List[str] = []
    op_name = _text(operation.get("operation")).lower()
    if method in _WRITE_METHODS or op_name.startswith("mutation") or ":mutation" in op_name:
        reasons.append("write")
    segments = [seg for seg in path.split("/") if seg]
    params = [p.split(":", 1)[-1] for p in (operation.get("parameters") or []) if isinstance(p, str)]
    if any(_ID_SEGMENT.match(seg) for seg in segments) or any(
            _OBJECT_NAME.search(name) and name.lower() not in _STATIC for name in params):
        reasons.append("object_id")
    if _TENANT.search(path) or any(_TENANT.search(name) for name in params):
        reasons.append("tenant")
    if _ADMIN.search(path):
        reasons.append("admin")
    return reasons


def priority(reasons: Iterable[str]) -> int:
    """0 for writes and object-id routes, 1 for tenant/admin-only routes."""
    found = set(reasons)
    return 0 if found & {"write", "object_id"} else 1


# ---------------------------------------------------------------------------
# Materialization (called at the end of migrate_coverage_cells)
# ---------------------------------------------------------------------------

def _baseline(observed: List[str], active: List[str], actor: str) -> str:
    """Whose request the actor's replay is compared with; "" when the actor owns it.

    A named identity the operation was observed with comes first. Routes known
    only from discovery (JS, docs, an anonymous crawl) compare against another
    registered identity, else anonymous.
    """
    named = [name for name in observed if name not in _ANON]
    if named == [actor]:
        return ""  # sole observer: this actor owns the object
    choices = [name for name in named if name != actor]
    choices += [name for name in active if name != actor and name not in named]
    if actor != "anonymous":
        choices.append("anonymous")
    return choices[0] if choices else ""


def planned_cells(brain: Any, *, specialists: Optional[Dict[str, str]] = None
                  ) -> List[Tuple[int, Dict[str, Any]]]:
    """Every matrix cell the roster and operations call for, with its rank."""
    from app.services.agent.coverage_cells import _new_cell

    people = roster(brain)
    active = [row for row in people if row.get("status") == "active"]
    if not active:
        return []
    out: List[Tuple[int, Dict[str, Any]]] = []
    for operation in getattr(brain, "application_operations", None) or []:
        if not isinstance(operation, dict):
            continue
        reasons = relevance(operation)
        if not reasons:
            continue
        rank = priority(reasons)
        observed = [(_text(name) or "anonymous") for name in (operation.get("identities") or [])]
        observed = list(dict.fromkeys(observed or ["anonymous"]))
        op_host = _text(operation.get("host")).lower()
        actors = [("anonymous", None)] + [(row["name"], row) for row in active]
        active_names = [row["name"] for row in active
                        if not (row.get("host") and op_host and row["host"] != op_host)]
        for actor, row in actors:
            if row is not None and row.get("host") and op_host and row["host"] != op_host:
                continue  # the identity is registered for another origin
            baseline = _baseline(observed, active_names, actor)
            if not baseline:
                continue
            cell = _new_cell(
                brain,
                specialists=specialists,
                method=operation.get("method", "GET"),
                path=operation.get("path") or operation.get("url") or "/",
                host=operation.get("host", ""),
                operation_id=operation.get("id", ""),
                identity=actor,
                tenant=(row or {}).get("tenant", ""),
                parameter="endpoint",
                test_type=TEST_TYPE,
                hypothesis_id="operation-" + _text(operation.get("id")),
                source=SOURCE,
                reason="Identity matrix: replay as " + actor + " against " + baseline
                       + "'s observed request (" + ", ".join(reasons) + ")",
                capture_id=(operation.get("capture_ids") or [""])[0],
            )
            cell["priority_rank"] = rank
            cell["matrix_actor"] = actor
            cell["matrix_baseline_identity"] = baseline
            cell["matrix_reasons"] = reasons
            if row is not None and row.get("role"):
                cell["matrix_actor_role"] = row["role"]
            out.append((rank, cell))
    out.sort(key=lambda item: (item[0], item[1].get("surface_key", ""),
                               0 if item[1]["identity"] == "anonymous" else 1,
                               item[1]["identity"]))
    return out


def _untouched(cell: Dict[str, Any]) -> bool:
    return not (cell.get("lease_id") or cell.get("evidence_ids") or cell.get("candidate_id")
                or cell.get("finding_id"))


def apply_blocked(cells: Dict[str, Dict[str, Any]], people: List[Dict[str, Any]]) -> None:
    """Close a blocked identity's untouched open cells with one reason; reopen on recovery."""
    from app.services.agent.coverage_cells import CELL_OPEN

    state = {row["name"]: row for row in people}
    for cell in cells.values():
        if cell.get("source") != SOURCE:
            continue
        who = state.get(_text(cell.get("identity")))
        if who is None:
            continue
        if who.get("status") == "blocked":
            if cell.get("status") in CELL_OPEN and _untouched(cell):
                cell["status"] = "skipped"
                cell["matrix_blocked"] = True
                cell["reason"] = (BLOCKED_PREFIX + who["name"] + " cannot authenticate"
                                  + (": " + who["reason"] if who.get("reason") else ""))[:500]
        elif cell.get("matrix_blocked") and cell.get("status") == "skipped":
            cell["status"] = "untested"
            cell["matrix_blocked"] = False
            cell["reason"] = "Identity matrix: " + who["name"] + " authenticates again; reopened"


def materialize(brain: Any, cells: Dict[str, Dict[str, Any]], *, ledger_cap: int,
                specialists: Optional[Dict[str, str]] = None) -> None:
    """Add matrix cells into ``cells`` (the migration's working map), bounded."""
    if not enabled():
        return
    people = roster(brain)
    state = dict(_state(brain))
    if not people:
        if state.get("truncation"):
            state.pop("truncation", None)
            _set_state(brain, state)
        return
    planned = planned_cells(brain, specialists=specialists)
    existing = sum(1 for cell in cells.values() if cell.get("source") == SOURCE)
    cap = max_cells()
    added = dropped = 0
    dropped_ranks = {0: 0, 1: 0}
    for rank, cell in planned:
        prior = cells.get(cell["id"])
        if prior is not None:
            for key in ("matrix_actor", "matrix_baseline_identity", "matrix_reasons",
                        "matrix_actor_role"):
                if key in cell and not prior.get(key):
                    prior[key] = cell[key]
            if prior.get("status") in ("untested", "inconclusive", "in_focus"):
                prior["priority_rank"] = min(int(prior.get("priority_rank", 2)), rank)
            continue
        if existing + added >= cap or len(cells) >= ledger_cap:
            dropped += 1
            dropped_ranks[rank] = dropped_ranks.get(rank, 0) + 1
            continue
        cells[cell["id"]] = cell
        added += 1
    apply_blocked(cells, people)
    reopen_role_mismatch(brain, cells, state)
    if dropped:
        state["truncation"] = {
            "dropped": dropped,
            "dropped_write_or_object": dropped_ranks.get(0, 0),
            "cap": min(cap, ledger_cap),
            "note": (f"identity matrix truncated: {dropped} identity x operation authorization "
                     f"cell(s) not created (cap {cap} matrix cells, ledger {ledger_cap}); "
                     "writes and object-id routes were kept first. Test the open matrix cells, "
                     "then run compare_requests for other identity pairs by hand if budget "
                     "remains."),
        }
    else:
        state.pop("truncation", None)
    _set_state(brain, state)


# ---------------------------------------------------------------------------
# Role mismatch (m1): every actor denied on a route only an absent role uses
# ---------------------------------------------------------------------------

ROLE_PREFIX = "no_identity_with_role:"
_ADMIN_ROLE = re.compile(r"(?i)admin|superuser|root|staff")


def role_skip_enabled() -> bool:
    try:
        from app.core.config import settings

        return enabled() and bool(getattr(settings, "AGENT_IDENTITY_MATRIX_ROLE_SKIP", True))
    except Exception:  # pragma: no cover
        return True


def _role_key(value: Any) -> str:
    return re.sub(r"[^a-z0-9]+", "_", _text(value).lower()).strip("_")[:60]


def _cell_baselines(brain: Any, operation_id: str) -> List[str]:
    """Whose request the operation's matrix cells replay (set when they were planned).

    Used instead of the operation's live identity list, which later replays
    (including denied ones) add to.
    """
    return list(dict.fromkeys(
        _text(cell.get("matrix_baseline_identity"))
        for cell in getattr(brain, "coverage_cells", None) or []
        if isinstance(cell, dict) and cell.get("source") == SOURCE
        and _text(cell.get("operation_id")) == operation_id
        and _text(cell.get("matrix_baseline_identity"))))


def required_role(brain: Any, operation: Dict[str, Any],
                  baselines: Optional[List[str]] = None) -> str:
    """A role the operation needs that no active registered identity holds; "" otherwise.

    * The operation was only ever observed with identities that are not
      active registered actors (a capture label, a blocked account): the role
      is that observer's roster role, else its label.
    * Or the route is admin-like and no active identity has an admin-like role
      or name: the role is ``admin``.
    """
    people = roster(brain)
    active = [row for row in people if row.get("status") == "active"]
    held = {_role_key(row.get("role")) for row in active if row.get("role")}
    held |= {_role_key(row.get("name")) for row in active}
    by_name = {row["name"]: row for row in people}
    if baselines is None:
        baselines = _cell_baselines(brain, _text(operation.get("id"))) or list(
            operation.get("identities") or [])
    observed = [_text(name) for name in baselines if _text(name) and _text(name) not in _ANON]
    active_names = {row["name"] for row in active}
    if observed and not any(name in active_names for name in observed):
        roles = []
        for name in observed:
            row = by_name.get(name) or {}
            roles.append(_role_key(row.get("role")) or _role_key(name))
        missing = [role for role in dict.fromkeys(roles) if role and role not in held]
        if len(missing) == len(set(roles)) and missing:
            return missing[0]
    if "admin" in relevance(operation) and not any(
            _ADMIN_ROLE.search(_text(row.get("role")) + " " + _text(row.get("name")))
            for row in active):
        return "admin"
    return ""


def _operation_map(brain: Any) -> Dict[str, Dict[str, Any]]:
    return {_text(op.get("id")): op for op in (getattr(brain, "application_operations", None) or [])
            if isinstance(op, dict) and _text(op.get("id"))}


def apply_role_mismatch(brain: Any) -> bool:
    """Close an operation's matrix cells as skipped when every actor got the same deny.

    Needs a deny signature recorded on every one of the operation's matrix
    cells (``matrix_replay.deny_signature``), all equal, and a role the
    operation needs that no active identity holds. One planner note per
    operation. Returns whether anything changed.
    """
    if not role_skip_enabled():
        return False
    from app.services.agent.coverage_cells import CELL_TERMINAL

    ops = _operation_map(brain)
    groups: Dict[str, List[Dict[str, Any]]] = {}
    for cell in getattr(brain, "coverage_cells", None) or []:
        if isinstance(cell, dict) and cell.get("source") == SOURCE and not cell.get("matrix_blocked"):
            groups.setdefault(_text(cell.get("operation_id")), []).append(cell)
    state = dict(_state(brain))
    notes = dict(state.get("role_notes") or {})
    changed = False
    for op_id, cells in groups.items():
        operation = ops.get(op_id)
        if operation is None or any(c.get("candidate_id") or c.get("finding_id") or
                                    c.get("status") == "finding" for c in cells):
            continue
        role = required_role(brain, operation)
        if not role:
            continue
        signatures = {_text((c.get("matrix_replay") or {}).get("deny_signature")) for c in cells}
        if "" in signatures or len(signatures) != 1:
            continue
        reason = ROLE_PREFIX + role
        for cell in cells:
            if cell.get("status") == "skipped" and cell.get("matrix_role_mismatch") == role:
                continue
            if cell.get("status") in CELL_TERMINAL:
                continue
            cell["status"] = "skipped"
            cell["reason"] = reason
            cell["matrix_role_mismatch"] = role
            for key in ("lease_id", "lease_owner", "task_lease_id"):
                cell[key] = ""
            changed = True
        if op_id not in notes:
            notes[op_id] = (f"{_text(operation.get('method')) or 'GET'} "
                            f"{_text(operation.get('path'))[:120]}: every identity got the same "
                            f"deny; it needs role '{role}' and no registered identity has it. "
                            f"Matrix cells skipped ({reason}); register an identity with that "
                            "role to reopen them.")
            changed = True
    if changed:
        state["role_notes"] = dict(list(notes.items())[-50:])
        _set_state(brain, state)
    return changed


def reopen_role_mismatch(brain: Any, cells: Dict[str, Dict[str, Any]],
                         state: Dict[str, Any]) -> None:
    """Reopen role-skipped cells once an identity with that role is registered."""
    ops = _operation_map(brain)
    notes = dict(state.get("role_notes") or {})
    for cell in cells.values():
        role = _text(cell.get("matrix_role_mismatch"))
        if cell.get("source") != SOURCE or not role or cell.get("status") != "skipped":
            continue
        operation = ops.get(_text(cell.get("operation_id")))
        if operation is not None and required_role(brain, operation) == role:
            continue
        cell["status"] = "untested"
        cell["matrix_role_mismatch"] = ""
        cell.pop("matrix_replay", None)
        cell["reason"] = f"Identity matrix: an identity with role '{role}' is registered; reopened"
        notes.pop(_text(cell.get("operation_id")), None)
    if notes != dict(state.get("role_notes") or {}):
        state["role_notes"] = notes


# ---------------------------------------------------------------------------
# Planner and executor views
# ---------------------------------------------------------------------------

def summary(brain: Any) -> Dict[str, Any]:
    people = roster(brain)
    cells = [cell for cell in (getattr(brain, "coverage_cells", None) or [])
             if isinstance(cell, dict) and cell.get("source") == SOURCE]
    from app.services.agent.coverage_cells import CELL_TERMINAL

    open_cells = [cell for cell in cells if cell.get("status") not in CELL_TERMINAL]
    state = _state(brain)
    blocked = [row for row in people if row.get("status") == "blocked"]
    return {
        "enabled": enabled(),
        "identities": [row["name"] for row in people],
        "blocked": [{"name": row["name"], "reason": row.get("reason", "")} for row in blocked],
        "cells": len(cells),
        "open_cells": len(open_cells),
        "truncation": state.get("truncation") or {},
        "role_mismatch": dict(state.get("role_notes") or {}),
        "replayed": sum(1 for cell in cells if (cell.get("matrix_replay") or {}).get("status")
                        == "replayed"),
        "needs_model": sum(1 for cell in cells if (cell.get("matrix_replay") or {}).get("status")
                           == "needs_model" and cell.get("status") not in CELL_TERMINAL),
    }


def planner_line(brain: Any) -> str:
    """One bounded line for the planner; "" when there is no roster."""
    if not enabled():
        return ""
    info = summary(brain)
    if not info["identities"]:
        return ""
    parts = [f"Identity matrix: {info['open_cells']}/{info['cells']} anonymous/identity x "
             f"operation authz cells open for {len(info['identities'])} identit"
             f"{'y' if len(info['identities']) == 1 else 'ies'} (they block completion; "
             "close with compare_requests evidence or skipped with a reason)."]
    for row in info["blocked"][:4]:
        parts.append(f"Identity {row['name'][:48]} is blocked (cannot authenticate"
                     + (f": {row['reason'][:120]}" if row.get("reason") else "")
                     + "); its matrix cells are skipped until a check_test_identity succeeds.")
    note = (info.get("truncation") or {}).get("note")
    if note:
        parts.append(note)
    role_notes = list((_state(brain).get("role_notes") or {}).values())
    for text in role_notes[:4]:
        parts.append("Role mismatch: " + _text(text)[:300])
    if len(role_notes) > 4:
        parts.append(f"(+{len(role_notes) - 4} more operations skipped for a missing role.)")
    return " ".join(parts)


def plan_for_cell(cell: Dict[str, Any]) -> Dict[str, Any]:
    """The ready differential plan a specialist gets with a leased matrix cell."""
    if cell.get("source") != SOURCE:
        return {}
    actor = _text(cell.get("matrix_actor") or cell.get("identity"))
    baseline = _text(cell.get("matrix_baseline_identity"))
    method = _text(cell.get("method")) or "GET"
    target = f"{method} {cell.get('host') or ''}{cell.get('path') or ''}"
    replay = cell.get("matrix_replay") or {}
    plan = _plan_steps(cell, actor, baseline, target)
    if replay:
        plan["auto_replay"] = {key: replay.get(key) for key in (
            "status", "outcome", "reason", "baseline_evidence_id", "actor_evidence_id",
            "baseline_status", "actor_status", "leaked_fields", "candidate_id") if replay.get(key)}
        if replay.get("actor_evidence_id"):
            plan["steps"].insert(0, (
                f"Already replayed automatically: {baseline} evidence "
                f"{replay.get('baseline_evidence_id')} vs {actor} evidence "
                f"{replay.get('actor_evidence_id')} ({replay.get('outcome', '')}). Start from "
                "diff_identity on those ids instead of re-sending."))
        elif replay.get("status") == "needs_model":
            plan["steps"].insert(0, "Not replayed automatically: " + _text(replay.get("reason"))[:200])
    return plan


def _plan_steps(cell: Dict[str, Any], actor: str, baseline: str, target: str) -> Dict[str, Any]:
    return {
        "actor": actor,
        "baseline_identity": baseline,
        "reasons": list(cell.get("matrix_reasons") or [])[:4],
        "steps": [
            f"Send {target} as {baseline} (identity={baseline}) to get the owner's response.",
            f"compare_requests with that request as baseline and the same request as the "
            f"mutant with identity={actor}"
            + (" and no credentials (use_auth_session=false)" if actor == "anonymous" else "")
            + f", coverage_cell_id={cell.get('id')}.",
            "If the bodies differ only in volatile fields, or the actor gets the owner's private "
            "data or the write takes effect, run diff_identity on the two evidence ids, then "
            "run_authorization_proof / submit_finding_candidate.",
            f"A clean deny: record_surface_coverage(status=tested_clean, coverage_cell_id="
            f"{cell.get('id')}, evidence_id=<the {actor} exchange>).",
            "Not applicable (e.g. the route needs a role no identity has): "
            "record_surface_coverage(status=skipped, reason=<why>).",
        ],
    }


def skip_reason_error(brain: Any, coverage_cell_id: str, status: str, reason: str) -> str:
    """A matrix cell may close as skipped only with a reason."""
    if _text(status).lower() != "skipped" or _text(reason):
        return ""
    for cell in getattr(brain, "coverage_cells", None) or []:
        if isinstance(cell, dict) and cell.get("id") == coverage_cell_id:
            if cell.get("source") == SOURCE:
                return ("identity matrix cells close as skipped only with a reason, e.g. "
                        "'route requires the admin role and no registered identity has it'")
            return ""
    return ""


def open_cells_for_hosts(brain: Any, hosts: Iterable[str]) -> List[Dict[str, Any]]:
    """Open matrix cells on the named hosts ("*" or empty means every host)."""
    from app.services.agent.coverage_cells import CELL_TERMINAL

    wanted = {(_text(h).split(":")[0]).lower() for h in hosts if _text(h) and h != "*"}
    out = []
    for cell in getattr(brain, "coverage_cells", None) or []:
        if not isinstance(cell, dict) or cell.get("source") != SOURCE:
            continue
        if cell.get("status") in CELL_TERMINAL:
            continue
        host = _text(cell.get("host")).split(":")[0].lower()
        if wanted and host and host not in wanted:
            continue
        out.append(cell)
    return out


__all__ = ["SOURCE", "TEST_TYPE", "ROLE_PREFIX", "apply_role_mismatch", "required_role", "enabled", "materialize", "plan_for_cell", "planner_line",
           "relevance", "roster", "roster_from_registry", "skip_reason_error", "summary",
           "sync_roster", "open_cells_for_hosts"]
