"""Remediation plans that break attack paths.

A path is broken once every open finding on it is neutralised: patched, cut
off by a network control, or blunted by a compensating control. Plans are
alternative sets of actions over the organisation's open paths, so one
control that sits on many paths (a choke point) shows up as such.

Breaking is deliberately conservative: a path only counts as broken when
every open finding on it is covered, not when one link of the chain is.
"""

from __future__ import annotations

import re
from collections import defaultdict
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Optional, Sequence, Set, Tuple

from app.services.attack_path_campaign import (
    _BRUTE_RE,
    _CLOSED_STATUSES,
    _SECRET_RE,
    FindingView,
)

EFFORT_COST = {"minimal": 1, "low": 2, "medium": 4, "high": 8, "significant": 16}

# Ports that usually carry the application itself; blocking them is an outage.
_SERVING_PORTS = {80, 443}

_INJECTION_CLASSES: List[Tuple[str, re.Pattern, Set[str]]] = [
    ("SQL injection", re.compile(r"sql ?injection|sqli\b", re.I), {"CWE-89"}),
    ("XSS", re.compile(r"cross[- ]site scripting|\bxss\b", re.I), {"CWE-79"}),
    ("command injection", re.compile(r"command injection|\brce\b|os command", re.I), {"CWE-77", "CWE-78", "CWE-94"}),
    ("SSRF", re.compile(r"server[- ]side request forgery|\bssrf\b", re.I), {"CWE-918"}),
    ("path traversal", re.compile(r"path traversal|directory traversal|\blfi\b", re.I), {"CWE-22"}),
    ("XXE", re.compile(r"\bxxe\b|xml external entit", re.I), {"CWE-611"}),
]


@dataclass
class Action:
    id: str
    kind: str  # network | compensating | patch
    title: str
    detail: str
    effort: str
    finding_ids: Set[int] = field(default_factory=set)
    hosts: Set[str] = field(default_factory=set)
    playbook_id: Optional[str] = None

    @property
    def cost(self) -> int:
        return EFFORT_COST.get(self.effort, 4)


PlaybookLookup = Callable[[FindingView], Optional[Dict[str, str]]]


def _default_playbook_lookup(row: FindingView) -> Optional[Dict[str, str]]:
    from app.services.remediation_playbook_service import RemediationPlaybookService

    try:
        pb = RemediationPlaybookService.get_playbook_for_finding(
            title=row.title,
            template_id=row.template_id,
            port=row.port,
            cwe_id=row.cwe_id,
            cve_id=row.cve_id,
        )
    except Exception:
        return None
    if pb is None:
        return None
    return {"id": pb.id, "title": pb.title, "effort": pb.effort.value}


def _cwe(row: FindingView) -> str:
    raw = (row.cwe_id or "").upper().strip()
    if not raw:
        return ""
    return raw if raw.startswith("CWE-") else f"CWE-{raw}"


def _injection_class(row: FindingView) -> Optional[str]:
    text = f"{row.title} {row.description}"
    cwe = _cwe(row)
    for name, pattern, cwes in _INJECTION_CLASSES:
        if cwe in cwes or pattern.search(text):
            return name
    return None


def _host(row: FindingView) -> str:
    return row.host or row.host_key


def _port_label(ports: Sequence[int]) -> str:
    ports = sorted(set(ports))
    if not ports:
        return "port"
    spans: List[str] = []
    start = prev = ports[0]
    for p in ports[1:] + [None]:  # type: ignore[list-item]
        if p is not None and p == prev + 1:
            prev = p
            continue
        spans.append(str(start) if start == prev else f"{start}-{prev}")
        if p is not None:
            start = prev = p
    noun = "port" if len(ports) == 1 else "ports"
    return f"{noun} {', '.join(spans)}"


def candidate_actions(
    rows: Sequence[FindingView],
    playbook_lookup: PlaybookLookup = _default_playbook_lookup,
) -> List[Action]:
    """Every action that could neutralise at least one open finding."""
    actions: List[Action] = []
    by_host: Dict[str, List[FindingView]] = defaultdict(list)
    for row in rows:
        by_host[_host(row)].append(row)

    # Network: block non-serving ports at the edge.
    for host, findings in sorted(by_host.items()):
        ported = [r for r in findings if r.port and r.port not in _SERVING_PORTS]
        if ported:
            label = _port_label([r.port for r in ported])  # type: ignore[misc]
            actions.append(Action(
                id=f"net-ports-{host}",
                kind="network",
                title=f"Block {label} on {host}",
                detail=f"Deny inbound {label} at the edge firewall or security group for {host}.",
                effort="minimal",
                finding_ids={r.id for r in ported},
                hosts={host},
            ))
        # Network: pull non-production hosts off the internet entirely.
        env = next((r.env for r in findings if r.env), "")
        if env and env != "Production":
            actions.append(Action(
                id=f"net-isolate-{host}",
                kind="network",
                title=f"Take {host} off the internet",
                detail=f"{env} host: put it behind the VPN or an IP allowlist. "
                       "Nothing public should depend on it.",
                effort="low",
                finding_ids={r.id for r in findings},
                hosts={host},
            ))

    # Compensating: one control can cover the same weakness on many hosts.
    secrets = [r for r in rows if _SECRET_RE.search(f"{r.title} {r.description}")]
    if secrets:
        hosts = {_host(r) for r in secrets}
        actions.append(Action(
            id="comp-rotate-secrets",
            kind="compensating",
            title="Rotate the exposed secrets",
            detail="Revoke and reissue every leaked key or credential so what an attacker "
                   "already copied stops working. Move them server-side when the code is next touched.",
            effort="low",
            finding_ids={r.id for r in secrets},
            hosts=hosts,
        ))
    brute = [r for r in rows if _BRUTE_RE.search(f"{r.title} {r.description}")]
    if brute:
        actions.append(Action(
            id="comp-login-throttle",
            kind="compensating",
            title="Throttle and lock out login attempts",
            detail="Rate-limit authentication, lock accounts after repeated failures and require MFA.",
            effort="low",
            finding_ids={r.id for r in brute},
            hosts={_host(r) for r in brute},
        ))
    injection: Dict[str, List[FindingView]] = defaultdict(list)
    for r in rows:
        cls = _injection_class(r)
        if cls:
            injection[cls].append(r)
    if injection:
        covered = [r for group in injection.values() for r in group]
        classes = ", ".join(sorted(injection))
        hosts = {_host(r) for r in covered}
        actions.append(Action(
            id="comp-waf",
            kind="compensating",
            title=f"Add WAF rules for {classes}",
            detail=f"Block {classes} payloads at the WAF in front of {', '.join(sorted(hosts)[:4])}"
                   f"{'…' if len(hosts) > 4 else ''} until the code is fixed.",
            effort="low",
            finding_ids={r.id for r in covered},
            hosts=hosts,
        ))

    # Patch: the root-cause fix, grouped by playbook per host.
    patches: Dict[Tuple[str, str], Action] = {}
    for row in rows:
        pb = playbook_lookup(row)
        host = _host(row)
        key = (pb["id"] if pb else f"finding-{row.id}", host)
        action = patches.get(key)
        if action is None:
            if pb:
                title, detail = f"{pb['title']} on {host}", "Apply the remediation playbook."
                effort, pb_id = pb.get("effort") or "medium", pb["id"]
            else:
                title = f"Fix {row.title}"
                detail = f"Patch or reconfigure {host}."
                effort = "high" if row.severity in {"critical", "high"} else "medium"
                pb_id = None
            action = Action(
                id=f"patch-{key[0]}-{host}",
                kind="patch",
                title=title,
                detail=detail,
                effort=effort,
                hosts={host},
                playbook_id=pb_id,
            )
            patches[key] = action
        action.finding_ids.add(row.id)
    actions.extend(patches.values())
    return actions


def _cover(
    universe: Set[int],
    actions: Sequence[Action],
    weight: Dict[int, float],
) -> List[Action]:
    """Weighted greedy set cover, then drop actions made redundant later."""
    chosen: List[Action] = []
    left = set(universe)
    pool = list(actions)
    while left:
        best, best_score = None, 0.0
        for a in pool:
            gain = sum(weight.get(f, 1.0) for f in a.finding_ids & left)
            score = gain / a.cost
            if gain and score > best_score:
                best, best_score = a, score
        if best is None:
            break
        chosen.append(best)
        left -= best.finding_ids
        pool.remove(best)

    for a in sorted(chosen, key=lambda x: -x.cost):
        others = set().union(*(o.finding_ids for o in chosen if o is not a)) if len(chosen) > 1 else set()
        if (a.finding_ids & universe) <= others:
            chosen.remove(a)
    return chosen


def _effort_label(cost: int) -> str:
    # Sum of action costs (minimal=1 .. significant=16); config changes run in parallel.
    if cost <= 4:
        return "Hours"
    if cost <= 12:
        return "A day or two"
    if cost <= 24:
        return "About a week"
    return "Multiple weeks"


STRATEGIES = [
    ("fastest", "Fastest to break the paths", {"network", "compensating", "patch"}),
    ("contain", "Contain without code changes", {"network", "compensating"}),
    ("root_cause", "Fix the root cause", {"patch"}),
]


def remediation_plans(
    paths: Sequence[Dict[str, Any]],
    rows: Sequence[FindingView],
    playbook_lookup: PlaybookLookup = _default_playbook_lookup,
) -> Dict[str, Any]:
    """Alternative plans over the open paths, best first, labelled Plan A, B, C."""
    by_id = {r.id: r for r in rows}
    open_paths: List[Tuple[Dict[str, Any], Set[int]]] = []
    contained_paths: List[str] = []
    contained_ids: Set[int] = set()
    for p in paths:
        live = {
            fid for fid in p.get("finding_ids") or []
            if fid in by_id and by_id[fid].status not in _CLOSED_STATUSES
        }
        # A filtered or closed port is a control that already exists:
        # nothing to plan for those findings, but say so.
        held = {fid for fid in live if by_id[fid].unreachable}
        contained_ids |= held
        if live - held:
            open_paths.append((p, live - held))
        elif live:
            contained_paths.append(p["id"])
    existing = existing_controls([by_id[f] for f in sorted(contained_ids)], paths)
    if not open_paths:
        return {
            "paths_total": 0,
            "paths_contained": len(contained_paths),
            "contained_path_ids": contained_paths,
            "existing_controls": existing,
            "plans": [],
        }

    universe: Set[int] = set().union(*(live for _, live in open_paths))
    weight: Dict[int, float] = defaultdict(float)
    for p, live in open_paths:
        score = float((p.get("priority") or {}).get("score") or 0)
        for fid in live:
            weight[fid] = max(weight[fid], 1.0 + score / 10)

    actions = candidate_actions([by_id[f] for f in sorted(universe)], playbook_lookup)
    plans: List[Dict[str, Any]] = []
    seen: Set[Tuple[str, ...]] = set()
    for strategy, title, kinds in STRATEGIES:
        chosen = _cover(universe, [a for a in actions if a.kind in kinds], weight)
        key = tuple(sorted(a.id for a in chosen))
        if not chosen or key in seen:
            continue
        seen.add(key)
        covered = set().union(*(a.finding_ids for a in chosen))
        broken = [p["id"] for p, live in open_paths if live <= covered]
        remaining = [p["id"] for p, live in open_paths if not live <= covered]
        cost = sum(a.cost for a in chosen)
        out_actions = []
        for a in chosen:
            fids = sorted(a.finding_ids & universe)
            out_actions.append({
                "id": a.id,
                "kind": a.kind,
                "title": a.title,
                "detail": a.detail,
                "effort": a.effort,
                "hosts": sorted(a.hosts),
                "finding_ids": fids,
                "path_ids": [p["id"] for p, live in open_paths if live & set(fids)],
                "playbook_id": a.playbook_id,
            })
        out_actions.sort(key=lambda x: (-len(x["path_ids"]), EFFORT_COST.get(x["effort"], 4)))
        plans.append({
            "strategy": strategy,
            "title": title,
            "paths_broken": len(broken),
            "broken_path_ids": broken,
            "remaining_path_ids": remaining,
            "findings_covered": len(covered & universe),
            "effort_cost": cost,
            "effort_label": _effort_label(cost),
            "actions": out_actions,
        })

    plans.sort(key=lambda pl: (-pl["paths_broken"], pl["effort_cost"], len(pl["actions"])))
    for i, plan in enumerate(plans):
        plan["id"] = plan["strategy"]
        plan["label"] = f"Plan {chr(ord('A') + i)}"
        plan["recommended"] = i == 0
    return {
        "paths_total": len(open_paths),
        "paths_contained": len(contained_paths),
        "contained_path_ids": contained_paths,
        "existing_controls": existing,
        "plans": plans,
    }


def existing_controls(rows: Sequence[FindingView], paths: Sequence[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Ports the internet can no longer reach, one entry per host and state."""
    groups: Dict[Tuple[str, str], List[FindingView]] = defaultdict(list)
    for row in rows:
        groups[(_host(row), row.port_state)].append(row)
    out = []
    for (host, state), group in sorted(groups.items()):
        fids = {r.id for r in group}
        label = _port_label([r.port for r in group if r.port])
        checked = max((r.port_checked_at for r in group if r.port_checked_at), default=None)
        verified = all(r.port_verified for r in group)
        if state == "closed":
            title = f"{label.capitalize()} closed on {host}"
            detail = "The service no longer answers. Retest and close the findings."
        else:
            title = f"{label.capitalize()} filtered on {host}"
            detail = ("Blocked from the internet. Allowlisted or internal networks may still reach it, "
                      "so keep the findings open until the service itself is fixed.")
        out.append({
            "id": f"existing-{state}-{host}",
            "state": state,
            "title": title,
            "detail": detail,
            "hosts": [host],
            "finding_ids": sorted(fids),
            "path_ids": [p["id"] for p in paths if fids & set(p.get("finding_ids") or [])],
            "verified": verified,
            "checked_at": checked.isoformat() if checked else None,
        })
    return out
