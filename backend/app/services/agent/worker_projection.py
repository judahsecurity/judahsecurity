"""Give a fireteam specialist only the part of the engagement brain it needs.

In deep mode a specialist used to open with the first 6000 characters of the
whole engagement brain: every host, every hypothesis, every approach. Most of
it is about other fronts, it costs input tokens on every turn of the
specialist's conversation, and the slice it actually needs can be cut off.

The projection keeps what the directive touches:

* hosts: the directive's target, its allowed hosts, and the targets of its
  assigned hypotheses;
* hypothesis lineage: the assigned hypotheses, plus hypotheses that share
  their observation, parent finding, or methodology card on the same host;
* on those hosts: other hypotheses (proven and killed first, so dead ends are
  not retried), tried approaches, credentials valid there (redacted),
  candidates, confirmed findings and next steps.

Anything else is one call away: the specialist gets a local ``brain_overview``
tool (``scope`` = ``host`` / ``hypothesis`` / ``full``) answered from the same
brain, without using its tool budget.

Idea borrowed from ARTEX's worker intent projection
(github.com/BaaRai/ARTEX, agent/worker_projection.go); this is an
independent implementation.
"""

from __future__ import annotations

import json
from typing import Any, Iterable, Mapping, Optional
from urllib.parse import urlsplit

from app.core.config import settings

OVERVIEW_TOOL = "brain_overview"
OVERVIEW_CONTRACT = (
    f"- {OVERVIEW_TOOL}(scope, host?, hypothesis_id?): more of the shared engagement "
    "brain than your scoped opening shows. scope=\"host\" with host=<hostname> for "
    "that host's hypotheses, approaches and findings; scope=\"hypothesis\" with "
    "hypothesis_id for one card and its lineage; scope=\"full\" for the whole "
    "brain summary. Answered locally; does not use your tool budget."
)
_OVERVIEW_MAX = 4
_PROJECTION_CHARS = 3500
_OVERVIEW_CHARS = 6000


def projection_enabled() -> bool:
    return bool(getattr(settings, "AGENT_WORKER_PROJECTION", True))


def _host(value: Any) -> str:
    text = str(value or "").strip()
    if not text:
        return ""
    parts = urlsplit(text if "://" in text else f"//{text}")
    return (parts.hostname or "").lower().rstrip(".")


def _host_matches(host: str, wanted: Iterable[str]) -> bool:
    if not host:
        return False
    for pattern in wanted:
        if not pattern:
            continue
        if pattern.startswith("*."):
            if host == pattern[2:] or host.endswith(pattern[1:]):
                return True
        elif host == pattern:
            return True
    return False


def _mentions(value: Any, hosts: Iterable[str]) -> bool:
    try:
        blob = value if isinstance(value, str) else json.dumps(value, default=str)
    except (TypeError, ValueError):
        blob = str(value)
    blob = blob.lower()
    return any(h.lstrip("*.") in blob for h in hosts if h)


def directive_hosts(directive: Any, targets: Iterable[str] = (), brain: Optional[Mapping] = None) -> list[str]:
    hosts: list[str] = []
    if directive is not None:
        hosts.append(_host(getattr(directive, "target", "")))
        for allowed in getattr(directive, "allowed_hosts", None) or []:
            allowed = str(allowed).strip().lower().rstrip(".")
            hosts.append(allowed if allowed.startswith("*.") else _host(allowed))
        wanted = set(getattr(directive, "hypothesis_ids", None) or [])
        for hyp in (brain or {}).get("hypotheses") or []:
            if isinstance(hyp, dict) and hyp.get("id") in wanted:
                hosts.append(_host(hyp.get("target")))
    if not any(hosts):
        hosts.extend(_host(t) for t in targets or [])
    return list(dict.fromkeys(h for h in hosts if h))


def _lineage(hyps: list[dict], assigned: set[str]) -> tuple[list[dict], list[dict]]:
    """(assigned hypotheses, related hypotheses in their lineage)."""
    mine = [h for h in hyps if h.get("id") in assigned]
    observations = {h.get("observation_id") for h in mine if h.get("observation_id")}
    parents = {h.get("parent_finding") for h in mine if h.get("parent_finding")}
    methods = {(h.get("methodology_id"), _host(h.get("target")))
               for h in mine if h.get("methodology_id")}
    related = [
        h for h in hyps
        if h.get("id") not in assigned and (
            (h.get("observation_id") and h.get("observation_id") in observations)
            or (h.get("parent_finding") and h.get("parent_finding") in parents)
            or h.get("parent_finding") in assigned
            or (h.get("methodology_id"), _host(h.get("target"))) in methods
        )
    ]
    return mine, related


def _hyp_line(h: Mapping[str, Any], tag: str = "") -> str:
    evidence = str(h.get("evidence") or "")[:160]
    line = (f"- {tag}{h.get('id')} [{h.get('status', 'open')}/{h.get('priority', '')}] "
            f"{str(h.get('title') or '')[:120]} @ {str(h.get('target') or '')[:120]}")
    if h.get("parameter"):
        line += f" param={h['parameter']}"
    if evidence:
        line += f" -- {evidence}"
    return line


_STATUS_ORDER = {"proven": 0, "killed": 1, "in_progress": 2, "open": 3}


def project_brain(
    brain: Optional[Mapping[str, Any]],
    *,
    hosts: Iterable[str],
    hypothesis_ids: Iterable[str] = (),
    limit_chars: int = _PROJECTION_CHARS,
) -> str:
    """Text view of the brain restricted to ``hosts`` and the hypotheses' lineage."""
    brain = brain or {}
    hosts = [h for h in hosts if h]
    assigned = {str(h) for h in hypothesis_ids or [] if h}
    hyps = [h for h in brain.get("hypotheses") or [] if isinstance(h, dict)]
    mine, related = _lineage(hyps, assigned)
    shown = {h.get("id") for h in mine + related}
    on_host = [h for h in hyps
               if h.get("id") not in shown and _host_matches(_host(h.get("target")), hosts)]
    on_host.sort(key=lambda h: _STATUS_ORDER.get(str(h.get("status")), 9))

    lines = [f"Phase: {brain.get('phase') or '?'}  target={brain.get('target') or '?'}  "
             f"identities: {', '.join(brain.get('identities') or ['anonymous'])}",
             f"Scope of this view: hosts {', '.join(hosts) or 'none'}"]
    if mine:
        lines.append("Your hypotheses:")
        lines.extend(_hyp_line(h) for h in mine)
    if related:
        lines.append("Lineage (same observation, parent finding or card):")
        lines.extend(_hyp_line(h) for h in related[:8])
    if on_host:
        lines.append("Other hypotheses on these hosts (proven/killed first; do not redo killed ones):")
        lines.extend(_hyp_line(h) for h in on_host[:12])

    approaches = [a for a in brain.get("approaches") or []
                  if isinstance(a, dict) and _host_matches(_host(a.get("target")), hosts)]
    if approaches:
        lines.append("Approaches already tried here:")
        lines.extend(
            f"- {a.get('technique')} -> {a.get('result')}: {str(a.get('detail') or '')[:140]}"
            for a in approaches[-10:]
        )
    creds = []
    try:
        from app.services.agent.engagement_brain import CredentialRecord

        for row in brain.get("credentials") or []:
            if not isinstance(row, dict):
                continue
            valid = [_host(v) for v in row.get("valid_on") or []]
            if valid and not any(_host_matches(v, hosts) for v in valid):
                continue
            known = {k: row[k] for k in ("username", "secret", "secret_type", "source", "valid_on", "notes")
                     if k in row}
            creds.append(CredentialRecord(**known).redacted())
    except Exception:
        creds = []
    if creds:
        lines.append("Credentials usable here (redacted):")
        lines.extend(f"- {c['username']}:{c['secret']} ({c['secret_type']}) from {c['source']}"
                     for c in creds[:4])
    candidates = [c for c in brain.get("candidates") or [] if isinstance(c, dict) and _mentions(c, hosts)]
    if candidates:
        lines.append("Candidates on these hosts:")
        for c in candidates[:6]:
            title = c.get("title") or c.get("vulnerability_type") or c.get("kind") or "candidate"
            where = c.get("url") or c.get("endpoint") or c.get("target") or ""
            lines.append(f"- {str(title)[:100]} {str(where)[:120]} [{c.get('status', '')}]")
    findings = [f for f in brain.get("confirmed_findings") or [] if _mentions(f, hosts)]
    if findings:
        lines.append("Confirmed findings here:")
        lines.extend(f"- {str(f)[:160]}" for f in findings[:6])
    steps = [s for s in brain.get("next_steps") or [] if _mentions(s, hosts)]
    if steps:
        lines.append("Next steps noted for these hosts:")
        lines.extend(f"- {str(s)[:160]}" for s in steps[:5])

    shown_count = len(mine) + len(related[:8]) + len(on_host[:12])
    text = "\n".join(lines)
    if len(text) > limit_chars:
        text = text[:limit_chars].rsplit("\n", 1)[0] + "\n…"
    footer = (f"\n(Scoped view: {shown_count} of {len(hyps)} hypotheses shown. "
              f"Call {OVERVIEW_TOOL} for other hosts, a hypothesis's lineage, or the full brain.)")
    return text + footer


def specialist_projection(tools_manager: Any, directive: Any, targets: Iterable[str]) -> str:
    brain = getattr(tools_manager, "_engagement_brain", None)
    if not isinstance(brain, dict) or not brain:
        return ""
    hosts = directive_hosts(directive, targets, brain)
    return project_brain(
        brain, hosts=hosts,
        hypothesis_ids=list(getattr(directive, "hypothesis_ids", None) or []) if directive is not None else [],
    )


class BrainOverview:
    """The specialist's local ``brain_overview`` tool, with a call limit."""

    def __init__(self, tools_manager: Any) -> None:
        self.tools_manager = tools_manager
        self.calls_left = _OVERVIEW_MAX

    def available(self) -> bool:
        brain = getattr(self.tools_manager, "_engagement_brain", None)
        return isinstance(brain, dict) and bool(brain)

    def __call__(self, args: Any) -> dict:
        args = args if isinstance(args, dict) else {}
        if self.calls_left <= 0:
            return {"tool": OVERVIEW_TOOL, "error": "brain_overview limit reached"}
        self.calls_left -= 1
        brain = getattr(self.tools_manager, "_engagement_brain", None) or {}
        scope = str(args.get("scope") or "full").strip().lower()
        if scope == "host":
            host = _host(args.get("host"))
            if not host:
                return {"tool": OVERVIEW_TOOL, "error": "scope=host needs host"}
            text = project_brain(brain, hosts=[host], limit_chars=_OVERVIEW_CHARS)
        elif scope == "hypothesis":
            hyp_id = str(args.get("hypothesis_id") or "").strip()
            hyps = [h for h in brain.get("hypotheses") or [] if isinstance(h, dict)]
            card = next((h for h in hyps if h.get("id") == hyp_id), None)
            if card is None:
                return {"tool": OVERVIEW_TOOL, "error": f"unknown hypothesis {hyp_id!r}"}
            text = json.dumps(card, default=str)[:2500] + "\n" + project_brain(
                brain, hosts=[_host(card.get("target"))], hypothesis_ids=[hyp_id],
                limit_chars=_OVERVIEW_CHARS - 2500,
            )
        else:
            try:
                from app.services.agent.engagement_brain import format_engagement_brain_for_prompt

                text = format_engagement_brain_for_prompt(
                    brain, cold_view=session_cold_view()) or ""
            except Exception:
                text = ""
            if not text.strip():
                text = json.dumps({k: v for k, v in brain.items() if k != "credentials"},
                                  default=str)
            text = text[:_OVERVIEW_CHARS]
        return {"tool": OVERVIEW_TOOL, "scope": scope, "summary": text}


def session_cold_view() -> Any:
    """The planner's cold-node digests for this session (cold_graph.py), or None."""
    try:
        from app.services.agent.cold_graph import latest_view
        from app.services.agent.tools import current_session_id, get_tenant_context

        _user, org_id = get_tenant_context()
        return latest_view(org_id, current_session_id.get() or None)
    except Exception:
        return None


__all__ = [
    "BrainOverview",
    "OVERVIEW_CONTRACT",
    "OVERVIEW_TOOL",
    "directive_hosts",
    "project_brain",
    "projection_enabled",
    "session_cold_view",
    "specialist_projection",
]
