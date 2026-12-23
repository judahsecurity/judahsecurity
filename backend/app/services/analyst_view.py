"""
The analyst's view of one finding (phase 5 of
docs/EXPLOITABILITY_PRIORITIZATION.md): what to do, why, and the cheapest
place to break the attack.

Everything here is assembled from data the platform already holds — final
priority, Oracle's evaluated preconditions, Vanguard verification results, the
reachability path from the graph, and the latest validation — with fixed
wording rules. No model writes this text, so the same facts always produce the
same sentence.

Certainty of each step (how the UI draws the line):
    proven    reproduced by a validation or exploit
    observed  seen directly, or reported by a connected provider
    unknown   inferred, or a required condition not yet verified
    blocked   a required condition that does not hold: the attack stops here
"""

from __future__ import annotations

from datetime import datetime
from typing import Any

_HOP_CERTAINTY = {"proven": "proven", "observed": "observed", "reported": "observed", "inferred": "unknown"}
_PRECOND_CERTAINTY = {"satisfied": "observed", "unsatisfied": "blocked", "unknown": "unknown"}
_CHECK_STATUS = {"satisfied": "holds", "unsatisfied": "does_not_hold", "unknown": "unknown"}

# Fixes ordered by usual effort. A heuristic ordering, not a cost model.
EFFORT_ORDER = {"config": 0, "input": 1, "network": 2, "patch": 3}

_CONFIG_FIXES = {
    "components.": ("config", "Disable or remove {name} where it is not needed"),
    "runtime_flags.": ("config", "Change the runtime flag so this condition no longer holds"),
    "auth.required": ("config", "Require authentication in front of this service"),
    "network.waf": ("network", "Put the service behind a WAF rule that blocks this exploit"),
    "network.internet_facing": ("network", "Remove direct internet exposure"),
}


def _oracle(vuln: Any) -> dict[str, Any]:
    meta = getattr(vuln, "metadata_", None) or {}
    value = meta.get("oracle") if isinstance(meta, dict) else None
    return value if isinstance(value, dict) else {}


def checklist(vuln: Any) -> list[dict[str, Any]]:
    """Oracle's evaluated preconditions, with how each can be verified."""
    oracle = _oracle(vuln)
    evaluated = oracle.get("preconditions_evaluated") or \
        (oracle.get("contextual_assessment") or {}).get("preconditions") or []
    meta = getattr(vuln, "metadata_", None) or {}
    tasks = {t.get("precondition_id"): t for t in ((meta.get("verification") or {}).get("tasks") or [])}
    items = []
    for e in evaluated:
        if not isinstance(e, dict):
            continue
        p = e.get("precondition") or {}
        pid = str(p.get("id") or "")
        evidence = [ev for ev in (e.get("evidence") or []) if isinstance(ev, dict)]
        latest = evidence[-1] if evidence else {}
        task = tasks.get(pid) or {}
        items.append({
            "id": pid,
            "description": p.get("description") or pid,
            "required": p.get("severity") == "blocker",
            "status": _CHECK_STATUS.get(str(e.get("status") or ""), "unknown"),
            "reason": e.get("reason"),
            "signal": p.get("verification_signal"),
            "observed_value": e.get("signal_value") or None,
            "evidence_source": latest.get("source"),
            "observed_at": latest.get("observed_at"),
            "verification": {k: task[k] for k in ("tier", "tier_reason", "status", "result", "approval") if k in task}
            or None,
        })
    # Required conditions first, then blocked, unknown, holds.
    rank = {"does_not_hold": 0, "unknown": 1, "holds": 2}
    return sorted(items, key=lambda c: (not c["required"], rank[c["status"]]))


def _validation_proven(validation: Any) -> bool:
    verdict = getattr(getattr(validation, "verdict", None), "value", getattr(validation, "verdict", None))
    return str(verdict or "") == "confirmed"


def attack_path(graph_path: dict[str, Any] | None, checks: list[dict[str, Any]], vuln: Any,
                validation: Any, business: dict[str, Any] | None) -> dict[str, Any]:
    """Steps from the internet to impact, each with a certainty."""
    steps: list[dict[str, Any]] = []
    if graph_path:
        names = graph_path.get("assets") or []
        hops = graph_path.get("relationships") or []
        for i, hop in enumerate(hops):
            steps.append({
                "kind": "hop",
                "from": names[i] if i < len(names) else None,
                "to": names[i + 1] if i + 1 < len(names) else None,
                "label": hop.get("hop") or hop.get("type"),
                "detail": " · ".join(str(x) for x in (
                    f"port {hop['port']}" if hop.get("port") else None, hop.get("source_system")) if x),
                "evidence": hop.get("evidence"),
                "certainty": _HOP_CERTAINTY.get(str(hop.get("evidence") or ""), "unknown"),
            })
    for c in checks:
        if c["required"]:
            steps.append({
                "kind": "condition",
                "label": c["description"],
                "detail": c.get("reason"),
                "certainty": _PRECOND_CERTAINTY[{"holds": "satisfied", "does_not_hold": "unsatisfied"}
                                                .get(c["status"], "unknown")],
            })
    blocked = any(s["certainty"] == "blocked" for s in steps)
    proven = _validation_proven(validation)
    target = getattr(vuln, "cve_id", None) or getattr(vuln, "title", None) or "this finding"
    steps.append({
        "kind": "exploit",
        "label": f"Exploit {target}",
        "certainty": "blocked" if blocked else "proven" if proven else
        ("unknown" if any(s["certainty"] == "unknown" for s in steps) else "observed"),
    })
    if business:
        steps.append({"kind": "impact", "label": business["label"], "certainty": "observed" if not
                      business.get("assumed") else "unknown"})
    return {
        "from_graph": bool(graph_path),
        "steps": steps,
        "blocked": blocked,
        "proven": proven and not blocked,
    }


def _runtime_unused(vuln: Any) -> dict[str, str]:
    """Components the runtime agent saw installed but not loaded for 24 hours."""
    asset = getattr(vuln, "asset", None)
    if asset is None:
        return {}
    from app.services.precondition_verification import fresh_verified_signals

    out = {}
    for path, item in fresh_verified_signals(asset).items():
        parts = path.split(".")
        if len(parts) == 3 and parts[0] == "components" and parts[2] == "used" and \
                str(item.get("value")) == "false" and item.get("source") == "runtime_agent":
            out[parts[1]] = str(item.get("evidence") or "")
    return out


def _code(vuln: Any) -> dict[str, Any]:
    meta = getattr(vuln, "metadata_", None) or {}
    code = meta.get("code_reachability") if isinstance(meta, dict) else None
    return code if isinstance(code, dict) and code.get("verdict") else {}


def _code_break_point(vuln: Any) -> dict[str, Any] | None:
    """From static code reachability: drop an unused dependency, or change the call site."""
    code = _code(vuln)
    package, manifest = code.get("package") or "the package", code.get("manifest") or "the manifest"
    evidence = code.get("evidence") or []
    if code.get("verdict") == "not_applicable":
        return {"effort": "config", "action": f"Remove {package} from {manifest}: application code never imports it",
                "breaks": "The vulnerable package is no longer shipped", "certain": True,
                "evidence": str(code.get("reason") or "")[:300]}
    if code.get("verdict") == "called" and evidence:
        first = evidence[0]
        more = f" and {len(evidence) - 1} other place{'s' if len(evidence) > 2 else ''}" if len(evidence) > 1 else ""
        return {"effort": "input",
                "action": f"Remove or guard the call to the vulnerable function at {first['file']}:{first['line']}{more}",
                "breaks": "The application no longer reaches the vulnerable function",
                "certain": True, "evidence": str(first.get("snippet") or "")[:300]}
    return None


def _input_guard(vuln: Any) -> dict[str, Any] | None:
    """Block the input Oracle says triggers the bug, before it reaches the component."""
    oracle = _oracle(vuln)
    source = str(oracle.get("input_source") or "").strip().rstrip(".")
    component = str(oracle.get("affected_component") or "").strip().rstrip(".")
    if not source:
        return None
    target = f" before it reaches {component}" if component else ""
    influence = str(oracle.get("attacker_influence") or "").strip().rstrip(".")
    return {
        "effort": "input",
        "action": f"Validate or reject {source}{target}"[:300],
        "breaks": ("Attacker-controlled input no longer reaches the vulnerable code"
                   + (f" ({influence})" if influence else ""))[:300],
        "certain": False,
        "caveat": "Suggested from Oracle's reading of the advisory: confirm which input triggers the bug "
                  "before relying on it",
    }


# How to force a transitive package to a fixed version, per trivy ecosystem.
_OVERRIDE = {
    "npm": "an npm \"overrides\" entry", "yarn": "a yarn \"resolutions\" entry",
    "pnpm": "a \"pnpm.overrides\" entry", "bun": "an \"overrides\" entry",
    "gomod": "go get <module>@<version> (adds a direct require)",
    "pip": "a pip constraints file", "pipenv": "a pin in the Pipfile", "poetry": "a direct pin in pyproject.toml",
    "uv": "a uv constraint", "cargo": "cargo update -p <crate> --precise <version>",
    "pom": "a <dependencyManagement> entry", "gradle": "a Gradle dependency constraint",
    "bundler": "bundle update <gem>", "composer": "a composer constraint",
}


def _transitive_patch(vuln: Any, patch: dict[str, Any] | None) -> dict[str, Any] | None:
    """Reword the patch for a transitive package: upgrade the direct dependency, or force the version."""
    meta = getattr(vuln, "metadata_", None) or {}
    code = meta.get("code_reachability") if isinstance(meta, dict) else None
    if not patch or not isinstance(code, dict) or code.get("direct") is not False or not code.get("introduced_by"):
        return patch
    direct = code["introduced_by"][0]
    fixed = code.get("fixed_version")
    target = f"{code.get('package')} {fixed} or later" if fixed else f"a fixed {code.get('package')}"
    how = _OVERRIDE.get(str(code.get("ecosystem") or ""), "your package manager's override mechanism")
    return {**patch,
            "action": (f"Upgrade {direct} to a release that resolves {target}, or force it with {how}")[:300],
            "evidence": f"Dependency path: {code.get('dependency_path')}"[:300] if code.get("dependency_path") else None}


def _patch(vuln: Any, fix: dict[str, Any] | None) -> dict[str, Any] | None:
    return _transitive_patch(vuln, _patch_by_fix(vuln, fix))


def _patch_by_fix(vuln: Any, fix: dict[str, Any] | None) -> dict[str, Any] | None:
    """The patch break point, worded by what is known about a fixed release."""
    fix = fix or {"state": "unknown"}
    state = fix.get("state")
    package = fix.get("package") or getattr(vuln, "cve_id", None) or "the affected package"
    versions = [str(v) for v in (fix.get("versions") or [])]
    plain = [v for v in versions if not v.startswith("after ")]
    if state == "none":
        return None  # nothing to apply yet; the view's "fix" says so
    if state == "available" and versions:
        target = " or ".join(plain) + " or later" if plain else f"a release {versions[0]}"
        return {"effort": "patch", "action": f"Upgrade {package} to {target}"[:240],
                "breaks": "Removes the vulnerability itself", "certain": True}
    if state == "partial":
        listed = ", ".join(versions) or "the fixed versions"
        return {"effort": "patch",
                "action": f"Upgrade {package} to a fixed release ({listed}) if your version line has one"[:240],
                "breaks": "Removes the vulnerability on release lines that have a fix",
                "certain": False,
                "caveat": "At least one affected release line has no fix yet; on those, use the other break points"}
    patch = (_oracle(vuln).get("recommendation_text") or "").strip()
    return {
        "effort": "patch",
        "action": (patch.split("\n")[0][:240] if patch else
                   f"Patch or upgrade to fix {getattr(vuln, 'cve_id', None) or 'the vulnerability'}"),
        "breaks": "Removes the vulnerability itself",
        "certain": False,
        "caveat": fix.get("reason") or "No advisory data confirms that a fixed release exists",
    }


def break_points(checks: list[dict[str, Any]], graph_path: dict[str, Any] | None, vuln: Any,
                 fix: dict[str, Any] | None = None) -> list[dict[str, Any]]:
    """Places to stop the attack, cheapest-looking first."""
    options: list[dict[str, Any]] = []
    unused = _runtime_unused(vuln)
    for c in checks:
        if not c["required"] or c["status"] == "does_not_hold" or not c.get("signal"):
            continue
        signal = str(c["signal"])
        for prefix, (effort, text) in _CONFIG_FIXES.items():
            if signal.startswith(prefix):
                name = signal.split(".")[1] if signal.startswith("components.") else ""
                if name and name in unused:
                    # The runtime agent saw it installed but never loaded: removing it costs nothing at runtime.
                    options.append({
                        "effort": "config",
                        "action": f"Remove {name}: installed, but not loaded by any process for at least 24 hours",
                        "breaks": f"Required condition fails: {c['description']}",
                        "certain": True,
                        "evidence": unused[name][:300],
                    })
                    break
                options.append({
                    "effort": effort,
                    "action": text.format(name=name),
                    "breaks": f"Required condition fails: {c['description']}",
                    "certain": c["status"] == "holds",
                })
                break
    code_option = _code_break_point(vuln)
    if code_option:
        options.append(code_option)
    guard = _input_guard(vuln)
    if guard:
        options.append(guard)
    if graph_path:
        names = graph_path.get("assets") or []
        hops = graph_path.get("relationships") or []
        if hops:
            first = hops[0]
            via = names[1] if len(names) > 1 else "the first hop"
            port = f" port {first['port']}" if first.get("port") else ""
            options.append({
                "effort": "network",
                "action": f"Close or restrict{port} at {via} from the internet",
                "breaks": "The only modeled path from the internet stops at its first hop",
                "certain": first.get("evidence") in ("proven", "observed", "reported"),
            })
    patch = _patch(vuln, fix)
    if patch:
        options.append(patch)
    seen: set[str] = set()
    unique = []
    for o in sorted(options, key=lambda o: (EFFORT_ORDER[o["effort"]], not o["certain"])):
        if o["action"] not in seen:
            seen.add(o["action"])
            unique.append(o)
    return unique


def _business(final: dict[str, Any]) -> dict[str, Any] | None:
    if not final:
        return None
    assumed = bool(final.get("impact_assumed"))
    tier = final.get("impact_tier")
    if assumed:
        label = "No business application (impact assumed medium)"
    elif final.get("impact_app"):
        label = f"{final['impact_app']} (business tier {tier})"
    else:
        label = f"A business application (tier {tier})"
    return {"label": label, "tier": final.get("impact_tier"), "assumed": assumed}


def _exploitation_fact(vuln: Any) -> str | None:
    meta = getattr(vuln, "metadata_", None) or {}
    signals = set(((meta.get("delphi") or {}).get("priority_signals") or []))
    evidence = _oracle(vuln).get("exploitation_evidence") or {}
    if "ransomware_campaign" in signals or evidence.get("ransomware_associated"):
        return "used in ransomware campaigns"
    if signals & {"cisa_kev", "vulncheck_kev"} or evidence.get("in_kev_sources"):
        return "known exploited (KEV)"
    if signals & {"mandiant_mtrends", "crowdstrike_gtr", "fire_insurance_loss"}:
        return "seen in real breaches"
    return None


def verdict(final: dict[str, Any], path: dict[str, Any], checks: list[dict[str, Any]],
            vuln: Any, fix: dict[str, Any] | None = None) -> str:
    required = [c for c in checks if c["required"]]
    blocked = [c for c in required if c["status"] == "does_not_hold"]
    if blocked:
        return (f"Not exploitable as described: \u201c{blocked[0]['description']}\u201d does not hold on this asset. "
                "Keep it in the backlog and re-check if that changes.")
    level = (final or {}).get("level")
    head = f"{level.capitalize()}" if level else "Not scored yet"
    due = (final or {}).get("due_at")
    if due:
        head += f", fix by {datetime.fromisoformat(due).strftime('%b %d, %Y')}"
    elif level == "low":
        head += ", backlog"
    parts = [head + "."]

    facts = []
    if path.get("proven"):
        facts.append("exploitation was reproduced on this asset")
    fact = _exploitation_fact(vuln)
    if fact:
        facts.append(fact)
    if path.get("from_graph"):
        hops = [s for s in path["steps"] if s["kind"] == "hop"]
        weakest = next((c for c in ("unknown", "observed", "proven") if any(h["certainty"] == c for h in hops)), None)
        facts.append(f"reachable from the internet in {len(hops)} hop{'s' if len(hops) != 1 else ''}"
                     + (" (part of the path is inferred)" if weakest == "unknown" else ""))
    else:
        facts.append("no internet path in the graph")
    business = _business(final)
    if business:
        facts.append("no business application linked, impact assumed medium" if business["assumed"]
                     else "on " + business["label"])
    parts.append(facts[0][0].upper() + facts[0][1:] + "".join(f"; {f}" for f in facts[1:]) + ".")

    if required:
        holds = sum(c["status"] == "holds" for c in required)
        unknown = len(required) - holds
        line = f"{holds} of {len(required)} required condition{'s' if len(required) != 1 else ''} hold"
        if unknown:
            line += f"; {unknown} not yet verified"
        parts.append(line + ".")
    code = _code(vuln)
    if code.get("verdict") == "not_applicable":
        parts.append(f"Application code never imports {code.get('package')} (static analysis).")
    elif code.get("verdict") == "not_reachable":
        parts.append(f"Application code imports {code.get('package')} but never references the vulnerable "
                     "functions the advisory lists (static analysis).")
    elif code.get("verdict") == "called":
        ev = (code.get("evidence") or [{}])[0]
        parts.append(f"Application code calls a vulnerable function of {code.get('package')} "
                     f"({ev.get('file')}:{ev.get('line')}).")
    if (fix or {}).get("state") == "none":
        parts.append(f"No patched release of {fix.get('package') or 'the affected package'} exists yet: "
                     "break the attack at one of the points below.")
    elif (fix or {}).get("state") == "partial":
        parts.append("Some affected release lines have no patch yet.")
    return " ".join(parts)


def build_view(vuln: Any, *, graph_path: dict[str, Any] | None, validation: Any = None,
               graph_note: str | None = None, fix: dict[str, Any] | None = None) -> dict[str, Any]:
    meta = getattr(vuln, "metadata_", None) or {}
    final = meta.get("final_priority") if isinstance(meta, dict) else None
    final = final if isinstance(final, dict) else {}
    checks = checklist(vuln)
    path = attack_path(graph_path, checks, vuln, validation, _business(final))
    fix = fix or {"state": "unknown", "reason": "Fix availability was not looked up"}
    return {
        "verdict": verdict(final, path, checks, vuln, fix),
        "final_priority": final or None,
        "attack_path": {**path, "note": graph_note},
        "checklist": checks,
        "fix": fix,
        "break_points": break_points(checks, graph_path, vuln, fix),
        "analysis": {
            "oracle": bool(_oracle(vuln)),
            "gate": meta.get("oracle_gate") if isinstance(meta, dict) else None,
        },
    }
