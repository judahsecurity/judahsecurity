"""Project Oracle's intrinsic CVE analysis into the vulnerability intel record."""

from typing import Any


def normalize_oracle_cve_analysis(cve_id: str, data: dict[str, Any]) -> dict[str, Any]:
    """Preserve structured analysis without mixing in an asset assessment."""
    analysis = data.get("analysis") if isinstance(data.get("analysis"), dict) else {}
    exploitation = data.get("exploitation") if isinstance(data.get("exploitation"), dict) else {}
    opes = analysis.get("opes") if isinstance(analysis.get("opes"), dict) else {}
    brief = analysis.get("analyst_brief") if isinstance(analysis.get("analyst_brief"), dict) else {}

    def string(value: Any) -> str | None:
        return value.strip() if isinstance(value, str) and value.strip() else None

    brief_fields = (
        "title", "what_is_it", "attack_scenario", "attack_vector_summary",
        "real_world_likelihood", "affected_if", "not_affected_if", "exploitability_tier",
    )
    analyst_brief = {key: string(brief.get(key)) for key in brief_fields if string(brief.get(key))}
    score = brief.get("exploitability_score")
    if isinstance(score, (int, float)) and not isinstance(score, bool) and 1 <= score <= 5:
        analyst_brief["exploitability_score"] = float(score)

    preconditions = []
    for item in analysis.get("preconditions") or []:
        if not isinstance(item, dict) or not string(item.get("description")):
            continue
        preconditions.append({
            key: string(item.get(key))
            for key in ("id", "description", "severity", "verification_method")
            if string(item.get(key))
        })

    evidence = {
        "in_kev_sources": [source for source in exploitation.get("in_kev_sources", []) if isinstance(source, str)]
        if isinstance(exploitation.get("in_kev_sources"), list) else [],
        "vulncheck_reported_exploited": exploitation.get("vulncheck_reported_exploited") is True,
        "metasploit_available": exploitation.get("metasploit_available") is True,
        "ransomware_associated": exploitation.get("ransomware_associated") is True,
        "recent_poc_days": exploitation.get("recent_poc_days") if isinstance(exploitation.get("recent_poc_days"), int) else None,
    }

    return {
        "cve_id": cve_id,
        "analysis_status": string(data.get("analysis_status")) or "complete",
        "opes_score": opes.get("score") if isinstance(opes.get("score"), (int, float)) else None,
        "opes_category": string(opes.get("category")),
        "opes_label": string(opes.get("label")),
        "opes_confidence": string(opes.get("confidence")),
        "attack_path_class": string(analysis.get("attack_path_class")),
        "lateral_movement_potential": string(analysis.get("lateral_movement_potential")),
        "remote_triggerability": string(analysis.get("remote_triggerability")),
        "exploit_complexity": string(analysis.get("exploit_complexity")),
        "attacker_capability": string(analysis.get("attacker_capability")),
        "confidence": string(analysis.get("confidence")),
        "attack_chain_summary": string(analysis.get("attack_chain_summary")),
        "analyst_brief": analyst_brief or None,
        "preconditions": preconditions,
        "exploitation_evidence": evidence,
    }
