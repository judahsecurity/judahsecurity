"""Offline knowledge lookup for the agent (E51).

``knowledge_lookup(query)`` answers an id (``CWE-89``, ``T1190``,
``CAPEC-66``, a methodology or topic id) or keywords from data already in
the repository. It never touches the network:

* **CWE**: the CWE service's parsed catalogue when it is already loaded in
  this process, else its built-in fallback set of common weaknesses. The
  lookup never triggers the MITRE download.
* **CWE → CAPEC / ATT&CK**: ``mitre_enrichment_service.CWE_TO_CAPEC``.
* **ATT&CK techniques**: ``mitre_enrichment_service.ATTACK_TECHNIQUES``
  (the subset the platform already ships, not the whole matrix).
* **Web testing topics**: ``methodology_procedures/web_security_topics.json``
  (our own short topic notes, each with steps and pass/kill signals).
* **Procedure packs**: ``methodology_procedures/packs/*.json``.

OWASP WSTG is not shipped: no WSTG data exists in the repository and it is
not generated here. Topic notes and packs cover the same ground in our own
words; this is documented in docs/parity/p13a-engine.md.

Idea borrowed from ARTEX (knowledge/, agent/knowledge_tool.go);
independent implementation.
"""

from __future__ import annotations

import json
import re
from functools import lru_cache
from typing import Any, Dict, List

MAX_RESULTS = 6


def _cwe_entries() -> Dict[str, Dict[str, Any]]:
    from app.services import cwe_service

    cache = cwe_service.CWEService._cache if cwe_service.CWEService._loaded else {}
    source = cache or cwe_service.CWE_FALLBACK
    out = {}
    for key, info in source.items():
        data = info.to_dict()
        out[str(key).upper()] = {
            "id": data["id"], "kind": "cwe", "title": data["name"],
            "summary": (data.get("description") or "")[:600],
            "mitigations": [m["description"][:240] for m in data.get("mitigations") or []][:4],
            "url": data.get("url") or "",
        }
    return out


@lru_cache(maxsize=1)
def _static_entries() -> Dict[str, Dict[str, Any]]:
    from app.services import mitre_enrichment_service as mitre
    from app.services.agent import methodology_procedures as mp

    out: Dict[str, Dict[str, Any]] = {}
    for tid, info in mitre.ATTACK_TECHNIQUES.items():
        out[tid.upper()] = {"id": tid, "kind": "attack_technique", "title": info.get("name", ""),
                            "summary": info.get("description", ""),
                            "tactic": info.get("tactic", "")}
    for cwe, info in mitre.CWE_TO_CAPEC.items():
        for capec in info.get("capec_ids") or []:
            row = out.setdefault(capec.upper(), {"id": capec, "kind": "capec",
                                                 "title": f"{capec} (via {cwe})", "summary": "",
                                                 "related_cwes": []})
            row["related_cwes"].append(cwe)
    try:
        with open(f"{mp.__path__[0]}/web_security_topics.json") as handle:
            for topic in json.load(handle):
                out[str(topic["id"]).upper()] = {
                    "id": topic["id"], "kind": "web_topic", "title": topic.get("title", ""),
                    "summary": topic.get("summary", ""),
                    "steps": list(topic.get("steps") or [])[:6],
                    "pass_signals": list(topic.get("pass_signals") or [])[:3],
                    "kill_signals": list(topic.get("kill_signals") or [])[:3],
                    "methodology_ids": list(topic.get("methodology_ids") or []),
                    "references": list(topic.get("references") or [])[:3],
                }
    except Exception:
        pass
    try:
        for pid in mp.list_procedure_ids():
            if str(pid).upper() in out:
                continue  # web topics are listed with the packs; keep the topic entry
            pack = mp.load_procedure(pid) or {}
            out[str(pid).upper()] = {
                "id": pid, "kind": "procedure_pack", "title": pack.get("title", pid),
                "summary": pack.get("summary", ""),
                "steps": list(pack.get("steps") or [])[:6],
            }
    except Exception:
        pass
    return out


def _mitre_for_cwe(cwe_id: str) -> Dict[str, Any]:
    from app.services import mitre_enrichment_service as mitre

    info = mitre.CWE_TO_CAPEC.get(cwe_id.upper()) or {}
    return {k: info[k] for k in ("capec_ids", "attack_techniques", "attack_patterns") if k in info}


def _normalize_id(query: str) -> str:
    text = query.strip().upper()
    if re.fullmatch(r"\d{1,5}", text):
        return f"CWE-{text}"
    match = re.fullmatch(r"CWE[-_ ]?(\d{1,5})", text)
    if match:
        return f"CWE-{match.group(1)}"
    match = re.fullmatch(r"CAPEC[-_ ]?(\d{1,5})", text)
    if match:
        return f"CAPEC-{match.group(1)}"
    return text


def lookup(query: str, *, kind: str = "", limit: int = MAX_RESULTS) -> Dict[str, Any]:
    query = " ".join(str(query or "").split())[:200]
    if not query:
        return {"ok": False, "error": "query is required (an id such as CWE-89 or T1190, or keywords)"}
    entries = dict(_static_entries())
    entries.update(_cwe_entries())
    key = _normalize_id(query)
    if key in entries:
        hit = dict(entries[key])
        if hit["kind"] == "cwe":
            hit.update(_mitre_for_cwe(key))
        return {"ok": True, "exact": True, "results": [hit]}
    terms = [t for t in re.split(r"\W+", query.lower()) if len(t) >= 3][:8]
    if not terms:
        return {"ok": True, "exact": False, "results": []}
    scored = []
    for entry in entries.values():
        if kind and entry["kind"] != kind:
            continue
        title = str(entry.get("title", "")).lower()
        hay = " ".join([title, str(entry.get("summary", "")).lower(),
                        " ".join(entry.get("steps") or []).lower(), str(entry["id"]).lower()])
        if not all(t in hay for t in terms):
            continue
        score = sum(3 if t in title else 1 for t in terms)
        scored.append((score, entry))
    scored.sort(key=lambda pair: (-pair[0], str(pair[1]["id"])))
    results = []
    for _, entry in scored[: max(1, min(int(limit or MAX_RESULTS), 20))]:
        compact = {k: entry[k] for k in ("id", "kind", "title") if k in entry}
        compact["summary"] = str(entry.get("summary", ""))[:300]
        results.append(compact)
    return {"ok": True, "exact": False, "results": results,
            "note": "Read one entry in full with knowledge_lookup(<id>)." if results else
            "No match. Try an id (CWE-79, T1190) or fewer keywords."}


def sources() -> List[str]:
    from app.services import cwe_service

    return ["cwe (" + ("loaded catalogue" if cwe_service.CWEService._loaded else "fallback set") + ")",
            "capec via cwe mapping", "attack_technique (platform subset)", "web_topic",
            "procedure_pack"]


__all__ = ["lookup", "sources"]
