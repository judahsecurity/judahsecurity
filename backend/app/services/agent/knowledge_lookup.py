"""Offline knowledge lookup for the agent (E51).

``knowledge_lookup(query)`` answers an id (``CWE-89``, ``T1190``,
``CAPEC-66``, a methodology or topic id) or keywords from data already in
the repository. It never touches the network:

* **CWE**: the CWE service's parsed catalogue when it is already loaded in
  this process, else its built-in fallback set of common weaknesses. The
  lookup never triggers the MITRE download.
* **CWE → CAPEC / ATT&CK**: ``mitre_enrichment_service.CWE_TO_CAPEC``.
* **ATT&CK Enterprise**: ``knowledge_data/attack_enterprise.json``
  (tactics ``TA0001``, techniques ``T1059`` and sub-techniques ``T1059.001``,
  generated from the MITRE CTI bundle), merged over the platform's own subset
  in ``mitre_enrichment_service.ATTACK_TECHNIQUES``.
* **OWASP WSTG**: ``knowledge_data/wstg.json`` (v4.2 ids such as
  ``WSTG-INPV-05`` and the current checklist ids; an id present in both
  versions returns both).
* **Web testing topics**: ``methodology_procedures/web_security_topics.json``
  (our own short topic notes, each with steps and pass/kill signals).
* **Procedure packs**: ``methodology_procedures/packs/*.json``.

The two data files are built by ``backend/scripts/build_knowledge_data.py``;
attribution and licences (ATT&CK terms of use, CC BY-SA 4.0 for the WSTG
file) are in ``knowledge_data/LICENSE.md``. A missing or unreadable file is
skipped, so lookups keep working with the remaining sources.

Idea borrowed from ARTEX (knowledge/, agent/knowledge_tool.go);
independent implementation.
"""

from __future__ import annotations

import json
import logging
import re
from functools import lru_cache
from pathlib import Path
from typing import Any, Dict, List

logger = logging.getLogger(__name__)

MAX_RESULTS = 6
DATA_DIR = Path(__file__).resolve().parent / "knowledge_data"
ATTACK_FILE = "attack_enterprise.json"
WSTG_FILE = "wstg.json"
_DATA_MAX_BYTES = 4 * 1024 * 1024


def _load_data(name: str) -> Dict[str, Any]:
    path = DATA_DIR / name
    try:
        if path.stat().st_size > _DATA_MAX_BYTES:
            raise ValueError("file too large")
        with open(path, encoding="utf-8") as handle:
            data = json.load(handle)
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        logger.debug("knowledge data %s unavailable", name, exc_info=True)
        return {}


def _data_entry(row: Any, kind: str) -> Dict[str, Any]:
    if not isinstance(row, dict) or not isinstance(row.get("id"), str):
        return {}
    out = {"id": row["id"], "kind": kind, "title": str(row.get("name") or "")[:200],
           "summary": str(row.get("description") or "")[:300], "url": str(row.get("url") or "")[:300]}
    for key in ("tactics", "platforms", "category", "version", "shortname"):
        if key in row:
            out[key] = row[key]
    return out


@lru_cache(maxsize=1)
def _wstg_entries() -> Dict[str, List[Dict[str, Any]]]:
    out: Dict[str, List[Dict[str, Any]]] = {}
    for row in _load_data(WSTG_FILE).get("tests") or []:
        entry = _data_entry(row, "wstg")
        if entry:
            out.setdefault(entry["id"].upper(), []).append(entry)
    for rows in out.values():  # stable release first
        rows.sort(key=lambda e: (e.get("version") == "latest", str(e.get("version"))))
    return out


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
    attack = _load_data(ATTACK_FILE)
    for row in attack.get("tactics") or []:
        entry = _data_entry(row, "attack_tactic")
        if entry:
            out[entry["id"].upper()] = entry
    for row in attack.get("techniques") or []:
        entry = _data_entry(row, "attack_technique")
        if entry:
            platform = out.get(entry["id"].upper()) or {}
            if platform.get("tactic"):
                entry["tactic"] = platform["tactic"]
            out[entry["id"].upper()] = entry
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
    match = re.fullmatch(r"(T\d{4})[./](\d{3})", text)
    if match:
        return f"{match.group(1)}.{match.group(2)}"
    match = re.fullmatch(r"WSTG[-_ ]([A-Z]{3,5})[-_ ](\d{1,2})(\.\d{1,2})?", text)
    if match:
        return f"WSTG-{match.group(1)}-{int(match.group(2)):02d}{match.group(3) or ''}"
    return text


def lookup(query: str, *, kind: str = "", limit: int = MAX_RESULTS) -> Dict[str, Any]:
    query = " ".join(str(query or "").split())[:200]
    if not query:
        return {"ok": False, "error": "query is required (an id such as CWE-89 or T1190, or keywords)"}
    entries = dict(_static_entries())
    entries.update(_cwe_entries())
    key = _normalize_id(query)
    wstg = _wstg_entries()
    if key in wstg:
        return {"ok": True, "exact": True, "results": [dict(e) for e in wstg[key]]}
    if key in entries:
        hit = dict(entries[key])
        if hit["kind"] == "cwe":
            hit.update(_mitre_for_cwe(key))
        return {"ok": True, "exact": True, "results": [hit]}
    terms = [t for t in re.split(r"\W+", query.lower()) if len(t) >= 3][:8]
    if not terms:
        return {"ok": True, "exact": False, "results": []}
    scored = []
    candidates = list(entries.values()) + [e for rows in wstg.values() for e in rows]
    for entry in candidates:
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
        compact = {k: entry[k] for k in ("id", "kind", "title", "version", "url") if entry.get(k)}
        compact["summary"] = str(entry.get("summary", ""))[:300]
        results.append(compact)
    return {"ok": True, "exact": False, "results": results,
            "note": "Read one entry in full with knowledge_lookup(<id>)." if results else
            "No match. Try an id (CWE-79, T1190, WSTG-INPV-05) or fewer keywords."}


def sources() -> List[str]:
    from app.services import cwe_service

    attack = _load_data(ATTACK_FILE)
    return ["cwe (" + ("loaded catalogue" if cwe_service.CWEService._loaded else "fallback set") + ")",
            "capec via cwe mapping",
            ("attack_technique/attack_tactic (ATT&CK Enterprise, "
             f"{len(attack.get('techniques') or [])} techniques)" if attack
             else "attack_technique (platform subset)"),
            f"wstg ({sum(len(v) for v in _wstg_entries().values())} tests)",
            "web_topic", "procedure_pack"]


def reload() -> None:
    """Drop cached data (after regenerating the files, or in tests)."""
    _static_entries.cache_clear()
    _wstg_entries.cache_clear()


__all__ = ["lookup", "sources", "reload"]
