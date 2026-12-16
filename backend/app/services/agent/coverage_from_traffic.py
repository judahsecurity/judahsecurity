"""Coverage from recorded traffic, not from model bookkeeping.

The completion gates wait on coverage cells (one per input and test class),
and only the model could close one, by calling record_surface_coverage. That
cost a paid turn per cell, and cells the model forgot kept "complete"
refused until the run stalled ("Planning stalled: 4 planning steps in a row
started no new check"). AntiFox has no such ledger: the recorded traffic is
the record.

Here the traffic index decides. An open cell is closed as ``tested_clean``
when this run sent at least MIN_DISTINCT different attack values of the
cell's class into that exact parameter (same host, path and method), no
candidate exists for that input and class, and the first pass did not flag
it. The cell cites the exchanges, so a reviewer can see what was sent. Cells
with a candidate or a first-pass proof signal, and leased cells, are left alone.
"""

from __future__ import annotations

import logging
import re
import time
from typing import Any, Dict, List, Tuple
from urllib.parse import parse_qsl, urlsplit

logger = logging.getLogger(__name__)

MIN_DISTINCT = 3
MAX_EXCHANGES_PER_CELL = 400
MAX_CELLS_PER_PASS = 600
_PAYLOADS = {
    "sqli": re.compile(r"['\"`]|\b(?:or|and)\b\s+[\d'\"]|sleep\s*\(|waitfor\s+delay|"
                       r"union\s+(?:all\s+)?select|order\s+by\s+\d|--|/\*", re.IGNORECASE),
    "xss": re.compile(r"<\s*[a-z/!]|\bon[a-z]+\s*=|javascript:|[\"']\s*>", re.IGNORECASE),
    "ssti": re.compile(r"\{\{|\$\{|<%|#\{|\{%|\*\{"),
    "path_traversal": re.compile(r"\.\.[/\\]|%2e%2e|/etc/passwd|win\.ini|file://", re.IGNORECASE),
    "command_injection": re.compile(r"[;|`]\s*[a-z]|\$\(|&&\s*[a-z]|\|\|\s*[a-z]", re.IGNORECASE),
    "nosql": re.compile(r"\$(?:ne|gt|lt|regex|where|in|nin)\b|\[\$"),
}
_ALIASES = {"sql_injection": "sqli", "cmdi": "command_injection", "traversal": "path_traversal",
            "template_injection": "ssti"}
_OPEN = frozenset({"untested", "in_focus", "inconclusive"})


def _class(test_type: Any) -> str:
    # h1: the same reviewed alias table the coverage writers use
    # (coverage_classes), so a candidate's "SQL Injection" matches a sqli cell.
    from app.services.agent.coverage_classes import canonical_test_type

    name = str(test_type or "").strip().lower()
    name = _ALIASES.get(name, name)
    return canonical_test_type(name)


def _values(record: Dict[str, Any], location: str, name: str) -> List[str]:
    payload = record.get("payload") if isinstance(record.get("payload"), dict) else {}
    request = payload.get("request") if isinstance(payload.get("request"), dict) else {}
    if location == "query":
        try:
            query = urlsplit(str(request.get("url") or "")).query
        except ValueError:
            return []
        return [v for k, v in parse_qsl(query, keep_blank_values=True) if k == name]
    if location in ("body", "body_form", "form"):
        body = str(request.get("body") or "")
        if body.lstrip().startswith(("{", "[", "<")):
            return []
        return [v for k, v in parse_qsl(body, keep_blank_values=True) if k == name]
    return []


def _candidate_inputs(brain: Dict[str, Any]) -> set:
    """(path, parameter name, class) of every candidate, whatever its status."""
    out = set()
    for cand in brain.get("candidates") or []:
        if not isinstance(cand, dict):
            continue
        try:
            path = urlsplit(str(cand.get("target") or "")).path or "/"
        except ValueError:
            continue
        name = str(cand.get("parameter") or "").partition(":")[2] or str(cand.get("parameter") or "")
        cls = _class(cand.get("vulnerability_class"))
        out.add((path, name.lower(), cls))
        out.add((path, "", cls))
    return out


def _attack_evidence(store: Any, index: Any, cell: Dict[str, Any], cls: str) -> Tuple[int, List[str]]:
    location, _, name = str(cell.get("parameter") or "").partition(":")
    if not name:
        return 0, []
    pattern = _PAYLOADS[cls]
    ids = index.exchange_ids(host=str(cell.get("host") or ""), path=str(cell.get("path") or "/"),
                             method=str(cell.get("method") or ""), limit=MAX_EXCHANGES_PER_CELL)
    distinct: Dict[str, str] = {}
    for evidence_id in ids:
        record = store._get_record(evidence_id)
        if not isinstance(record, dict):
            continue
        for value in _values(record, location, name):
            if pattern.search(value) and value not in distinct:
                distinct[value] = evidence_id
        if len(distinct) >= MIN_DISTINCT * 2:
            break
    return len(distinct), list(dict.fromkeys(distinct.values()))[:6]


def settle_cells(brain: Dict[str, Any], store: Any) -> int:
    """Close open cells the traffic shows were tested; returns how many."""
    if not isinstance(brain, dict) or not brain.get("coverage_cells"):
        return 0
    try:
        index = store.index()
    except Exception:
        return 0
    taken = _candidate_inputs(brain)
    closed = 0
    checked = 0
    for cell in brain.get("coverage_cells") or []:
        if checked >= MAX_CELLS_PER_PASS:
            break
        if not isinstance(cell, dict) or cell.get("status") not in _OPEN:
            continue
        cls = _class(cell.get("test_type"))
        if cls not in _PAYLOADS or cell.get("candidate_id"):
            continue
        if cell.get("first_pass_outcome") == "proof_signal" or cell.get("triage_pending"):
            continue
        name = str(cell.get("parameter") or "").partition(":")[2].lower()
        path = str(cell.get("path") or "/")
        if (path, name, cls) in taken or (path, "", cls) in taken:
            continue
        checked += 1
        try:
            count, ids = _attack_evidence(store, index, cell, cls)
        except Exception:
            logger.debug("coverage from traffic failed for %s", cell.get("id"), exc_info=True)
            continue
        if count < MIN_DISTINCT:
            continue
        cell["status"] = "tested_clean"
        cell["reason"] = (f"Settled from recorded traffic: {count} distinct {cls} values sent "
                          f"to {cell.get('parameter')} with no candidate.")[:300]
        cell["settled_by"] = "traffic"
        cell["evidence_ids"] = list(dict.fromkeys([*(cell.get("evidence_ids") or []), *ids]))[:12]
        cell["updated_at"] = time.time()
        closed += 1
    return closed
