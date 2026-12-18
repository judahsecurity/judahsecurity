"""Blind-injection oracles over recorded exchanges (g1).

``blind_diff(store, baseline_ids, probe_ids, false_ids=None, canary="")``
compares exchanges the run already recorded and sends nothing:

* **Boolean oracle.** Each response gets a status, a size, a word count, a
  structure hash (JSON key paths; HTML tag sequence; else line and word
  counts) and a token set. Two responses are *alike* when status and
  structure hash match and token similarity (Jaccard) is at least 0.85. The
  baseline is *stable* when there are at least two baselines and they are all
  alike. ``boolean_anomaly`` needs a stable baseline and ``false_ids``: every
  true probe on one side of the baseline and every false probe on the other.
  A probe that only differs from the baseline is a divergence, never an
  anomaly (an error page or a WAF does that too).
* **Timing oracle.** Uses the duration recorded with each exchange (backend
  and sandbox relay ``elapsed_s``, measured after egress pacing; the
  traffic index keeps it as ``elapsed_ms``). Needs at least two timed
  baselines and two timed probes. ``consistent_delay`` holds when the probes'
  median exceeds the baselines' median by at least 1.5 s and by at least
  three times the baseline median, and the fastest probe is at least 1 s
  slower than the slowest baseline. An untimed exchange (0 or missing, e.g. a
  stream) gives no verdict.
* **Reflection.** With ``canary`` (letters/digits first, then the meta
  characters to test, e.g. ``zq81k'"<>``), every place a probe response
  reflects it: response header, HTML text, double / single / unquoted
  attribute, script block, HTML comment or JSON. A verbatim reflection lists
  the meta characters that came back unescaped; when only the leading
  letters and digits came back, ``transformed`` is set and the meta
  characters that still came back raw after them are listed. A stem the
  baselines already contain is ignored (it is a word of the page).

Snippets are short and redacted. Idea from ARTEX (traffic/blind_diff.go);
independent implementation.
"""

from __future__ import annotations

import hashlib
import re
import statistics
from typing import Any, Dict, List, Optional, Set

from app.services.agent import traffic_analyzers as ta
from app.services.agent.traffic_index import exchange_elapsed_ms

MAX_IDS = 10
MAX_REFLECTIONS = 16
MIN_BASELINES = 2
MIN_PROBES = 2
SIMILARITY = 0.85
MIN_DELAY_MS = 1500
DELAY_MULTIPLIER = 3.0
DELAY_HEADROOM_MS = 1000
MIN_STEM = 4
META = ("<", ">", '"', "'", "`", "\\", "&", "(", ")", "{", "}", ";")

_TAG = re.compile(r"<\s*(/?)\s*([a-zA-Z][a-zA-Z0-9:-]{0,40})")
_SCRIPT = re.compile(r"<script\b[^>]*>.*?</script\s*>", re.I | re.S)
_WORDS = re.compile(r"\S+")


def _ids(values: Any) -> List[str]:
    if isinstance(values, str):
        values = re.split(r"[\s,]+", values)
    out: List[str] = []
    for value in values or []:
        text = str(value or "").strip()
        if text and text not in out:
            out.append(text)
    return out


def structure_hash(text: str, ctype: str) -> str:
    data = ta.json_object(text)
    h = hashlib.sha256()
    if data is not None:
        keys: List[str] = []

        def walk(node: Any, prefix: str, depth: int) -> None:
            if depth > 6 or len(keys) > 2000:
                return
            if isinstance(node, dict):
                for k, v in node.items():
                    path = f"{prefix}.{k}" if prefix else str(k)
                    keys.append(path)
                    walk(v, path, depth + 1)
            elif isinstance(node, list):
                keys.append(f"{prefix}[]")
                if node:
                    walk(node[0], prefix + "[]", depth + 1)

        walk(data, "", 0)
        h.update(("json:" + "|".join(sorted(set(keys)))).encode())
    elif "html" in ctype or re.search(r"<(html|body|div|head)\b", text[:4096], re.I):
        tags = [("/" if m.group(1) else "") + m.group(2).lower()
                for m in _TAG.finditer(text[:256 * 1024])][:600]
        h.update(("html:" + "|".join(tags)).encode())
    else:
        lines = text.count("\n") + 1 if text else 0
        h.update(f"text:{lines}:{len(_WORDS.findall(text))}".encode())
    return h.hexdigest()[:16]


def _tokens(text: str) -> Set[str]:
    return {w[:64] for w in _WORDS.findall(text.lower()[:256 * 1024])[:2000]}


def jaccard(a: Set[str], b: Set[str]) -> float:
    if not a and not b:
        return 1.0
    if not a or not b:
        return 0.0
    return round(len(a & b) / len(a | b), 3)


def _sample(store: Any, eid: str) -> Optional[Dict[str, Any]]:
    record = ta.peek_record(store, eid)
    if record is None or record.get("kind") != "http_exchange":
        return None
    request, response = ta.parts_of(record)
    text, complete = ta.response_text(response)
    ctype = ta.content_type(response.get("headers"))
    status = response.get("status") if isinstance(response.get("status"), int) else 0
    return {
        "stats": {"id": eid, "status": status, "elapsed_ms": exchange_elapsed_ms(record),
                  "body_chars": len(text), "words": len(_WORDS.findall(text)),
                  "structure_hash": structure_hash(text, ctype)},
        "text": text, "complete": complete, "ctype": ctype, "tokens": _tokens(text),
        "headers": response.get("headers") if isinstance(response.get("headers"), dict) else {},
        "url": str(request.get("url") or ""),
    }


def _alike(ref: Dict[str, Any], other: Dict[str, Any]) -> bool:
    return (ref["stats"]["status"] == other["stats"]["status"]
            and ref["stats"]["structure_hash"] == other["stats"]["structure_hash"]
            and jaccard(ref["tokens"], other["tokens"]) >= SIMILARITY)


def boolean_oracle(base: List[Dict[str, Any]], probes: List[Dict[str, Any]],
                   falses: List[Dict[str, Any]]) -> Dict[str, Any]:
    ref = base[0]
    stable = len(base) >= MIN_BASELINES and all(_alike(ref, b) for b in base[1:])
    probes_alike = [_alike(ref, p) for p in probes]
    out: Dict[str, Any] = {
        "baseline_stable": stable,
        "probes_match_baseline": all(probes_alike),
        "probe_similarity": jaccard(ref["tokens"], probes[0]["tokens"]),
        "status_diverged": probes[0]["stats"]["status"] != ref["stats"]["status"],
        "structure_diverged": probes[0]["stats"]["structure_hash"] != ref["stats"]["structure_hash"],
        "length_delta": probes[0]["stats"]["body_chars"] - ref["stats"]["body_chars"],
        "boolean_anomaly": False,
    }
    need = "" if len(base) >= MIN_BASELINES else (
        f"; record at least {MIN_BASELINES} baselines to know the page is stable")
    if falses:
        false_alike = [_alike(ref, f) for f in falses]
        out["false_match_baseline"] = all(false_alike)
        out["false_similarity"] = jaccard(ref["tokens"], falses[0]["tokens"])
        split = ((all(probes_alike) and not any(false_alike))
                 or (not any(probes_alike) and all(false_alike)))
        if stable and split:
            out["boolean_anomaly"] = True
            out["summary"] = ("true and false probes fall on opposite sides of a stable baseline "
                              f"(true alike={all(probes_alike)}, false alike={all(false_alike)})")
        else:
            out["summary"] = (f"no clean split: baseline_stable={stable}, true alike="
                              f"{all(probes_alike)}, false alike={all(false_alike)}{need}")
        return out
    if all(probes_alike):
        out["summary"] = f"probes look like the baseline{need}"
    else:
        out["summary"] = ("probes differ from the baseline; a difference alone is not a boolean "
                          f"oracle: record false-condition probes and pass false_ids{need}")
    return out


def timing_oracle(base: List[Dict[str, Any]], probes: List[Dict[str, Any]]) -> Dict[str, Any]:
    b = [s["stats"]["elapsed_ms"] for s in base]
    p = [s["stats"]["elapsed_ms"] for s in probes]
    untimed = any(v is None or v <= 0 for v in b + p)
    tb = sorted(v for v in b if isinstance(v, int) and v > 0)
    tp = sorted(v for v in p if isinstance(v, int) and v > 0)
    out: Dict[str, Any] = {"baseline_median_ms": int(statistics.median(tb)) if tb else None,
                           "baseline_max_ms": tb[-1] if tb else None,
                           "probe_median_ms": int(statistics.median(tp)) if tp else None,
                           "probe_min_ms": tp[0] if tp else None, "consistent_delay": False}
    enough = len(tb) >= MIN_BASELINES and len(tp) >= MIN_PROBES and not untimed
    out["samples_ok"] = enough
    if not tb or not tp:
        out["summary"] = "no recorded durations: no timing verdict"
        return out
    delta = out["probe_median_ms"] - out["baseline_median_ms"]
    out["delta_ms"] = delta
    needed = max(MIN_DELAY_MS, int(out["baseline_median_ms"] * DELAY_MULTIPLIER))
    out["required_delta_ms"] = needed
    consistent = (enough and delta >= needed
                  and out["probe_min_ms"] >= out["baseline_max_ms"] + DELAY_HEADROOM_MS)
    out["consistent_delay"] = consistent
    head = (f"baseline median {out['baseline_median_ms']} ms (max {out['baseline_max_ms']}), "
            f"probe median {out['probe_median_ms']} ms (min {out['probe_min_ms']}), delta {delta} ms")
    if untimed:
        out["summary"] = head + "; an exchange has no recorded duration: no timing verdict"
    elif not enough:
        out["summary"] = (head + f"; need >= {MIN_BASELINES} baselines and >= {MIN_PROBES} "
                          "probes to rule out jitter")
    elif consistent:
        out["summary"] = head + "; every probe is delayed well past the baseline"
    else:
        out["summary"] = head + "; delay not consistent above baseline jitter"
    return out


def _stem(canary: str) -> str:
    m = re.match(r"[A-Za-z0-9_-]*", canary)
    return m.group(0) if m else ""


def reflection_context(body: str, pos: int, is_json: bool, scripts: List[tuple]) -> str:
    if is_json:
        return "json"
    for start, end in scripts:
        if start <= pos < end:
            return "script"
    before = body[:pos]
    open_comment = before.rfind("<!--")
    if open_comment >= 0 and before.rfind("-->") < open_comment:
        return "html_comment"
    lt, gt = before.rfind("<"), before.rfind(">")
    if lt > gt and re.match(r"<\s*[a-zA-Z]", before[lt:]):
        inside = before[lt:]
        if inside.count('"') % 2:
            return "html_attr_double"
        if inside.count("'") % 2:
            return "html_attr_single"
        return "html_attr_unquoted"
    return "html_text"


_ESCAPE = re.compile(r"&#?[A-Za-z0-9]{1,8};|\\u[0-9a-fA-F]{4}|\\x[0-9a-fA-F]{2}|%[0-9a-fA-F]{2}|\\.")


def _raw_meta_after(text: str, pos: int, stem: str, canary: str) -> List[str]:
    """Meta characters of the canary that came back raw right after the stem.

    Walks the canary's tail against the text after the stem: a character
    returned as sent is raw; an entity, a backslash or percent escape is
    encoded; anything else (stripped, cut) ends the walk."""
    raw: List[str] = []
    i = pos + len(stem)
    for ch in canary[len(stem):]:
        if text.startswith(ch, i) and ch != "\\":
            if ch in META and ch not in raw:
                raw.append(ch)
            i += 1
            continue
        escaped = _ESCAPE.match(text, i)
        if escaped is None:
            break
        i = escaped.end()
    return raw


def reflections(base: List[Dict[str, Any]], probes: List[Dict[str, Any]],
                canary: str, *, complete: bool = True) -> Dict[str, Any]:
    """Where ``canary`` comes back. With ``complete`` False (a body is a
    truncated preview) body reflections and transformed (stem) matches are
    skipped: what the missing part holds is unknown (q1)."""
    stem = _stem(canary)
    if len(stem) < MIN_STEM or stem == canary:
        stem_note = "" if stem == canary else (
            f"canary should start with at least {MIN_STEM} letters or digits")
        stem = ""
    else:
        stem_note = ""
    if not complete:
        stem = ""
        stem_note = ("a body is a truncated preview: body reflections and transformed matches "
                     "were not checked; header reflections only")
    if stem and any(stem in b["text"] or any(stem in str(v) for v in b["headers"].values())
                    for b in base):
        stem_note = "the canary's leading letters already occur in a baseline; partial matches ignored"
        stem = ""
    meta = [c for c in META if c in canary]
    hits: List[Dict[str, Any]] = []

    def scan(text: str, emit) -> None:
        start = 0
        while len(hits) < MAX_REFLECTIONS:
            i = text.find(canary, start)
            if i < 0:
                break
            emit(i, False)
            start = i + len(canary)
        if not stem:
            return
        start = 0
        while len(hits) < MAX_REFLECTIONS:
            i = text.find(stem, start)
            if i < 0:
                break
            if not text.startswith(canary, i):
                emit(i, True)
            start = i + len(stem)

    for probe in probes:
        for name, value in probe["headers"].items():
            value = str(value)

            def on_header(pos: int, transformed: bool, name=name, value=value) -> None:
                hits.append({"exchange_id": probe["stats"]["id"], "context": "response_header",
                             "header": str(name)[:60], "transformed": transformed,
                             "unescaped_meta": (_raw_meta_after(value, pos, stem, canary)
                                                if transformed else meta),
                             "snippet": ta.redact(value[max(0, pos - 30): pos + len(canary) + 30],
                                                  160)})

            scan(value, on_header)
        if not complete:
            continue
        body = probe["text"]
        is_json = "json" in probe["ctype"] or (
            ta.json_object(body) is not None and "html" not in probe["ctype"])
        scripts = [m.span() for m in _SCRIPT.finditer(body[:512 * 1024])][:64]

        def on_body(pos: int, transformed: bool, body=body, is_json=is_json,
                    scripts=scripts) -> None:
            hits.append({"exchange_id": probe["stats"]["id"],
                         "context": reflection_context(body, pos, is_json, scripts),
                         "transformed": transformed,
                         "unescaped_meta": (_raw_meta_after(body, pos, stem, canary)
                                            if transformed else meta),
                         "snippet": ta.redact(body[max(0, pos - 40): pos + len(canary) + 40],
                                              200)})

        scan(body, on_body)
        if len(hits) >= MAX_REFLECTIONS:
            break
    out: Dict[str, Any] = {"canary_meta": meta, "hits": hits,
                           "truncated": len(hits) >= MAX_REFLECTIONS}
    if stem_note:
        out["note"] = stem_note
    return out


def blind_diff(store: Any, baseline_ids: Any, probe_ids: Any, false_ids: Any = None,
               canary: str = "") -> Dict[str, Any]:
    groups = {"baseline_ids": _ids(baseline_ids), "probe_ids": _ids(probe_ids),
              "false_ids": _ids(false_ids)}
    if not groups["baseline_ids"] or not groups["probe_ids"]:
        return {"ok": False, "error": "baseline_ids and probe_ids each need at least one "
                                      "recorded evidence id"}
    for name, ids in groups.items():
        if len(ids) > MAX_IDS:
            return {"ok": False, "error": f"{name}: at most {MAX_IDS} ids"}
    samples: Dict[str, Dict[str, Any]] = {}
    missing: List[str] = []
    for eid in dict.fromkeys(groups["baseline_ids"] + groups["probe_ids"] + groups["false_ids"]):
        sample = _sample(store, eid)
        if sample is None:
            missing.append(eid[:40])
        else:
            samples[eid] = sample
    if missing:
        return {"ok": False, "error": "unknown, expired or non-HTTP evidence: "
                                      + ", ".join(missing[:10])}
    base = [samples[i] for i in groups["baseline_ids"]]
    probes = [samples[i] for i in groups["probe_ids"]]
    falses = [samples[i] for i in groups["false_ids"]]
    limitations = []
    for s in base + probes + falses:
        if not s["complete"]:
            limitations.append(f"{s['stats']['id']}: response body is a truncated preview")
    complete = all(s["complete"] for s in base + probes + falses)
    paths = {ta.url_path(s["url"]) for s in base + probes + falses}
    if len(paths) > 1:
        limitations.append("the exchanges hit different paths: compare one endpoint at a time")
    out: Dict[str, Any] = {
        "ok": True,
        "baseline": [s["stats"] for s in base], "probes": [s["stats"] for s in probes],
        # q1: no boolean verdict from partial bodies: the difference (or the
        # sameness) may sit in the part that was not kept.
        "boolean": boolean_oracle(base, probes, falses) if complete else None,
        "timing": timing_oracle(base, probes),
    }
    if not complete:
        limitations.append("boolean oracle omitted: compare complete bodies (re-record the "
                           "exchanges below the preview size, or read their full bodies)")
    if falses:
        out["false_probes"] = [s["stats"] for s in falses]
    if str(canary or "").strip():
        out["reflection"] = reflections(base, probes, str(canary).strip()[:200], complete=complete)
    out["limitations"] = limitations
    out["note"] = ("Oracles over recorded traffic, not a verdict. An anomaly is a lead: repeat "
                   "the probes, and prove impact (data read, OOB callback, executed script) "
                   "before filing.")
    return out


__all__ = ["blind_diff", "boolean_oracle", "jaccard", "reflection_context", "reflections",
           "structure_hash", "timing_oracle"]
