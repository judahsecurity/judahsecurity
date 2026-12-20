"""Request smuggling detection on recorded raw probes (x1, audit G1).

``test_request_smuggling`` used to open its own sockets to the host name
(no pinning, no RoE exclusions, no proxy, nothing recorded). It now sends
every probe through ``raw_wire.send_sequence`` (pinned connection, scope,
request ceiling, egress governor, write rules, every exchange recorded).

Detection only; nothing here aims at another user's request:

1. **Baseline**: a plain GET of the path (the witness), alone.
2. **Timing** (one probe per connection):
   * CL.TE: ``Content-Length: 4`` with a chunked body whose first chunk is
     never finished. A front end that honours CL forwards four bytes and a
     back end that honours TE waits for the rest: no answer before the
     timeout. A chain that honours TE throughout rejects the invalid next
     chunk size line at once; one that honours CL throughout answers.
   * TE.CL (only when CL.TE showed nothing: against a CL.TE chain this probe
     could leave bytes on a shared back-end connection): a complete chunked
     body with ``Content-Length`` one byte longer; a back end that honours CL
     waits for that byte.
   * TE.TE: the CL.TE probe with an obfuscated ``Transfer-Encoding``.
3. **Differential with a pipelined witness** (only after a timing signal, on
   the same connection): the attack carries a prefix
   ``GET /aegis-desync-<nonce>`` that the desynced back end puts in front of
   the next request, and the witness is that next request, sent by us on the
   same socket. A desync shows as the witness answered for the nonce path
   (404 / the nonce quoted) while a plain request + witness on another
   connection matches the baseline. The prefix only ever lands on our own
   witness; no poisoning request is left for other clients to pick up.
"""

from __future__ import annotations

import secrets
from typing import Any, Dict, List, Optional

from app.services.agent import raw_wire

TECHNIQUES = ("cl_te", "te_cl", "te_te")
TE_OBFUSCATIONS = (
    ("tab", b"Transfer-Encoding:\tchunked"),
    ("space_before_colon", b"Transfer-Encoding : chunked"),
    ("case", b"Transfer-Encoding: Chunked"),
    ("duplicate_junk", b"Transfer-Encoding: chunked\r\nTransfer-encoding: x"),
)


def _head(method: str, path: str, host: str, extra: List[bytes]) -> bytes:
    lines = [f"{method} {path} HTTP/1.1".encode(), f"Host: {host}".encode(),
             b"Content-Type: application/x-www-form-urlencoded"] + extra
    return b"\r\n".join(lines) + b"\r\n\r\n"


def witness(target: raw_wire.WireTarget) -> bytes:
    return _head("GET", target.path, target.authority, [b"Connection: keep-alive"])


def cl_te_timing(target: raw_wire.WireTarget, te_header: bytes = b"Transfer-Encoding: chunked"
                 ) -> bytes:
    body = b"1\r\nZ\r\nQ\r\n"
    return _head("POST", target.path, target.authority,
                 [b"Content-Length: 4", te_header, b"Connection: keep-alive"]) + body


def te_cl_timing(target: raw_wire.WireTarget) -> bytes:
    body = b"0\r\n\r\nX"
    return _head("POST", target.path, target.authority,
                 [b"Content-Length: 6", b"Transfer-Encoding: chunked",
                  b"Connection: keep-alive"]) + body


def _prefix(target: raw_wire.WireTarget, nonce: str) -> bytes:
    return (f"GET /aegis-desync-{nonce} HTTP/1.1\r\nHost: {target.authority}\r\n"
            "X-Aegis-Ignore: ").encode()


def cl_te_attack(target: raw_wire.WireTarget, nonce: str,
                 te_header: bytes = b"Transfer-Encoding: chunked") -> bytes:
    body = b"0\r\n\r\n" + _prefix(target, nonce)
    return _head("POST", target.path, target.authority,
                 [f"Content-Length: {len(body)}".encode(), te_header,
                  b"Connection: keep-alive"]) + body


def te_cl_attack(target: raw_wire.WireTarget, nonce: str) -> bytes:
    filler = b"x"
    smuggled = (f"GET /aegis-desync-{nonce} HTTP/1.1\r\nHost: {target.authority}\r\n"
                f"Content-Length: {len(filler) + 7}\r\n\r\n").encode() + filler
    size = b"%x" % len(smuggled)
    body = size + b"\r\n" + smuggled + b"\r\n0\r\n\r\n"
    return _head("POST", target.path, target.authority,
                 [f"Content-Length: {len(size) + 2}".encode(), b"Transfer-Encoding: chunked",
                  b"Connection: keep-alive"]) + body


def control(target: raw_wire.WireTarget, nonce: str) -> bytes:
    """The attack's bytes framed by Content-Length only (no ambiguity)."""
    body = b"0\r\n\r\n" + _prefix(target, nonce).replace(b"GET /", b"XGET /")
    return _head("POST", target.path, target.authority,
                 [f"Content-Length: {len(body)}".encode(), b"Connection: keep-alive"]) + body


def _probe_row(label: str, technique: str, result: raw_wire.SequenceResult,
               baseline_s: float, timeout: float) -> Dict[str, Any]:
    view = result.response(0)
    timed_out = bool(result.read.get("timed_out")) and view.get("no_response")
    elapsed = result.read.get("elapsed_s")
    # A timeout only counts when the baseline answered well inside it.
    signal = bool(timed_out and not result.error and baseline_s < timeout / 2)
    return {"label": label, "technique": technique, "status": view.get("status"),
            "elapsed_s": elapsed, "timed_out": bool(timed_out), "signal": signal,
            "error": result.error or "", "evidence_id": (result.evidence_ids or [""])[0]}


async def run_tool(manager: Any, url: str = "", technique: str = "all", timeout: Any = 20,
                   differential: str = "on_signal", hypothesis_id: str = "",
                   coverage_cell_id: str = "", **_: Any) -> Dict[str, Any]:
    try:
        target = raw_wire.target_of(url)
    except raw_wire.WireRefused as exc:
        return {"success": False, "error": "refused", "reason": str(exc)}
    active = set(TECHNIQUES) if technique in ("", "all", None) else {str(technique)}
    if not active <= set(TECHNIQUES):
        return {"success": False, "error": "bad_technique",
                "reason": "technique is cl_te, te_cl, te_te or all"}
    try:
        timeout = max(2.0, min(raw_wire.MAX_TIMEOUT, float(timeout or 20)))
    except (TypeError, ValueError):
        timeout = 20.0
    common = dict(hypothesis_id=hypothesis_id, coverage_cell_id=coverage_cell_id,
                  test_type="request_smuggling", source="request_smuggling")

    pinner = raw_wire._pinner()  # every probe connects to the address judged once

    async def send(label: str, requests: List[bytes], wait: float) -> raw_wire.SequenceResult:
        return await raw_wire.send_sequence(manager, target.url, requests, timeout=wait,
                                            label=label, pinner=pinner, **common)

    findings: List[Dict[str, Any]] = []
    notes: List[str] = []
    try:
        base = await send("baseline witness", [witness(target)], min(timeout, 15.0))
        base_view = base.response(0)
        if base.error or base_view.get("no_response"):
            return {"success": False, "url": target.url, "error": "baseline_failed",
                    "reason": base.error or "the baseline request got no response",
                    "evidence_ids": [e for e in base.evidence_ids if e]}
        baseline_status = int(base_view.get("status") or 0)
        baseline_s = float(base.read.get("elapsed_s") or 0.0)

        signals: Dict[str, Optional[bytes]] = {}
        if "cl_te" in active:
            row = _probe_row("CL.TE timing", "CL.TE",
                             await send("CL.TE timing", [cl_te_timing(target)], timeout),
                             baseline_s, timeout)
            findings.append(row)
            if row["signal"]:
                signals["CL.TE"] = None
        if "te_cl" in active:
            if "CL.TE" in signals:
                notes.append("TE.CL timing probe skipped: CL.TE showed a signal, and a TE.CL "
                             "probe against that chain could leave bytes on a shared back-end "
                             "connection.")
            else:
                row = _probe_row("TE.CL timing", "TE.CL",
                                 await send("TE.CL timing", [te_cl_timing(target)], timeout),
                                 baseline_s, timeout)
                findings.append(row)
                if row["signal"]:
                    signals["TE.CL"] = None
        if "te_te" in active:
            for name, header in TE_OBFUSCATIONS:
                label = f"TE.TE timing ({name})"
                row = _probe_row(label, "TE.TE",
                                 await send(label, [cl_te_timing(target, header)], timeout),
                                 baseline_s, timeout)
                row["obfuscation"] = name
                findings.append(row)
                if row["signal"] and "TE.TE" not in signals:
                    signals["TE.TE"] = header

        confirmations: List[Dict[str, Any]] = []
        if differential != "never":
            for name, header in signals.items():
                nonce = secrets.token_hex(6)
                if name == "TE.CL":
                    attack = te_cl_attack(target, nonce)
                else:
                    attack = cl_te_attack(target, nonce, header or b"Transfer-Encoding: chunked")
                attacked = await send(f"{name} differential", [attack, witness(target)], timeout)
                controlled = await send(f"{name} differential control",
                                        [control(target, nonce), witness(target)], timeout)
                w_attack, w_control = attacked.response(1), controlled.response(1)
                nonce_seen = f"aegis-desync-{nonce}" in (w_attack.get("body") or "")
                desync = bool(
                    not w_attack.get("no_response")
                    and int(w_control.get("status") or 0) == baseline_status
                    and int(w_attack.get("status") or 0) != baseline_status
                    and (int(w_attack.get("status") or 0) == 404 or nonce_seen))
                confirmations.append({
                    "technique": name, "nonce": nonce, "desync_on_own_connection": desync,
                    "witness_status": w_attack.get("status"),
                    "control_witness_status": w_control.get("status"),
                    "nonce_quoted": nonce_seen,
                    "evidence_ids": [e for e in attacked.evidence_ids + controlled.evidence_ids
                                     if e],
                })
    except raw_wire.WireRefused as exc:
        return {"success": False, "url": target.url, "error": "refused",
                "reason": str(exc)[:400], "findings": findings}
    except Exception as exc:  # request ceiling, budget
        return {"success": False, "url": target.url, "error": type(exc).__name__,
                "reason": str(exc)[:300], "findings": findings}

    confirmed = [c for c in confirmations if c["desync_on_own_connection"]]
    timing_hits = [f for f in findings if f["signal"]]
    verdict = ("DESYNC SHOWN ON OWN CONNECTION (timing + pipelined witness)" if confirmed else
               "LIKELY VULNERABLE (timing only)" if timing_hits else "Not detected")
    evidence_ids = [e for e in base.evidence_ids if e] + [f["evidence_id"] for f in findings
                                                          if f["evidence_id"]]
    for item in confirmations:
        evidence_ids.extend(item["evidence_ids"])
    return {
        "success": True, "url": target.url, "host": target.host,
        "techniques_tested": sorted(active), "baseline_status": baseline_status,
        "baseline_elapsed_s": round(baseline_s, 3), "probe_count": len(findings),
        "vulnerable_probes": len(timing_hits), "verdict": verdict, "findings": findings,
        "differential": confirmations, "notes": notes,
        "evidence_ids": list(dict.fromkeys(evidence_ids)),
        "next_steps": (
            ["Record a lead (save_note / update_hypothesis) citing the evidence ids; "
             "request smuggling has no automated finding proof.",
             "Do not send requests that would reach another user's request."]
            if timing_hits else
            ["No desync signal. Parser differentials may still exist; send_raw_http can "
             "send exact framing variants on one connection."]),
    }

