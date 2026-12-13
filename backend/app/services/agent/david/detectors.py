"""Stall detectors for one David worker (ARTEX's loop guards, our design).

A worker can burn its whole budget against a wall without ever noticing.
These watch the calls it makes and stop it, with a named reason, when:

* **constant gate**: many *different* inputs to the same host and path all
  get the *same* response (status, length, body hash). The endpoint ignores
  the input: a WAF page, a login wall, a generic error. At ``GATE_N``
  distinct inputs the detector records a ``gate_constant`` note; at
  ``GATE_N + GATE_GRACE`` it aborts the worker.
* **poll loop**: the same read-only call, with the same arguments, returns
  the same response ``POLL_N`` times in a row. A state-changing call resets
  the count, since it may legitimately change what the poll sees.
* **fail loop**: the same tool, with the same arguments, fails with the same
  error ``FAIL_N`` times. Any success of that call clears it; budget
  refusals do not count (they are the budget's job).
* **idle turns**: the worker replies with no tool call and no action
  ``IDLE_N`` turns in a row (it is only thinking out loud).

The worker hands an abort to the operator (it pauses with a question when
operator handoff is available, else ends ``blocked``).
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple

from app.services.agent.david.activity import ResponseSig

GATE_N = 5
GATE_GRACE = 3
POLL_N = 3
FAIL_N = 3
IDLE_N = 3

_BUDGET_MARKERS = ("budget", "price limit", "spend cap", "rate limit exceeded for this run")


@dataclass(frozen=True)
class DetectorEvent:
    kind: str            # gate_constant | gate_abort | poll_loop | fail_loop | idle_loop
    abort: bool
    message: str
    key: str = ""


def _fingerprint(tool: str, args: Dict[str, Any]) -> str:
    raw = json.dumps({"t": tool, "a": args}, sort_keys=True, default=str)
    return hashlib.sha256(raw.encode()).hexdigest()[:24]


@dataclass
class StallDetectors:
    gate_n: int = GATE_N
    gate_grace: int = GATE_GRACE
    poll_n: int = POLL_N
    fail_n: int = FAIL_N
    idle_n: int = IDLE_N
    # (host, path) -> {input fingerprint -> response shape}
    _gate: Dict[Tuple[str, str], Dict[str, Tuple[Any, ...]]] = field(default_factory=dict)
    _gate_noted: set[Tuple[str, str]] = field(default_factory=set)
    _poll_key: str = ""
    _poll_shape: Optional[Tuple[Any, ...]] = None
    _poll_count: int = 0
    _fails: Dict[str, Tuple[str, int]] = field(default_factory=dict)
    _idle: int = 0

    def observe_call(
        self,
        tool: str,
        args: Dict[str, Any],
        sig: ResponseSig,
        *,
        ok: bool,
        error_text: str = "",
        mutating: bool = False,
    ) -> List[DetectorEvent]:
        self._idle = 0
        events: List[DetectorEvent] = []
        fp = _fingerprint(tool, args)
        events += self._fail(fp, tool, ok, error_text)
        if mutating:
            self._poll_key, self._poll_shape, self._poll_count = "", None, 0
        elif sig.status is not None:
            events += self._poll(fp, tool, sig)
        if sig.status is not None and sig.host:
            events += self._constant_gate(fp, sig)
        return events

    def observe_idle_turn(self) -> List[DetectorEvent]:
        self._idle += 1
        if self._idle >= self.idle_n:
            return [DetectorEvent(
                "idle_loop", True,
                f"{self._idle} turns in a row with no tool call or action",
            )]
        return []

    # --- the individual detectors ------------------------------------------

    def _fail(self, fp: str, tool: str, ok: bool, error_text: str) -> List[DetectorEvent]:
        if ok:
            self._fails.pop(fp, None)
            return []
        err = (error_text or "").strip().lower()
        if any(m in err for m in _BUDGET_MARKERS):
            return []
        err_hash = hashlib.sha256(err[:2000].encode()).hexdigest()[:16]
        prev_hash, count = self._fails.get(fp, ("", 0))
        count = count + 1 if prev_hash == err_hash else 1
        self._fails[fp] = (err_hash, count)
        if count >= self.fail_n:
            return [DetectorEvent(
                "fail_loop", True,
                f"{tool} failed {count} times with the same arguments and the same error",
                key=fp,
            )]
        return []

    def _poll(self, fp: str, tool: str, sig: ResponseSig) -> List[DetectorEvent]:
        shape = sig.shape
        if fp == self._poll_key and shape == self._poll_shape:
            self._poll_count += 1
        else:
            self._poll_key, self._poll_shape, self._poll_count = fp, shape, 1
        if self._poll_count >= self.poll_n:
            return [DetectorEvent(
                "poll_loop", True,
                f"{tool} returned the same response {self._poll_count} times in a row "
                f"for the same request ({sig.method} {sig.host}{sig.path})",
                key=fp,
            )]
        return []

    def _constant_gate(self, fp: str, sig: ResponseSig) -> List[DetectorEvent]:
        key = (sig.host, sig.path)
        seen = self._gate.setdefault(key, {})
        seen[fp] = sig.shape
        shapes = set(seen.values())
        if len(shapes) != 1:
            return []
        distinct = len(seen)
        where = f"{sig.host}{sig.path}"
        if distinct >= self.gate_n + self.gate_grace:
            return [DetectorEvent(
                "gate_abort", True,
                f"{distinct} different inputs to {where} all got the same response "
                f"(status {sig.status}, {sig.body_len} bytes): the endpoint ignores the input",
                key=where,
            )]
        if distinct >= self.gate_n and key not in self._gate_noted:
            self._gate_noted.add(key)
            return [DetectorEvent(
                "gate_constant", False,
                f"{distinct} different inputs to {where} all got the same response "
                f"(status {sig.status}, {sig.body_len} bytes)",
                key=where,
            )]
        return []
