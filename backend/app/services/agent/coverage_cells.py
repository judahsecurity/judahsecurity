"""Normalized assessment coverage cells and execution leases.

The legacy engagement ledger stored one status per HTTP surface and optional
``checks`` below it.  That shape is useful for a UI summary but cannot answer
whether every identity, parameter, or test family was exercised.  This module
keeps a flat, deterministic cell ledger while leaving the legacy rows intact
for older snapshots and callers.
"""

from __future__ import annotations

import hashlib
import json
import re
import time
import uuid
from collections.abc import Iterable
from dataclasses import asdict, dataclass
from typing import Any
from urllib.parse import parse_qsl, urlsplit

CELL_TERMINAL = frozenset({"finding", "tested_clean", "skipped"})
CELL_OPEN = frozenset({"untested", "in_focus", "inconclusive"})
CELL_STATUSES = frozenset({*CELL_TERMINAL, *CELL_OPEN, "leased", "blocked"})
MAX_COVERAGE_CELLS = 10_000
# s8: endpoint cells opened by observed evidence (value traits, protocol
# parameters, passive traffic leads) for the workflow, identity-protocol and
# AI classes. Cells are cheap, but keep the planner's list readable.
EVIDENCE_ENDPOINT_CLASSES = frozenset({"business_logic", "race_condition", "oauth",
                                       "saml_sso", "llm_ai"})
# Passive lead kinds (passive_signals) that are mass-assignment leads.
_MASS_ASSIGNMENT_LEADS = frozenset({"write_echoes_object"})
MAX_EVIDENCE_ENDPOINT_CELLS = 48
# Entry vector of a cell (E62). ``web`` is the default and is left out of the
# cell id so every pre-existing id stays stable; ``android_static`` cells come
# from APK surface ingest, ``device`` cells need a running device or emulator.
VECTOR_WEB = "web"
VECTOR_ANDROID_STATIC = "android_static"
VECTOR_DEVICE = "device"
VECTORS = (VECTOR_WEB, VECTOR_ANDROID_STATIC, VECTOR_DEVICE)


def cell_vector(value: Any) -> str:
    """Normalized entry vector; anything unknown or empty is ``web``."""
    text = str(value or "").strip().lower()
    return text if text in VECTORS else VECTOR_WEB


def cell_requires_device(cell: dict[str, Any]) -> bool:
    """A cell that only a device run can settle; it never blocks static completion."""
    if not isinstance(cell, dict):
        return False
    if "requires_device" in cell:
        return bool(cell.get("requires_device"))
    return cell_vector(cell.get("vector")) == VECTOR_DEVICE


def lead_packet_for_cell(cell: dict[str, Any]) -> dict[str, Any]:
    """Carry bounded, value-free observations into the next specialist wave."""
    xss = cell.get("xss_trace") if isinstance(cell.get("xss_trace"), dict) else {}
    sqli = cell.get("sqli_trace") if isinstance(cell.get("sqli_trace"), dict) else {}
    evidence = list(dict.fromkeys(str(value) for value in [
        cell.get("first_pass_evidence_id"),
        *(cell.get("probe_artifact_ids") or []),
        *(cell.get("service_probe_artifact_ids") or []),
        *(cell.get("evidence_ids") or []),
    ] if value))[-6:]
    packet = {
        "capture_id": str(cell.get("capture_id") or ""),
        "observation_source": str(cell.get("observation_source") or ""),
        "attempts": int(cell.get("attempts") or 0),
        "first_pass_outcome": str(cell.get("first_pass_outcome") or ""),
        "first_pass_reason": str(cell.get("first_pass_reason") or "")[:240],
        "last_probe": str(cell.get("last_probe") or ""),
        "evidence_ids": evidence,
        "xss_rendered_contexts": list(xss.get("rendered_contexts") or [])[:4],
        "xss_next_tests": list(xss.get("next_tests") or [])[:2],
        "xss_remaining_attempts": int(xss.get("remaining_attempts") or 0),
        "sqli_trace": sqli,
        "llm_hypothesis": dict(cell.get("llm_hypothesis") or {}),
        "followup": {
            key: (cell.get("followup") or {}).get(key)
            for key in ("reason", "required_identities", "depends_on", "event_ids")
            if (cell.get("followup") or {}).get(key)
        },
    }
    plan = _matrix_plan(cell)
    if plan:
        packet["identity_matrix"] = plan
    if isinstance(cell.get("source_route"), dict):
        # x3 (E97): where the route is declared and what the code shows.
        ref = cell["source_route"]
        packet["source_route"] = {k: ref.get(k) for k in (
            "template", "file", "line", "handler", "auth", "role", "flags", "observed", "sinks")
            if ref.get(k) not in (None, "", [])}
    return packet


def _matrix_plan(cell: dict[str, Any]) -> dict[str, Any]:
    from app.services.agent.identity_matrix import plan_for_cell

    return plan_for_cell(cell)


def record_sqli_trace(cell: dict[str, Any], proof: dict[str, Any]) -> None:
    """Persist the last bounded SQLi result without storing query or body values."""
    checks = proof.get("checks") if isinstance(proof.get("checks"), dict) else {}
    cell["sqli_trace"] = {
        "recipe": str(proof.get("proof_recipe") or "")[:60],
        "input_encoding": str(proof.get("input_encoding") or "plain")[:30],
        "proof_confirmed": proof.get("proof_confirmed") is True,
        "statuses": {key: row.get("status") for key, row in checks.items()
                     if isinstance(row, dict) and key in {
                         "baseline_first", "baseline_last", "quote_error",
                         "quote_first", "quote_second", "true_first",
                         "false_first", "escaped_quote",
                     }},
        "next_test": (
            "Submit the proof for independent verification" if proof.get("proof_confirmed") is True
            else "Inspect the observed decode or request transform and choose a different controlled proof"
        ),
    }


def scoped_replay_eligible(cell: dict[str, Any]) -> bool:
    """Whether the scoped service can replay this private browser capture."""
    location, separator, parameter = str(cell.get("parameter") or "").partition(":")
    method = str(cell.get("method") or "").upper()
    return bool(
        cell.get("source") == "parameter_inventory"
        and cell.get("test_type") in {"xss", "sqli"}
        and cell.get("observation_source") == "browser_traffic"
        and cell.get("capture_id")
        and separator and parameter
        and ((method == "GET" and location == "query")
             or (method == "POST" and location in {"body_json", "body_form"}))
    )


def _text(value: Any) -> str:
    return str(value or "").strip()


def _canonical(test_type: Any) -> str:
    """One canonical risk class (h1, coverage_classes); unknown labels unchanged."""
    from app.services.agent.coverage_classes import canonical_test_type

    return canonical_test_type(_text(test_type))


def _expand_compound(brain: Any, cell: dict[str, Any],
                     specialists: dict[str, str] | None = None) -> list[dict[str, Any]]:
    """A cell whose test_type is a reviewed compound label, as one cell per class."""
    from app.services.agent.coverage_classes import canonical_test_types

    classes = canonical_test_types(cell.get("test_type"))
    if len(classes) <= 1:
        return [cell]
    out = []
    for cls in classes:
        copy = dict(cell)
        copy["test_type"] = cls
        copy["id"] = coverage_cell_id(
            method=cell.get("method", "GET"), path=cell.get("path", "/"),
            host=cell.get("host", ""), operation_id=cell.get("operation_id", ""),
            identity=cell.get("identity", ""), tenant=cell.get("tenant", ""),
            parameter=cell.get("parameter", ""), test_type=cls, vector=cell.get("vector", ""))
        copy["specialist"] = _specialist_for(cls, _text(cell.get("hypothesis_id")), brain,
                                             specialists)
        out.append(copy)
    return out


def _surface_parts(method: str, path: str, host: str = "") -> tuple[str, str, str, str]:
    method = (_text(method) or "GET").upper()
    raw_path = _text(path) or "/"
    host = _text(host).lower()
    if raw_path.startswith(("http://", "https://")):
        parsed = urlsplit(raw_path)
        host = host or (parsed.netloc or "").lower()
        raw_path = parsed.path or "/"
    if not raw_path.startswith("/"):
        raw_path = "/" + raw_path
    key = f"{method} {host}{raw_path}" if host else f"{method} {raw_path}"
    return method, raw_path, host, key


def coverage_cell_id(
    *,
    method: str = "GET",
    path: str = "/",
    host: str = "",
    operation_id: str = "",
    identity: str = "",
    tenant: str = "",
    parameter: str = "",
    test_type: str = "",
    vector: str = "",
) -> str:
    """Return a stable ID for the dimensions that define one coverage unit."""
    method, path, host, _ = _surface_parts(method, path, host)
    dimensions: tuple[str, ...] = (
        method,
        host,
        path,
        _text(operation_id),
        _text(identity) or "unspecified",
        _text(tenant),
        _text(parameter) or "endpoint",
        _canonical(test_type) or "surface_review",
    )
    vector = cell_vector(vector)
    if vector != VECTOR_WEB:
        # Only non-web vectors extend the key: web ids are unchanged.
        dimensions = (*dimensions, vector)
    digest = hashlib.sha256(json.dumps(dimensions).encode()).hexdigest()[:24]
    return "cov-" + digest


def _status(value: Any, default: str = "untested") -> str:
    value = _text(value).lower()
    aliases = {
        "pending": "untested",
        "running": "leased",
        "in_progress": "in_focus",
        "tested": "in_focus",
        "candidate": "in_focus",
        "validated": "finding",
        "rejected": "tested_clean",
        "error": "inconclusive",
    }
    value = aliases.get(value, value)
    return value if value in CELL_STATUSES else default


def _hypothesis_specialists(brain: Any) -> dict[str, str]:
    """Map hypothesis id to its specialist; the first hypothesis with an id wins."""
    out: dict[str, str] = {}
    for hypothesis in getattr(brain, "hypotheses", None) or []:
        out.setdefault(getattr(hypothesis, "id", ""), _text(getattr(hypothesis, "specialist", "")))
    return out


def _specialist_for(
    test_type: str,
    hypothesis_id: str,
    brain: Any,
    specialists: dict[str, str] | None = None,
    check: str = "",
) -> str:
    if specialists is None:
        specialists = _hypothesis_specialists(brain)
    if hypothesis_id in specialists:
        return specialists[hypothesis_id] or "app_mapper"
    from app.services.agent.vulnerability_catalog import (
        MASS_ASSIGNMENT_CHECK,
        specialist_for_class,
    )

    kind = _text(test_type).lower()
    if kind == "business_logic" and _text(check) == MASS_ASSIGNMENT_CHECK:
        # s9: an object update with no workflow evidence is mass assignment
        # (BOPLA); api_authz owns it, as it owns the write_echoes_object lead.
        return "api_authz"
    catalog_specialist = specialist_for_class(kind)
    if catalog_specialist != "app_mapper":
        return catalog_specialist
    # s9: jwt and websocket cells (commander records, proof escalations,
    # harvested channels past the hypothesis cap) used to fall through to
    # app_mapper, which has neither scoped_jwt_probe nor record_surface_coverage.
    # v2: object-level authorization goes to api_authz, as the catalog's
    # authz. A WebSocket cell is a handshake check (auth on upgrade, foreign
    # Origin: cross-site WebSocket hijacking), the CSRF family: auth_logic.
    if kind == "authorization":
        return "api_authz"
    if kind in {"auth", "jwt", "websocket"}:
        return "auth_logic"
    if "xss" in kind:
        return "xss"
    if kind == "js_secret_review":
        return "js_secrets"
    if "sql" in kind:
        return "sqli"
    if "ssrf" in kind or "url_fetch" in kind:
        return "ssrf"
    if "path" in kind or "command" in kind or kind == "cmdi":
        return "server_injection"
    if kind == "input_boundary":
        return "injection"
    return "app_mapper"


def _new_cell(
    brain: Any,
    *,
    method: str,
    path: str,
    host: str = "",
    operation_id: str = "",
    identity: str = "",
    tenant: str = "",
    parameter: str = "",
    test_type: str = "",
    hypothesis_id: str = "",
    status: str = "untested",
    source: str = "coverage",
    reason: str = "",
    evidence_ids: Iterable[str] | None = None,
    specialists: dict[str, str] | None = None,
    vector: str = "",
    requires_device: bool | None = None,
    check: str = "",
    **trace: Any,
) -> dict[str, Any]:
    method, path, host, surface_key = _surface_parts(method, path, host)
    vector = cell_vector(vector)
    identity = _text(identity) or "unspecified"
    parameter = _text(parameter) or "endpoint"
    test_type = _canonical(test_type) or "surface_review"
    hypothesis_id = _text(hypothesis_id)
    cell = {
        "id": coverage_cell_id(
            method=method,
            path=path,
            host=host,
            operation_id=operation_id,
            identity=identity,
            tenant=tenant,
            parameter=parameter,
            test_type=test_type,
            vector=vector,
        ),
        "surface_key": surface_key,
        "method": method,
        "path": path,
        "host": host,
        "operation_id": _text(operation_id),
        "identity": identity,
        "tenant": _text(tenant),
        "parameter": parameter,
        "test_type": test_type,
        "hypothesis_id": hypothesis_id,
        "specialist": _specialist_for(test_type, hypothesis_id, brain, specialists,
                                      check=check),
        "status": _status(status),
        "source": _text(source) or "coverage",
        "reason": _text(reason)[:500],
        "evidence_ids": list(
            dict.fromkeys(_text(v) for v in (evidence_ids or []) if _text(v))
        ),
        "capture_id": _text(trace.get("capture_id")),
        "request_ids": list(
            dict.fromkeys(
                _text(v) for v in (trace.get("request_ids") or []) if _text(v)
            )
        ),
        "candidate_id": _text(trace.get("candidate_id")),
        "proof_run_id": _text(trace.get("proof_run_id")),
        "verifier_run_id": _text(trace.get("verifier_run_id")),
        "finding_id": _text(trace.get("finding_id")),
        "finding_title": _text(trace.get("finding_title")),
        "lease_id": _text(trace.get("lease_id")),
        "lease_owner": _text(trace.get("lease_owner")),
        "lease_started_at": float(trace.get("lease_started_at") or 0),
        "lease_deadline": float(trace.get("lease_deadline") or 0),
        "task_lease_id": _text(trace.get("task_lease_id")),
        "attempts": int(trace.get("attempts") or 0),
        "updated_at": _text(trace.get("updated_at")),
        "vector": vector,
        "requires_device": (
            vector == VECTOR_DEVICE if requires_device is None else bool(requires_device)
        ),
    }
    if _text(check):
        # s9: a narrower check within the class (mass_assignment); it can
        # change the lane, never the cell id.
        cell["check"] = _text(check)[:40]
    if vector != VECTOR_WEB:
        # Static APK / device work is never a web specialist's lease.
        cell["specialist"] = "mobile_device" if cell["requires_device"] else "mobile_static"
    return cell


def _merge_cell(existing: dict[str, Any], incoming: dict[str, Any]) -> dict[str, Any]:
    """Merge newly-derived dimensions without erasing execution-owned state."""
    merged = dict(incoming)
    merged.update(existing)
    merged["status"] = _status(
        existing.get("status"), incoming.get("status", "untested")
    )
    merged["evidence_ids"] = list(
        dict.fromkeys(
            [
                *(incoming.get("evidence_ids") or []),
                *(existing.get("evidence_ids") or []),
            ]
        )
    )
    merged["request_ids"] = list(
        dict.fromkeys(
            [*(incoming.get("request_ids") or []), *(existing.get("request_ids") or [])]
        )
    )
    for key in (
        "operation_id",
        "hypothesis_id",
        "capture_id",
        "candidate_id",
        "proof_run_id",
        "verifier_run_id",
        "finding_id",
        "finding_title",
    ):
        merged[key] = _text(existing.get(key) or incoming.get(key))
    return merged


def migrate_coverage_cells(
    brain: Any,
    *,
    denominator: Iterable[dict[str, Any]] | None = None,
) -> list[dict[str, Any]]:
    """Idempotently adapt legacy rows, operations, and auth matrix rows to cells."""
    cells: dict[str, dict[str, Any]] = {}
    surface_keys: set[str] = set()
    specialists = _hypothesis_specialists(brain)

    def put_one(cell: dict[str, Any]) -> None:
        cell_id = cell["id"]
        if cell_id in cells:
            cells[cell_id] = _merge_cell(cells[cell_id], cell)
            surface_keys.add(cells[cell_id].get("surface_key"))
        elif len(cells) < MAX_COVERAGE_CELLS:
            cells[cell_id] = cell
            surface_keys.add(cell.get("surface_key"))

    def put(cell: dict[str, Any]) -> None:
        # h1: a reviewed compound label ("IDOR / SSRF") becomes one cell per
        # canonical class; every other cell passes through unchanged.
        for item in _expand_compound(brain, cell, specialists):
            put_one(item)

    for raw in getattr(brain, "coverage_cells", None) or []:
        if not isinstance(raw, dict):
            continue
        normalized = _new_cell(
            brain,
            specialists=specialists,
            **{
                "method": raw.get("method", "GET"),
                "path": raw.get("path", "/"),
                "host": raw.get("host", ""),
                "operation_id": raw.get("operation_id", ""),
                "identity": raw.get("identity", ""),
                "tenant": raw.get("tenant", ""),
                "parameter": raw.get("parameter", ""),
                "test_type": raw.get("test_type", ""),
                "hypothesis_id": raw.get("hypothesis_id", ""),
                "status": raw.get("status", "untested"),
                "source": raw.get("source", "coverage"),
                "reason": raw.get("reason", ""),
                "evidence_ids": raw.get("evidence_ids", []),
                "vector": raw.get("vector", ""),
                "requires_device": (
                    raw.get("requires_device") if "requires_device" in raw else None
                ),
                "check": raw.get("check", ""),
                **{
                    key: raw.get(key)
                    for key in (
                        "capture_id",
                        "request_ids",
                        "candidate_id",
                        "proof_run_id",
                        "verifier_run_id",
                        "finding_id",
                        "finding_title",
                        "lease_id",
                        "lease_owner",
                        "lease_started_at",
                        "lease_deadline",
                        "task_lease_id",
                        "attempts",
                        "updated_at",
                    )
                },
            },
        )
        if raw.get("proof_escalation_id") and raw.get("specialist"):
            normalized["specialist"] = _text(raw.get("specialist"))
        # Recompute old or missing IDs so equivalent legacy cells coalesce.
        put(_merge_cell(normalized, raw))

    # Adapt endpoint rows and their nested checks.
    for row in getattr(brain, "coverage", None) or []:
        if not isinstance(row, dict):
            continue
        checks = [item for item in (row.get("checks") or []) if isinstance(item, dict)]
        sources = checks or [{}]
        for check in sources:
            evidence_id = _text(check.get("evidence_id"))
            inventory_row = row.get("source") == "surface_inventory"
            cell = _new_cell(
                brain,
                specialists=specialists,
                method=row.get("method", "GET"),
                path=row.get("path", "/"),
                host=row.get("host", ""),
                operation_id=check.get("operation_id") or row.get("operation_id", ""),
                identity=(
                    check.get("identity")
                    or row.get("identity", "")
                    or ("anonymous" if inventory_row else "unspecified")
                ),
                tenant=check.get("tenant") or row.get("tenant", ""),
                parameter=check.get("parameter")
                or row.get("parameter", "")
                or "endpoint",
                test_type=(
                    check.get("test_type")
                    or row.get("test_type", "")
                    or ("surface_review" if inventory_row else "legacy_surface")
                ),
                hypothesis_id=check.get("hypothesis_id")
                or row.get("hypothesis_id", ""),
                status=check.get("status") or row.get("status", "untested"),
                source="legacy_check" if checks else "legacy_surface",
                reason=check.get("reason") or row.get("reason", ""),
                evidence_ids=[evidence_id]
                if evidence_id
                else row.get("evidence_ids", []),
                capture_id=check.get("capture_id") or row.get("capture_id", ""),
                candidate_id=check.get("candidate_id") or row.get("candidate_id", ""),
                proof_run_id=check.get("proof_run_id") or row.get("proof_run_id", ""),
                verifier_run_id=check.get("verifier_run_id")
                or row.get("verifier_run_id", ""),
                finding_id=check.get("finding_id") or row.get("finding_id", ""),
                finding_title=row.get("finding_title", ""),
                updated_at=check.get("updated_at") or row.get("updated_at", ""),
            )
            put(cell)

    # Every observed operation has operation-level and parameter-level work.
    for operation in getattr(brain, "application_operations", None) or []:
        if not isinstance(operation, dict):
            continue
        identities = operation.get("identities") or ["anonymous"]
        parameters = ["", *(operation.get("parameters") or [])]
        for identity in identities:
            for parameter in parameters:
                test_type = "input_boundary" if parameter else "operation_review"
                cell = _new_cell(
                    brain,
                    specialists=specialists,
                    method=operation.get("method", "GET"),
                    path=operation.get("path") or operation.get("url") or "/",
                    host=operation.get("host", ""),
                    operation_id=operation.get("id", ""),
                    identity=identity,
                    parameter=parameter or "endpoint",
                    test_type=test_type,
                    hypothesis_id="operation-" + _text(operation.get("id")),
                    source="application_operation",
                )
                put(cell)
            from app.services.agent.stubbed_harvest import is_harvested_unsent

            if operation.get("protocol") == "websocket" and not is_harvested_unsent(operation):
                # v2: an observed (sent) WebSocket connect gets the same
                # handshake cell a harvested channel gets (stubbed_harvest):
                # auth on upgrade and a foreign Origin (CSWSH).
                ws_cell = _new_cell(
                    brain,
                    specialists=specialists,
                    method=operation.get("method", "GET"),
                    path=operation.get("path") or operation.get("url") or "/",
                    host=operation.get("host", ""),
                    operation_id=operation.get("id", ""),
                    identity=identity,
                    parameter="endpoint",
                    test_type="websocket",
                    hypothesis_id="operation-" + _text(operation.get("id")),
                    source="application_operation",
                    reason="WebSocket connect: check auth on upgrade and that a foreign "
                           "Origin is refused (cross-site WebSocket hijacking)",
                )
                # The observed connect is evidence for this class check; it
                # goes ahead of the generic operation review of the same op.
                ws_cell["priority_rank"] = 1
                put(ws_cell)
        # k2: a write the crawler harvested without sending gets mass-assignment,
        # write-side authorization and stored-XSS cells. The request is a shape,
        # not evidence: the reason says the specialist must send it for real.
        from app.services.agent.stubbed_harvest import harvest_test_plan, is_harvested_unsent

        if is_harvested_unsent(operation):
            for item in harvest_test_plan(operation):
                for identity in identities:
                    cell = _new_cell(
                        brain,
                        specialists=specialists,
                        method=operation.get("method", "GET"),
                        path=operation.get("path") or operation.get("url") or "/",
                        host=operation.get("host", ""),
                        operation_id=operation.get("id", ""),
                        identity=identity,
                        parameter=item["parameter"],
                        test_type=item["test_type"],
                        hypothesis_id=f"harvest-{item['kind']}-{_text(operation.get('id'))}",
                        source="stubbed_harvest",
                        reason=item["reason"],
                        check=item.get("check", ""),
                    )
                    put(cell)

    # Authorization matrix cells are authoritative for tenant/identity boundaries.
    operations = {
        _text(op.get("id")): op
        for op in (getattr(brain, "application_operations", None) or [])
        if isinstance(op, dict)
    }
    for matrix in getattr(brain, "authorization_matrix", None) or []:
        if not isinstance(matrix, dict):
            continue
        operation = operations.get(_text(matrix.get("operation_id")), {})
        verdict = _text(matrix.get("verifier_verdict") or matrix.get("verdict")).lower()
        matrix_status = _text(matrix.get("status")).lower()
        if verdict == "confirmed":
            status = "finding"
        elif verdict == "refuted":
            status = "tested_clean"
        elif matrix_status == "blocked":
            status = "blocked"
        elif matrix_status in {"inconclusive", "tested"}:
            status = "inconclusive" if matrix_status == "inconclusive" else "in_focus"
        else:
            status = "untested"
        cell = _new_cell(
            brain,
            specialists=specialists,
            method=operation.get("method", "GET"),
            path=operation.get("path") or operation.get("url") or "/",
            host=operation.get("host", ""),
            operation_id=matrix.get("operation_id", ""),
            identity=matrix.get("identity", ""),
            tenant=matrix.get("tenant", ""),
            parameter=matrix.get("parameter", "") or "endpoint",
            test_type="authorization",
            hypothesis_id=matrix.get("hypothesis_id", ""),
            status=status,
            source="authorization_matrix",
            reason=matrix.get("reason", ""),
            evidence_ids=matrix.get("evidence_ids", []),
            capture_id=matrix.get("capture_id", ""),
            candidate_id=matrix.get("candidate_id", ""),
            proof_run_id=matrix.get("proof_run_id", ""),
            verifier_run_id=matrix.get("verifier_run_id", ""),
            finding_id=matrix.get("finding_id", ""),
        )
        matrix["coverage_cell_id"] = cell["id"]
        put(cell)

    # Surfaces without richer operation/check data still receive one baseline cell.
    for surface in denominator or []:
        if not isinstance(surface, dict):
            continue
        _, _, _, key = _surface_parts(
            surface.get("method", "GET"),
            surface.get("path", "/"),
            surface.get("host", ""),
        )
        if key in surface_keys:
            continue
        cell = _new_cell(
            brain,
            specialists=specialists,
            method=surface.get("method", "GET"),
            path=surface.get("path", "/"),
            host=surface.get("host", ""),
            identity="anonymous",
            parameter="endpoint",
            test_type="surface_review",
            status="in_focus" if surface.get("in_focus") else "untested",
            source="surface_inventory",
        )
        put(cell)

    # k1 (G3): anonymous plus every registered identity on each
    # authorization-relevant operation, bounded, after every other cell so the
    # matrix never displaces them.
    from app.services.agent.identity_matrix import materialize as _materialize_matrix

    _materialize_matrix(brain, cells, ledger_cap=MAX_COVERAGE_CELLS, specialists=specialists)

    # A finding can be committed before its best-effort coverage write finishes.
    # Recover only the exact cell named by an independently confirmed,
    # published candidate; never infer closure from a shared path or parameter.
    for candidate in getattr(brain, "candidates", None) or []:
        if not isinstance(candidate, dict):
            continue
        if candidate.get("status") != "confirmed" or not candidate.get("finding_id"):
            continue
        cell = cells.get(_text(candidate.get("coverage_cell_id")))
        if cell is None:
            continue
        cell["status"] = "finding"
        cell["candidate_id"] = _text(candidate.get("id")) or cell.get("candidate_id", "")
        cell["finding_id"] = _text(candidate.get("finding_id"))
        cell["reason"] = "Published candidate confirmed for this coverage cell"
        for key in ("lease_id", "lease_owner", "task_lease_id"):
            cell[key] = ""
        for key in ("lease_started_at", "lease_deadline"):
            cell[key] = 0.0

    brain.coverage_cells = sorted(
        cells.values(),
        key=lambda row: (
            row.get("surface_key", ""),
            row.get("operation_id", ""),
            row.get("identity", ""),
            row.get("parameter", ""),
            row.get("test_type", ""),
        ),
    )
    return brain.coverage_cells


def _lane_hypothesis(brain: Any, specialist: str, parameter: str = "") -> Any:
    """The open hypothesis of ``specialist`` a new cell links to.

    v4: a hypothesis opened for this exact input (``Hypothesis.parameter``,
    e.g. the XML-variant XXE hypothesis on ``body_xml:document``) comes first;
    otherwise the lane's first open hypothesis, as before. Without this, a lane
    card seeded earlier (server_side_injection) captured the XXE cell and the
    XXE hypothesis could never be backed by its own cell's evidence.
    """
    open_rows = [h for h in getattr(brain, "hypotheses", []) or []
                 if getattr(h, "specialist", "") == specialist
                 and getattr(h, "status", "") in ("open", "in_progress")]
    if parameter:
        exact = next((h for h in open_rows
                      if _text(getattr(h, "parameter", "")) == parameter), None)
        if exact is not None:
            return exact
    return open_rows[0] if open_rows else None


def seed_parameter_coverage_cells(
    brain: Any, inventory: Iterable[dict[str, Any]], leads: Iterable[Any] | None = None,
) -> list[dict[str, Any]]:
    """Create durable, applicable vulnerability work for observed inputs.

    Repeated mapping cannot reset a completed or leased cell. Parameters that
    carry authentication or anti-CSRF state remain in the inventory but are
    excluded from automatic injection work. ``leads`` are passive traffic
    leads (q2); a lead on an input raises the matching class to rank 0.
    """
    from app.services.agent.parameter_inventory import _SOURCE_RANK, parameter_priority
    from app.services.agent.vulnerability_catalog import class_rank, parameter_test_classes

    leads = list(leads or [])
    inventory = [raw for raw in inventory if isinstance(raw, dict)]

    existing = {row.get("id"): row for row in getattr(brain, "coverage_cells", [])
                if isinstance(row, dict)}
    for raw in inventory:
        if not isinstance(raw, dict) or raw.get("testable") is not True:
            continue
        for test_type in parameter_test_classes(raw):
            specialist = _specialist_for(test_type, "", brain)
            hypothesis = _lane_hypothesis(
                brain, specialist, f"{raw.get('location', 'query')}:{raw.get('name', '')}")
            cell = _new_cell(
                brain,
                method=raw.get("method", "GET"), path=raw.get("path", "/"),
                host=raw.get("host", ""), identity=raw.get("identity", "anonymous"),
                parameter=f"{raw.get('location', 'query')}:{raw.get('name', '')}",
                test_type=test_type,
                hypothesis_id=getattr(hypothesis, "id", ""),
                source="parameter_inventory", capture_id=raw.get("artifact_id", ""),
            )
            # Evidence first (passive leads, value shape, method), names last;
            # SQLi/XSS keep the inventory's own ordering.
            rank = class_rank(raw, test_type, leads)
            cell["priority_rank"] = rank if rank >= 0 else parameter_priority(raw, specialist)
            cell["value_type"] = str(raw.get("value_type") or "")[:40]
            cell["value_shape"] = str(raw.get("value_shape") or "")[:20]
            cell["observation_source"] = str(raw.get("source") or "")[:40]
            prior = existing.get(cell["id"])
            if prior and cell["value_shape"] and not prior.get("value_shape"):
                prior["value_shape"] = cell["value_shape"]
                if prior.get("status") in CELL_OPEN and not prior.get("lease_id"):
                    prior["priority_rank"] = min(int(prior.get("priority_rank", 2)),
                                                 cell["priority_rank"])
            if (prior and prior.get("status") in CELL_OPEN
                    and not prior.get("lease_id")
                    and _SOURCE_RANK.get(cell["observation_source"], 0)
                    > _SOURCE_RANK.get(str(prior.get("observation_source") or ""), 0)):
                prior["observation_source"] = cell["observation_source"]
            if (prior and prior.get("status") in CELL_OPEN
                    and not prior.get("lease_id")
                    and cell["observation_source"] == "browser_traffic"
                    and cell.get("capture_id")
                    and (prior.get("observation_source") != "browser_traffic"
                         or prior.get("capture_id") != cell["capture_id"])):
                # Mapping often sees a form or link before its private browser
                # exchange. Upgrade the same work item when a replayable
                # capture arrives; never reset a completed or leased verdict.
                prior["capture_id"] = cell["capture_id"]
                prior["observation_source"] = "browser_traffic"
                prior["value_type"] = cell["value_type"] or prior.get("value_type", "")
                prior["priority_rank"] = min(
                    int(prior.get("priority_rank", 2)), cell["priority_rank"],
                )
                if (prior.get("first_pass_outcome") in {"unattempted", "inconclusive"}
                        and not (prior.get("first_pass_evidence_id")
                                 or prior.get("probe_artifact_ids")
                                 or prior.get("service_probe_artifact_ids"))):
                    prior.pop("first_pass_outcome", None)
                    prior.pop("first_pass_reason", None)
                    prior.pop("first_pass_at", None)
                    prior.pop("first_pass_handoff_error", None)
                    if prior["status"] == "inconclusive":
                        prior["status"] = "untested"
            if cell["id"] not in existing and len(existing) < MAX_COVERAGE_CELLS:
                brain.coverage_cells.append(cell)
                existing[cell["id"]] = cell
    _seed_endpoint_cells(brain, inventory, existing, leads)
    return migrate_coverage_cells(brain)


def _evidence_cell_count(brain: Any) -> int:
    return sum(1 for cell in getattr(brain, "coverage_cells", []) or []
               if isinstance(cell, dict) and cell.get("opened_by") == "evidence"
               and cell.get("test_type") in EVIDENCE_ENDPOINT_CLASSES)


def _seed_endpoint_cells(brain: Any, inventory: list[dict[str, Any]],
                         existing: dict[Any, dict[str, Any]],
                         leads: list[Any]) -> None:
    """Endpoint-level cells from the whole observed request (s8).

    Inputs of one method, path, host and identity are judged together, so a
    line item (``{item, count}``), a chat message list or an OAuth parameter
    set opens its class whatever the route is called. A class shown by an
    observed value or protocol parameter ranks 1; a route word alone ranks 2;
    a passive lead on the endpoint ranks 0.
    """
    from app.services.agent.vulnerability_catalog import (
        business_logic_check,
        endpoint_class_evidence,
    )

    groups: dict[tuple[str, str, str, str], list[dict[str, Any]]] = {}
    for raw in inventory:
        key = (str(raw.get("method") or "GET").upper(), str(raw.get("path") or "/"),
               str(raw.get("host") or ""), str(raw.get("identity") or "anonymous"))
        groups.setdefault(key, []).append(raw)
    lead_classes = {}
    for lead in leads:
        get = lead.get if isinstance(lead, dict) else (
            lambda key, default="", _l=lead: getattr(_l, key, default))
        klass = str(get("klass", "") or get("class", "") or "")
        if klass in EVIDENCE_ENDPOINT_CLASSES:
            lead_classes.setdefault((str(get("method", "") or "GET").upper(),
                                     str(get("path", "") or "")), set()).add(klass)
    budget = MAX_EVIDENCE_ENDPOINT_CELLS - _evidence_cell_count(brain)
    for (method, path, _host, _identity), rows in groups.items():
        testable = [row for row in rows if row.get("testable") is True]
        anchor = testable[0] if testable else rows[0]
        found: dict[str, str] = {}
        for row in (testable or rows):
            for klass, why in endpoint_class_evidence(row, rows).items():
                if found.get(klass) != "evidence":
                    found[klass] = why
        if not testable:
            # Only protocol evidence carried by credential-like fields
            # (id_token, SAMLResponse) opens work on an otherwise untestable request.
            found = {k: v for k, v in found.items()
                     if k in {"oauth", "saml_sso", "llm_ai"} and v == "evidence"}
        raised = lead_classes.get((method, path), set())
        business_check = business_logic_check(anchor, rows) if "business_logic" in found else ""
        for test_type, why in sorted(found.items()):
            check = business_check if test_type == "business_logic" else ""
            specialist = _specialist_for(test_type, "", brain, check=check)
            hypothesis = _lane_hypothesis(brain, specialist, "endpoint")
            cell = _new_cell(
                brain,
                method=anchor.get("method", "GET"), path=anchor.get("path", "/"),
                host=anchor.get("host", ""), identity=anchor.get("identity", "anonymous"),
                parameter="endpoint", test_type=test_type,
                hypothesis_id=getattr(hypothesis, "id", ""),
                source="surface_applicability", capture_id=anchor.get("artifact_id", ""),
                check=check,
            )
            if test_type in raised:
                rank = 0
            elif why == "evidence" and test_type in EVIDENCE_ENDPOINT_CLASSES:
                rank = 1
            else:
                rank = 2
            cell["priority_rank"] = rank
            cell["opened_by"] = why
            cell["observation_source"] = str(anchor.get("source") or "")[:40]
            prior = existing.get(cell["id"])
            if prior is not None:
                if (prior.get("status") in CELL_OPEN and not prior.get("lease_id")
                        and rank < int(prior.get("priority_rank", 2))):
                    prior["priority_rank"] = rank
                    prior["opened_by"] = why
                continue
            if len(existing) >= MAX_COVERAGE_CELLS:
                return
            if why == "evidence" and test_type in EVIDENCE_ENDPOINT_CLASSES:
                if budget <= 0:
                    continue
                budget -= 1
            brain.coverage_cells.append(cell)
            existing[cell["id"]] = cell


def _same_host(a: Any, b: Any) -> bool:
    """Same netloc, or the same hostname when one side carries no port."""
    a, b = _text(a).lower(), _text(b).lower()
    if a == b:
        return True
    pa, pb = urlsplit("//" + a), urlsplit("//" + b)
    return bool(pa.hostname) and pa.hostname == pb.hostname and (pa.port is None or pb.port is None)


def seed_lead_endpoint_cells(brain: Any, leads: Iterable[Any]) -> int:
    """Endpoint cells for passive traffic leads of the evidence classes (s8).

    A lead (q2) names the exact exchange where an OAuth token response, a SAML
    message, a chat completion, a changed balance or an object's state change
    was seen. Returns the number of cells added; bounded with
    ``MAX_EVIDENCE_ENDPOINT_CELLS``.
    """
    from app.services.agent.vulnerability_catalog import MASS_ASSIGNMENT_CHECK

    existing = {row.get("id"): row for row in getattr(brain, "coverage_cells", []) or []
                if isinstance(row, dict)}
    budget = MAX_EVIDENCE_ENDPOINT_CELLS - _evidence_cell_count(brain)
    added = 0
    for lead in leads:
        get = lead.get if isinstance(lead, dict) else (
            lambda key, default="", _l=lead: getattr(_l, key, default))
        klass = str(get("klass", "") or get("class", "") or "")
        if klass not in EVIDENCE_ENDPOINT_CLASSES:
            continue
        method = str(get("method", "") or "GET").upper()
        path = str(get("path", "") or "")
        # s9: a lead's host is a bare hostname while inventory cells carry the
        # netloc (host:port). Use the lead's origin so a lead on a
        # non-default port merges into the observed cell instead of opening a
        # second, unclosable "unspecified" twin of it.
        origin = str(get("origin", "") or "")
        host = (urlsplit(origin).netloc if "://" in origin else "") or str(get("host", "") or "")
        if not path:
            continue
        cell = _new_cell(
            brain, method=method, path=path, host=host, identity="unspecified",
            parameter="endpoint", test_type=klass, source="passive_lead",
            reason=f"Passive traffic lead {get('id', '')}: {get('detail', '')}"[:300],
            # s9: an object returned whole after a write is a mass-assignment
            # lead; its cell goes to api_authz with the lead's hypothesis.
            check=(MASS_ASSIGNMENT_CHECK if str(get("kind", "") or "") in _MASS_ASSIGNMENT_LEADS
                   else ""),
        )
        # The lead's exchange is the observation, not a test result.
        cell["lead_evidence_id"] = str(get("evidence_id", "") or "")[:80]
        cell["priority_rank"] = 0
        cell["opened_by"] = "evidence"
        cell["observation_source"] = "passive_lead"
        prior = existing.get(cell["id"]) or next((
            row for row in existing.values()
            if row.get("method") == cell["method"] and row.get("path") == cell["path"]
            and row.get("test_type") == klass and row.get("parameter") == "endpoint"
            and (not host or not row.get("host") or _same_host(row.get("host"), cell["host"]))),
            None)
        if prior is not None:
            if prior.get("status") in CELL_OPEN and not prior.get("lease_id"):
                prior["priority_rank"] = 0
            continue
        if budget <= 0 or len(existing) >= MAX_COVERAGE_CELLS:
            break
        brain.coverage_cells.append(cell)
        existing[cell["id"]] = cell
        budget -= 1
        added += 1
    if added:
        migrate_coverage_cells(brain)
    return added


def seed_authorization_capture_cells(brain: Any, leads: Iterable[dict[str, Any]]) -> list[dict[str, Any]]:
    """Queue captured reference locations for auth logic without asserting a policy."""
    operations = {
        str(op.get("id")): op for op in (getattr(brain, "application_operations", []) or [])
        if isinstance(op, dict)
    }
    existing = {
        row.get("id"): row for row in (getattr(brain, "coverage_cells", []) or [])
        if isinstance(row, dict)
    }
    for lead in leads:
        # Keep generic query fields visible in the lead list, but reserve
        # automatic coverage work for a name or value that resembles an object.
        if not lead.get("replayable") or lead.get("priority_score", 0) < 2:
            continue
        op = operations.get(str(lead.get("operation_id") or ""))
        if not op:
            continue
        cell = _new_cell(
            brain,
            method=op.get("method", "GET"),
            path=op.get("path") or "/",
            host=op.get("host", ""),
            operation_id=op.get("id", ""),
            identity=lead.get("owner_identity", ""),
            parameter=lead.get("matrix_parameter") or "endpoint",
            test_type="authz",
            source="authorization_capture",
            reason="Captured reference lead; establish the expected access policy",
            capture_id=lead.get("capture_id", ""),
        )
        cell["priority_rank"] = 0 if lead.get("priority_score", 0) >= 3 else 2
        cell["observation_source"] = "execution_owned_capture"
        prior = existing.get(cell["id"])
        if prior and prior.get("status") in CELL_OPEN and not prior.get("lease_id"):
            prior["capture_id"] = cell["capture_id"]
            prior["observation_source"] = cell["observation_source"]
            prior["priority_rank"] = min(
                int(prior.get("priority_rank", 2)), cell["priority_rank"]
            )
            if prior.get("source") == "parameter_inventory":
                prior["source"] = "authorization_capture"
            continue
        if not prior and len(existing) < MAX_COVERAGE_CELLS:
            brain.coverage_cells.append(cell)
            existing[cell["id"]] = cell
    return migrate_coverage_cells(brain)


def verified_input_paths(brain: Any) -> set[str]:
    """Return paths with an independently confirmed input finding in this run."""
    cells = brain.get("coverage_cells", []) if isinstance(brain, dict) else getattr(brain, "coverage_cells", [])
    candidates = brain.get("candidates", []) if isinstance(brain, dict) else getattr(brain, "candidates", [])
    by_id = {row.get("id"): row for row in cells if isinstance(row, dict)}
    return {
        source["path"]
        for candidate in candidates
        if isinstance(candidate, dict)
        and (candidate.get("status") == "confirmed" or candidate.get("finding_id"))
        for source in [by_id.get(candidate.get("coverage_cell_id"), {})]
        if source.get("source") == "parameter_inventory" and source.get("path")
    }


def record_input_first_pass_pair(
    brain: Any, baseline: dict[str, Any], mutant: dict[str, Any],
    baseline_evidence_id: str, probe_evidence_id: str,
) -> bool:
    """Account for a one-value GET pair without claiming a bug-class probe.

    Inventory is value-free, so a manual comparison cannot prove that its
    baseline reproduced the observed original value. Keep that provenance
    explicit and separate from SQLi/XSS coverage cells.
    """
    try:
        if (str(baseline.get("method") or "GET").upper() != "GET"
                or str(mutant.get("method") or "GET").upper() != "GET"
                or any(baseline.get(key) != mutant.get(key)
                       for key in ("headers", "cookies", "body", "identity"))):
            return False
        original = urlsplit(str(baseline.get("url") or ""))
        changed = urlsplit(str(mutant.get("url") or ""))
        default_port = 443 if original.scheme == "https" else 80
        if (original.scheme not in {"http", "https"}
                or original.username or original.password or changed.username or changed.password
                or (original.scheme, original.hostname, original.port or default_port,
                    original.path, original.fragment)
                != (changed.scheme, changed.hostname, changed.port or default_port,
                    changed.path, changed.fragment)
                or original.fragment or not original.hostname):
            return False
        before = parse_qsl(original.query, keep_blank_values=True, max_num_fields=100)
        after = parse_qsl(changed.query, keep_blank_values=True, max_num_fields=100)
        if len(before) != len(after) or [name for name, _ in before] != [name for name, _ in after]:
            return False
        differences = [index for index, (left, right) in enumerate(zip(before, after))
                       if left[1] != right[1]]
        if len(differences) != 1:
            return False
        parameter = before[differences[0]][0]
        if [name for name, _ in before].count(parameter) != 1:
            return False
    except (TypeError, ValueError, AttributeError):
        return False
    if not baseline_evidence_id or not probe_evidence_id:
        return False
    path = original.path or "/"
    identity = str(baseline.get("identity") or "anonymous")

    def same_host(cell: dict[str, Any]) -> bool:
        try:
            parsed = urlsplit(f"{original.scheme}://{cell.get('host') or ''}")
            return (parsed.hostname, parsed.port or default_port) == (
                original.hostname, original.port or default_port,
            )
        except ValueError:
            return False

    matches = [
        cell for cell in getattr(brain, "coverage_cells", []) or []
        if isinstance(cell, dict) and cell.get("source") == "parameter_inventory"
        and cell.get("method") == "GET" and cell.get("path") == path
        and cell.get("parameter") == f"query:{parameter}"
        and str(cell.get("identity") or "anonymous") == identity
        and same_host(cell)
    ]
    if not matches:
        return False
    key = f"{original.hostname}:{original.port or default_port}|GET|{path}|{identity}|query:{parameter}"
    rows = getattr(brain, "input_first_pass", None)
    if not isinstance(rows, list):
        return False
    if any(isinstance(row, dict) and row.get("key") == key for row in rows):
        return False
    rows.append({
        "key": key, "host": original.hostname, "method": "GET", "path": path,
        "identity": identity, "parameter": f"query:{parameter}",
        "baseline_evidence_id": baseline_evidence_id,
        "probe_evidence_id": probe_evidence_id,
        "baseline_provenance": "manual_request",
    })
    del rows[:-500]
    return True


def observed_xss_cell_for_browser_url(brain: Any, url: str) -> dict[str, Any] | None:
    """Resolve a single-query-input browser check to one observed XSS cell."""
    from app.services.agent.tester_loop import OBSERVED_INPUT_SOURCES

    try:
        parsed = urlsplit(url)
        fields = parse_qsl(parsed.query, keep_blank_values=True, max_num_fields=40)
        if (parsed.scheme not in {"http", "https"} or not parsed.hostname
                or parsed.username or parsed.password or parsed.fragment
                or len(fields) != 1):
            return None
        parameter = fields[0][0]
        port = parsed.port or (443 if parsed.scheme == "https" else 80)
    except (TypeError, ValueError):
        return None
    matches = []
    for cell in getattr(brain, "coverage_cells", []) or []:
        if (not isinstance(cell, dict) or cell.get("source") != "parameter_inventory"
                or cell.get("observation_source") not in OBSERVED_INPUT_SOURCES
                or cell.get("test_type") != "xss" or cell.get("method") != "GET"
                or cell.get("path") != (parsed.path or "/")
                or cell.get("parameter") != f"query:{parameter}"
                or str(cell.get("identity") or "anonymous") != "anonymous"):
            continue
        try:
            host = urlsplit(f"{parsed.scheme}://{cell.get('host') or ''}")
            if (host.hostname, host.port or (443 if parsed.scheme == "https" else 80)) == (
                    parsed.hostname, port):
                matches.append(cell)
        except ValueError:
            continue
    return matches[0] if len(matches) == 1 else None


def parameter_test_funnel(brain: Any) -> dict[str, Any]:
    """Summarize exact input tests without treating discovery as proof."""
    if isinstance(brain, dict) or brain is None:
        from app.services.agent.engagement_brain import engagement_brain_from_dict

        brain = engagement_brain_from_dict(brain)
    cells = [row for row in getattr(brain, "coverage_cells", []) or []
             if isinstance(row, dict) and row.get("source") in {
                 "parameter_inventory", "surface_applicability",
             }]
    candidates: dict[str, list[dict[str, Any]]] = {}
    for row in getattr(brain, "candidates", []) or []:
        if isinstance(row, dict) and row.get("coverage_cell_id"):
            candidates.setdefault(str(row["coverage_cell_id"]), []).append(row)
    counts = {key: 0 for key in (
        "checks", "attempted", "unattempted", "probed", "tested_clean",
        "baselines_saved", "probe_responses_saved", "reflections",
        "sql_differences", "blind_sql_followups", "triage_pending",
        "proof_signals", "candidate_handoffs_pending", "service_candidate_handoffs_pending",
        "candidates", "verified", "published", "open", "blocked", "capture_needed",
    )}
    by_class: dict[str, dict[str, int]] = {}
    inputs: set[tuple[str, str, str, str, str]] = set()
    open_rows: list[dict[str, str]] = []
    handoff_rows: list[dict[str, str]] = []
    replay_block_reasons: dict[str, int] = {}
    for cell in cells:
        kind = str(cell.get("test_type") or "unknown")
        group = by_class.setdefault(kind, {key: 0 for key in counts})
        proof_signal = cell.get("first_pass_outcome") == "proof_signal"
        proof_id = str(cell.get("first_pass_evidence_id") or "")
        cell_candidates = candidates.get(str(cell.get("id") or ""), [])
        matching_candidates = cell_candidates
        if proof_signal and proof_id:
            matching_candidates = [row for row in matching_candidates
                                   if proof_id in (row.get("evidence_ids") or [])]
        candidate = matching_candidates[-1] if matching_candidates else {}
        handoff_pending = bool(proof_signal and proof_id and not candidate)
        service_handoff = handoff_pending and (
            cell.get("first_pass_evidence_source") == "service"
            or (not cell.get("first_pass_evidence_source")
                and proof_id in (cell.get("service_probe_artifact_ids") or []))
        )
        status = str(cell.get("status") or "untested")
        published_candidate = any(
            row.get("status") == "confirmed" and bool(row.get("finding_id"))
            for row in cell_candidates
        )
        published = bool(cell.get("finding_id") or published_candidate)
        has_probe = bool(cell.get("service_probe_artifact_ids") or
                         cell.get("probe_artifact_ids") or
                         cell.get("first_pass_evidence_id") or
                         candidate.get("evidence_ids"))
        capture_needed = bool(
            not has_probe and not candidate and not published and (
                (cell.get("observation_source") == "sqlmap_lead"
                 and not cell.get("capture_id"))
                or (str(cell.get("method") or "").upper() == "POST"
                    and kind == "sqli" and not scoped_replay_eligible(cell))
            )
        )
        if (cell.get("first_pass_outcome") == "unattempted" or capture_needed) and not has_probe:
            blocked_code = str(cell.get("first_pass_blocked_reason") or "")
            handoff_code = str(cell.get("first_pass_handoff_error") or "").split(":", 1)[0]
            if blocked_code == "post_path_not_approved":
                replay_reason = "post_path_not_approved"
            elif blocked_code == "identity_unavailable":
                replay_reason = "identity_unavailable"
            elif blocked_code == "get_budget_exhausted":
                replay_reason = "get_budget_exhausted"
            elif blocked_code == "observed_query_baseline_missing":
                replay_reason = "observed_query_baseline_missing"
            elif "operator approval" in str(cell.get("first_pass_reason") or "").lower():
                replay_reason = "post_path_not_approved"
            elif capture_needed:
                replay_reason = "capture_missing_or_ineligible"
            elif handoff_code in {
                "post_xhr_replay_blocked", "local_probe_blocked", "unsupported_capture",
                "missing_capture", "missing_probe_evidence", "scope_mismatch",
                "invalid_coverage_lease", "lease_changed", "post_token_refresh_blocked",
                "browser_replay_request_cap", "browser_replay_no_match",
                "browser_replay_response_missing", "browser_replay_source_missing",
            }:
                replay_reason = handoff_code
            else:
                replay_reason = "other_unattempted"
            replay_block_reasons[replay_reason] = replay_block_reasons.get(replay_reason, 0) + 1
        attempted = has_probe or cell.get("first_pass_outcome") in {
            "proof_signal", "tested_clean", "inconclusive",
        } or (status in {"tested_clean", "finding"} and bool(cell.get("evidence_ids")))
        checks = {
            "checks": True,
            "attempted": attempted,
            "unattempted": not attempted,
            "probed": has_probe or (
                status in {"tested_clean", "finding"} and bool(cell.get("evidence_ids"))
            ),
            "tested_clean": status == "tested_clean",
            "baselines_saved": bool(cell.get("first_pass_baseline_id")),
            "probe_responses_saved": bool(cell.get("first_pass_probe_id")),
            "reflections": cell.get("first_pass_signal") == "reflected",
            "sql_differences": cell.get("first_pass_signal") == "sql_difference",
            "blind_sql_followups": cell.get("first_pass_signal") == "sql_blind_followup",
            "triage_pending": bool(cell.get("triage_pending")),
            "proof_signals": proof_signal,
            "candidate_handoffs_pending": handoff_pending,
            "service_candidate_handoffs_pending": service_handoff,
            "candidates": bool(candidate),
            "verified": candidate.get("status") == "confirmed",
            "published": published,
            "open": status not in CELL_TERMINAL and not published,
            "blocked": status == "blocked",
            "capture_needed": capture_needed,
        }
        for key, matched in checks.items():
            if matched:
                counts[key] += 1
                group[key] += 1
        inputs.add(tuple(str(cell.get(key) or "") for key in (
            "host", "method", "path", "identity", "parameter",
        )))
        if checks["open"] and len(open_rows) < 20:
            open_rows.append({
                "method": str(cell.get("method") or "GET"),
                "path": str(cell.get("path") or "/"),
                "parameter": str(cell.get("parameter") or ""),
                "test_type": kind,
                "status": status,
                "reason": str(cell.get("reason") or (
                    "A browser request capture is needed for replay" if capture_needed else ""
                ))[:160],
            })
        if handoff_pending and len(handoff_rows) < 20:
            handoff_rows.append({
                "coverage_cell_id": str(cell.get("id") or ""),
                "method": str(cell.get("method") or "GET"),
                "path": str(cell.get("path") or "/"),
                "parameter": str(cell.get("parameter") or ""),
                "test_type": kind,
                "evidence_id": proof_id,
                "evidence_source": "service" if service_handoff else "local",
                "error": str(cell.get("first_pass_candidate_handoff_error") or "")[:160],
            })
    all_candidates = [row for row in getattr(brain, "candidates", []) or []
                      if isinstance(row, dict) and row.get("id")]
    # Preserve class-cell counts: an old or unrelated candidate must not
    # satisfy a new proof handoff. Report run totals separately.
    input_pairs = [row for row in getattr(brain, "input_first_pass", []) or []
                   if isinstance(row, dict) and row.get("baseline_evidence_id")
                   and row.get("probe_evidence_id")]
    return {
        "inputs": len(inputs), **counts, "by_class": by_class,
        "all_candidates": len({row["id"] for row in all_candidates}),
        "all_verified": sum(row.get("status") == "confirmed" for row in all_candidates),
        "all_published": sum(row.get("status") == "confirmed" and bool(row.get("finding_id"))
                             for row in all_candidates),
        "inputs_paired": len({str(row.get("key")) for row in input_pairs}),
        "manual_baselines": sum(row.get("baseline_provenance") == "manual_request"
                                for row in input_pairs),
        "unlinked_candidates": sum(not row.get("coverage_cell_id") for row in all_candidates),
        "classes_planned": len(by_class),
        "classes_without_probes": sorted(
            kind for kind, group in by_class.items() if group["probed"] == 0
        ),
        "open_rows": open_rows, "handoff_rows": handoff_rows,
        "replay_block_reasons": dict(sorted(replay_block_reasons.items())),
    }


def seed_js_coverage_cells(brain: Any, cmap: dict[str, Any]) -> list[dict[str, Any]]:
    """Keep durable review cells for observed scripts and their passive leads."""
    target = urlsplit(str(cmap.get("target") or ""))
    if target.scheme not in {"http", "https"} or not target.netloc:
        return migrate_coverage_cells(brain)
    sources = {
        str(row.get("url")): row
        for row in (cmap.get("js_sources") or [])[:160]
        if isinstance(row, dict) and row.get("kind") != "inline"
        and isinstance(row.get("url"), str)
    }
    existing = {row.get("id") for row in getattr(brain, "coverage_cells", []) if isinstance(row, dict)}
    observed_query_fields: dict[str, set[str]] = {}
    for row in (cmap.get("parameter_inventory") or [])[:4000]:
        if (isinstance(row, dict) and str(row.get("method") or "").upper() == "GET"
                and row.get("location") == "query"
                and row.get("source") in {"browser_link", "browser_request", "browser_traffic"}):
            page = str(row.get("path") or "")
            field = str(row.get("name") or "")
            if page.startswith("/") and not page.startswith("//") and 0 < len(field) <= 80:
                observed_query_fields.setdefault(page, set()).add(field)
    hypothesis = next((
        h for h in getattr(brain, "hypotheses", []) or []
        if getattr(h, "specialist", "") == "js_secrets"
        and getattr(h, "status", "") in {"open", "in_progress"}
    ), None)
    for url in (cmap.get("js_files") or [])[:160]:
        parts = urlsplit(str(url))
        if (parts.scheme, parts.netloc) != (target.scheme, target.netloc) or not parts.path:
            continue
        script_url = f"{parts.scheme}://{parts.netloc}{parts.path}"
        source = sources.get(script_url) or {}
        cell = _new_cell(
            brain, method="GET", path=parts.path, host=parts.netloc,
            identity="anonymous", parameter="script", test_type="js_secret_review",
            hypothesis_id=getattr(hypothesis, "id", ""), source="js_inventory",
            capture_id=source.get("artifact_id", ""),
        )
        cell["script_url"] = script_url
        cell["expected_sha256"] = str(source.get("sha256") or "")[:64]
        cell["priority_rank"] = 0 if any(hint in parts.path.lower() for hint in ("_next/", "admin", "main", "chunk")) else 1
        if cell["id"] not in existing and len(existing) < MAX_COVERAGE_CELLS:
            brain.coverage_cells.append(cell)
            existing.add(cell["id"])
        dependency = _new_cell(
            brain, method="GET", path=parts.path, host=parts.netloc,
            identity="anonymous", parameter="script", test_type="js_dependency_review",
            source="js_inventory", capture_id=source.get("artifact_id", ""),
        )
        dependency["script_url"] = script_url
        dependency["expected_sha256"] = str(source.get("sha256") or "")[:64]
        dependency["priority_rank"] = (1 if re.search(
            r"(?:^|[/_.-])\d+[._-]\d+(?:[._-]\d+)?(?:[._-]|\.js$)",
            parts.path, re.I) else 3)
        if dependency["id"] not in existing and len(existing) < MAX_COVERAGE_CELLS:
            brain.coverage_cells.append(dependency)
            existing.add(dependency["id"])
    client_classes = {
        "dom_open_redirect": "dom_open_redirect",
        "dom_link_manipulation": "dom_link_manipulation",
        "dom_data_manipulation": "dom_data_manipulation",
        "request_url_override": "request_url_override",
        "client_template_injection": "client_template_injection",
        "prototype_pollution": "client_prototype_pollution",
    }
    for source in (cmap.get("js_sources") or [])[:160]:
        if not isinstance(source, dict):
            continue
        parts = urlsplit(str(source.get("url") or ""))
        if (parts.scheme, parts.netloc) != (target.scheme, target.netloc) or not parts.path:
            continue
        script_url = f"{parts.scheme}://{parts.netloc}{parts.path}"
        inline = source.get("kind") == "inline"
        parameter = f"inline_script:{source.get('index', 0)}" if inline else "script"
        source_leads = list(source.get("source_leads") or [])[:10]
        sink_leads = list(source.get("sink_leads") or [])[:30]
        transform_leads = list(source.get("transform_leads") or [])[:12]
        if source_leads and any(
            isinstance(lead, dict) and lead.get("kind") in {"html_assignment", "dynamic_code"}
            for lead in sink_leads
        ):
            observed_pages = [
                page for page in (source.get("page_paths") or [
                    source.get("page_path") or (parts.path if inline else "")
                ])[:20]
                if isinstance(page, str) and page.startswith("/") and not page.startswith("//")
                and "?" not in page and "#" not in page
            ]
            runnable = False
            for page_path in dict.fromkeys(observed_pages):
                for source_kind in ("fragment", "query"):
                    matching_leads = [
                        lead for lead in source_leads
                        if isinstance(lead, dict) and lead.get("kind") == source_kind
                    ]
                    if not matching_leads:
                        continue
                    fields = (["fragment"] if source_kind == "fragment"
                              else ["query:" + name for name in
                                    sorted(observed_query_fields.get(page_path, set()))[:20]])
                    for field in fields:
                        runnable = True
                        dom = _new_cell(
                            brain, method="GET", path=page_path, host=parts.netloc,
                            identity="anonymous", parameter=field, test_type="dom_xss",
                            source="js_inventory", capture_id=source.get("artifact_id", ""),
                        )
                        dom["script_url"] = script_url
                        dom["script_kind"] = "inline" if inline else "external"
                        dom["page_path"] = page_path
                        dom["source_leads"] = matching_leads
                        dom["transform_leads"] = transform_leads
                        dom["sink_leads"] = sink_leads
                        dom["priority_rank"] = 2
                        if dom["id"] not in existing and len(existing) < MAX_COVERAGE_CELLS:
                            brain.coverage_cells.append(dom)
                            existing.add(dom["id"])
            if not runnable:
                review = _new_cell(
                    brain, method="GET", path=parts.path, host=parts.netloc,
                    identity="anonymous", parameter=parameter, test_type="dom_xss",
                    source="js_inventory",
                    reason="A rendering page and observed input are required for browser replay",
                    capture_id=source.get("artifact_id", ""),
                )
                review["script_url"] = script_url
                review["script_kind"] = "inline" if inline else "external"
                review["page_path"] = str(source.get("page_path") or "")
                review["source_leads"] = source_leads
                review["transform_leads"] = transform_leads
                review["sink_leads"] = sink_leads
                if review["id"] not in existing and len(existing) < MAX_COVERAGE_CELLS:
                    brain.coverage_cells.append(review)
                    existing.add(review["id"])
        for lead in (source.get("client_leads") or [])[:18]:
            kind = client_classes.get(lead.get("kind")) if isinstance(lead, dict) else None
            if not kind or not source_leads:
                continue
            observed_pages = [
                page for page in (source.get("page_paths") or [
                    source.get("page_path") or (parts.path if inline else "")
                ])[:20]
                if isinstance(page, str) and page.startswith("/") and not page.startswith("//")
                and "?" not in page and "#" not in page
            ]
            runnable = False
            for page_path in dict.fromkeys(observed_pages):
                for source_kind in ("fragment", "query"):
                    matching = [row for row in source_leads
                                if isinstance(row, dict) and row.get("kind") == source_kind]
                    if not matching:
                        continue
                    fields = (["fragment"] if source_kind == "fragment" else
                              ["query:" + name for name in
                               sorted(observed_query_fields.get(page_path, set()))[:20]])
                    if kind == "client_prototype_pollution" and source_kind == "query":
                        fields.append("query:__proto__")
                    for field in dict.fromkeys(fields):
                        runnable = True
                        cell = _new_cell(
                            brain, method="GET", path=page_path, host=parts.netloc,
                            identity="anonymous", parameter=field, test_type=kind,
                            source="js_inventory", capture_id=source.get("artifact_id", ""),
                        )
                        cell["script_url"] = script_url
                        cell["script_kind"] = "inline" if inline else "external"
                        cell["page_path"] = page_path
                        cell["source_leads"] = matching
                        cell["client_leads"] = [lead]
                        cell["priority_rank"] = 2
                        if cell["id"] not in existing and len(existing) < MAX_COVERAGE_CELLS:
                            brain.coverage_cells.append(cell)
                            existing.add(cell["id"])
            if not runnable:
                review = _new_cell(
                    brain, method="GET", path=parts.path, host=parts.netloc,
                    identity="anonymous", parameter=parameter, test_type=kind,
                    source="js_inventory", capture_id=source.get("artifact_id", ""),
                    reason="An observed rendering page and input are required for browser replay",
                )
                review["script_url"] = script_url
                review["script_kind"] = "inline" if inline else "external"
                review["source_leads"] = source_leads
                review["client_leads"] = [lead]
                review["priority_rank"] = 4
                if review["id"] not in existing and len(existing) < MAX_COVERAGE_CELLS:
                    brain.coverage_cells.append(review)
                    existing.add(review["id"])
    return migrate_coverage_cells(brain)


def record_coverage_cell(
    brain: Any,
    *,
    method: str,
    path: str,
    host: str = "",
    status: str,
    identity: str = "",
    tenant: str = "",
    parameter: str = "",
    test_type: str = "",
    operation_id: str = "",
    hypothesis_id: str = "",
    evidence_id: str = "",
    reason: str = "",
    coverage_cell_id_value: str = "",
    coverage_lease_id: str = "",
    **trace: Any,
) -> dict[str, Any]:
    """Upsert one exact cell and enforce lease ownership when a lease is cited.

    A reviewed compound class label (h1, coverage_classes) records one cell per
    canonical class, all or nothing, within ``MAX_COVERAGE_CELLS``; the first
    cell is returned with ``expanded_cell_ids`` naming all of them."""
    migrate_coverage_cells(brain)
    from app.services.agent.coverage_classes import canonical_test_types

    classes = canonical_test_types(test_type)
    if len(classes) > 1 and not _text(coverage_cell_id_value):
        known = {cell.get("id") for cell in brain.coverage_cells}
        new_ids = {
            coverage_cell_id(method=method, path=path, host=host, operation_id=operation_id,
                             identity=identity, tenant=tenant, parameter=parameter,
                             test_type=cls, vector=str(trace.get("vector") or ""))
            for cls in classes
        } - known
        if new_ids and len(brain.coverage_cells) + len(new_ids) > MAX_COVERAGE_CELLS:
            raise ValueError(f"coverage ledger full (max {MAX_COVERAGE_CELLS} cells): this "
                             f"label expands to {len(classes)} classes; update existing cells")
        snapshot = list(brain.coverage_cells)
        results = []
        try:
            for cls in classes:
                results.append(record_coverage_cell(
                    brain, method=method, path=path, host=host, status=status,
                    identity=identity, tenant=tenant, parameter=parameter, test_type=cls,
                    operation_id=operation_id, hypothesis_id=hypothesis_id,
                    evidence_id=evidence_id, reason=reason,
                    coverage_lease_id=coverage_lease_id, **trace))
        except Exception:
            brain.coverage_cells = snapshot
            raise
        first = dict(results[0])
        first["expanded_cell_ids"] = [row["id"] for row in results]
        return first
    proposed = _new_cell(
        brain,
        method=method,
        path=path,
        host=host,
        operation_id=operation_id,
        identity=identity,
        tenant=tenant,
        parameter=parameter,
        test_type=test_type,
        hypothesis_id=hypothesis_id,
        status=status,
        reason=reason,
        evidence_ids=[evidence_id] if evidence_id else [],
        source="record_surface_coverage",
        **trace,
    )
    wanted = _text(coverage_cell_id_value)
    if not wanted and not any(
        cell.get("id") == proposed["id"] for cell in brain.coverage_cells
    ):
        # An old snapshot may only have an endpoint-level legacy cell.  Let an
        # old-style endpoint update close that exact migrated cell instead of
        # creating a second baseline beside it.
        legacy = [
            cell
            for cell in brain.coverage_cells
            if cell.get("surface_key") == proposed["surface_key"]
            and cell.get("source") == "legacy_surface"
            and cell.get("parameter") == "endpoint"
        ]
        if len(legacy) == 1:
            wanted = legacy[0]["id"]
    if wanted and wanted != proposed["id"]:
        # Permit callers to provide only the stable ID and inherit its dimensions.
        existing = next(
            (c for c in brain.coverage_cells if c.get("id") == wanted), None
        )
        if existing is None:
            raise ValueError("Unknown coverage_cell_id")
        proposed = _new_cell(
            brain,
            method=existing.get("method", method),
            path=existing.get("path", path),
            host=existing.get("host", host),
            operation_id=existing.get("operation_id", operation_id),
            identity=existing.get("identity", identity),
            tenant=existing.get("tenant", tenant),
            parameter=existing.get("parameter", parameter),
            test_type=existing.get("test_type", test_type),
            hypothesis_id=existing.get("hypothesis_id", hypothesis_id),
            status=status,
            reason=reason,
            evidence_ids=[evidence_id] if evidence_id else [],
            source="record_surface_coverage",
            **{
                **trace,
                "vector": existing.get("vector", ""),
                "requires_device": existing.get("requires_device"),
            },
        )
    existing = next(
        (c for c in brain.coverage_cells if c.get("id") == proposed["id"]), None
    )
    # A stale or sibling lease no longer refuses the receipt (it used to raise
    # "Coverage lease is missing, expired, or belongs to another executor"):
    # the test ran, so its coverage is recorded and the cell's lease cleared.
    updated = _merge_cell(existing or proposed, proposed)
    updated["status"] = _status(status)
    updated["reason"] = _text(reason)[:500]
    if evidence_id:
        updated["evidence_ids"] = list(
            dict.fromkeys([*(updated.get("evidence_ids") or []), evidence_id])
        )
    for key in (
        "capture_id",
        "candidate_id",
        "proof_run_id",
        "verifier_run_id",
        "finding_id",
        "finding_title",
    ):
        if trace.get(key) not in (None, ""):
            updated[key] = _text(trace.get(key))
    if updated["status"] in CELL_TERMINAL or coverage_lease_id:
        for key, value in (
            ("lease_id", ""),
            ("lease_owner", ""),
            ("lease_started_at", 0.0),
            ("lease_deadline", 0.0),
            ("task_lease_id", ""),
        ):
            updated[key] = value
    brain.coverage_cells = [
        updated if cell.get("id") == updated["id"] else cell
        for cell in brain.coverage_cells
    ]
    if not any(cell.get("id") == updated["id"] for cell in brain.coverage_cells):
        if len(brain.coverage_cells) >= MAX_COVERAGE_CELLS:
            raise ValueError(f"coverage ledger full (max {MAX_COVERAGE_CELLS} cells); "
                             "update an existing cell instead")
        brain.coverage_cells.append(updated)
    return updated


@dataclass(frozen=True)
class CoverageCellLease:
    id: str
    coverage_cell_id: str
    specialist: str
    hypothesis_id: str
    task_lease_id: str
    attempt: int
    started_at: float
    deadline: float

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def adopt_coverage_lease(
    cell: dict[str, Any] | None,
    lease_id: str,
    *,
    owner: str = "adopted",
    lease_seconds: int = 1800,
    now: float | None = None,
) -> tuple[str, str]:
    """Make the caller's lease valid instead of failing the action.

    Leases exist to stop two executors racing one cell, not to refuse work.
    In practice models cite a lease that expired, was released, or belongs to
    a sibling, and every such call used to fail ("invalid_coverage_lease").
    This takes over any open cell for the caller: an expired, released or
    never-leased cell is (re)leased to the cited id (or a fresh one), and a
    live lease held by someone else is shared (the cited id becomes current).

    Returns (lease_id to use, settled status). ``settled`` is non-empty when
    the cell is already terminal: the caller should report the recorded
    result and skip re-testing. ``("", "missing_cell")`` when there is no cell.
    """
    if not cell:
        return _text(lease_id), "missing_cell"
    status = _text(cell.get("status"))
    if status in CELL_TERMINAL or status == "blocked":
        return _text(lease_id), status
    current = time.time() if now is None else float(now)
    lease = _text(lease_id) or uuid.uuid4().hex
    live_same = (status == "leased" and cell.get("lease_id") == lease
                 and float(cell.get("lease_deadline") or 0) > current)
    if live_same:
        return lease, ""
    cell.update(
        status="leased",
        lease_id=lease,
        lease_owner=_text(cell.get("lease_owner")) or owner,
        lease_started_at=current,
        lease_deadline=current + max(60, int(lease_seconds)),
        lease_adopted=int(cell.get("lease_adopted") or 0) + 1,
    )
    return lease, ""


def recover_expired_coverage_leases(
    brain: Any, *, now: float | None = None
) -> list[str]:
    current = time.time() if now is None else float(now)
    recovered = []
    for cell in getattr(brain, "coverage_cells", None) or []:
        if (
            cell.get("status") == "leased"
            and cell.get("lease_id")
            and float(cell.get("lease_deadline") or 0) <= current
        ):
            cell.update(
                status="inconclusive",
                reason="Coverage lease expired before a terminal receipt was recorded",
                lease_id="",
                lease_owner="",
                lease_started_at=0.0,
                lease_deadline=0.0,
                task_lease_id="",
            )
            recovered.append(cell["id"])
    return recovered


def claim_coverage_cell_leases(
    brain: Any,
    specialists: Iterable[str],
    *,
    task_leases: dict[str, Any] | None = None,
    denominator: Iterable[dict[str, Any]] | None = None,
    allowed_observation_sources: frozenset[str] | None = None,
    allowed_sources: frozenset[str] | None = None,
    excluded_test_types: frozenset[str] | None = None,
    allowed_test_types: frozenset[str] | None = None,
    allowed_cell_ids: frozenset[str] | None = None,
    first_pass_only: bool = False,
    lease_seconds: int = 3600,
    now: float | None = None,
) -> dict[str, CoverageCellLease]:
    """Lease one exact cell per specialist, preferring its task hypothesis."""
    migrate_coverage_cells(brain, denominator=denominator)
    current = time.time() if now is None else float(now)
    recover_expired_coverage_leases(brain, now=current)
    focus_paths = verified_input_paths(brain)
    leases: dict[str, CoverageCellLease] = {}
    for specialist in dict.fromkeys(_text(item) for item in specialists if _text(item)):
        task = (task_leases or {}).get(specialist)
        hypothesis_id = _text(
            getattr(task, "hypothesis_id", "")
            or (task.get("hypothesis_id", "") if isinstance(task, dict) else "")
        )
        task_lease_id = _text(
            getattr(task, "id", "")
            or (task.get("id", "") if isinstance(task, dict) else "")
        )
        candidates = [
            cell
            for cell in brain.coverage_cells
            if cell.get("status") in CELL_OPEN
            and not cell.get("lease_id")
            and cell_vector(cell.get("vector")) == VECTOR_WEB
            and (not allowed_sources or cell.get("source") in allowed_sources)
            and (not excluded_test_types or cell.get("test_type") not in excluded_test_types)
            and (allowed_cell_ids is None or cell.get("id") in allowed_cell_ids)
            and (not first_pass_only or (
                cell.get("test_type") == "xss" and cell.get("xss_pending_techniques")
                and not cell.get("candidate_id")
            ) or (cell.get("triage_pending") and not cell.get("candidate_id")
            ) or not (
                cell.get("first_pass_outcome") or cell.get("candidate_id")
                or cell.get("probe_artifact_ids") or cell.get("service_probe_artifact_ids")
            ))
            and (allowed_test_types is None or cell.get("test_type") in allowed_test_types)
            and (
                allowed_observation_sources is None
                or (
                    cell.get("source") == "parameter_inventory"
                    and cell.get("observation_source") in allowed_observation_sources
                )
            )
            and (
                cell.get("specialist") == specialist
                or (hypothesis_id and cell.get("hypothesis_id") == hypothesis_id)
            )
        ]
        candidates.sort(
            key=lambda cell: (
                # A positive proof belongs with candidate verification, not
                # another manual specialist probing the same input.
                int(bool(cell.get("candidate_id") or cell.get("finding_id")
                         or cell.get("first_pass_outcome") == "proof_signal")),
                # Give untouched SQLi/XSS inputs a turn before deeper probes
                # on an input that already has a first-pass receipt.
                int(bool(cell.get("first_pass_outcome")))
                if specialist in {"sqli", "xss"} else 0,
                int(cell.get("attempts") or 0) if first_pass_only else 0,
                0 if cell.get("path") in focus_paths else 1,
                min(int(cell.get("priority_rank", 2)),
                    int(cell.get("llm_priority_rank", 2))),
                0 if specialist in {"xss", "sqli"} and scoped_replay_eligible(cell) else 1,
                0
                if hypothesis_id and cell.get("hypothesis_id") == hypothesis_id
                else 1,
                0 if cell.get("proof_escalation_id") else 1,
                int(cell.get("attempts") or 0),
                cell.get("surface_key", ""),
                cell.get("identity", ""),
                cell.get("parameter", ""),
            )
        )
        if not candidates:
            continue
        cell = candidates[0]
        lease_id = uuid.uuid4().hex
        cell.update(
            status="leased",
            lease_id=lease_id,
            lease_owner=specialist,
            lease_started_at=current,
            lease_deadline=current + max(60, int(lease_seconds)),
            task_lease_id=task_lease_id,
            attempts=int(cell.get("attempts") or 0) + 1,
        )
        leases[specialist] = CoverageCellLease(
            id=lease_id,
            coverage_cell_id=cell["id"],
            specialist=specialist,
            hypothesis_id=_text(cell.get("hypothesis_id") or hypothesis_id),
            task_lease_id=task_lease_id,
            attempt=cell["attempts"],
            started_at=current,
            deadline=cell["lease_deadline"],
        )
    return leases


def release_coverage_cell_lease(
    brain: Any,
    lease: CoverageCellLease | dict[str, Any],
    *,
    verdict: str = "inconclusive",
    evidence_ids: Iterable[str] | None = None,
    candidate_id: str = "",
    reason: str = "",
) -> dict[str, Any] | None:
    lease_id = _text(
        getattr(lease, "id", "") or (lease.get("id") if isinstance(lease, dict) else "")
    )
    cell_id = _text(
        getattr(lease, "coverage_cell_id", "")
        or (lease.get("coverage_cell_id") if isinstance(lease, dict) else "")
    )
    cell = next(
        (c for c in getattr(brain, "coverage_cells", []) if c.get("id") == cell_id),
        None,
    )
    if not cell or cell.get("lease_id") != lease_id:
        return None
    ids = list(dict.fromkeys(_text(v) for v in (evidence_ids or []) if _text(v)))

    cell["evidence_ids"] = list(
        dict.fromkeys([*(cell.get("evidence_ids") or []), *ids])
    )
    if candidate_id:
        cell["candidate_id"] = _text(candidate_id)
    if cell.get("status") == "leased":
        # A report can cite unrelated discovery evidence. Only the explicit
        # record_surface_coverage tool validates a negative receipt and closes
        # a cell; a summary alone cannot claim that this input was tested.
        if _text(verdict).lower() == "proven":
            cell["status"] = "in_focus"
        else:
            cell["status"] = "inconclusive"
        cell["reason"] = (
            _text(reason)[:500]
            or f"executor verdict={_text(verdict) or 'inconclusive'}"
        )
    cell.update(
        lease_id="",
        lease_owner="",
        lease_started_at=0.0,
        lease_deadline=0.0,
        task_lease_id="",
    )
    return cell


def trace_for_cell(brain: Any, cell_id: str) -> dict[str, Any]:
    cell = next(
        (
            row
            for row in getattr(brain, "coverage_cells", None) or []
            if row.get("id") == cell_id
        ),
        None,
    )
    if not cell:
        return {}
    return {
        key: cell.get(key, "")
        for key in (
            "operation_id",
            "hypothesis_id",
            "identity",
            "tenant",
            "parameter",
            "test_type",
            "candidate_id",
            "proof_run_id",
            "proof_escalation_id",
            "verifier_run_id",
            "finding_id",
        )
    } | {"coverage_cell_id": cell["id"]}


# ---------------------------------------------------------------------------
# Android static surface cells (E61 / E62)
# ---------------------------------------------------------------------------

ANDROID_TEST_TYPES = (
    "exported_component",
    "deeplink",
    "provider_access",
    "insecure_config",
    "hardcoded_secret",
    # g1 (ARTEX f90fb235): app-level review classes
    "insecure_logging",
    "insecure_storage",
    "weak_crypto",
    "webview",
    "native_code",
    # q1: seeding hit a cap; the omitted surface still needs review
    "coverage_incomplete",
)
# Review classes whose behaviour shows only at runtime: always a device cell,
# plus a static cell when the extractor found code markers for them.
ANDROID_RUNTIME_REVIEW = ("insecure_logging", "insecure_storage", "webview")
MAX_ANDROID_CELLS = 2000


def android_cell_host(package: str) -> str:
    """Surface host of an app's cells: ``android:<package>``, never a network host."""
    return "android:" + _text(package).lower()[:200]


def seed_android_coverage_cells(brain: Any, surface: dict[str, Any],
                                report: dict[str, Any] | None = None) -> list[dict[str, Any]]:
    """Seed coverage work from an ``android_surface.v1`` document.

    Each exported component, deep link and provider gets a static review cell
    (``android_static``) and a runtime cell (``device``, ``requires_device``);
    risky manifest / network security flags and every detected secret get a
    static cell. g1 adds app-level review cells for every APK: logging,
    storage and WebView (device cell, plus a static cell when code markers
    were found), weak crypto and the DEX/native secret review (static), and
    native code when the APK bundles native libraries or loads code
    dynamically. Device cells block completion only when a device is
    configured (``device_gate.py``). Existing cells keep their status
    (re-ingest is idempotent, and re-ingesting an older APK surface adds the
    new review cells).

    q1: cells past the per-APK (``MAX_ANDROID_CELLS``) or per-brain
    (``MAX_COVERAGE_CELLS``) cap are counted, not silently dropped: ``report``
    (when given) gets ``wanted`` and ``dropped``, and an open
    ``coverage_incomplete`` cell for the app keeps coverage from reading as
    complete until an operator reviews the omitted surface.
    """
    migrate_coverage_cells(brain)
    app = surface.get("app") or {}
    package = _text(app.get("package"))
    if not package:
        return []
    host = android_cell_host(package)
    wanted: list[dict[str, Any]] = []

    def add(kind: str, path: str, test_type: str, *, device: bool, reason: str,
            static: bool = True) -> None:
        vectors = ((VECTOR_ANDROID_STATIC,) if static else ()) + ((VECTOR_DEVICE,) if device else ())
        for vector in vectors:
            wanted.append(_new_cell(
                brain,
                method=kind.upper(),
                path="/" + path.lstrip("/")[:400],
                host=host,
                identity="unprivileged_app" if vector == VECTOR_DEVICE else "static",
                parameter="endpoint",
                test_type=test_type,
                source="android_surface",
                reason=reason[:500],
                vector=vector,
            ))

    for comp in surface.get("components") or []:
        if not comp.get("exported_effective") or comp.get("type") == "provider":
            continue
        guard = f" (permission {comp['permission']})" if comp.get("permission") else ""
        add(comp.get("type") or "component", _text(comp.get("name")), "exported_component",
            device=True, reason=f"exported {comp.get('type')} {comp.get('name')}{guard}")
    for link in surface.get("deep_links") or []:
        add("deeplink", _text(link.get("uri")), "deeplink", device=True,
            reason=f"deep link handled by {link.get('component')}")
    for provider in surface.get("providers") or []:
        if not (provider.get("exported_effective") or provider.get("grant_uri_permissions")):
            continue
        for authority in provider.get("authorities") or [provider.get("name")]:
            add("provider", _text(authority), "provider_access", device=True,
                reason=f"provider {provider.get('name')} exported={provider.get('exported_effective')} "
                       f"grantUriPermissions={provider.get('grant_uri_permissions')}")
    effective = app.get("effective") or {}
    for flag, on in (
        ("debuggable", effective.get("debuggable")),
        ("allow_backup", effective.get("allow_backup")),
        ("uses_cleartext_traffic", effective.get("uses_cleartext_traffic")),
        ("test_only", app.get("test_only")),
    ):
        if on:
            add("manifest", flag, "insecure_config", device=False, reason=f"manifest {flag}=true")
    nsc = surface.get("network_security_config") or {}
    if nsc.get("base_cleartext") or nsc.get("cleartext_domains"):
        add("manifest", "nsc_cleartext", "insecure_config", device=False,
            reason="network security config permits cleartext: "
                   + ", ".join(nsc.get("cleartext_domains") or ["base-config"]))
    if nsc.get("user_ca_trusted"):
        add("manifest", "nsc_user_ca", "insecure_config", device=False,
            reason="network security config trusts user-installed CAs")
    if nsc.get("debug_user_ca_trusted") and effective.get("debuggable"):
        add("manifest", "nsc_debug_user_ca", "insecure_config", device=False,
            reason="debuggable build whose debug-overrides trust user-installed CAs")
    # g1: app-level review cells, so every APK needs an explicit outcome for
    # logging, storage, crypto, WebView and DEX/native secrets even when the
    # static extractor found no manifest artifact for them.
    signals = surface.get("code_signals") if isinstance(surface.get("code_signals"), dict) else {}

    def markers(risk: str) -> str:
        found = [m.get("marker") for m in signals.get(risk) or [] if isinstance(m, dict)]
        return ", ".join(str(m) for m in found[:8] if m)

    for risk in ANDROID_RUNTIME_REVIEW:
        seen = markers(risk)
        add("review", risk, risk, device=True, static=bool(seen),
            reason=(f"code markers: {seen}" if seen else "no code markers found")
            + f"; check {risk.replace('_', ' ')} on a device")
    seen = markers("weak_crypto")
    add("review", "weak_crypto", "weak_crypto", device=False,
        reason=(f"code markers: {seen}" if seen else "no weak-algorithm markers found")
        + "; confirm what is encrypted or hashed with them")
    secret_count = len(surface.get("secrets") or [])
    add("review", "secrets", "hardcoded_secret", device=False,
        reason=f"DEX, resource, asset and native-library secret review ({secret_count} detector "
               "matches); look for keys the detectors do not know")
    libs = (surface.get("native_libs") or {}).get("libraries") or []
    seen = markers("native_code")
    if libs or seen:
        names = ", ".join(sorted({str(lib.get("name")) for lib in libs})[:8])
        add("review", "native_code", "native_code", device=False,
            reason=(f"native libraries: {names}" if names else "no bundled native libraries")
            + (f"; code markers: {seen}" if seen else ""))
    for secret in surface.get("secrets") or []:
        add("secret", f"{secret.get('kind')}/{secret.get('fingerprint')}", "hardcoded_secret",
            device=False, reason=f"{secret.get('kind')} {secret.get('redacted')} in "
                                 + ", ".join(secret.get("sources") or []))

    existing = {cell.get("id") for cell in brain.coverage_cells}
    added: list[dict[str, Any]] = []
    dropped = 0
    for index, cell in enumerate(wanted):
        if cell["id"] in existing:
            continue
        if index >= MAX_ANDROID_CELLS or len(brain.coverage_cells) >= MAX_COVERAGE_CELLS:
            dropped += 1
            continue
        existing.add(cell["id"])
        brain.coverage_cells.append(cell)
        added.append(cell)
    if dropped:
        marker = note_android_seed_drops(brain, package, dropped, len(wanted))
        if marker is not None:
            added.append(marker)
    if report is not None:
        report.update(wanted=len(wanted), added=len(added), dropped=dropped)
    return added


def note_android_seed_drops(brain: Any, package: str, dropped: int,
                            total: int) -> dict[str, Any] | None:
    """Keep coverage open when Android seeding left cells out (q1).

    Adds (or updates and reopens) one open ``coverage_incomplete`` cell for
    the app, past the cell cap on purpose: it is what keeps coverage from
    reading as complete. Returns the cell when it was newly added."""
    if dropped <= 0 or not package:
        return None
    reason = (f"{dropped} of {total} Android coverage cells were not seeded (cap "
              f"{MAX_ANDROID_CELLS} per APK, {MAX_COVERAGE_CELLS} per run); review the omitted "
              "components, links, providers, endpoints and secrets before calling coverage "
              "complete")
    marker = _new_cell(brain, method="REVIEW", path="/coverage-seeding-incomplete",
                       host=android_cell_host(package), identity="static", parameter="endpoint",
                       test_type="coverage_incomplete", source="android_surface", reason=reason,
                       vector=VECTOR_ANDROID_STATIC)
    marker["seed_dropped"] = dropped
    prior = next((c for c in brain.coverage_cells if c.get("id") == marker["id"]), None)
    if prior is None:
        brain.coverage_cells.append(marker)
        return marker
    prior["reason"], prior["seed_dropped"] = reason, dropped
    if prior.get("status") in CELL_TERMINAL:
        prior["status"] = marker.get("status")
    return None


def coverage_vector_summary(cells: Iterable[dict[str, Any]]) -> dict[str, Any]:
    """Open/total counts per entry vector, plus static vs device-required open cells."""
    by_vector: dict[str, dict[str, int]] = {}
    static_open = device_open = 0
    for cell in cells or []:
        if not isinstance(cell, dict):
            continue
        vector = cell_vector(cell.get("vector"))
        row = by_vector.setdefault(vector, {"total": 0, "open": 0})
        row["total"] += 1
        if cell.get("status") in CELL_TERMINAL:
            continue
        row["open"] += 1
        if cell_requires_device(cell):
            device_open += 1
        else:
            static_open += 1
    return {"by_vector": by_vector, "static_open": static_open, "device_open": device_open}
