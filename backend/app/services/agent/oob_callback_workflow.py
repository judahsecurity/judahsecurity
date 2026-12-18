"""Correlated Interactsh workflow for custom HTTP probes.

Nuclei owns registration, payload placement, polling, and result correlation for
OAST templates. Custom verifier probes need the same lifecycle while retaining
the product agent's scope checks and execution-owned evidence records.
"""

from __future__ import annotations

import asyncio
import json
import re
from typing import Any
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

CALLBACK_PLACEHOLDER = "{{callback_url}}"
CALLBACK_HOST_PLACEHOLDER = "{{callback_host}}"


def _apply_placeholders(text: str, payload_url: str, payload_host: str) -> str:
    return text.replace(CALLBACK_PLACEHOLDER, payload_url).replace(
        CALLBACK_HOST_PLACEHOLDER, payload_host,
    )


# An external entity (or parameter entity) whose system id is a URL.
_ENTITY_URL = re.compile(
    r"""(<!ENTITY\s+(?:%\s*)?[\w.-]+\s+(?:SYSTEM|PUBLIC\s+["'][^"']*["'])\s+)(["'])(https?://[^"']+)\2""",
    re.IGNORECASE)


def _placeholder_from_entity(raw: str) -> str:
    """Models write the XXE body with a URL already in the entity (often a
    made-up callback host). Swap the first such URL for the placeholder, so the
    workflow puts its own fresh, correlated callback there."""
    if CALLBACK_PLACEHOLDER in raw or CALLBACK_HOST_PLACEHOLDER in raw:
        return raw
    return _ENTITY_URL.sub(lambda m: m.group(1) + m.group(2) + CALLBACK_PLACEHOLDER + m.group(2),
                           raw, count=1)


def _inject_callback(
    *,
    url: str,
    payload_url: str,
    location: str,
    field: str,
    headers: dict[str, str] | None,
    body: Any | None,
    payload_host: str = "",
) -> tuple[str, dict[str, str], Any | None]:
    """Place one fresh callback URL into a bounded request shape."""
    location = (location or "query").strip().lower().replace("-", "_")
    # Names models reach for; each maps to one supported placement.
    location = {
        "body": "raw", "raw_body": "raw", "xml": "raw", "body_xml": "raw", "xml_body": "raw",
        "body_raw": "raw", "json": "body_json", "json_body": "body_json",
        "form": "body_form", "form_body": "body_form", "body_urlencoded": "body_form",
        "param": "query", "query_param": "query", "url": "query", "querystring": "query",
        "headers": "header",
    }.get(location, location)
    field = (field or "").strip()
    request_headers = {str(k): str(v) for k, v in (headers or {}).items()}

    if location == "query":
        if not field:
            raise ValueError("field is required for query callback injection")
        parsed = urlsplit(url)
        pairs = parse_qsl(parsed.query, keep_blank_values=True)
        pairs = [(key, value) for key, value in pairs if key != field]
        pairs.append((field, payload_url))
        return (
            urlunsplit(
                (parsed.scheme, parsed.netloc, parsed.path, urlencode(pairs), parsed.fragment)
            ),
            request_headers,
            body,
        )

    if location == "query_template":
        # The field's value is a caller-built template (e.g. a SQL payload) that
        # embeds {{callback_url}} and/or {{callback_host}}. Unlike plain query
        # injection, the observed value is preserved inside the template rather
        # than replaced, so the callback can ride inside an injection payload.
        if not field:
            raise ValueError("field is required for query_template callback injection")
        template = body if isinstance(body, str) else ""
        if CALLBACK_PLACEHOLDER not in template and CALLBACK_HOST_PLACEHOLDER not in template:
            raise ValueError("query_template body must contain a callback placeholder")
        value = _apply_placeholders(template, payload_url, payload_host)
        parsed = urlsplit(url)
        pairs = parse_qsl(parsed.query, keep_blank_values=True)
        pairs = [(key, existing) for key, existing in pairs if key != field]
        pairs.append((field, value))
        return (
            urlunsplit(
                (parsed.scheme, parsed.netloc, parsed.path, urlencode(pairs), parsed.fragment)
            ),
            request_headers,
            None,
        )

    if location == "header":
        if not field:
            raise ValueError("field is required for header callback injection")
        request_headers[field] = payload_url
        return url, request_headers, body

    if location == "body_json":
        if not field:
            raise ValueError("field is required for JSON callback injection")
        data = json.loads(body) if isinstance(body, str) else dict(body or {})
        if not isinstance(data, dict):
            raise ValueError("body_json requires a JSON object")
        data[field] = payload_url
        request_headers.setdefault("Content-Type", "application/json")
        return url, request_headers, data

    if location == "body_form":
        if not field:
            raise ValueError("field is required for form callback injection")
        if isinstance(body, dict):
            pairs = [(str(key), str(value)) for key, value in body.items()]
        else:
            pairs = parse_qsl(str(body or ""), keep_blank_values=True)
        pairs = [(key, value) for key, value in pairs if key != field]
        pairs.append((field, payload_url))
        request_headers.setdefault("Content-Type", "application/x-www-form-urlencoded")
        return url, request_headers, urlencode(pairs)

    if location == "raw":
        raw = _placeholder_from_entity(str(body or ""))
        if CALLBACK_PLACEHOLDER not in raw and CALLBACK_HOST_PLACEHOLDER not in raw:
            raise ValueError(
                f"raw callback bodies must contain {CALLBACK_PLACEHOLDER} where the callback "
                "goes, e.g. <?xml version=\"1.0\"?><!DOCTYPE r [<!ENTITY x SYSTEM "
                f"\"{CALLBACK_PLACEHOLDER}\">]><stockCheck><productId>&x;</productId>"
                "</stockCheck>. The workflow fills it with a fresh callback URL."
            )
        return url, request_headers, _apply_placeholders(raw, payload_url, payload_host)

    raise ValueError(
        "location must be query, query_template, header, body_json, body_form, or raw"
    )


async def run_callback_workflow(
    manager: Any,
    *,
    url: str,
    method: str = "GET",
    location: str = "query",
    field: str = "url",
    headers: dict[str, str] | None = None,
    body: Any | None = None,
    identity: str | None = None,
    use_auth_session: bool = True,
    hypothesis_id: str = "",
    poll_attempts: int = 4,
    poll_interval_seconds: float = 2.0,
    server: str | None = None,
    token: str | None = None,
    keep_session: bool = False,
) -> dict[str, Any]:
    """Register, plant, poll, and return a verifier-ready OAST proof bundle."""
    from app.services import interactsh_service
    from app.services.agent.evidence_store import evidence_store, redact_artifact

    attempts = max(1, min(int(poll_attempts or 1), 8))
    interval = max(0.25, min(float(poll_interval_seconds or 0.25), 30.0 / attempts))
    store = evidence_store(manager)

    from app.services.agent.evidence_store import verification_run

    if not keep_session and not server and not token and verification_run.get() is None:
        # q2 (T77): the run's own collaborator session with a fresh token per
        # probe, watched after this call returns (oob_late.py). None when the
        # feature is off, the run lacks the OOB grant, or registration failed.
        # Verifier runs keep a private session: their evidence must all carry
        # the verifier run, which a background poll would not.
        from app.services.agent import oob_late

        watch = await oob_late.acquire(manager)
        if watch is not None:
            return await _run_with_watch(
                manager, watch, store, url=url, method=method, location=location,
                field=field, headers=headers, body=body, identity=identity,
                use_auth_session=use_auth_session, hypothesis_id=hypothesis_id,
                attempts=attempts, interval=interval)

    registration = await asyncio.to_thread(interactsh_service.register, server, token)
    if not registration.get("success"):
        return {
            "success": False,
            "error": registration.get("error") or "Interactsh registration failed",
            "callback_observed": False,
        }

    session_id = str(registration.get("session_id") or "")
    payload_url = str(registration.get("payload_url") or "")
    if not session_id or not payload_url:
        if session_id:
            await asyncio.to_thread(interactsh_service.stop, session_id)
        return {
            "success": False,
            "error": "Interactsh registration returned no session or payload URL",
            "callback_observed": False,
        }

    register_id = store.record(
        "oob_register", registration, target=url, hypothesis_id=hypothesis_id
    )
    try:
        request_url, request_headers, request_body = _inject_callback(
            url=url,
            payload_url=payload_url,
            location=location,
            field=field,
            headers=headers,
            body=body,
            payload_host=str(registration.get("payload_domain") or ""),
        )
        exchange = await manager._http_exchange(
            method=method,
            url=request_url,
            headers=request_headers,
            body=request_body,
            use_auth_session=use_auth_session,
            identity=identity,
            hypothesis_id=hypothesis_id,
            follow_redirects=False,
        )
    except Exception:
        await asyncio.to_thread(interactsh_service.stop, session_id)
        raise

    plant_id = exchange["evidence_id"]
    poll_ids: list[str] = []
    matched_poll_id = ""
    matched_poll: dict[str, Any] = {}
    try:
        for attempt in range(attempts):
            if attempt:
                await asyncio.sleep(interval)
            polled = await asyncio.to_thread(interactsh_service.poll, session_id)
            observed = bool(polled.get("success") and polled.get("interactions"))
            poll_id = store.record(
                "oob_poll",
                polled,
                target=url,
                hypothesis_id=hypothesis_id,
                success=observed,
            )
            poll_ids.append(poll_id)
            if observed:
                matched_poll_id = poll_id
                matched_poll = polled
                break
    finally:
        # q2: a failed or cancelled poll used to leave the client running
        # (one of the 16 shared slots) until the one-hour reaper.
        if not keep_session:
            await asyncio.to_thread(interactsh_service.stop, session_id)

    proof = None
    if matched_poll_id:
        proof = {
            "kind": "oob_callback",
            "register_id": register_id,
            "plant_id": plant_id,
            "poll_id": matched_poll_id,
        }

    public_exchange = {
        "request": exchange.get("request"),
        "response": exchange.get("response"),
    }
    return {
        "success": True,
        "callback_observed": bool(matched_poll_id),
        "session_id": session_id if keep_session else None,
        "payload_domain": registration.get("payload_domain"),
        "evidence_ids": [register_id, plant_id, *poll_ids],
        "proof": proof,
        "request": redact_artifact(public_exchange),
        "interactions": redact_artifact(matched_poll.get("interactions") or []),
        "poll_attempts": len(poll_ids),
        "note": (
            "Pass evidence_ids and proof to record_verify_verdict."
            if proof
            else "No callback observed during the bounded polling window; keep the claim inconclusive."
        ),
    }


async def _run_with_watch(
    manager: Any,
    watch: Any,
    store: Any,
    *,
    url: str,
    method: str,
    location: str,
    field: str,
    headers: dict[str, str] | None,
    body: Any | None,
    identity: str | None,
    use_auth_session: bool,
    hypothesis_id: str,
    attempts: int,
    interval: float,
) -> dict[str, Any]:
    """Plant a fresh token on the run's session; callbacks after the window stay attributed."""
    from app.services.agent.evidence_store import redact_artifact

    plant = watch.plant(url=url, method=method, location=location, field_name=field,
                        hypothesis_id=hypothesis_id)
    registration = watch.registration(plant)
    register_id = store.record("oob_register", registration, target=url,
                               hypothesis_id=hypothesis_id)
    plant.register_id = register_id
    try:
        request_url, request_headers, request_body = _inject_callback(
            url=url,
            payload_url=registration["payload_url"],
            location=location,
            field=field,
            headers=headers,
            body=body,
            payload_host=registration["payload_domain"],
        )
        exchange = await manager._http_exchange(
            method=method,
            url=request_url,
            headers=request_headers,
            body=request_body,
            use_auth_session=use_auth_session,
            identity=identity,
            hypothesis_id=hypothesis_id,
            follow_redirects=False,
        )
    except Exception:
        watch.forget(plant.token)
        raise
    plant.plant_id = exchange["evidence_id"]
    watch.ensure_task()
    polls = 0
    for attempt in range(attempts):
        if attempt:
            await asyncio.sleep(interval)
        polls += 1
        await watch.poll_now()
        if watch.hits(plant.token):
            break
    watch.returned(plant.token)
    hit_ids = watch.hits(plant.token)
    proof = None
    interactions: list = []
    if hit_ids:
        proof = {"kind": "oob_callback", "register_id": register_id,
                 "plant_id": plant.plant_id, "poll_id": hit_ids[0]}
        record = store.records.get(hit_ids[0]) or {}
        interactions = list((record.get("payload") or {}).get("interactions") or [])
    public_exchange = {"request": exchange.get("request"), "response": exchange.get("response")}
    return {
        "success": True,
        "callback_observed": bool(hit_ids),
        "session_id": None,
        "payload_domain": registration["payload_domain"],
        "evidence_ids": [register_id, plant.plant_id, *hit_ids],
        "proof": proof,
        "request": redact_artifact(public_exchange),
        "interactions": redact_artifact(interactions),
        "poll_attempts": polls,
        "late_watch": True,
        "note": (
            "Pass evidence_ids and proof to record_verify_verdict."
            if proof
            else ("No callback yet. The run keeps watching this token: a later callback is "
                  "recorded as evidence and reported to the planner as a late callback with "
                  "the proof ids. Keep the claim inconclusive until then.")
        ),
    }
