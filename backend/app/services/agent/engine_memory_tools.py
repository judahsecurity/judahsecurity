"""Agent-tool adapters for the P13a engine memory.

Mixed into ``ASMToolsManager``. Every tool here is answered from the
database, the session evidence store or files in the repository: none of
them sends traffic to a target. Writes are scoped to the run's organization
and session from the agent context; ``origin`` is set here, never by the
model.
"""

from __future__ import annotations

import asyncio
import json
import logging
from typing import Any, Dict

from app.services.agent import engine_store

logger = logging.getLogger(__name__)

ENGINE_MEMORY_TOOLS = (
    "record_fact",
    "list_facts",
    "graph_overview",
    "get_node",
    "list_specialist_traces",
    "search_specialist_traces",
    "get_specialist_output",
    "record_planning_wait",
    "resolve_planning_wait",
    "list_planning_waits",
    "record_capability",
    "list_capabilities",
    "list_untested_assets",
    "knowledge_lookup",
    "diff_identity",
    "ingest_scan_output",
    "import_bbot_output",
    "expand_digest",
)

_NO_SESSION = json.dumps({"ok": False, "error": "no agent session in context"})


def _dump(value: Any, limit: int = 12000) -> str:
    text = json.dumps(value, default=str)
    if len(text) <= limit:
        return text
    return json.dumps({"ok": True, "truncated": True, "preview": text[:limit]})


def _maybe_json(value: Any) -> Any:
    if isinstance(value, str) and value.strip()[:1] in ("{", "["):
        try:
            return json.loads(value)
        except ValueError:
            return value
    return value


def _record_text(record: Any, limit: int = 400_000) -> str:
    """Searchable text of one evidence record: its string leaves (raw bodies,
    headers, URLs) plus the redacted view the model was shown."""
    payload = record.get("payload") if isinstance(record, dict) else record
    leaves: list = []

    def walk(value: Any, depth: int = 0) -> None:
        if depth > 8 or sum(len(x) for x in leaves) > limit:
            return
        if isinstance(value, dict):
            for item in value.values():
                walk(item, depth + 1)
        elif isinstance(value, (list, tuple)):
            for item in value:
                walk(item, depth + 1)
        elif isinstance(value, str):
            leaves.append(value)
        elif value is not None and not isinstance(value, bool):
            leaves.append(str(value))

    walk(payload)
    text = "\n".join(leaves)[:limit]
    try:
        from app.services.agent.content_shield import redact_sensitive

        redacted, counts = redact_sensitive(text)
        if counts:
            text = text + "\n" + redacted
    except Exception:
        pass
    return text


def evidence_lookup_for(manager: Any, organization_id: Any, session_id: str):
    """``lookup(evidence_id)`` over this session's evidence store and action
    receipts: None when unknown, "" when only a receipt names it, else the
    record's text (f3, E13). Blocking: call it from a worker thread."""
    store = None
    if manager is not None:
        try:
            from app.services.agent.evidence_store import evidence_store

            store = evidence_store(manager)
        except Exception:
            store = None
    receipt_ids: Dict[str, set] = {}

    def _receipts() -> set:
        if "ids" not in receipt_ids:
            ids: set = set()
            try:
                from app.models.agent_run_ledger import AgentActionReceipt, AgentRunLedger

                with engine_store.session() as db:
                    rows = (db.query(AgentActionReceipt.evidence_ids)
                            .join(AgentRunLedger, AgentRunLedger.id == AgentActionReceipt.run_id)
                            .filter(AgentRunLedger.organization_id == int(organization_id or 0),
                                    AgentRunLedger.session_id == str(session_id))
                            .limit(20000).all())
                for (values,) in rows:
                    for value in values or []:
                        ids.add(str(value))
            except Exception:
                logger.debug("receipt evidence ids unavailable", exc_info=True)
            receipt_ids["ids"] = ids
        return receipt_ids["ids"]

    def lookup(evidence_id: str):
        eid = str(evidence_id or "").strip()
        if not eid:
            return None
        if store is not None:
            try:
                record = store.records.get(eid)
            except Exception:
                record = None
            if record:
                return _record_text(record)
        return "" if eid in _receipts() else None

    return lookup


def operator_texts_for(manager: Any, organization_id: Any, session_id: str) -> list:
    """What the operator actually wrote in this session: user messages, run
    objectives, human constraints and hints, deepen requests. Blocking."""
    texts: list = []
    objective = getattr(manager, "_original_objective", "") if manager is not None else ""
    if objective:
        texts.append(str(objective))
    if not organization_id or not session_id:
        return texts
    try:
        with engine_store.session() as db:
            from app.models.agent_conversation import AgentConversation

            conv = (db.query(AgentConversation)
                    .filter(AgentConversation.session_id == str(session_id),
                            AgentConversation.organization_id == int(organization_id)).first())
            for msg in (getattr(conv, "messages", None) or []) if conv is not None else []:
                if isinstance(msg, dict) and msg.get("role") in ("user", "operator", "human"):
                    texts.append(str(msg.get("content") or ""))
            from app.models.agent_run_ledger import AgentRunLedger

            for (text,) in (db.query(AgentRunLedger.objective)
                            .filter(AgentRunLedger.organization_id == int(organization_id),
                                    AgentRunLedger.session_id == str(session_id)).all()):
                texts.append(str(text or ""))
            from app.models.agent_operator_control import AgentDeepenRequest, AgentOperatorConstraint

            for (text,) in (db.query(AgentOperatorConstraint.text)
                            .filter(AgentOperatorConstraint.organization_id == int(organization_id),
                                    AgentOperatorConstraint.session_id == str(session_id),
                                    AgentOperatorConstraint.origin == "human").all()):
                texts.append(str(text or ""))
            for title, note in (db.query(AgentDeepenRequest.title, AgentDeepenRequest.note)
                                .filter(AgentDeepenRequest.organization_id == int(organization_id),
                                        AgentDeepenRequest.session_id == str(session_id)).all()):
                texts.extend([str(title or ""), str(note or "")])
    except Exception:
        logger.debug("operator texts unavailable", exc_info=True)
    return [t for t in texts if t.strip()]


class EngineMemoryTools:
    def _memory_context(self):
        org_id, session_id = engine_store.run_context()
        return org_id, session_id

    def _remember_fact_in_brain(self, fact: Dict[str, Any]) -> None:
        try:
            from app.services.agent.fact_store import remember_in_brain

            brain = getattr(self, "_engagement_brain", None)
            if isinstance(brain, dict):
                remember_in_brain(brain, fact)
                self._engagement_brain = brain
        except Exception:
            logger.debug("fact not mirrored into brain", exc_info=True)

    # --------------------------------------------------------- finding hooks

    def _tested_asset_ids(self, primary_asset_id: Any, kwargs: Dict[str, Any]) -> list:
        """The filed asset plus any ``tested_asset_ids`` create_finding was given,
        limited to assets of the run's organization."""
        ids = engine_store.int_list([primary_asset_id], limit=1)
        extra = engine_store.int_list(_maybe_json((kwargs or {}).get("tested_asset_ids")), limit=20)
        extra = [a for a in extra if a not in ids]
        if extra:
            org_id, _ = self._memory_context()
            try:
                from app.models.asset import Asset

                with engine_store.session() as s:
                    rows = (s.query(Asset.id).filter(Asset.id.in_(extra),
                                                     Asset.organization_id == int(org_id or 0)).all())
                owned = {int(r[0]) for r in rows}
                extra = [a for a in extra if a in owned]
            except Exception:
                extra = []
        return ids + extra

    def _graph_record_finding(self, vuln: Any, primary_asset_id: Any, kwargs: Dict[str, Any]) -> None:
        """Mirror a filed finding into the exploration graph. Never raises."""
        try:
            from app.services.agent import exploration_graph

            org_id, session_id = self._memory_context()
            meta = getattr(vuln, "metadata_", None) or {}
            asset_ids = (meta.get("tested_asset_ids") if isinstance(meta, dict) else None) \
                or [primary_asset_id]
            hyps = engine_store.str_list(_maybe_json((kwargs or {}).get("hypothesis_ids"))
                                         or (kwargs or {}).get("hypothesis_id"), limit=8, width=80)
            severity = getattr(getattr(vuln, "severity", ""), "value", getattr(vuln, "severity", ""))
            exploration_graph.record_finding(
                org_id, session_id, finding_id=int(vuln.id), title=str(vuln.title or ""),
                severity=str(severity or ""), asset_ids=asset_ids, hypothesis_ids=hyps,
                candidate_id=str((kwargs or {}).get("candidate_id") or ""),
                evidence_ids=(meta.get("evidence_ids") if isinstance(meta, dict) else None) or ())
        except Exception:
            logger.debug("finding graph mirror failed", exc_info=True)

    # ------------------------------------------------------------------ facts

    async def record_fact(self, summary: str = "", source: str = "inference",
                          outcome: str = "neutral", detail: str = "", confidence: str = "",
                          observation_scope: Any = None, evidence_ids: Any = None,
                          asset_ids: Any = None, intent_id: str = "", facts: Any = None,
                          quote: str = "", **_: Any) -> str:
        """Record one or more conclusions with provenance and observation scope.

        source: target_response | tool_output | third_party_intel | operator_input | inference.
        outcome: positive | negative | neutral. observation_scope: {host, path, method,
        actor, status_code, untested_dimensions} — required in practice for negatives
        (a 403 as anonymous on GET is not "closed" for other identities or methods).
        quote: a line copied from the cited evidence (tool_output/target_response facts
        are stored as inferred without one) or from the operator's message
        (operator_input facts are refused without one).
        Pass facts=[{...}, ...] to record several at once.
        """
        from app.services.agent.fact_store import FactError, record_fact

        org_id, session_id = self._memory_context()
        if not org_id or not session_id:
            return _NO_SESSION
        items = _maybe_json(facts)
        if not isinstance(items, list) or not items:
            items = [{"summary": summary, "source": source, "outcome": outcome, "detail": detail,
                      "confidence": confidence, "observation_scope": observation_scope,
                      "evidence_ids": evidence_ids, "asset_ids": asset_ids,
                      "intent_id": intent_id, "quote": quote}]
        specialist = engine_store.current_specialist()
        origin = "specialist" if specialist else "agent"
        # f3 (E13): provenance is checked against this session's evidence and
        # the operator's own messages, built lazily off the event loop.
        lookup = evidence_lookup_for(self, org_id, session_id)
        operator_cache: Dict[str, list] = {}

        def _operator_texts() -> list:
            if "texts" not in operator_cache:
                operator_cache["texts"] = operator_texts_for(self, org_id, session_id)
            return operator_cache["texts"]

        results = []
        for index, item in enumerate(items[:10]):
            if not isinstance(item, dict):
                results.append({"index": index, "error": "each fact must be an object"})
                continue
            # E18 (f3): "route space exhausted" needs discovery first.
            from app.services.agent.discovery_gate import refusal_for_claim

            claim = refusal_for_claim(self, f"{item.get('summary') or ''} {item.get('detail') or ''}")
            if claim:
                results.append({"index": index, "error": claim})
                continue
            operator_texts = None
            if str(item.get("source") or "").strip().lower() == "operator_input":
                operator_texts = await asyncio.to_thread(_operator_texts)
            try:
                out = await asyncio.to_thread(
                    record_fact, int(org_id), session_id,
                    summary=item.get("summary", ""), source=item.get("source") or "inference",
                    outcome=item.get("outcome") or "neutral", detail=item.get("detail") or "",
                    confidence=item.get("confidence") or "",
                    observation_scope=_maybe_json(item.get("observation_scope")),
                    evidence_ids=item.get("evidence_ids"), asset_ids=item.get("asset_ids"),
                    intent_ref=(f"hyp:{item['intent_id']}" if item.get("intent_id")
                                and ":" not in str(item["intent_id"]) else item.get("intent_id") or ""),
                    origin=origin, origin_detail=specialist,
                    quote=str(item.get("quote") or ""), evidence_lookup=lookup,
                    operator_texts=operator_texts)
            except FactError as exc:
                results.append({"index": index, "error": str(exc)})
                continue
            self._remember_fact_in_brain(out["fact"])
            results.append({"index": index, "id": out["fact"]["id"], "duplicate": out["duplicate"],
                            "confidence": out["fact"]["confidence"],
                            "scope": out["fact"]["scope"], "warnings": out["warnings"]})
        return _dump({"ok": all("error" not in r for r in results), "results": results})

    async def list_facts(self, outcome: str = "", q: str = "", limit: int = 30, **_: Any) -> str:
        """Facts recorded in this session (newest first); filter by outcome or keywords."""
        from app.services.agent.fact_store import list_facts

        org_id, session_id = self._memory_context()
        if not org_id or not session_id:
            return _NO_SESSION
        rows = await asyncio.to_thread(list_facts, int(org_id), session_id, outcome=outcome, q=q,
                                       limit=max(1, min(int(limit or 30), 100)))
        from app.services.agent.content_shield import DataEnvelope

        # list_facts is exempt from the whole-output frame (E34, f3) because
        # ids, outcome, provenance and scope are platform fields. Every
        # free-text field a model or a target wrote (summary, detail) is
        # framed here instead; only human-origin facts stay plain.
        env = DataEnvelope()
        compact = []
        framed_any = False
        for r in rows:
            item = {k: r[k] for k in ("id", "outcome", "source", "origin",
                                      "confidence", "scope", "evidence_ids")}
            if r.get("origin") == "human":
                item["summary"] = r["summary"]
            else:
                item["summary"] = env.wrap(r["summary"], "summary")
                framed_any = True
            if r.get("origin") == "ingest" and r.get("detail"):
                # Scanner rows keep target-controlled text (titles, banners,
                # matched URLs) only as quoted detail, framed as untrusted.
                item["target_text"] = env.wrap(str(r["detail"])[:1500], "target_text")
                framed_any = True
            compact.append(item)
        out: Dict[str, Any] = {"ok": True, "count": len(compact), "facts": compact}
        if framed_any:
            out["untrusted_data"] = env.intro()
        return _dump(out)

    # ------------------------------------------------------------------ graph

    async def graph_overview(self, kind: str = "", limit: int = 20, **_: Any) -> str:
        """Counts by node kind/status and the newest nodes of this session's exploration graph."""
        from app.services.agent import exploration_graph

        org_id, session_id = self._memory_context()
        if not org_id or not session_id:
            return _NO_SESSION
        out = await asyncio.to_thread(exploration_graph.overview, int(org_id), session_id,
                                      kind=kind, limit=limit)
        return _dump({"ok": True, **out})

    async def get_node(self, node_id: Any = "", ref: str = "", **_: Any) -> str:
        """One exploration-graph node (by id or ref) with payload and neighbours."""
        from app.services.agent import exploration_graph

        org_id, session_id = self._memory_context()
        if not org_id or not session_id:
            return _NO_SESSION
        node = await asyncio.to_thread(exploration_graph.get_node, int(org_id), session_id,
                                       node_id or ref)
        if node is None:
            return json.dumps({"ok": False, "error": "node not found"})
        return _dump({"ok": True, "node": node})

    # ---------------------------------------------------------- worker traces

    async def list_specialist_traces(self, specialist: str = "", limit: int = 30, **_: Any) -> str:
        """Specialist runs of this session (persisted), with verdict and tool counts."""
        from app.services.agent import specialist_traces

        org_id, session_id = self._memory_context()
        if not org_id or not session_id:
            return _NO_SESSION
        runs = await asyncio.to_thread(specialist_traces.list_runs, int(org_id), session_id,
                                       specialist=specialist, limit=limit)
        return _dump({"ok": True, "runs": runs})

    async def search_specialist_traces(self, q: str = "", specialist: str = "", tool: str = "",
                                       limit: int = 10, **_: Any) -> str:
        """Keyword search (all terms must match) over every specialist tool result and report."""
        from app.services.agent import specialist_traces

        org_id, session_id = self._memory_context()
        if not org_id or not session_id:
            return _NO_SESSION
        hits = await asyncio.to_thread(specialist_traces.search, int(org_id), session_id, q,
                                       specialist=specialist, tool=tool, limit=limit)
        return _dump({"ok": True, "count": len(hits), "hits": hits,
                      "note": "Read one in full with get_specialist_output(trace_id)."})

    async def get_specialist_output(self, trace_id: Any = 0, offset: int = 0, limit: int = 6000,
                                    **_: Any) -> str:
        """Full stored output of one specialist trace row (paged)."""
        from app.services.agent import specialist_traces

        org_id, session_id = self._memory_context()
        if not org_id or not session_id:
            return _NO_SESSION
        row = await asyncio.to_thread(specialist_traces.get_output, int(org_id), session_id,
                                      trace_id, offset=offset, limit=limit)
        if row is None:
            return json.dumps({"ok": False, "error": "trace not found"})
        return _dump({"ok": True, "trace": row}, limit=24000)

    # ------------------------------------------------------- planning waits

    async def record_planning_wait(self, reason: str = "", revisit_condition: str = "",
                                   checkpoint: str = "", intent_id: str = "", **_: Any) -> str:
        """Park a line of work: why it waits and the condition under which to revisit it."""
        from app.services.agent import exploration_graph

        org_id, session_id = self._memory_context()
        if not org_id or not session_id:
            return _NO_SESSION
        intent_ref = f"hyp:{intent_id}" if intent_id and ":" not in intent_id else intent_id
        try:
            node = await asyncio.to_thread(
                exploration_graph.record_planning_wait, int(org_id), session_id, reason=reason,
                revisit_condition=revisit_condition, checkpoint=checkpoint,
                intent_ref=intent_ref or "",
                origin="specialist" if engine_store.current_specialist() else "agent")
        except ValueError as exc:
            return json.dumps({"ok": False, "error": str(exc)})
        return _dump({"ok": True, "wait_id": node["id"], "ref": node["ref"]})

    async def resolve_planning_wait(self, node_id: Any = "", resolution: str = "", **_: Any) -> str:
        """Close an open planning checkpoint once its revisit condition was handled."""
        from app.services.agent import exploration_graph

        org_id, session_id = self._memory_context()
        if not org_id or not session_id:
            return _NO_SESSION
        node = await asyncio.to_thread(exploration_graph.resolve_planning_wait, int(org_id),
                                       session_id, node_id, resolution=resolution)
        if node is None:
            return json.dumps({"ok": False, "error": "no such planning wait"})
        return _dump({"ok": True, "resolved": node["id"]})

    async def list_planning_waits(self, q: str = "", limit: int = 20, **_: Any) -> str:
        """Open planning checkpoints across the whole graph (oldest first)."""
        from app.services.agent import exploration_graph

        org_id, session_id = self._memory_context()
        if not org_id or not session_id:
            return _NO_SESSION
        waits = await asyncio.to_thread(exploration_graph.open_planning_waits, int(org_id),
                                        session_id, q=q, limit=limit)
        return _dump({"ok": True, "count": len(waits), "waits": waits,
                      "note": "A checkpoint is not proof that work remains; check newer "
                              "evidence first."})

    # ---------------------------------------------------------- capabilities

    async def record_capability(self, status: str = "", holder: str = "", verb: str = "",
                                object: str = "", precondition: str = "", evidence: str = "",
                                close_reason: str = "", proving_ids: Any = None, **_: Any) -> str:
        """Record a capability: held (with proving_ids), required, or closed (with close_reason)."""
        from app.services.agent.capability_ledger import CapabilityError, record_capability

        org_id, session_id = self._memory_context()
        if not org_id or not session_id:
            return _NO_SESSION
        try:
            cap = await asyncio.to_thread(
                record_capability, int(org_id), session_id, status=status, holder=holder,
                verb=verb, object=object, precondition=precondition, evidence=evidence,
                close_reason=close_reason, proving_ids=proving_ids,
                origin="specialist" if engine_store.current_specialist() else "agent")
        except CapabilityError as exc:
            return json.dumps({"ok": False, "error": str(exc)})
        return _dump({"ok": True, "capability": {k: cap[k] for k in (
            "id", "status", "holder", "verb", "object", "precondition", "proving_ids",
            "close_reason")}})

    async def list_capabilities(self, status: str = "", **_: Any) -> str:
        """The session's capability ledger (held, required, closed)."""
        from app.services.agent.capability_ledger import list_capabilities

        org_id, session_id = self._memory_context()
        if not org_id or not session_id:
            return _NO_SESSION
        caps = await asyncio.to_thread(list_capabilities, int(org_id), session_id, status=status)
        return _dump({"ok": True, "capabilities": [{k: c[k] for k in (
            "id", "status", "holder", "verb", "object", "precondition", "close_reason",
            "proving_ids")} for c in caps]})

    # -------------------------------------------------------------- frontier

    async def list_untested_assets(self, limit: int = 50, **_: Any) -> str:
        """In-scope organization assets no traffic, finding or settled card touched yet."""
        from app.services.agent.asset_frontier import frontier_for_manager

        org_id, session_id = self._memory_context()
        if not org_id or not session_id:
            return _NO_SESSION
        result = await asyncio.to_thread(frontier_for_manager, self, int(org_id), session_id)
        limit = max(1, min(int(limit or 50), 200))
        return _dump({"ok": True, "total_in_scope": result["total"], "tested": result["tested"],
                      "waived": [{k: w[k] for k in ("asset_id", "value", "reason")}
                                 for w in result["waived"]][:20],
                      "untested": result["untested"][:limit],
                      "note": ("Waivers are set by an operator only. Entries without an "
                               "asset_id come from this run's asset set (scope, add_asset, "
                               "traffic or operator) and are not in the inventory.")})

    # ------------------------------------------------------------- knowledge

    async def knowledge_lookup(self, query: str = "", kind: str = "", limit: int = 6,
                               id: str = "", keyword: str = "", **_: Any) -> str:
        """Offline lookup: CWE, CAPEC (via CWE), ATT&CK Enterprise, OWASP WSTG, web testing topics, procedure packs."""
        from app.services.agent.knowledge_lookup import lookup

        result = await asyncio.to_thread(lookup, query or id or keyword, kind=kind, limit=limit)
        return _dump(result)

    # --------------------------------------------------------- identity diff

    async def diff_identity(self, evidence_a: str = "", evidence_b: str = "",
                            baseline_id: str = "", comparison_id: str = "", **_: Any) -> str:
        """Compare two recorded exchanges (e.g. owner vs other identity). Sends no traffic."""
        from app.services.agent.evidence_store import evidence_store
        from app.services.agent.identity_diff import diff_identity

        store = evidence_store(self)
        result = await asyncio.to_thread(diff_identity, store, evidence_a or baseline_id,
                                         evidence_b or comparison_id)
        return _dump(result)

    # ------------------------------------------------------------ scan ingest

    async def ingest_scan_output(self, execution_id: str = "", evidence_id: str = "",
                                 path: str = "", format: str = "", **_: Any) -> str:
        """Parse nmap XML / nuclei or httpx JSONL / ffuf JSON into facts and assets; returns a summary."""
        from app.services.agent import scan_ingest

        org_id, session_id = self._memory_context()
        if not org_id or not session_id:
            return _NO_SESSION
        try:
            text, label = await self._scan_text(execution_id, evidence_id, path)
        except scan_ingest.IngestError as exc:
            return json.dumps({"ok": False, "error": str(exc)})
        scope = set()
        from app.services.agent.asset_frontier import host_of

        for item in list(getattr(self, "_assessment_scope", set()) or []):
            if host_of(item):
                scope.add(host_of(item))
        brain = getattr(self, "_engagement_brain", None) or {}
        if isinstance(brain, dict) and host_of(brain.get("target")):
            scope.add(host_of(brain.get("target")))
        if host_of(getattr(self, "_fallback_target", "")):
            scope.add(host_of(self._fallback_target))
        try:
            summary = await asyncio.to_thread(scan_ingest.ingest, int(org_id), session_id, text,
                                              fmt=format, scope=scope, source_label=label)
        except scan_ingest.IngestError as exc:
            return json.dumps({"ok": False, "error": str(exc)})
        return _dump({"ok": True, **summary})

    async def _scan_text(self, execution_id: str, evidence_id: str, path: str):
        from app.services.agent import scan_ingest

        if execution_id:
            from app.services.agent import tool_executions
            from app.services.agent.action_ledger import active_run_id

            org_id, session_id = self._memory_context()
            execution = tool_executions.get(execution_id, run_id=active_run_id.get() or "",
                                            session_id=session_id)
            if execution is None:
                raise scan_ingest.IngestError("unknown execution_id")
            if not execution.done:
                raise scan_ingest.IngestError("execution has not finished")
            result = execution.result or {}
            text = result.get("raw_output") or result.get("output") or execution.output_tail(10 ** 7)
            return str(text or ""), f"execution:{execution.tool_name}"
        if evidence_id:
            from app.services.agent.evidence_store import evidence_store

            record = evidence_store(self)._get_record(evidence_id)
            if record is None:
                raise scan_ingest.IngestError("unknown evidence_id")
            payload = record.get("payload")
            if isinstance(payload, dict):
                text = payload.get("stdout") or payload.get("output") or payload.get("content") or ""
            else:
                text = payload
            return str(text or ""), f"evidence:{evidence_id[:12]}"
        if path:
            org_id, _session = self._memory_context()
            return (await asyncio.to_thread(scan_ingest.read_path, path, org_id),
                    f"file:{path[-80:]}")
        raise scan_ingest.IngestError("give execution_id, evidence_id or path")

    # ------------------------------------------------------------ bbot import

    async def import_bbot_output(self, workspace_file: str = "", path: str = "",
                                 dry_run: bool = False, **_: Any) -> str:
        """Import a bbot ``output.json`` from this session's workspace into the asset
        inventory (P13b importer, same scope rule as the upload). Writes assets, so it
        is confirmation-gated. Returns a summary."""
        org_id, session_id = self._memory_context()
        if not org_id or not session_id:
            return _NO_SESSION
        rel = str(workspace_file or path or "").strip()
        if not rel:
            return json.dumps({"ok": False, "error": "give workspace_file (a path in this session's workspace)"})
        try:
            summary = await asyncio.to_thread(import_bbot_from_workspace, int(org_id), session_id, rel,
                                              dry_run=bool(dry_run))
        except (ValueError, FileNotFoundError) as exc:
            return json.dumps({"ok": False, "error": str(exc)[:300] or "file not found"})
        return _dump({"ok": True, **summary})

    # -------------------------------------------------------- digest expand

    async def expand_digest(self, digest_id: str = "", offset: int = 0, limit: int = 10,
                            **_: Any) -> str:
        """Restore the original steps a compaction digest replaced (paged)."""
        from app.services.agent.digest_compaction import expand

        org_id, session_id = self._memory_context()
        if not session_id:
            return _NO_SESSION
        return _dump(expand(org_id, session_id, digest_id, offset=offset, limit=limit), limit=30000)


def import_bbot_from_workspace(organization_id: int, session_id: str, rel: str, *,
                               dry_run: bool = False) -> Dict[str, Any]:
    """Blocking body of ``import_bbot_output``. Reads only from the session workspace
    (``session_workspace`` path rules: no absolute paths, ``..`` or symlinks), runs the
    P13b bbot importer and returns a compact summary for the model. Audited."""
    from app.core.config import settings
    from app.db.database import SessionLocal
    from app.services import platform_audit
    from app.services.agent import session_workspace
    from app.services.bbot_ingest import BbotParseError, import_bbot_file

    limit = int(getattr(settings, "BBOT_IMPORT_MAX_BYTES", 52428800) or 52428800)
    try:
        found = session_workspace.read_file(organization_id, session_id, rel, max_bytes=limit + 1)
    except FileNotFoundError:
        raise FileNotFoundError(f"{rel} is not a file in this session's workspace")
    if found["truncated"]:
        raise ValueError(f"file is larger than the {limit // (1024 * 1024)} MiB import limit")
    with SessionLocal() as db:
        from app.services.asset_scope_rules import UNAVAILABLE_MESSAGE, AssetRulesUnavailable

        try:
            result = import_bbot_file(db, organization_id, found["data"], dry_run=dry_run,
                                      session_id=session_id)
        except BbotParseError as exc:
            raise ValueError(str(exc)) from exc
        except AssetRulesUnavailable as exc:
            raise ValueError(UNAVAILABLE_MESSAGE) from exc
    counts = {k: v for k, v in result.items() if isinstance(v, int) and not isinstance(v, bool)}
    platform_audit.record("asset.import_bbot", organization_id=organization_id,
                          actor=f"agent:session:{session_id}"[:200], target=found["path"],
                          outcome="success",
                          detail={"source": "agent_tool", "session_id": session_id, "dry_run": dry_run,
                                  **counts})
    return {
        "file": found["path"],
        "dry_run": dry_run,
        **counts,
        "by_type": result.get("by_type") or {},
        "unsupported": result.get("unsupported") or {},
        "truncated": bool(result.get("truncated")),
        "out_of_scope_sample": (result.get("out_of_scope") or [])[:20],
        "note": ("Only events bbot marked in scope (scope_distance 0) whose host passes the "
                 "organization's scope and RoE were written; the rest are listed, never imported."),
    }


__all__ = ["ENGINE_MEMORY_TOOLS", "EngineMemoryTools", "import_bbot_from_workspace"]
