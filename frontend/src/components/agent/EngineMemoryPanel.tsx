"use client";

import { useCallback, useEffect, useMemo, useState } from "react";
import { Brain, Link2Off, Loader2, Plus, RefreshCw, Search, ShieldOff, Trash2 } from "lucide-react";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Switch } from "@/components/ui/switch";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { useToast } from "@/hooks/use-toast";
import {
  api,
  AgentCapabilityEntry,
  AgentCoverageFrontier,
  AgentCoverageWaiver,
  AgentDreamerState,
  AgentEngineFact,
  AgentEngineGraph,
  AgentGraphNodeDetail,
  AgentPlanningWait,
  AgentRunAsset,
  AgentSpecialistRun,
  AgentSpecialistTrace,
} from "@/lib/api";
import { useI18n, tr } from '@/i18n';

const KIND_ORDER = ["goal", "hint", "intent", "wait", "capability", "fact", "finding"];
const KIND_COLOR: Record<string, string> = {
  goal: "#6366f1",
  hint: "#a855f7",
  intent: "#0ea5e9",
  wait: "#f59e0b",
  capability: "#14b8a6",
  fact: "#64748b",
  finding: "#ef4444",
};
const COL_W = 120;
const ROW_H = 26;
const MAX_PER_COLUMN = 40;

function errorText(err: unknown): string {
  const detail = (err as { response?: { data?: { detail?: unknown } } })?.response?.data?.detail;
  return typeof detail === "string" ? detail : tr("common.requestFailed");
}

function when(value: string | null | undefined): string {
  return value ? new Date(value).toLocaleString() : "";
}

/** Columns by node kind, newest nodes first, edges drawn between them. */
function GraphView({ graph, selected, onSelect }: {
  graph: AgentEngineGraph;
  selected: number | null;
  onSelect: (id: number) => void;
}) {
  const { t } = useI18n();
  const layout = useMemo(() => {
    const kinds = KIND_ORDER.filter((k) => graph.nodes.some((n) => n.kind === k));
    const pos = new Map<number, { x: number; y: number }>();
    let rows = 0;
    kinds.forEach((kind, col) => {
      const nodes = graph.nodes.filter((n) => n.kind === kind).slice(0, MAX_PER_COLUMN);
      nodes.forEach((n, row) => pos.set(n.id, { x: col * COL_W + 10, y: row * ROW_H + 30 }));
      rows = Math.max(rows, nodes.length);
    });
    return { kinds, pos, width: Math.max(1, kinds.length) * COL_W + 20, height: rows * ROW_H + 40 };
  }, [graph]);

  if (graph.nodes.length === 0) {
    return <p className="p-2 text-xs text-muted-foreground">{t('engineMemoryPanel.noNodesYetTheGraph')}</p>;
  }
  return (
    <div className="overflow-auto rounded-md border bg-muted/20">
      <svg width={layout.width} height={layout.height} role="img" aria-label={t('common.explorationGraph')}>
        {layout.kinds.map((kind, col) => (
          <text key={kind} x={col * COL_W + 10} y={16} fontSize={10} className="fill-muted-foreground">
            {kind}
          </text>
        ))}
        {graph.edges.map((e) => {
          const a = layout.pos.get(e.src);
          const b = layout.pos.get(e.dst);
          if (!a || !b) return null;
          return (
            <line key={e.id} x1={a.x + 100} y1={a.y + 9} x2={b.x} y2={b.y + 9}
              stroke="currentColor" strokeOpacity={0.25} strokeWidth={1}>
              <title>{e.kind}</title>
            </line>
          );
        })}
        {graph.nodes.map((n) => {
          const p = layout.pos.get(n.id);
          if (!p) return null;
          const active = n.id === selected;
          return (
            <g key={n.id} transform={`translate(${p.x},${p.y})`} className="cursor-pointer" onClick={() => onSelect(n.id)}>
              <rect width={100} height={18} rx={4} fill={KIND_COLOR[n.kind] || "#64748b"}
                fillOpacity={n.status === "resolved" || n.status === "closed" ? 0.35 : 0.85}
                stroke={active ? "white" : "none"} strokeWidth={active ? 2 : 0} />
              <text x={5} y={12} fontSize={9} fill="white">
                {n.title.length > 18 ? `${n.title.slice(0, 17)}…` : n.title}
              </text>
              <title>{`${n.kind} · ${n.status || "-"} · ${n.origin}\n${n.title}`}</title>
            </g>
          );
        })}
      </svg>
    </div>
  );
}

/**
 * The run's durable memory: exploration graph, facts with provenance,
 * capability ledger, planning waits, persisted specialist traces and the
 * in-scope coverage frontier (with audited waivers).
 */
export function EngineMemoryPanel({ sessionId, runActive }: { sessionId: string; runActive: boolean }) {
  const { t } = useI18n();
  const { toast } = useToast();
  const [loading, setLoading] = useState(false);
  const [graph, setGraph] = useState<AgentEngineGraph | null>(null);
  const [node, setNode] = useState<AgentGraphNodeDetail | null>(null);
  const [facts, setFacts] = useState<AgentEngineFact[]>([]);
  const [caps, setCaps] = useState<{ capabilities: AgentCapabilityEntry[]; strict: boolean } | null>(null);
  const [waits, setWaits] = useState<AgentPlanningWait[]>([]);
  const [runs, setRuns] = useState<AgentSpecialistRun[]>([]);
  const [hits, setHits] = useState<AgentSpecialistTrace[] | null>(null);
  const [traceQuery, setTraceQuery] = useState("");
  const [trace, setTrace] = useState<AgentSpecialistTrace | null>(null);
  const [frontier, setFrontier] = useState<AgentCoverageFrontier | null>(null);
  const [waivers, setWaivers] = useState<AgentCoverageWaiver[]>([]);
  const [waiverReason, setWaiverReason] = useState<Record<number, string>>({});
  const [dreamer, setDreamer] = useState<AgentDreamerState | null>(null);
  const [runSet, setRunSet] = useState<{ enabled: boolean; active: number; assets: AgentRunAsset[] } | null>(null);
  const [attachValue, setAttachValue] = useState("");

  const fail = useCallback(
    (err: unknown) => toast({ title: t('common.engineMemory'), description: errorText(err), variant: "destructive" }),
    [toast, t],
  );

  const refresh = useCallback(async () => {
    setLoading(true);
    const settled = await Promise.allSettled([
      api.getAgentEngineGraph(sessionId, { limit: 500 }),
      api.getAgentEngineFacts(sessionId, { limit: 200 }),
      api.getAgentCapabilities(sessionId),
      api.getAgentPlanningWaits(sessionId),
      api.getAgentSpecialistRuns(sessionId),
      api.getAgentCoverageFrontier(sessionId),
      api.getAgentCoverageWaivers(sessionId),
      api.getAgentDreamer(sessionId),
      api.getAgentRunAssets(sessionId),
    ]);
    const [g, f, c, w, r, fr, wv, d, ra] = settled;
    if (g.status === "fulfilled") setGraph(g.value);
    if (f.status === "fulfilled") setFacts(f.value.facts);
    if (c.status === "fulfilled") setCaps(c.value);
    if (w.status === "fulfilled") setWaits(w.value.waits);
    if (r.status === "fulfilled") setRuns(r.value.runs);
    if (fr.status === "fulfilled") setFrontier(fr.value);
    if (wv.status === "fulfilled") setWaivers(wv.value.waivers);
    if (d.status === "fulfilled") setDreamer(d.value);
    if (ra.status === "fulfilled") setRunSet(ra.value);
    setLoading(false);
  }, [sessionId]);

  useEffect(() => {
    refresh();
    const timer = setInterval(refresh, runActive ? 8000 : 30000);
    return () => clearInterval(timer);
  }, [refresh, runActive]);

  const openNode = async (id: number) => {
    try {
      setNode(await api.getAgentEngineGraphNode(sessionId, id));
    } catch (err) {
      fail(err);
    }
  };

  const searchTraces = async () => {
    try {
      setHits((await api.searchAgentSpecialistTraces(sessionId, traceQuery)).hits);
    } catch (err) {
      fail(err);
    }
  };

  const openTrace = async (id: number, offset = 0) => {
    try {
      setTrace(await api.getAgentSpecialistTrace(sessionId, id, offset));
    } catch (err) {
      fail(err);
    }
  };

  const waive = async (assetId: number) => {
    const reason = (waiverReason[assetId] || "").trim();
    if (reason.length < 8) {
      toast({ title: t('common.coverageWaiver'), description: t('engineMemoryPanel.sayWhyThisAssetIs'), variant: "destructive" });
      return;
    }
    try {
      await api.addAgentCoverageWaiver(sessionId, assetId, reason);
      setWaiverReason((prev) => ({ ...prev, [assetId]: "" }));
      toast({ title: t('common.assetWaived'), description: t('engineMemoryPanel.recordedInTheAuditLog') });
      refresh();
    } catch (err) {
      fail(err);
    }
  };

  const revoke = async (waiverId: number) => {
    try {
      await api.revokeAgentCoverageWaiver(sessionId, waiverId);
      refresh();
    } catch (err) {
      fail(err);
    }
  };

  const attachRunAsset = async () => {
    const value = attachValue.trim();
    if (!value) return;
    try {
      await api.attachAgentRunAsset(sessionId, { value });
      setAttachValue("");
      toast({ title: t("runAssets.attached"), description: t("runAssets.audited") });
      refresh();
    } catch (err) {
      fail(err);
    }
  };

  const detachRunAsset = async (id: number) => {
    try {
      await api.detachAgentRunAsset(sessionId, id);
      toast({ title: t("runAssets.detached"), description: t("runAssets.audited") });
      refresh();
    } catch (err) {
      fail(err);
    }
  };

  const sourceLabel = (source: string) => {
    switch (source) {
      case "scope": return t("runAssets.source.scope");
      case "agent_added": return t("runAssets.source.agentAdded");
      case "touched": return t("runAssets.source.touched");
      case "operator": return t("runAssets.source.operator");
      default: return source;
    }
  };

  const toggleDreamer = async (value: boolean) => {
    try {
      setDreamer(await api.setAgentDreamer(sessionId, value));
    } catch (err) {
      fail(err);
    }
  };

  const counts = graph?.counts || {};

  return (
    <Card>
      <CardHeader className="flex flex-row items-center justify-between space-y-0 pb-2">
        <CardTitle className="flex items-center gap-2 text-sm">
          <Brain className="h-4 w-4" /> {t('common.engineMemory')}
        </CardTitle>
        <Button size="sm" variant="ghost" onClick={refresh} disabled={loading} aria-label={t('engineMemoryPanel.refreshEngineMemory')}>
          {loading ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <RefreshCw className="h-3.5 w-3.5" />}
        </Button>
      </CardHeader>
      <CardContent className="space-y-3">
        <div className="flex flex-wrap gap-1">
          {Object.entries(counts).map(([kind, byStatus]) => (
            <Badge key={kind} variant="outline" className="text-[10px]">
              {kind} {Object.values(byStatus).reduce((a, b) => a + b, 0)}
            </Badge>
          ))}
          {graph && !graph.enabled && <Badge variant="secondary" className="text-[10px]">{t('common.graphOff')}</Badge>}
        </div>
        <Tabs defaultValue="graph">
          <TabsList className="h-8 flex-wrap">
            <TabsTrigger value="graph" className="text-xs">{t('nav.graph')}</TabsTrigger>
            <TabsTrigger value="facts" className="text-xs">{t('engineMemoryPanel.facts', { value: facts.length ? `(${facts.length})` : "" })}</TabsTrigger>
            <TabsTrigger value="ledger" className="text-xs">{t('common.ledger')}</TabsTrigger>
            <TabsTrigger value="traces" className="text-xs">{t('common.traces')}</TabsTrigger>
            <TabsTrigger value="coverage" className="text-xs">{t('common.coverage')}</TabsTrigger>
            <TabsTrigger value="run-assets" className="text-xs">
              {t("runAssets.tab")} {runSet?.active ? `(${runSet.active})` : ""}
            </TabsTrigger>
          </TabsList>

          <TabsContent value="graph" className="space-y-2">
            {graph && <GraphView graph={graph} selected={node?.id ?? null} onSelect={openNode} />}
            {node && (
              <div className="space-y-1 rounded-md border p-2 text-xs">
                <div className="flex items-center gap-2">
                  <Badge variant="outline" className="text-[10px]">{node.kind}</Badge>
                  <span className="font-medium">{node.title}</span>
                </div>
                <p className="text-muted-foreground">
                  {node.status || "-"} · {node.origin} · {node.ref}
                  {node.asset_ids.length > 0 && ' ' + t('engineMemoryPanel.assets', { value: node.asset_ids.join(", ") })}
                </p>
                {[...(node.incoming || []).map((n) => ({ ...n, dir: "←" })), ...(node.outgoing || []).map((n) => ({ ...n, dir: "→" }))].map((n) => (
                  <button key={`${n.dir}${n.id}${n.edge}`} type="button" className="block text-left hover:underline" onClick={() => openNode(n.id)}>
                    {n.dir} {n.edge} · {n.kind} · {n.title}
                  </button>
                ))}
                {node.payload && Object.keys(node.payload).length > 0 && (
                  <pre className="max-h-40 overflow-auto whitespace-pre-wrap rounded bg-muted/40 p-1 text-[10px]">
                    {JSON.stringify(node.payload, null, 2)}
                  </pre>
                )}
              </div>
            )}
          </TabsContent>

          <TabsContent value="facts" className="space-y-1">
            {facts.length === 0 && <p className="text-xs text-muted-foreground">{t('engineMemoryPanel.noFactsRecorded')}</p>}
            {facts.map((f) => (
              <div key={f.id} className="rounded-md border p-2 text-xs">
                <div className="flex flex-wrap items-center gap-1">
                  <Badge variant={f.outcome === "negative" ? "secondary" : "outline"} className="text-[10px]">{f.outcome}</Badge>
                  <Badge variant="outline" className="text-[10px]">{f.origin}{f.verified ? "" : ' ' + t('common.unverified')}</Badge>
                  <Badge variant="outline" className="text-[10px]">{f.confidence}</Badge>
                  <span>{f.summary}</span>
                </div>
                <p className="mt-0.5 text-muted-foreground">
                  {f.scope}{f.evidence_ids.length > 0 && ' ' + t('engineMemoryPanel.evidence', { value: f.evidence_ids.join(", ") })}
                </p>
              </div>
            ))}
          </TabsContent>

          <TabsContent value="ledger" className="space-y-3">
            <div className="space-y-1">
              <p className="text-xs font-medium">
                {t('common.capabilities')} {caps?.strict && <Badge variant="secondary" className="ml-1 text-[10px]">{t('common.strict')}</Badge>}
              </p>
              {(caps?.capabilities || []).length === 0 && <p className="text-xs text-muted-foreground">{t('common.noneRecorded')}</p>}
              {(caps?.capabilities || []).map((c) => (
                <div key={c.id} className="rounded-md border p-2 text-xs">
                  <Badge variant={c.status === "closed" ? "secondary" : "outline"} className="mr-1 text-[10px]">{c.status}</Badge>
                  {t('engineMemoryPanel.can', { holder: c.holder, verb: c.verb, object: c.object })}
                  {c.close_reason && <p className="text-muted-foreground">closed: {c.close_reason}</p>}
                  {c.proving_ids.length > 0 && <p className="text-muted-foreground">proof: {c.proving_ids.join(", ")}</p>}
                </div>
              ))}
            </div>
            <div className="space-y-1">
              <p className="text-xs font-medium">{t('common.planningWaits')}</p>
              {waits.length === 0 && <p className="text-xs text-muted-foreground">{t('engineMemoryPanel.noOpenCheckpoints')}</p>}
              {waits.map((w) => (
                <div key={w.id} className="rounded-md border p-2 text-xs">
                  <p>{w.reason}</p>
                  <p className="text-muted-foreground">{t('engineMemoryPanel.revisitWhenSince', { value: w.revisit_condition || "-", since: when(w.since) })}</p>
                </div>
              ))}
            </div>
            {dreamer && (
              <div className="flex items-center justify-between rounded-md border p-2 text-xs">
                <div>
                  <p className="font-medium">{t('common.dreamer')}</p>
                  <p className="text-muted-foreground">
                    {dreamer.global_enabled ? `${dreamer.runs_today}/${dreamer.daily_cap} today · ${dreamer.total_runs} total` : t('engineMemoryPanel.disabledOnThisServerAgent')}
                    {dreamer.last_error && ' ' + t('engineMemoryPanel.lastError', { last_error: dreamer.last_error })}
                  </p>
                </div>
                <Switch checked={dreamer.enabled} disabled={!dreamer.global_enabled} onCheckedChange={toggleDreamer} aria-label={t('engineMemoryPanel.dreamerForThisSession')} />
              </div>
            )}
          </TabsContent>

          <TabsContent value="traces" className="space-y-2">
            <div className="flex gap-1">
              <Input value={traceQuery} onChange={(e) => setTraceQuery(e.target.value)} placeholder={t('engineMemoryPanel.searchSpecialistToolOutput')}
                className="h-8 text-xs" onKeyDown={(e) => e.key === "Enter" && searchTraces()} />
              <Button size="sm" variant="outline" onClick={searchTraces} aria-label={t('common.searchTraces')}><Search className="h-3.5 w-3.5" /></Button>
            </div>
            {hits !== null && (
              <div className="space-y-1">
                {hits.length === 0 && <p className="text-xs text-muted-foreground">{t('common.noMatches')}</p>}
                {hits.map((h) => (
                  <button key={h.id} type="button" className="block w-full rounded-md border p-2 text-left text-xs hover:bg-muted/40" onClick={() => openTrace(h.id)}>
                    <span className="font-medium">{h.specialist}</span> · {h.tool || h.kind}
                    <p className="line-clamp-2 text-muted-foreground">{h.excerpt}</p>
                  </button>
                ))}
              </div>
            )}
            {runs.map((r) => (
              <div key={r.run_key} className="rounded-md border p-2 text-xs">
                <div className="flex items-center gap-1">
                  <span className="font-medium">{r.specialist}</span>
                  <Badge variant="outline" className="text-[10px]">{t('engineMemoryPanel.tools', { tools: r.tools, value: r.failed_tools ? `, ${r.failed_tools} failed` : "" })}</Badge>
                  {r.verdict && <Badge variant="outline" className="text-[10px]">{r.verdict}</Badge>}
                  {r.report_id && (
                    <Button size="sm" variant="ghost" className="ml-auto h-6 px-2 text-[10px]" onClick={() => openTrace(r.report_id as number)}>{t('common.report')}</Button>
                  )}
                </div>
                {r.summary && <p className="line-clamp-2 text-muted-foreground">{r.summary}</p>}
              </div>
            ))}
            {runs.length === 0 && hits === null && <p className="text-xs text-muted-foreground">{t('engineMemoryPanel.noSpecialistRunsPersistedYet')}</p>}
            {trace && (
              <div className="space-y-1 rounded-md border p-2 text-xs">
                <p className="font-medium">{trace.specialist} · {trace.tool || trace.kind} {trace.success ? "" : "(failed)"}</p>
                <pre className="max-h-60 overflow-auto whitespace-pre-wrap rounded bg-muted/40 p-1 text-[10px]">{trace.summary || trace.error}</pre>
                {trace.next_offset != null && (
                  <Button size="sm" variant="outline" className="h-6 text-[10px]" onClick={() => openTrace(trace.id, trace.next_offset as number)}>
                    {t('engineMemoryPanel.nextPage', { next_offset: trace.next_offset, total_chars: trace.total_chars })}
                  </Button>
                )}
              </div>
            )}
          </TabsContent>

          <TabsContent value="coverage" className="space-y-2">
            {frontier && (
              <p className="text-xs text-muted-foreground">
                {t('engineMemoryPanel.inScopeAssetsTestedWaived', { tested: frontier.tested, total: frontier.total, waivedCount: frontier.waived.length, untestedCount: frontier.untested.length })}
              </p>
            )}
            {(frontier?.untested || []).map((a) => {
              const assetId = a.asset_id;
              return (
                <div key={assetId ?? `run:${a.host || a.value}`} className="flex items-center gap-1 rounded-md border p-2 text-xs">
                  <span className="min-w-0 flex-1 truncate">{a.value}</span>
                  {a.run_source && <Badge variant="outline" className="text-[10px]">{sourceLabel(a.run_source)}</Badge>}
                  {assetId != null ? (
                    <>
                      <Input value={waiverReason[assetId] || ""} placeholder={t('engineMemoryPanel.whySkipIt')}
                        onChange={(e) => setWaiverReason((prev) => ({ ...prev, [assetId]: e.target.value }))}
                        className="h-7 w-40 text-xs" />
                      <Button size="sm" variant="outline" className="h-7" onClick={() => waive(assetId)} aria-label={t('engineMemoryPanel.waive', { value: a.value })}>
                        <ShieldOff className="h-3.5 w-3.5" />
                      </Button>
                    </>
                  ) : (
                    <span className="text-[10px] text-muted-foreground">{t("runAssets.notInInventory")}</span>
                  )}
                </div>
              );
            })}
            {waivers.length > 0 && <p className="pt-1 text-xs font-medium">{t('common.waivers')}</p>}
            {waivers.map((w) => (
              <div key={w.id} className="flex items-center gap-1 rounded-md border p-2 text-xs">
                <div className="min-w-0 flex-1">
                  <p className="truncate">{w.asset_value} <Badge variant="outline" className="text-[10px]">{w.scope}</Badge></p>
                  <p className="text-muted-foreground">{w.reason} · {w.created_by}</p>
                </div>
                <Button size="sm" variant="ghost" className="h-7" onClick={() => revoke(w.id)} aria-label={t('common.revokeWaiver')}>
                  <Trash2 className="h-3.5 w-3.5" />
                </Button>
              </div>
            ))}
          </TabsContent>

          <TabsContent value="run-assets" className="space-y-2">
            <p className="text-xs text-muted-foreground">
              {runSet && !runSet.enabled ? t("runAssets.disabled") : t("runAssets.description")}
            </p>
            <div className="flex items-center gap-1">
              <Input value={attachValue} placeholder={t("runAssets.attachPlaceholder")}
                onChange={(e) => setAttachValue(e.target.value)}
                onKeyDown={(e) => { if (e.key === "Enter") attachRunAsset(); }}
                className="h-7 text-xs" />
              <Button size="sm" variant="outline" className="h-7" onClick={attachRunAsset} disabled={!attachValue.trim()}
                aria-label={t("runAssets.attach")}>
                <Plus className="h-3.5 w-3.5" />
              </Button>
            </div>
            {runSet && runSet.assets.length === 0 && (
              <p className="text-xs text-muted-foreground">{t("runAssets.empty")}</p>
            )}
            {(runSet?.assets || []).map((a) => (
              <div key={a.id} className={`flex items-center gap-1 rounded-md border p-2 text-xs ${a.detached ? "opacity-60" : ""}`}>
                <div className="min-w-0 flex-1">
                  <p className="truncate">
                    {a.host}{" "}
                    <Badge variant="outline" className="text-[10px]">{sourceLabel(a.source)}</Badge>
                    {a.asset_id != null && <Badge variant="secondary" className="ml-1 text-[10px]">#{a.asset_id}</Badge>}
                    {a.detached && <Badge variant="destructive" className="ml-1 text-[10px]">{t("runAssets.detachedBadge")}</Badge>}
                  </p>
                  <p className="text-muted-foreground">
                    {t("runAssets.touches", { count: a.touch_count })} · {when(a.last_seen)}
                    {a.summary ? ` · ${a.summary}` : ""}
                  </p>
                </div>
                {a.detached ? (
                  <Button size="sm" variant="ghost" className="h-7" onClick={async () => {
                    try {
                      await api.attachAgentRunAsset(sessionId, { value: a.value });
                      refresh();
                    } catch (err) {
                      fail(err);
                    }
                  }} aria-label={t("runAssets.reattach")}>
                    <Plus className="h-3.5 w-3.5" />
                  </Button>
                ) : (
                  <Button size="sm" variant="ghost" className="h-7" onClick={() => detachRunAsset(a.id)}
                    aria-label={t("runAssets.detach")}>
                    <Link2Off className="h-3.5 w-3.5" />
                  </Button>
                )}
              </div>
            ))}
          </TabsContent>
        </Tabs>
      </CardContent>
    </Card>
  );
}
