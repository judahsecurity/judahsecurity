'use client';

/**
 * Application graph for one asset (backend: services/app_graph.py).
 *
 * Shows one endpoint at a time with its neighbourhood: what reaches it
 * (links, forms, page calls, id flows, stored input) and what it leads to,
 * plus its parameters, per-identity statuses, tests, candidates and the
 * saved findings on it (linked to the findings page). Endpoints with findings
 * and the planner's leads are listed alongside; clicking one focuses it.
 *
 * With `sessionId` (the agent page), findings from that run are marked.
 */

import { useCallback, useEffect, useMemo, useState } from 'react';
import Link from 'next/link';
import { Controls, Handle, Position, ReactFlow, type Edge, type Node, type NodeProps } from '@xyflow/react';
import '@xyflow/react/dist/style.css';
import { Bug, Lightbulb, Lock, Network, RefreshCw, Search, ShieldAlert, TestTube2 } from 'lucide-react';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card';
import { Badge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { cn } from '@/lib/utils';
import { api } from '@/lib/api';
import { layoutAttackGraph } from '@/components/attacks/layout';
import { SeverityChip, normalizeSeverity, type Severity } from '@/components/ui/severity-chip';
import { useI18n, tr } from '@/i18n';

export interface AppGraphTest {
  test: string;
  outcome?: string;
  identity?: string;
  at?: string;
}

export interface AppGraphNodeData {
  id: string;
  method: string;
  shape: string;
  kind: string;
  parameters: string[];
  statuses: Record<string, number>;
  tests: AppGraphTest[];
  candidates: { id?: string; status?: string; class?: string; parameter?: string }[];
  findings?: AppGraphFinding[];
}

export interface AppGraphFinding {
  id: number;
  title: string;
  severity: string;
  status: string;
  session_id?: string;
  verification_level?: string;
}

export interface AppGraphEdgeData {
  source: string;
  target: string;
  rel: string;
  identity?: string;
  detail?: Record<string, unknown>;
}

export interface AppGraphData {
  nodes: AppGraphNodeData[];
  edges: AppGraphEdgeData[];
  facts: { key: string; summary: string; target?: string }[];
  summary: {
    nodes: number;
    edges: number;
    edges_by_relation: Record<string, number>;
    nodes_with_tests: number;
    nodes_with_findings?: number;
    findings?: number;
    truncated?: boolean;
  };
}

const REL_META: Record<string, { label: string; color: string; dashed?: boolean }> = {
  links_to: { get label() { return tr('common.linksTo'); }, color: '#64748b' },
  submits: { get label() { return tr('common.formSubmits'); }, color: '#d97706' },
  calls: { get label() { return tr('common.pageCalls'); }, color: '#0284c7' },
  loads_script: { get label() { return tr('common.loadsScript'); }, color: '#94a3b8', dashed: true },
  defines: { get label() { return tr('appGraphView.namedInJs'); }, color: '#7c3aed', dashed: true },
  flows_value: { get label() { return tr('appGraphView.idFlowsTo'); }, color: '#059669' },
  redirects_to: { get label() { return tr('common.redirectsTo'); }, color: '#ea580c' },
  renders: { get label() { return tr('appGraphView.storedInputShown'); }, color: '#e11d48' },
};

const METHOD_CLASS: Record<string, string> = {
  GET: 'bg-sky-500/15 text-sky-700 dark:text-sky-300',
  POST: 'bg-amber-500/15 text-amber-700 dark:text-amber-300',
  PUT: 'bg-violet-500/15 text-violet-700 dark:text-violet-300',
  PATCH: 'bg-violet-500/15 text-violet-700 dark:text-violet-300',
  DELETE: 'bg-red-500/15 text-red-700 dark:text-red-300',
  '*': 'bg-muted text-muted-foreground',
};

const SEVERITY_RANK: Record<Severity, number> = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };

/** Most severe open finding first; resolved ones after open ones. */
function worstFinding(findings?: AppGraphFinding[]): AppGraphFinding | undefined {
  const rank = (f: AppGraphFinding) => (f.status === 'resolved' ? 10 : 0) + SEVERITY_RANK[normalizeSeverity(f.severity)];
  return [...(findings || [])].sort((a, b) => rank(a) - rank(b))[0];
}

const NODE_SIZE = { width: 236, height: 66 };
const MAX_NEIGHBOURS = 36;

type FlowNodeData = AppGraphNodeData & { focus: boolean; placeholder?: boolean };

function denied(statuses: Record<string, number>): boolean {
  return Object.values(statuses || {}).some((s) => s === 401 || s === 403);
}

function AppNode({ data, selected }: NodeProps) {
  const { t } = useI18n();
  const d = data as unknown as FlowNodeData;
  const tested = d.tests?.length || 0;
  const candidates = d.candidates?.length || 0;
  const findings = d.findings?.length || 0;
  const worst = worstFinding(d.findings);
  return (
    <div
      className={cn(
        'flex h-full w-full cursor-pointer flex-col justify-center gap-1 rounded-md border bg-card px-2.5 py-1.5 shadow-sm',
        d.focus && 'border-primary ring-2 ring-primary/40',
        selected && !d.focus && 'ring-2 ring-ring/40',
        d.placeholder && 'border-dashed opacity-80'
      )}
      title={`${d.method} ${d.shape}`}
    >
      <Handle type="target" position={Position.Left} className="!h-1.5 !w-1.5 !min-h-0 !min-w-0 !border-0 !bg-muted-foreground/50" />
      <Handle type="source" position={Position.Right} className="!h-1.5 !w-1.5 !min-h-0 !min-w-0 !border-0 !bg-muted-foreground/50" />
      <div className="flex min-w-0 items-center gap-1.5">
        <span className={cn('shrink-0 rounded px-1 font-mono text-[10px] font-semibold', METHOD_CLASS[d.method] || METHOD_CLASS['*'])}>
          {d.method}
        </span>
        <span className="min-w-0 flex-1 truncate font-mono text-xs">{d.shape}</span>
        {worst && (
          <span className="flex shrink-0 items-center gap-0.5 text-[10px] font-medium" aria-label={`${findings} findings`}>
            <SeverityChip severity={worst.severity} className="h-4 w-4 text-[9px]" />
            {findings > 1 && findings}
          </span>
        )}
      </div>
      <div className="flex items-center gap-2 text-[10px] text-muted-foreground">
        <span>{d.placeholder ? t('appGraphView.namedInJsOnly') : d.kind}</span>
        {tested > 0 && (
          <span className="flex items-center gap-0.5" aria-label={`${tested} tests`}>
            <TestTube2 className="h-3 w-3" />
            {tested}
          </span>
        )}
        {candidates > 0 && (
          <span className="flex items-center gap-0.5 text-red-600 dark:text-red-400" aria-label={`${candidates} candidates`}>
            <ShieldAlert className="h-3 w-3" />
            {candidates}
          </span>
        )}
        {denied(d.statuses) && <Lock className="h-3 w-3" aria-label={t('appGraphView.returned401403ForAn')} />}
      </div>
    </div>
  );
}

const nodeTypes = { app: AppNode };

function shapeOf(id: string): string {
  const space = id.indexOf(' ');
  return space >= 0 ? id.slice(space + 1) : id;
}

function placeholder(id: string): AppGraphNodeData {
  const space = id.indexOf(' ');
  return {
    id,
    method: space >= 0 ? id.slice(0, space) : '*',
    shape: shapeOf(id),
    kind: 'unknown',
    parameters: [],
    statuses: {},
    tests: [],
    candidates: [],
  };
}

type MergedEdge = AppGraphEdgeData & { fields: string[]; rels: string[] };

function neighbourhood(graph: AppGraphData, focusId: string, rels: Set<string>) {
  const byId = new Map(graph.nodes.map((n) => [n.id, n] as const));
  const focusShape = shapeOf(focusId);
  // A path named in JavaScript has no method ("* /x"): it refers to the focused endpoint too.
  const resolve = (id: string) => (id.startsWith('* ') && shapeOf(id) === focusShape ? focusId : id);
  const edges = graph.edges
    .map((e) => ({ ...e, source: resolve(e.source), target: resolve(e.target) }))
    .filter((e) => e.source !== e.target && rels.has(e.rel) && (e.source === focusId || e.target === focusId));
  const ids = new Set<string>([focusId]);
  for (const e of edges) {
    if (ids.size >= MAX_NEIGHBOURS) break;
    ids.add(e.source);
    ids.add(e.target);
  }
  // One edge per (source, target): every relation and field between them.
  const merged = new Map<string, MergedEdge>();
  for (const e of edges) {
    if (!ids.has(e.source) || !ids.has(e.target)) continue;
    const key = `${e.source}|${e.target}`;
    const row = merged.get(key) || { ...e, fields: [], rels: [] };
    if (!row.rels.includes(e.rel)) row.rels.push(e.rel);
    const field = typeof e.detail?.field === 'string' ? e.detail.field : '';
    if (field && !row.fields.includes(field)) row.fields.push(field);
    merged.set(key, row);
  }
  const shown = Array.from(merged.values());
  const rawNodes: Node[] = Array.from(ids).map((id) => {
    const known = byId.get(id);
    return {
      id,
      type: 'app',
      position: { x: 0, y: 0 },
      data: { ...(known || placeholder(id)), focus: id === focusId, placeholder: !known } as unknown as Record<string, unknown>,
    };
  });
  const flowEdges: Edge[] = shown.map((e, i) => {
    const meta = REL_META[e.rel] || REL_META.links_to;
    const fields = e.fields.join(', ');
    const text = fields || e.rels.map((r) => (REL_META[r] || REL_META.links_to).label).join(' · ');
    return {
      id: `${e.rel}-${i}`,
      source: e.source,
      target: e.target,
      label: text.length > 30 ? `${text.slice(0, 29)}…` : text,
      labelStyle: { fontSize: 10, fill: meta.color },
      labelBgStyle: { fill: 'hsl(var(--card))' },
      style: { stroke: meta.color, strokeWidth: 1.4, strokeDasharray: meta.dashed ? '5 4' : undefined },
    };
  });
  const nodes = layoutAttackGraph(rawNodes, flowEdges, { sizeOf: () => NODE_SIZE, nodesep: 22, ranksep: 150, align: null });
  return { nodes, edges: flowEdges, edgeList: shown };
}

function pickStart(graph: AppGraphData): string {
  const withFindings = graph.nodes.filter((n) => n.findings?.length);
  if (withFindings.length) return withFindings.sort(byWorstFinding)[0].id;
  for (const fact of graph.facts) {
    const hit = graph.nodes.find((n) => fact.target && n.shape === fact.target);
    if (hit) return hit.id;
  }
  const degree = new Map<string, number>();
  for (const e of graph.edges) {
    degree.set(e.target, (degree.get(e.target) || 0) + 1);
    degree.set(e.source, (degree.get(e.source) || 0) + 1);
  }
  let best = graph.nodes[0]?.id || '';
  for (const [id, n] of Array.from(degree.entries())) {
    if (n > (degree.get(best) || 0) && graph.nodes.some((node) => node.id === id)) best = id;
  }
  return best;
}

function byWorstFinding(a: AppGraphNodeData, b: AppGraphNodeData): number {
  const rank = (n: AppGraphNodeData) => {
    const f = worstFinding(n.findings);
    return f ? (f.status === 'resolved' ? 10 : 0) + SEVERITY_RANK[normalizeSeverity(f.severity)] : 99;
  };
  return rank(a) - rank(b) || (b.findings?.length || 0) - (a.findings?.length || 0);
}

export function AppGraphView({
  assetId,
  sessionId,
  compact = false,
  refreshKey,
}: {
  assetId: number;
  sessionId?: string;
  /** Narrow container (the agent page's run panel): one column, graph above the details. */
  compact?: boolean;
  /** Reload when this changes (e.g. the run's status or finding count). */
  refreshKey?: string;
}) {
  const { t } = useI18n();
  const [graph, setGraph] = useState<AppGraphData | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);
  const [focus, setFocus] = useState('');
  const [query, setQuery] = useState('');
  const [rels, setRels] = useState<Set<string>>(() => new Set(Object.keys(REL_META).filter((r) => r !== 'loads_script')));

  const load = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const data = (await api.getAssetAppGraph(assetId)) as AppGraphData;
      setGraph(data);
      setFocus((current) => (current && data.nodes.some((n) => n.id === current) ? current : pickStart(data)));
    } catch {
      setError(t('appGraphView.theApplicationGraphCouldNot'));
    } finally {
      setLoading(false);
    }
  }, [assetId, t]);

  useEffect(() => {
    void load();
  }, [load, refreshKey]);

  const view = useMemo(() => (graph && focus ? neighbourhood(graph, focus, rels) : null), [graph, focus, rels]);
  const focused = useMemo(() => graph?.nodes.find((n) => n.id === focus) || (focus ? placeholder(focus) : null), [graph, focus]);
  const findingNodes = useMemo(
    () => (graph ? graph.nodes.filter((n) => n.findings?.length).sort(byWorstFinding) : []),
    [graph]
  );
  const matches = useMemo(() => {
    const q = query.trim().toLowerCase();
    if (!graph || !q) return [];
    return graph.nodes.filter((n) => n.id.toLowerCase().includes(q)).slice(0, 8);
  }, [graph, query]);

  const toggleRel = (rel: string) =>
    setRels((prev) => {
      const next = new Set(prev);
      if (next.has(rel)) next.delete(rel);
      else next.add(rel);
      return next;
    });

  const focusTarget = (target?: string) => {
    if (!graph || !target) return;
    const hit =
      graph.nodes.find((n) => n.shape === target) ||
      graph.nodes.find((n) => n.shape.startsWith(target)) ||
      graph.edges.find((e) => shapeOf(e.source) === target || shapeOf(e.target) === target);
    if (!hit) return;
    if ('shape' in hit) setFocus(hit.id);
    else setFocus(shapeOf(hit.source) === target ? hit.source : hit.target);
  };

  return (
    <Card>
      <CardHeader className="flex flex-row items-start justify-between gap-3 space-y-0">
        <div>
          <CardTitle className="flex items-center gap-2 text-base">
            <Network className="h-4 w-4" />
            {t('common.applicationGraph')}
          </CardTitle>
          {!compact && (
            <CardDescription>
              {t('appGraphView.howPagesAndEndpointsConnect')}
            </CardDescription>
          )}
        </div>
        <Button variant="outline" size="sm" onClick={() => void load()} disabled={loading} aria-label={t('common.reloadGraph')}>
          <RefreshCw className={cn('h-4 w-4', loading && 'animate-spin')} />
        </Button>
      </CardHeader>
      <CardContent className="space-y-4">
        {error && <p className="text-sm text-destructive">{error}</p>}
        {!error && !loading && graph && graph.nodes.length === 0 && (
          <p className="text-sm text-muted-foreground">
            {t('appGraphView.noGraphYetItIs')}
          </p>
        )}
        {graph && graph.nodes.length > 0 && (
          <>
            <div className="flex flex-wrap items-center gap-2 text-xs">
              <Badge variant="secondary">{t('appGraphView.endpoints', { nodes: graph.summary.nodes })}</Badge>
              <Badge variant="secondary">{t('appGraphView.connections', { edges: graph.summary.edges })}</Badge>
              <Badge variant="secondary">{t('appGraphView.tested', { nodes_with_tests: graph.summary.nodes_with_tests })}</Badge>
              {findingNodes.length > 0 && (
                <Badge variant="secondary" className="gap-1">
                  <Bug className="h-3 w-3" />
                  {t('appGraphView.findingsOnEndpoints', { value: graph.summary.findings ?? findingNodes.length, findingNodesCount: findingNodes.length })}
                </Badge>
              )}
              {graph.summary.truncated && <Badge variant="outline">{t('appGraphView.showingTheFirst1500')}</Badge>}
            </div>

            <div className="flex flex-wrap gap-1.5" role="group" aria-label={t('common.connectionTypes')}>
              {Object.entries(REL_META).map(([rel, meta]) => (
                <button
                  key={rel}
                  type="button"
                  onClick={() => toggleRel(rel)}
                  aria-pressed={rels.has(rel)}
                  className={cn(
                    'flex items-center gap-1.5 rounded-full border px-2 py-0.5 text-xs transition-opacity',
                    !rels.has(rel) && 'opacity-40'
                  )}
                >
                  <span className="h-2 w-2 rounded-full" style={{ background: meta.color }} />
                  {meta.label}
                  <span className="text-muted-foreground">{graph.summary.edges_by_relation[rel] || 0}</span>
                </button>
              ))}
            </div>

            <div className={cn('grid gap-4', !compact && 'lg:grid-cols-[minmax(0,1fr)_320px]')}>
              <div className="space-y-2">
                <div className="relative">
                  <Search className="absolute left-2.5 top-2.5 h-4 w-4 text-muted-foreground" />
                  <Input
                    value={query}
                    onChange={(e) => setQuery(e.target.value)}
                    placeholder={t('appGraphView.findAnEndpointEG')}
                    className="pl-8"
                    aria-label={t('appGraphView.findAnEndpoint')}
                  />
                  {matches.length > 0 && (
                    <div className="absolute z-10 mt-1 w-full rounded-md border bg-popover p-1 shadow-md">
                      {matches.map((n) => (
                        <button
                          key={n.id}
                          type="button"
                          className="block w-full truncate rounded px-2 py-1 text-left font-mono text-xs hover:bg-accent"
                          onClick={() => {
                            setFocus(n.id);
                            setQuery('');
                          }}
                        >
                          {n.id}
                        </button>
                      ))}
                    </div>
                  )}
                </div>
                <div className={cn('rounded-md border bg-muted/20', compact ? 'h-[380px]' : 'h-[460px]')}>
                  {view && (
                    <ReactFlow
                      key={focus}
                      nodes={view.nodes}
                      edges={view.edges}
                      nodeTypes={nodeTypes}
                      onNodeClick={(_, node) => setFocus(node.id)}
                      fitView
                      fitViewOptions={{ padding: 0.15, maxZoom: 1 }}
                      minZoom={0.3}
                      nodesDraggable={false}
                      proOptions={{ hideAttribution: true }}
                    >
                      <Controls
                        showInteractive={false}
                        position="bottom-left"
                        className="!m-2 !overflow-hidden !rounded-md !border !border-border !bg-card !shadow-none [&>button]:!border-border [&>button]:!bg-transparent [&>button]:!fill-foreground"
                      />
                    </ReactFlow>
                  )}
                </div>
                <p className="text-xs text-muted-foreground">
                  {t('appGraphView.clickAnEndpointToMove')}
                </p>
              </div>

              <div className="space-y-4">
                {focused && <NodeDetail node={focused} edges={view?.edgeList || []} onFocus={setFocus} sessionId={sessionId} />}
                {findingNodes.length > 0 && (
                  <div>
                    <h4 className="mb-2 flex items-center gap-1.5 text-sm font-medium">
                      <Bug className="h-4 w-4" />
                      {t('appGraphView.endpointsWithFindings')}
                    </h4>
                    <ul className="max-h-56 space-y-1 overflow-auto pr-1">
                      {findingNodes.map((n) => {
                        const worst = worstFinding(n.findings);
                        return (
                          <li key={n.id}>
                            <button
                              type="button"
                              onClick={() => setFocus(n.id)}
                              aria-current={n.id === focus}
                              className={cn(
                                'flex w-full items-center gap-2 rounded-md border px-2 py-1.5 text-left text-xs hover:bg-accent',
                                n.id === focus && 'border-primary bg-accent/50'
                              )}
                            >
                              <SeverityChip severity={worst?.severity} className="h-4 w-4 text-[9px]" />
                              <span className="min-w-0 flex-1 truncate font-mono">{n.id}</span>
                              <span className="shrink-0 text-muted-foreground">{n.findings?.length}</span>
                            </button>
                          </li>
                        );
                      })}
                    </ul>
                  </div>
                )}
                <div>
                  <h4 className="mb-2 flex items-center gap-1.5 text-sm font-medium">
                    <Lightbulb className="h-4 w-4" />
                    {t('appGraphView.leadsForThePlanner')}
                  </h4>
                  {graph.facts.length === 0 ? (
                    <p className="text-xs text-muted-foreground">{t('common.noneYet')}</p>
                  ) : (
                    <ul className="max-h-72 space-y-1.5 overflow-auto pr-1">
                      {graph.facts.map((fact) => (
                        <li key={fact.key}>
                          <button
                            type="button"
                            onClick={() => focusTarget(fact.target)}
                            className="w-full rounded-md border p-2 text-left text-xs hover:bg-accent"
                          >
                            {fact.summary}
                          </button>
                        </li>
                      ))}
                    </ul>
                  )}
                </div>
              </div>
            </div>
          </>
        )}
      </CardContent>
    </Card>
  );
}

function NodeDetail({
  node,
  edges,
  onFocus,
  sessionId,
}: {
  node: AppGraphNodeData;
  edges: MergedEdge[];
  onFocus: (id: string) => void;
  sessionId?: string;
}) {
  const { t: tl } = useI18n();
  const incoming = edges.filter((e) => e.target === node.id);
  const outgoing = edges.filter((e) => e.source === node.id);
  return (
    <div className="space-y-3 rounded-md border p-3 text-xs">
      <div>
        <div className="flex items-center gap-1.5">
          <span className={cn('rounded px-1 font-mono text-[10px] font-semibold', METHOD_CLASS[node.method] || METHOD_CLASS['*'])}>
            {node.method}
          </span>
          <span className="break-all font-mono">{node.shape}</span>
        </div>
        <p className="mt-1 text-muted-foreground">{node.kind}</p>
      </div>
      {(node.findings?.length || 0) > 0 && (
        <Section title={tl('attackScenarioPanel.findings2', { findingsCount: node.findings!.length })}>
          <ul className="space-y-1">
            {node.findings!.map((f) => (
              <li key={f.id}>
                <Link
                  href={`/findings?id=${f.id}`}
                  className="flex items-center gap-2 rounded px-1 py-0.5 hover:bg-accent"
                  title={tl('appGraphView.openTheFinding')}
                >
                  <SeverityChip severity={f.severity} className="h-4 w-4 text-[9px]" />
                  <span className={cn('min-w-0 flex-1 truncate', f.status === 'resolved' && 'text-muted-foreground line-through')}>
                    {f.title}
                  </span>
                  {sessionId && f.session_id === sessionId && (
                    <Badge variant="outline" className="shrink-0 px-1 py-0 text-[10px]">{tl('common.thisRun')}</Badge>
                  )}
                </Link>
              </li>
            ))}
          </ul>
        </Section>
      )}
      {node.parameters.length > 0 && (
        <Section title={tl('common.parameters')}>
          <div className="flex flex-wrap gap-1">
            {node.parameters.map((p) => (
              <Badge key={p} variant="outline" className="font-mono text-[10px]">
                {p}
              </Badge>
            ))}
          </div>
        </Section>
      )}
      {Object.keys(node.statuses).length > 0 && (
        <Section title={tl('appGraphView.responsesByIdentity')}>
          <ul className="space-y-0.5">
            {Object.entries(node.statuses).map(([identity, status]) => (
              <li key={identity} className="flex justify-between gap-2">
                <span>{identity}</span>
                <span className={cn('font-mono', (status === 401 || status === 403) && 'text-amber-600 dark:text-amber-400')}>{status}</span>
              </li>
            ))}
          </ul>
        </Section>
      )}
      <Section title={tl('appGraphView.tests', { testsCount: node.tests.length })}>
        {node.tests.length === 0 ? (
          <p className="text-muted-foreground">{tl('appGraphView.nothingTestedYet')}</p>
        ) : (
          <ul className="max-h-32 space-y-0.5 overflow-auto">
            {node.tests.map((t) => (
              <li key={t.test} className="flex justify-between gap-2">
                <span className="truncate font-mono">{t.test}</span>
                <span className="shrink-0 text-muted-foreground">{t.outcome}</span>
              </li>
            ))}
          </ul>
        )}
      </Section>
      {node.candidates.length > 0 && (
        <Section title={tl('common.candidates')}>
          <ul className="space-y-0.5">
            {node.candidates.map((c, i) => (
              <li key={c.id || i} className="flex justify-between gap-2">
                <span>{c.class || tl('common.finding2')}{c.parameter ? ` · ${c.parameter}` : ''}</span>
                <span className="text-muted-foreground">{c.status}</span>
              </li>
            ))}
          </ul>
        </Section>
      )}
      <EdgeList title={tl('common.reachedFrom')} edges={incoming} pick={(e) => e.source} onFocus={onFocus} />
      <EdgeList title={tl('common.leadsTo')} edges={outgoing} pick={(e) => e.target} onFocus={onFocus} />
    </div>
  );
}

function Section({ title, children }: { title: string; children: React.ReactNode }) {
  return (
    <div>
      <h5 className="mb-1 font-medium">{title}</h5>
      {children}
    </div>
  );
}

function EdgeList({
  title,
  edges,
  pick,
  onFocus,
}: {
  title: string;
  edges: MergedEdge[];
  pick: (e: MergedEdge) => string;
  onFocus: (id: string) => void;
}) {
  if (edges.length === 0) return null;
  return (
    <Section title={title}>
      <ul className="max-h-32 space-y-0.5 overflow-auto">
        {edges.map((e, i) => {
          const meta = REL_META[e.rel] || REL_META.links_to;
          const fields = e.fields;
          const relLabels = e.rels.map((r) => (REL_META[r] || REL_META.links_to).label).join(', ');
          return (
            <li key={`${e.rel}-${i}`}>
              <button
                type="button"
                onClick={() => onFocus(pick(e))}
                className="flex w-full items-center gap-1.5 text-left hover:underline"
                title={`${relLabels}${fields.length ? `: ${fields.join(', ')}` : ''}`}
              >
                <span className="h-2 w-2 shrink-0 rounded-full" style={{ background: meta.color }} />
                <span className="truncate font-mono">{pick(e)}</span>
                <span className="shrink-0 truncate text-muted-foreground">
                  {fields.length > 0 ? `(${fields.join(', ')})` : e.rels.length > 1 ? `(${relLabels})` : ''}
                </span>
              </button>
            </li>
          );
        })}
      </ul>
    </Section>
  );
}
