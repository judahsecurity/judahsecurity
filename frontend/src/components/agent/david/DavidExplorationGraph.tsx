'use client';

import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  Background,
  Controls,
  Handle,
  Position,
  ReactFlow,
  type Edge,
  type Node,
  type NodeProps,
} from '@xyflow/react';
import '@xyflow/react/dist/style.css';
import { api } from '@/lib/api';
import { layoutAttackGraph } from '@/components/attacks/layout';
import { DavidControls } from './DavidControls';
import {
  type DavidGraphResponse,
  nodeTitle,
  styleForEdge,
  styleForKind,
  styleForState,
} from './davidGraph';

const NODE_SIZE = { width: 236, height: 76 };
const POLL_MS = 3000;

/** One exploration node: kind label, a state dot, and a one-line title. */
function DavidFlowNode({ data }: NodeProps) {
  const n = data as unknown as DavidGraphResponse['nodes'][number];
  const kind = styleForKind(n.kind);
  const state = styleForState(n.state);
  const title = nodeTitle(n);
  const sub =
    n.kind === 'intent'
      ? [n.owner && `worker ${n.owner}`, typeof n.priority === 'number' && `p${n.priority}`]
          .filter(Boolean)
          .join(' · ')
      : n.vuln_class || n.origin || '';
  return (
    <div
      className="flex h-full w-full flex-col justify-center rounded-md border px-3 py-2"
      style={{ borderColor: kind.color, background: kind.bg }}
      title={n.blocked_reason ? `${title}\n\n${n.blocked_reason}` : title}
    >
      <Handle type="target" position={Position.Left} style={{ opacity: 0 }} />
      <div className="mb-0.5 flex items-center gap-1.5">
        <span className="h-2 w-2 shrink-0 rounded-full" style={{ background: state.color }} />
        <span className="text-[10px] font-semibold uppercase tracking-wide" style={{ color: kind.color }}>
          {kind.label}
        </span>
        <span className="ml-auto text-[9px] text-muted-foreground">{n.state}</span>
      </div>
      <div className="line-clamp-2 text-[11px] leading-tight text-foreground">{title}</div>
      {sub ? <div className="mt-0.5 truncate text-[9px] text-muted-foreground">{sub}</div> : null}
      <Handle type="source" position={Position.Right} style={{ opacity: 0 }} />
    </div>
  );
}

function toFlow(graph: DavidGraphResponse): { nodes: Node[]; edges: Edge[] } {
  const rawNodes: Node[] = graph.nodes.map((n) => ({
    id: n.id,
    type: 'david',
    position: { x: 0, y: 0 },
    data: { ...n },
  }));
  const edges: Edge[] = graph.edges.map((e, i) => {
    const s = styleForEdge(e.type);
    return {
      id: `${e.src}-${e.dst}-${e.type}-${i}`,
      source: e.src,
      target: e.dst,
      type: 'default',
      label: s.label,
      labelStyle: { fontSize: 9, fill: s.color },
      labelBgStyle: { fill: 'transparent' },
      style: { stroke: s.color, strokeWidth: e.type === 'proves' ? 2 : 1.25, strokeDasharray: s.dash },
    };
  });
  const nodes = layoutAttackGraph(rawNodes, edges, {
    sizeOf: () => NODE_SIZE,
    nodesep: 24,
    ranksep: 48,
    align: null,
  });
  return { nodes, edges };
}

function Legend({ graph }: { graph: DavidGraphResponse }) {
  // Exactly the kinds the backend declares — never a hardcoded list.
  const kinds = graph.legend?.node_kinds ?? [];
  return (
    <div className="flex flex-wrap items-center gap-x-3 gap-y-1 text-[10px] text-muted-foreground">
      {kinds.map((k) => {
        const s = styleForKind(k);
        return (
          <span key={k} className="flex items-center gap-1">
            <span className="h-2 w-2 rounded-full" style={{ background: s.color }} />
            {s.label}
          </span>
        );
      })}
    </div>
  );
}

export function DavidExplorationGraph({
  sessionId,
  active = true,
  refreshKey,
  onResume,
}: {
  sessionId: string;
  active?: boolean;
  refreshKey?: string;
  /** Fill the chat input with "continue" (a control queued work on a stopped run). */
  onResume?: () => void;
}) {
  const [graph, setGraph] = useState<DavidGraphResponse | null>(null);
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [error, setError] = useState(false);
  const nodeTypes = useMemo(() => ({ david: DavidFlowNode }), []);
  const mounted = useRef(true);

  const refresh = useCallback(async () => {
    try {
      const data = (await api.getDavidGraph(sessionId)) as DavidGraphResponse;
      if (mounted.current) {
        setGraph(data);
        setError(false);
      }
    } catch {
      if (mounted.current) setError(true);
    }
  }, [sessionId]);

  useEffect(() => {
    mounted.current = true;
    refresh();
    return () => {
      mounted.current = false;
    };
  }, [refresh, refreshKey]);

  useEffect(() => {
    // Poll only while the run is live; a finished run's graph is static.
    const live = active && (!graph?.run || graph.run.status === 'running' || graph.run.status === 'paused');
    if (!live) return;
    const timer = setInterval(refresh, POLL_MS);
    return () => clearInterval(timer);
  }, [active, graph?.run?.status, refresh, graph?.run]);

  const flow = useMemo(() => (graph ? toFlow(graph) : { nodes: [], edges: [] }), [graph]);

  if (!graph || graph.status === 'not_started') {
    return (
      <p className="p-4 text-sm text-muted-foreground">
        {error
          ? 'The exploration graph is unavailable right now. The run may still be starting.'
          : 'The exploration graph appears once David has a goal and begins planning.'}
      </p>
    );
  }

  const run = graph.run;
  const selected = graph.nodes.find((n) => n.id === selectedId) || null;
  return (
    <div className="flex h-full min-h-[360px] flex-col gap-2">
      {run ? (
        <div className="flex items-center gap-2 text-xs">
          <span className="font-medium capitalize">{run.status.replace('_', ' ')}</span>
          <span className="text-muted-foreground">· round {run.round_no}</span>
          {run.objective ? <span className="truncate text-muted-foreground">· {run.objective}</span> : null}
        </div>
      ) : null}
      {run?.status === 'needs_attention' && run.reason ? (
        <p className="rounded border border-amber-500/40 bg-amber-500/10 px-2 py-1 text-[11px] text-amber-300">
          Needs attention: {run.reason}
        </p>
      ) : null}
      <div className="min-h-0 flex-1 rounded-md border">
        <ReactFlow
          nodes={flow.nodes}
          edges={flow.edges}
          nodeTypes={nodeTypes}
          fitView
          proOptions={{ hideAttribution: true }}
          minZoom={0.2}
          nodesDraggable={false}
          nodesConnectable={false}
          elementsSelectable={false}
          onNodeClick={(_, node) => setSelectedId(node.id)}
          onPaneClick={() => setSelectedId(null)}
        >
          <Background gap={16} />
          <Controls showInteractive={false} />
        </ReactFlow>
      </div>
      <Legend graph={graph} />
      <DavidControls sessionId={sessionId} graph={graph} selected={selected} onChanged={refresh} onResume={onResume} />
    </div>
  );
}

export default DavidExplorationGraph;
