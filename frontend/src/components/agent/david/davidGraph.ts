// Types and styling for David's exploration graph.
//
// The style maps below are keyed by the vocabulary the backend declares in its
// `legend` block (david.state). `styleForKind` / `styleForState` always return
// a value: an unknown kind or state falls back to a visible neutral style
// rather than vanishing, so a node kind added on the backend still renders.

export type DavidNodeKind = 'begin' | 'goal' | 'intent' | 'fact' | 'finding' | 'hint' | 'hypothesis' | 'digest';
export type DavidEdgeType = 'spawns' | 'derived_from' | 'yields' | 'proves' | 'tests' | 'covers';

export interface DavidGraphNode {
  id: string;
  kind: string;
  state: string;
  priority?: number;
  origin?: string;
  owner?: string;
  vuln_class?: string;
  blocked_reason?: string;
  payload?: Record<string, unknown>;
}

export interface DavidGraphEdge {
  src: string;
  dst: string;
  type: string;
}

export interface DavidGraphLegend {
  node_kinds: string[];
  node_states: Record<string, string[]>;
  edge_types: string[];
  intent_terminal: string[];
}

export interface DavidRunMeta {
  id: string;
  status: string;
  reason: string;
  round_no: number;
  objective: string;
  started_at: string | null;
  ended_at: string | null;
}

export interface DavidGraphResponse {
  run: DavidRunMeta | null;
  status: string;
  nodes: DavidGraphNode[];
  edges: DavidGraphEdge[];
  legend: DavidGraphLegend;
}

export interface KindStyle {
  label: string;
  color: string;   // accent (border/dot)
  bg: string;      // node background
}

const KIND_STYLE: Record<string, KindStyle> = {
  begin: { label: 'Start', color: '#64748b', bg: 'rgba(100,116,139,0.12)' },
  goal: { label: 'Goal', color: '#a855f7', bg: 'rgba(168,85,247,0.14)' },
  intent: { label: 'Intent', color: '#38bdf8', bg: 'rgba(56,189,248,0.12)' },
  fact: { label: 'Fact', color: '#94a3b8', bg: 'rgba(148,163,184,0.10)' },
  finding: { label: 'Finding', color: '#f87171', bg: 'rgba(248,113,113,0.14)' },
  hint: { label: 'Hint', color: '#fbbf24', bg: 'rgba(251,191,36,0.12)' },
  hypothesis: { label: 'Hypothesis', color: '#2dd4bf', bg: 'rgba(45,212,191,0.12)' },
  digest: { label: 'Digest', color: '#78716c', bg: 'rgba(120,113,108,0.12)' },
};

const FALLBACK_KIND: KindStyle = {
  label: 'Unknown',
  color: '#e879f9',
  bg: 'rgba(232,121,249,0.12)',
};

export function styleForKind(kind: string): KindStyle {
  return KIND_STYLE[kind] ?? { ...FALLBACK_KIND, label: kind || 'Unknown' };
}

// State → a short badge + whether it reads as terminal/good/bad, for a dot.
export interface StateStyle {
  tone: 'open' | 'active' | 'good' | 'bad' | 'muted';
  color: string;
}

const STATE_TONE: Record<string, StateStyle['tone']> = {
  // goals
  open: 'open',
  met: 'good',
  abandoned: 'bad',
  // intents
  running: 'active',
  paused: 'active',
  done: 'good',
  blocked: 'bad',
  exhausted: 'muted',
  stopped: 'muted',
  // facts / findings / hints
  confirmed: 'good',
  dismissed: 'muted',
  origin: 'muted',
  // hypotheses
  supported: 'good',
  refuted: 'bad',
  closed: 'muted',
  // digests
  retired: 'muted',
  active: 'active',
  consumed: 'muted',
};

const TONE_COLOR: Record<StateStyle['tone'], string> = {
  open: '#38bdf8',
  active: '#fbbf24',
  good: '#4ade80',
  bad: '#f87171',
  muted: '#64748b',
};

export function styleForState(state: string): StateStyle {
  const tone = STATE_TONE[state] ?? 'muted';
  return { tone, color: TONE_COLOR[tone] };
}

export interface EdgeStyle {
  label: string;
  color: string;
  dash?: string;
}

const EDGE_STYLE: Record<string, EdgeStyle> = {
  spawns: { label: 'spawns', color: '#38bdf8' },
  derived_from: { label: 'from', color: '#94a3b8', dash: '4 3' },
  yields: { label: 'yields', color: '#a3e635' },
  proves: { label: 'proves', color: '#4ade80' },
  tests: { label: 'tests', color: '#2dd4bf', dash: '3 3' },
  covers: { label: 'covers', color: '#78716c', dash: '1 3' },
};

export function styleForEdge(type: string): EdgeStyle {
  return EDGE_STYLE[type] ?? { label: type || 'link', color: '#64748b', dash: '2 2' };
}

// A one-line label for a node, drawn from its payload by kind.
export function nodeTitle(n: DavidGraphNode): string {
  const p = n.payload || {};
  const pick = (k: string) => (typeof p[k] === 'string' ? (p[k] as string) : '');
  switch (n.kind) {
    case 'goal':
      return pick('statement') || 'Goal';
    case 'intent':
      return pick('summary') || 'Intent';
    case 'fact':
      return pick('summary') || 'Fact';
    case 'finding':
      return pick('title') || 'Finding';
    case 'hint':
      return pick('text') || (pick('constraint_kind') ? `${pick('constraint_kind')}: ${pick('text')}` : 'Hint');
    case 'hypothesis':
      return pick('statement') || 'Hypothesis';
    case 'digest':
      return (pick('summary').split('\n')[0] || 'Digest');
    case 'begin':
      return 'Start';
    default:
      return pick('summary') || pick('statement') || pick('title') || n.kind;
  }
}
