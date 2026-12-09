export type AttackNodeStatus =
  | 'untested'
  | 'tested'
  | 'undetected'
  | 'logged'
  | 'alerted'
  | 'detected'
  | 'prevented';

export type AttackNodeKind = 'attacker' | 'technique' | 'host' | 'vulnerability';

export interface AttackGraphNode {
  id: string;
  kind: AttackNodeKind;
  title: string;
  subtitle?: string;
  status: AttackNodeStatus;
  mitre_id?: string;
  finding_id?: number | null;
  asset_id?: number | null;
  host?: string;
  env?: string;
  port?: number | null;
  /** Live port inventory state; '' when unknown. */
  port_state?: PortState;
}

export type PortState = 'open' | 'filtered' | 'closed' | '';

export const PORT_STATE_META: Record<Exclude<PortState, ''>, { label: string; color: string; hint: string }> = {
  open: { label: 'open', color: '#f87171', hint: 'Answers from the internet' },
  filtered: { label: 'filtered', color: '#4ade80', hint: 'Blocked from the internet; allowlisted networks may still reach it' },
  closed: { label: 'closed', color: '#94a3b8', hint: 'No longer answers; retest to close the finding' },
};

export interface AttackGraphEdge {
  id: string;
  source: string;
  target: string;
}

export interface AttackNarrativeStep {
  node_id: string;
  title: string;
  body: string;
  status: AttackNodeStatus;
  finding_id?: number | null;
}

export type PriorityTier = 'fix_now' | 'high' | 'monitor';

export interface PathPriority {
  /** 0-100; proof first, then impact reached, exposure, known exploitation, severity. */
  score: number;
  tier: PriorityTier;
  /** Why it scored this way, strongest first. */
  reasons: string[];
}

export interface AttackPath {
  id: string;
  title: string;
  summary: string;
  target: string;
  hosts: string[];
  timeframe?: string | null;
  severity: string;
  demonstrated: boolean;
  /** Exploit verified by the independent verifier or an analyst. */
  verified?: boolean;
  priority?: PathPriority;
  status_counts: Record<string, number>;
  finding_ids: number[];
  session_id?: string | null;
  attack_path_class?: string;
  not_demonstrated?: string;
  nodes: AttackGraphNode[];
  edges: AttackGraphEdge[];
  narrative: AttackNarrativeStep[];
}

export interface AttackCapability {
  session_id: string;
  target: string;
  quality_score?: number | null;
  ready_for_attack?: boolean;
  authenticated?: boolean | null;
  capabilities: string[];
  ranked_hunt_queue: { hunt?: string; why?: string; priority?: string }[];
  updated_at?: string | null;
}

export type RemediationActionKind = 'network' | 'compensating' | 'patch';

export interface RemediationAction {
  id: string;
  kind: RemediationActionKind;
  title: string;
  detail: string;
  effort: string;
  hosts: string[];
  finding_ids: number[];
  /** Open paths this action contributes to breaking. */
  path_ids: string[];
  playbook_id?: string | null;
}

export interface RemediationPlan {
  id: string;
  label: string;
  strategy: 'fastest' | 'contain' | 'root_cause';
  title: string;
  recommended: boolean;
  paths_broken: number;
  broken_path_ids: string[];
  remaining_path_ids: string[];
  findings_covered: number;
  effort_cost: number;
  effort_label: string;
  actions: RemediationAction[];
}

export interface ExistingControl {
  id: string;
  state: 'filtered' | 'closed';
  title: string;
  detail: string;
  hosts: string[];
  finding_ids: number[];
  path_ids: string[];
  verified: boolean;
  checked_at?: string | null;
}

export interface RemediationSummary {
  paths_total: number;
  paths_contained?: number;
  contained_path_ids?: string[];
  existing_controls?: ExistingControl[];
  plans: RemediationPlan[];
}

export interface AttackWorkspace {
  organization: { id: number; name: string; domain?: string | null } | null;
  paths: AttackPath[];
  remediation?: RemediationSummary;
  capabilities: AttackCapability[];
  signatures: { template_id: string; count: number; hosts: string[]; severity: string }[];
  red_team: {
    id: number;
    name: string;
    target_url: string;
    phase: string;
    total_exploits_confirmed: number;
    total_exploits_attempted: number;
    started_at?: string | null;
  }[];
  phishing: { finding_id: number; title: string; host: string; severity: string; status: string }[];
  juicy_fruit: {
    finding_id: number;
    title: string;
    host: string;
    severity: string;
    status: string;
    demonstrated: boolean;
    attack_path_class?: string;
  }[];
}

export const STATUS_META: Record<
  AttackNodeStatus,
  { label: string; border: string; fill: string; text: string; glow: string }
> = {
  untested: {
    label: 'Untested',
    border: '#e5e7eb',
    fill: '#0f172a',
    text: '#e5e7eb',
    glow: 'rgba(229,231,235,0.25)',
  },
  tested: {
    label: 'Tested',
    border: '#ef4444',
    fill: '#450a0a',
    text: '#fecaca',
    glow: 'rgba(239,68,68,0.45)',
  },
  undetected: {
    label: 'Undetected',
    border: '#3b82f6',
    fill: '#172554',
    text: '#bfdbfe',
    glow: 'rgba(59,130,246,0.4)',
  },
  logged: {
    label: 'Logged',
    border: '#eab308',
    fill: '#422006',
    text: '#fde68a',
    glow: 'rgba(234,179,8,0.4)',
  },
  alerted: {
    label: 'Alerted',
    border: '#22d3ee',
    fill: '#083344',
    text: '#a5f3fc',
    glow: 'rgba(34,211,238,0.4)',
  },
  detected: {
    label: 'Detected',
    border: '#e879f9',
    fill: '#4a044e',
    text: '#f5d0fe',
    glow: 'rgba(232,121,249,0.45)',
  },
  prevented: {
    label: 'Prevented',
    border: '#22c55e',
    fill: '#052e16',
    text: '#bbf7d0',
    glow: 'rgba(34,197,94,0.4)',
  },
};

export const STATUS_ORDER: AttackNodeStatus[] = [
  'untested',
  'tested',
  'undetected',
  'logged',
  'alerted',
  'detected',
  'prevented',
];
