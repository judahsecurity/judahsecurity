'use client';

import { Suspense, useState, useRef, useEffect, useCallback } from 'react';
import { useSearchParams } from 'next/navigation';
import { MainLayout } from '@/components/layout/MainLayout';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card';
import { Button } from '@/components/ui/button';
import { Textarea } from '@/components/ui/textarea';
import { Badge } from '@/components/ui/badge';
import { Label } from '@/components/ui/label';
import { Input } from '@/components/ui/input';
import {
  Table, TableBody, TableCell, TableHead, TableHeader, TableRow,
} from '@/components/ui/table';
import {
  Dialog, DialogContent, DialogHeader, DialogTitle, DialogDescription,
} from '@/components/ui/dialog';
import {
  Select, SelectContent, SelectItem, SelectTrigger, SelectValue,
} from '@/components/ui/select';
import {
  MessageSquare, Send, Loader2, AlertCircle, CheckCircle, CheckCircle2,
  Wifi, WifiOff, Clock, Trash2, Plus, History, Crosshair, Eye,
  ShieldAlert, HelpCircle, XCircle, AlertTriangle, Flame,
  RefreshCw, BookOpen, Globe, BarChart2, Code2, ShieldCheck, Mail,
  ArrowRightLeft, Key, Package, MoveRight, Search, ChevronDown, ChevronUp,
  Terminal, Brain, Zap, ShieldQuestion, Square, DollarSign, Minimize2, FolderInput,
  PanelLeft, PanelRight, Workflow, Pin, PinOff, Pencil, Settings2, Paperclip,
} from 'lucide-react';
import { Tabs, TabsContent, TabsList, TabsTrigger } from '@/components/ui/tabs';
import { useRouter } from 'next/navigation';
import Link from 'next/link';
import { AppGraphView } from '@/components/assets/AppGraphView';
import { AttackScenarioPanel, ChainData } from '@/components/agent/AttackScenarioPanel';
import { EngagementReplay, ReplayStep, TokenUsage } from '@/components/agent/EngagementReplay';
import { RunLedgerPanel, AgentRunLedger } from '@/components/agent/RunLedgerPanel';
import { ReviewQueuePanel } from '@/components/agent/ReviewQueuePanel';
import { FindingValidationPanel } from '@/components/agent/FindingValidationPanel';
import { CaptureSessionPanel } from '@/components/agent/CaptureSessionPanel';
import { TrafficPanel } from '@/components/agent/TrafficPanel';
import { RunControlPanel } from '@/components/agent/RunControlPanel';
import { WorkspacePanel } from '@/components/agent/WorkspacePanel';
import {
  ComposerChips, MentionSuggestions, insertMention, mentionQueryOf,
} from '@/components/agent/ChatComposerExtras';
import { BrowserPanel } from '@/components/agent/BrowserPanel';
import { EgressCard } from '@/components/agent/EgressCard';
import { RunObjectsPanel } from '@/components/agent/RunObjectsPanel';
import type { RunCategory } from '@/lib/api';
import { EngineMemoryPanel } from '@/components/agent/EngineMemoryPanel';
import {
  CapabilityMapPanel,
  CapabilityMapState,
} from '@/components/agent/CapabilityMapPanel';
import { api, getApiErrorMessage, type ApprovalRisk, type MentionResult, type UntrustedCodeSummary, type WorkspaceUpload } from '@/lib/api';
import { WorkflowPlanCard, type WorkflowPlanState } from '@/components/workflows/WorkflowPlanCard';
import { useToast } from '@/hooks/use-toast';
import { BatchRunActions } from '@/components/agent/BatchRunActions';
import { useAuth } from '@/store/auth';
import { cn } from '@/lib/utils';

type PendingToolConfirmation = {
  token: string;
  tool_name: string;
  tool_args?: Record<string, unknown>;
  expires_at?: number;
  message?: string;
  ai_review?: { decision: string; reason: string; advisory?: boolean } | null;
  risk?: ApprovalRisk | null;
  rule_id?: string | null;
  reason_class?: string | null;
  untrusted?: UntrustedCodeSummary | null;
};

const RISK_BADGE: Record<string, string> = {
  low: 'border-emerald-500/40 text-emerald-300 bg-emerald-500/10',
  medium: 'border-amber-500/40 text-amber-300 bg-amber-500/10',
  high: 'border-red-500/50 text-red-300 bg-red-500/10',
};

// ═══════════════════════════════════════════════════════
// Oracle types
// ═══════════════════════════════════════════════════════

interface AnalystBrief {
  title?: string;
  what_is_it: string;
  attack_scenario: string;
  attack_vector_summary: string;
  real_world_likelihood: string;
  affected_if: string;
  not_affected_if?: string;
  exploitability_score?: number;
  exploitability_tier?: 'push_button' | 'opportunistic' | 'moderate' | 'targeted' | 'theoretical';
}

interface OPESComponents { E: number; R: number; P: number; X: number; C: number; T: number; }

interface OPESScore {
  score: number;
  category: 'urgent' | 'critical' | 'high' | 'medium' | 'low' | 'informational';
  label: string;
  confidence: 'high' | 'medium' | 'low';
  components: OPESComponents;
  top_contributors: string[];
  dampener?: string;
  override?: string;
  evaluator_version: string;
}

interface PreconditionEval {
  precondition: {
    id: string;
    description: string;
    verification_signal: string;
    match_kind: string;
    match_value: string;
    verification_method: string;
    severity: 'blocker' | 'contributing';
  };
  status: 'satisfied' | 'unsatisfied' | 'unknown';
  reason: string;
  signal_value?: string;
}

interface VerificationTask {
  id: string;
  precondition_id: string;
  summary: string;
  task_kind: string;
  command?: string;
  expected_signal_path: string;
  resolves: string[];
  status: string;
}

type AttackPathClass =
  | 'exploit_public_facing'
  | 'phishing_delivery'
  | 'lateral_movement_required'
  | 'valid_credentials_required'
  | 'supply_chain'
  | 'unknown';

type LateralMovementPotential = 'high' | 'medium' | 'low';

interface OracleFinding {
  cve_id: string;
  asset_id: string;
  evaluated_at: string;
  opes: OPESScore;
  analyst_brief?: AnalystBrief;
  attack_path_class?: AttackPathClass;
  lateral_movement_potential?: LateralMovementPotential;
  preconditions_evaluated: PreconditionEval[];
  cvss_reconciliation: {
    correct_vector: string;
    correct_score: number;
    rationale: string;
    disagreements?: { source: string; their_vector: string; disagreement: string }[];
  };
  recommendation: string;
  verification_tasks?: VerificationTask[];
}

interface TraceStep {
  iteration: number;
  thought: string;
  tool_name?: string;
  tool_args?: Record<string, unknown>;
  observation?: string;
  elapsed_ms?: number;
}

// ═══════════════════════════════════════════════════════
// Agent types
// ═══════════════════════════════════════════════════════

type MessageRole = 'user' | 'agent';

interface Message {
  id: string;
  role: MessageRole;
  content: string;
  phase?: string;
  taskComplete?: boolean;
  traceSummary?: string;
  awaitingApproval?: boolean;
  approvalRequest?: Record<string, unknown>;
  awaitingQuestion?: boolean;
  questionRequest?: Record<string, unknown>;
  workflowPlan?: WorkflowPlanState;
  planId?: string;
  planGoal?: string;
}

/** A message as stored in chat history; plan cards carry their plan. */
interface StoredMessage {
  role: string;
  content: string;
  plan_id?: string;
  workflow_plan?: {
    plan: WorkflowPlanState['plan'];
    warnings?: string[];
    organization_id: number;
    saved_workflow_id?: number | null;
  };
}

interface OpesMessage {
  id: string;
  role: 'user' | 'assistant';
  content: string;
  error?: boolean;
}

interface ConversationSummary {
  session_id: string;
  title: string | null;
  mode: string;
  current_phase: string;
  is_active: boolean;
  message_count: number;
  created_at: string;
  updated_at: string;
  pinned?: boolean;
  category_id?: number | null;
  archived?: boolean;
  running?: boolean;
}

interface StatusUpdate {
  type: string;
  iteration?: number;
  phase?: string;
  thought?: string;
  tool_name?: string;
  tool_args?: Record<string, unknown>;
  success?: boolean;
  output_summary?: string;
  action?: string;
}

type ConnectionMode = 'connecting' | 'websocket' | 'rest' | 'disconnected';

// ═══════════════════════════════════════════════════════
// Oracle helper constants
// ═══════════════════════════════════════════════════════

// "urgent" is manual-only and will never be emitted by the OPES engine.
const CATEGORY_STYLES: Record<string, string> = {
  urgent:        'bg-purple-600 text-white',
  critical:      'bg-red-600 text-white',
  high:          'bg-orange-500 text-white',
  medium:        'bg-yellow-500 text-black',
  low:           'bg-blue-500 text-white',
  informational: 'bg-muted text-muted-foreground',
};

const STATUS_ICON: Record<string, React.ReactNode> = {
  satisfied:   <CheckCircle2 className="h-4 w-4 text-green-500" />,
  unsatisfied: <XCircle      className="h-4 w-4 text-red-500" />,
  unknown:     <HelpCircle   className="h-4 w-4 text-yellow-500" />,
};

const BRIEF_SECTIONS: { key: keyof Omit<AnalystBrief, 'title'>; label: string; icon: React.ReactNode; accent: string }[] = [
  { key: 'what_is_it',            label: 'What is this vulnerability?',        icon: <BookOpen className="h-4 w-4" />,    accent: 'border-blue-500/30 bg-blue-500/5' },
  { key: 'attack_vector_summary', label: 'Attack vector',                       icon: <Globe className="h-4 w-4" />,       accent: 'border-orange-500/30 bg-orange-500/5' },
  { key: 'attack_scenario',       label: 'How would an attacker exploit this?', icon: <Crosshair className="h-4 w-4" />,   accent: 'border-red-500/30 bg-red-500/5' },
  { key: 'real_world_likelihood', label: 'Real-world exploitation likelihood',  icon: <BarChart2 className="h-4 w-4" />,   accent: 'border-purple-500/30 bg-purple-500/5' },
  { key: 'affected_if',           label: 'You are affected if…',                icon: <Code2 className="h-4 w-4" />,       accent: 'border-yellow-500/30 bg-yellow-500/5' },
  { key: 'not_affected_if',       label: 'You are NOT affected if…',            icon: <ShieldCheck className="h-4 w-4" />, accent: 'border-green-500/30 bg-green-500/5' },
];

const EXPLOITABILITY_TIER_META: Record<string, { label: string; color: string; bg: string; border: string; bar: number }> = {
  push_button:   { label: 'Push-Button',   color: 'text-red-700 dark:text-red-400',       bg: 'bg-red-50 dark:bg-red-950/40',       border: 'border-red-200 dark:border-red-800',       bar: 5 },
  opportunistic: { label: 'Opportunistic', color: 'text-orange-700 dark:text-orange-400', bg: 'bg-orange-50 dark:bg-orange-950/40', border: 'border-orange-200 dark:border-orange-800', bar: 4 },
  moderate:      { label: 'Moderate',      color: 'text-yellow-700 dark:text-yellow-400', bg: 'bg-yellow-50 dark:bg-yellow-950/30', border: 'border-yellow-200 dark:border-yellow-800', bar: 3 },
  targeted:      { label: 'Targeted',      color: 'text-blue-700 dark:text-blue-400',     bg: 'bg-blue-50 dark:bg-blue-950/40',     border: 'border-blue-200 dark:border-blue-800',     bar: 2 },
  theoretical:   { label: 'Theoretical',   color: 'text-slate-600 dark:text-slate-400',   bg: 'bg-slate-50 dark:bg-slate-900/40',   border: 'border-slate-200 dark:border-slate-700',   bar: 1 },
};

const ATTACK_PATH_META: Record<AttackPathClass, { label: string; icon: React.ReactNode; color: string; bg: string; border: string; tooltip: string }> = {
  exploit_public_facing:      { label: 'Direct Exploit',       icon: <Globe className="h-3 w-3" />,          color: 'text-red-700 dark:text-red-400',       bg: 'bg-red-50 dark:bg-red-950/40',       border: 'border-red-200 dark:border-red-800',       tooltip: 'T1190 — Attacker directly exploits an internet-facing service.' },
  phishing_delivery:          { label: 'Phishing Delivery',    icon: <Mail className="h-3 w-3" />,            color: 'text-orange-700 dark:text-orange-400', bg: 'bg-orange-50 dark:bg-orange-950/40', border: 'border-orange-200 dark:border-orange-800', tooltip: 'T1566 — Exploit is delivered via email or malicious link.' },
  lateral_movement_required:  { label: 'Lateral Movement',     icon: <ArrowRightLeft className="h-3 w-3" />,  color: 'text-purple-700 dark:text-purple-400', bg: 'bg-purple-50 dark:bg-purple-950/40', border: 'border-purple-200 dark:border-purple-800', tooltip: 'T1021/T1550 — Requires an existing foothold on another host.' },
  valid_credentials_required: { label: 'Credential-Dependent', icon: <Key className="h-3 w-3" />,             color: 'text-yellow-700 dark:text-yellow-400', bg: 'bg-yellow-50 dark:bg-yellow-950/30', border: 'border-yellow-200 dark:border-yellow-800', tooltip: 'T1078 — Attack requires valid credentials.' },
  supply_chain:               { label: 'Supply Chain',          icon: <Package className="h-3 w-3" />,        color: 'text-blue-700 dark:text-blue-400',     bg: 'bg-blue-50 dark:bg-blue-950/40',     border: 'border-blue-200 dark:border-blue-800',     tooltip: 'T1195 — Compromise via a malicious dependency or update mechanism.' },
  unknown:                    { label: 'Unknown Path',           icon: <HelpCircle className="h-3 w-3" />,    color: 'text-slate-600 dark:text-slate-400',   bg: 'bg-slate-50 dark:bg-slate-900/40',   border: 'border-slate-200 dark:border-slate-700',   tooltip: 'Insufficient information to classify the initial access technique.' },
};

const LATERAL_MOVEMENT_META: Record<LateralMovementPotential, { label: string; color: string; bg: string; border: string; tooltip: string }> = {
  high:   { label: 'High Pivot Risk',   color: 'text-red-700 dark:text-red-400',       bg: 'bg-red-50 dark:bg-red-950/40',       border: 'border-red-200 dark:border-red-800',       tooltip: 'Exploitation enables wide lateral movement.' },
  medium: { label: 'Medium Pivot Risk', color: 'text-orange-700 dark:text-orange-400', bg: 'bg-orange-50 dark:bg-orange-950/40', border: 'border-orange-200 dark:border-orange-800', tooltip: 'Limited pivot capability.' },
  low:    { label: 'Low Pivot Risk',    color: 'text-slate-600 dark:text-slate-400',   bg: 'bg-slate-50 dark:bg-slate-900/40',   border: 'border-slate-200 dark:border-slate-700',   tooltip: 'Isolated blast radius.' },
};

// ═══════════════════════════════════════════════════════
// Agent message renderer
// ═══════════════════════════════════════════════════════

const SECTION_LABELS = new Set([
  'WHAT TO DO:', 'WHY:', 'PRECONDITIONS ON THIS ASSET:', 'VERIFICATION STEPS:',
  'NEXT STEPS:', 'REMEDIATION:', 'DETECTION:',
]);

function AgentMessageContent({ content }: { content: string }) {
  const VERDICT_RE = /^VERDICT:\s*(.+)$/;
  const SECTION_RE = /^([A-Z][A-Z\s]+):$/;
  const BULLET_RE = /^[•\-]\s/;
  const STEP_RE = /^\d+\.\s/;
  const CHECK_RE = /^[✓✗?]\s/;

  const lines = content.split('\n');
  const elements: React.ReactNode[] = [];
  let key = 0;

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    const trimmed = line.trim();

    if (!trimmed) {
      elements.push(<div key={key++} className="h-1" />);
      continue;
    }

    const verdictMatch = trimmed.match(VERDICT_RE);
    if (verdictMatch) {
      const rest = verdictMatch[1];
      const cat = rest.match(/^(P[0-4])/)?.[1];
      const catStyle = cat ? (CATEGORY_STYLES[cat] ?? '') : '';
      elements.push(
        <div key={key++} className="flex items-center gap-2 flex-wrap">
          <span className="text-[10px] font-semibold uppercase tracking-widest text-muted-foreground">Verdict</span>
          {cat && <span className={cn('px-2 py-0.5 rounded text-xs font-bold', catStyle)}>{cat}</span>}
          <span className="text-sm font-semibold">{rest.replace(/^P[0-4]\s*—?\s*/, '')}</span>
        </div>
      );
      continue;
    }

    const sectionMatch = trimmed.match(SECTION_RE);
    if (sectionMatch && SECTION_LABELS.has(trimmed)) {
      elements.push(
        <p key={key++} className="text-[10px] font-semibold uppercase tracking-widest text-muted-foreground mt-2">
          {sectionMatch[1]}
        </p>
      );
      continue;
    }

    if (BULLET_RE.test(trimmed) || STEP_RE.test(trimmed)) {
      elements.push(
        <p key={key++} className="text-sm pl-2">{trimmed}</p>
      );
      continue;
    }

    if (CHECK_RE.test(trimmed)) {
      const icon = trimmed[0];
      const iconColor = icon === '✓' ? 'text-green-400' : icon === '✗' ? 'text-red-400' : 'text-yellow-400';
      elements.push(
        <p key={key++} className="text-sm pl-2">
          <span className={cn('font-bold', iconColor)}>{icon}</span>
          <span>{trimmed.slice(1)}</span>
        </p>
      );
      continue;
    }

    elements.push(<p key={key++} className="text-sm">{trimmed}</p>);
  }

  return <div className="space-y-0.5">{elements}</div>;
}

// ═══════════════════════════════════════════════════════
// Oracle helper components
// ═══════════════════════════════════════════════════════

function CategoryBadge({ cat }: { cat: string }) {
  return (
    <span className={cn('px-2 py-0.5 rounded text-xs font-bold', CATEGORY_STYLES[cat] ?? 'bg-muted text-foreground')}>
      {cat}
    </span>
  );
}

function ConfidenceBadge({ c }: { c: string }) {
  const col = c === 'high' ? 'text-green-400' : c === 'medium' ? 'text-yellow-400' : 'text-muted-foreground';
  return <span className={cn('text-xs font-medium', col)}>{c} confidence</span>;
}

function ExploitabilityBadge({ score, tier }: { score: number; tier: string }) {
  const meta = EXPLOITABILITY_TIER_META[tier] ?? EXPLOITABILITY_TIER_META.moderate;
  return (
    <div className={cn('rounded-xl border px-4 py-3 flex items-center gap-4', meta.bg, meta.border)}>
      <div className="flex-1 min-w-0">
        <p className="text-[10px] font-semibold uppercase tracking-widest text-muted-foreground mb-0.5">Exploitability Index</p>
        <p className={cn('text-lg font-bold leading-tight', meta.color)}>{meta.label}</p>
        <p className="text-xs text-muted-foreground mt-0.5">Practical exploitation difficulty · not CVSS severity</p>
      </div>
      <div className="flex flex-col items-center gap-1.5 shrink-0">
        <span className={cn('text-3xl font-black tabular-nums', meta.color)}>{score.toFixed(1)}</span>
        <div className="flex gap-0.5">
          {[1, 2, 3, 4, 5].map(p => (
            <div key={p} className={cn('h-1.5 w-5 rounded-full', p <= meta.bar ? meta.color.replace('text-', 'bg-').replace(' dark:text-', ' dark:bg-') : 'bg-muted')} />
          ))}
        </div>
        <span className="text-[9px] text-muted-foreground">out of 5</span>
      </div>
    </div>
  );
}

function AttackContextBadges({ attackPath, lateralMovement }: { attackPath?: AttackPathClass; lateralMovement?: LateralMovementPotential }) {
  if (!attackPath && !lateralMovement) return null;
  return (
    <div className="flex flex-wrap gap-2">
      {attackPath && attackPath !== 'unknown' && (() => {
        const m = ATTACK_PATH_META[attackPath];
        return <span title={m.tooltip} className={cn('inline-flex items-center gap-1.5 rounded-full border px-2.5 py-0.5 text-xs font-medium', m.bg, m.border, m.color)}>{m.icon}{m.label}</span>;
      })()}
      {lateralMovement && (() => {
        const m = LATERAL_MOVEMENT_META[lateralMovement];
        return <span title={m.tooltip} className={cn('inline-flex items-center gap-1.5 rounded-full border px-2.5 py-0.5 text-xs font-medium', m.bg, m.border, m.color)}><MoveRight className="h-3 w-3" />{m.label}</span>;
      })()}
    </div>
  );
}

function AnalystBriefPanel({ brief }: { brief: AnalystBrief }) {
  return (
    <section>
      <div className="mb-3 space-y-1">
        <h4 className="text-sm font-semibold flex items-center gap-2">
          <BookOpen className="h-4 w-4 text-primary" />
          Vulnerability Intelligence
          <span className="text-[10px] font-normal text-muted-foreground ml-1">AI-generated · verify before citing</span>
        </h4>
        {brief.title && <p className="text-base font-semibold text-foreground leading-snug pl-6">{brief.title}</p>}
      </div>
      {brief.exploitability_score != null && brief.exploitability_tier && (
        <div className="mb-3"><ExploitabilityBadge score={brief.exploitability_score} tier={brief.exploitability_tier} /></div>
      )}
      <div className="space-y-2">
        {BRIEF_SECTIONS.map(({ key, label, icon, accent }) => {
          const value = brief[key as keyof AnalystBrief];
          if (!value) return null;
          return (
            <div key={key} className={cn('rounded-lg border p-3 space-y-1', accent)}>
              <p className="text-xs font-semibold flex items-center gap-1.5 text-foreground/80">{icon}{label}</p>
              <p className="text-sm text-foreground/90 leading-relaxed whitespace-pre-wrap">{value as string}</p>
            </div>
          );
        })}
      </div>
    </section>
  );
}

function FindingDetail({ f }: { f: OracleFinding }) {
  const [open, setOpen] = useState(false);
  return (
    <>
      <Button size="sm" variant="outline" onClick={() => setOpen(true)} className="gap-1 mt-2">
        <Eye className="h-3.5 w-3.5" /> Full analysis
      </Button>
      <Dialog open={open} onOpenChange={setOpen}>
        <DialogContent className="max-w-3xl max-h-[85vh] overflow-y-auto">
          <DialogHeader>
            <DialogTitle className="flex items-center gap-2">
              <ShieldAlert className="h-5 w-5 text-primary" />
              {f.cve_id} — {f.asset_id}
            </DialogTitle>
            <DialogDescription className="space-y-1.5">
              <div className="flex items-center gap-2 flex-wrap">
                <CategoryBadge cat={f.opes.category} />
                <span className="text-sm">{f.opes.label}</span>
                <ConfidenceBadge c={f.opes.confidence} />
                <span className="text-xs text-muted-foreground ml-auto">OPES {f.opes.score.toFixed(1)} · {f.opes.evaluator_version}</span>
              </div>
              <AttackContextBadges attackPath={f.attack_path_class} lateralMovement={f.lateral_movement_potential} />
            </DialogDescription>
          </DialogHeader>
          <div className="space-y-5 pt-2">
            {f.analyst_brief?.what_is_it && <AnalystBriefPanel brief={f.analyst_brief} />}
            <section>
              <h4 className="text-sm font-semibold mb-2">OPES Components</h4>
              <div className="grid grid-cols-3 sm:grid-cols-6 gap-2 text-center">
                {(Object.entries(f.opes.components) as [string, number][]).map(([k, v]) => (
                  <div key={k} className="rounded-lg border p-2">
                    <div className="text-xs text-muted-foreground">{k}</div>
                    <div className="text-lg font-bold">{v.toFixed(1)}</div>
                  </div>
                ))}
              </div>
              {f.opes.dampener && <p className="mt-2 text-xs text-yellow-400 flex items-center gap-1"><AlertTriangle className="h-3.5 w-3.5" />{f.opes.dampener}</p>}
              {f.opes.override && <p className="mt-1 text-xs text-blue-400 font-medium">Override: {f.opes.override}</p>}
              <ul className="mt-2 space-y-0.5">
                {f.opes.top_contributors?.map((c, i) => (
                  <li key={i} className="text-xs text-muted-foreground flex gap-1"><span className="text-primary">•</span> {c}</li>
                ))}
              </ul>
            </section>
            <section>
              <h4 className="text-sm font-semibold mb-2">CVSS Reconciliation</h4>
              <div className="rounded-lg border p-3 text-sm space-y-1">
                <p>
                  <span className="text-muted-foreground">Reconciled: </span>
                  <code className="text-xs bg-muted px-1 rounded">{f.cvss_reconciliation.correct_vector}</code>
                  <span className="ml-2 font-bold">{f.cvss_reconciliation.correct_score.toFixed(1)}</span>
                </p>
                <p className="text-xs text-muted-foreground">{f.cvss_reconciliation.rationale}</p>
                {f.cvss_reconciliation.disagreements?.map((d, i) => (
                  <div key={i} className="mt-2 border-l-2 border-yellow-500 pl-2 text-xs">
                    <span className="font-medium text-yellow-400">{d.source}</span>{' '}
                    <code className="bg-muted px-1 rounded">{d.their_vector}</code>
                    <p className="text-muted-foreground mt-0.5">{d.disagreement}</p>
                  </div>
                ))}
              </div>
            </section>
            <section>
              <h4 className="text-sm font-semibold mb-2">Preconditions</h4>
              <div className="space-y-2">
                {f.preconditions_evaluated.map((e) => (
                  <div key={e.precondition.id} className="rounded-lg border p-3">
                    <div className="flex items-center gap-2 mb-1">
                      {STATUS_ICON[e.status]}
                      <span className="text-sm font-medium">{e.precondition.id}</span>
                      <Badge variant="outline" className="text-[10px]">{e.precondition.severity}</Badge>
                      <span className="ml-auto text-xs text-muted-foreground capitalize">{e.status}</span>
                    </div>
                    <p className="text-xs text-muted-foreground">{e.precondition.description}</p>
                    <p className="text-xs mt-1 text-foreground/70">{e.reason}</p>
                    {e.status === 'unknown' && (
                      <p className="text-xs mt-1 border-l-2 border-yellow-500 pl-2 text-yellow-400">Verify: {e.precondition.verification_method}</p>
                    )}
                  </div>
                ))}
              </div>
            </section>
            {f.verification_tasks && f.verification_tasks.length > 0 && (
              <section>
                <h4 className="text-sm font-semibold mb-2">Open Verification Tasks</h4>
                <div className="space-y-2">
                  {f.verification_tasks.map((t) => (
                    <div key={t.id} className="rounded-lg border p-3 text-xs space-y-1">
                      <p className="font-medium">{t.summary}</p>
                      {t.command && <code className="block bg-muted rounded px-2 py-1 font-mono">{t.command}</code>}
                      <p className="text-muted-foreground">Signal: {t.expected_signal_path}</p>
                    </div>
                  ))}
                </div>
              </section>
            )}
            <section>
              <h4 className="text-sm font-semibold mb-1">Recommendation</h4>
              <p className="text-sm text-muted-foreground whitespace-pre-wrap">{f.recommendation}</p>
            </section>
          </div>
        </DialogContent>
      </Dialog>
    </>
  );
}

function OpenFindingsTable({ findings, onSelect }: { findings: OracleFinding[]; onSelect: (f: OracleFinding) => void }) {
  const [selected, setSelected] = useState<OracleFinding | null>(null);
  return (
    <>
      <div className="rounded-md border overflow-x-auto">
        <Table>
          <TableHeader>
            <TableRow>
              <TableHead>CVE</TableHead>
              <TableHead>Asset</TableHead>
              <TableHead>OPES</TableHead>
              <TableHead className="hidden md:table-cell">Label</TableHead>
              <TableHead className="hidden lg:table-cell">Confidence</TableHead>
              <TableHead className="w-8" />
            </TableRow>
          </TableHeader>
          <TableBody>
            {findings.length === 0 && (
              <TableRow>
                <TableCell colSpan={6} className="text-center text-muted-foreground py-8">
                  No open findings yet.
                </TableCell>
              </TableRow>
            )}
            {findings.map((f) => (
              <TableRow key={`${f.cve_id}-${f.asset_id}`} className="cursor-pointer hover:bg-muted/50" onClick={() => { setSelected(f); onSelect(f); }}>
                <TableCell className="font-mono text-xs">{f.cve_id}</TableCell>
                <TableCell className="text-xs text-muted-foreground max-w-[120px] truncate">{f.asset_id}</TableCell>
                <TableCell>
                  <div className="flex items-center gap-1.5">
                    <CategoryBadge cat={f.opes.category} />
                    <span className="text-xs font-medium">{f.opes.score.toFixed(1)}</span>
                  </div>
                </TableCell>
                <TableCell className="hidden md:table-cell text-xs">{f.opes.label}</TableCell>
                <TableCell className="hidden lg:table-cell"><ConfidenceBadge c={f.opes.confidence} /></TableCell>
                <TableCell>
                  <Button size="icon" variant="ghost" className="h-6 w-6" onClick={(e) => { e.stopPropagation(); setSelected(f); }}>
                    <Eye className="h-3.5 w-3.5" />
                  </Button>
                </TableCell>
              </TableRow>
            ))}
          </TableBody>
        </Table>
      </div>
      {selected && (
        <Dialog open={!!selected} onOpenChange={() => setSelected(null)}>
          <DialogContent className="max-w-3xl max-h-[85vh] overflow-y-auto">
            <DialogHeader><DialogTitle>{selected.cve_id} — {selected.asset_id}</DialogTitle></DialogHeader>
            <FindingDetail f={selected} />
          </DialogContent>
        </Dialog>
      )}
    </>
  );
}

function CveLookupResult({ data }: { data: { cve: any; analysis: any; exploitation: any; analysis_status?: string; analysis_error?: string } }) {
  const cve = data.cve ?? {} as any;
  const a = data.analysis ?? {} as any;
  const e = data.exploitation ?? {} as any;
  const brief: AnalystBrief | undefined = a.analyst_brief;
  const tierMeta = brief?.exploitability_tier ? (EXPLOITABILITY_TIER_META[brief.exploitability_tier] ?? EXPLOITABILITY_TIER_META.moderate) : null;

  return (
    <div className="space-y-4">
      <div className="rounded-lg border bg-card p-4 space-y-2">
        <div className="flex items-start justify-between gap-3 flex-wrap">
          <div className="space-y-1">
            <p className="font-mono text-sm font-semibold">{cve.cve_id ?? cve.id ?? a.cve_id}</p>
            {brief?.title && <p className="text-base font-medium">{brief.title}</p>}
          </div>
          {brief?.exploitability_score != null && brief.exploitability_tier && tierMeta && (
            <div className={cn('rounded-full px-3 py-1 text-xs font-semibold border', tierMeta.bg, tierMeta.border, tierMeta.color)}>
              {tierMeta.label} · {brief.exploitability_score.toFixed(1)}/5
            </div>
          )}
        </div>
        <div className="flex items-center gap-2 flex-wrap text-xs text-muted-foreground">
          {a.attack_path_class && <Badge variant="outline" className="text-[10px]">{String(a.attack_path_class).replace(/_/g, ' ')}</Badge>}
          {a.lateral_movement_potential && <Badge variant="outline" className="text-[10px]">lateral: {a.lateral_movement_potential}</Badge>}
          {cve.in_kev && <Badge variant="destructive" className="text-[10px]">CISA KEV</Badge>}
          {a.cvss_reconciliation?.correct_score != null && <span className="font-semibold text-foreground">{Number(a.cvss_reconciliation.correct_score).toFixed(1)}</span>}
        </div>
      </div>

      {data.analysis_status === 'failed' && data.analysis_error && (
        <div className="rounded-lg border border-yellow-500/40 bg-yellow-500/5 p-3 text-sm text-yellow-300 flex items-start gap-2">
          <AlertTriangle className="h-4 w-4 mt-0.5 shrink-0" />
          <div>
            <p className="font-medium">CVE intelligence found, analysis incomplete</p>
            <p className="text-xs opacity-90">{data.analysis_error}</p>
          </div>
        </div>
      )}

      {brief?.what_is_it && <AnalystBriefPanel brief={brief} />}

      {e && (e.in_kev_sources?.length || e.metasploit_available || e.vulncheck_reported_exploited || e.ransomware_associated || e.zero_day_confirmed) && (
        <Card>
          <CardHeader className="pb-2">
            <CardTitle className="text-sm flex items-center gap-2"><Flame className="h-4 w-4 text-primary" /> Exploitation Evidence</CardTitle>
          </CardHeader>
          <CardContent className="text-xs space-y-1.5">
            {e.in_kev_sources?.map((src: string) => <p key={src}><Badge variant="destructive" className="mr-2 text-[10px]">{src}</Badge>confirmed exploited</p>)}
            {e.ransomware_associated && <p><Badge variant="destructive" className="mr-2 text-[10px]">ransomware</Badge>used by ransomware operators</p>}
            {e.zero_day_confirmed && <p><Badge variant="destructive" className="mr-2 text-[10px]">0day</Badge>exploited before patch existed</p>}
            {e.vulncheck_reported_exploited && <p><Badge variant="outline" className="mr-2 text-[10px]">VulnCheck</Badge>reported in the wild</p>}
            {e.vulncheck_weaponized && <p><Badge variant="outline" className="mr-2 text-[10px]">VulnCheck</Badge>validated weaponised exploit</p>}
            {e.vulncheck_threat_actor_count > 0 && <p><Badge variant="outline" className="mr-2 text-[10px]">threat actors</Badge>linked to {e.vulncheck_threat_actor_count} group(s)</p>}
            {e.metasploit_available && <p><Badge variant="outline" className="mr-2 text-[10px]">Metasploit</Badge>{e.metasploit_module_count > 1 ? `${e.metasploit_module_count} modules available` : 'module available (push-button)'}</p>}
            {e.cisa_ssvc_decision && <p><Badge variant="outline" className="mr-2 text-[10px]">CISA SSVC</Badge>{e.cisa_ssvc_decision}</p>}
            {e.recent_poc_days > 0 && e.recent_poc_days <= 30 && <p><Badge variant="outline" className="mr-2 text-[10px]">PoC</Badge>public PoC within {e.recent_poc_days} days</p>}
          </CardContent>
        </Card>
      )}

      {a.preconditions?.length > 0 && (
        <Card>
          <CardHeader className="pb-2">
            <CardTitle className="text-sm flex items-center gap-2"><ShieldCheck className="h-4 w-4 text-primary" /> Preconditions</CardTitle>
            <CardDescription className="text-xs">Facts that must hold for exploitation. Verify each on the target.</CardDescription>
          </CardHeader>
          <CardContent className="space-y-2">
            {a.preconditions.map((p: any) => (
              <div key={p.id} className="rounded-lg border p-2.5">
                <div className="flex items-center gap-2 mb-1">
                  <span className="text-xs font-medium">{p.id}</span>
                  <Badge variant="outline" className="text-[9px]">{p.severity}</Badge>
                </div>
                <p className="text-xs text-muted-foreground">{p.description}</p>
                {p.verification_method && <p className="text-[11px] mt-1 border-l-2 border-yellow-500 pl-2 text-yellow-400">Verify: {p.verification_method}</p>}
              </div>
            ))}
          </CardContent>
        </Card>
      )}
    </div>
  );
}

// ═══════════════════════════════════════════════════════
// Main page
// ═══════════════════════════════════════════════════════

function AgentPageContent() {
  const searchParams = useSearchParams();
  const router = useRouter();

  // ── Tab state ────────────────────────────────────────────────────
  const [activeTab, setActiveTab] = useState<'chat' | 'cve' | 'opes'>('chat');

  const handleTabChange = (value: string) => {
    const tab = value as 'chat' | 'cve' | 'opes';
    setActiveTab(tab);
    router.push(`/agent?tab=${tab}`, { scroll: false } as Parameters<typeof router.push>[1]);
  };

  // ── Agent state ─────────────────────────────────────────────────
  const [question, setQuestion] = useState('');
  // Chat uploads and @mentions for the next message (parity P29/P30).
  const [attachments, setAttachments] = useState<WorkspaceUpload[]>([]);
  const [mentionRefs, setMentionRefs] = useState<MentionResult[]>([]);
  const [uploading, setUploading] = useState(false);
  const uploadInputRef = useRef<HTMLInputElement | null>(null);
  const [messages, setMessages] = useState<Message[]>([]);
  const [sessionId, setSessionId] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);
  const [agentAvailable, setAgentAvailable] = useState<boolean | null>(null);
  const [agentStatusHint, setAgentStatusHint] = useState<string | null>(null);
  const [pendingAnswer, setPendingAnswer] = useState(false);
  const [playbooks, setPlaybooks] = useState<{ id: string; name: string; description: string }[]>([]);
  const [selectedPlaybookId, setSelectedPlaybookId] = useState<string>('custom');
  const [target, setTarget] = useState('');
  const [bodyReplayPathsText, setBodyReplayPathsText] = useState('');
  const [storedXssCleanupPathsText, setStoredXssCleanupPathsText] = useState('');
  const [ownerOnlyText, setOwnerOnlyText] = useState('');
  const [authLoginPath, setAuthLoginPath] = useState('');
  const [mode, setMode] = useState<'assist' | 'agent' | 'pilot'>('agent');
  // Assessment depth for Prowl mode: 'standard' keeps the deterministic
  // pipeline; 'deep' lets the model choose steps after recon on larger
  // budgets (scope and publication gates unchanged).
  const [assessmentMode, setAssessmentMode] = useState<'standard' | 'deep'>('standard');
  const [pilotStatus, setPilotStatus] = useState<{ ready: boolean; egress_ready: boolean; redis_ready: boolean } | null>(null);
  const [urlPrefilled, setUrlPrefilled] = useState(false);
  const [pendingAutostart, setPendingAutostart] = useState(false);
  const autostartFiredRef = useRef(false);
  // Launch-time model chain from the launch dialog (?llm=1,2&llm_rotate=1);
  // sent with the next new run only.
  const [llmChain, setLlmChain] = useState<{ ids: number[]; rotate: boolean; rotation?: 'round_robin' } | null>(null);
  const [connectionMode, setConnectionMode] = useState<ConnectionMode>('connecting');
  const [liveSteps, setLiveSteps] = useState<StatusUpdate[]>([]);
  const [modifyInput, setModifyInput] = useState('');
  const [showModifyInput, setShowModifyInput] = useState(false);
  const wsRef = useRef<WebSocket | null>(null);
  const wsAuthenticatedRef = useRef(false);
  const wsFailCountRef = useRef(0);
  const stopRequestedRef = useRef(false);
  const handleWsMessageRef = useRef<(data: Record<string, unknown>, sid: string) => void>(() => {});
  const [conversations, setConversations] = useState<ConversationSummary[]>([]);
  // Run management (P31/P36): category filter, multi-select, inline rename.
  const [runCategories, setRunCategories] = useState<RunCategory[]>([]);
  const [categoryFilter, setCategoryFilter] = useState<string>('all');
  const [selectedRuns, setSelectedRuns] = useState<Set<string>>(new Set());
  const [renaming, setRenaming] = useState<{ sid: string; title: string } | null>(null);
  // Launch-time template and targetless flag from the launch dialog.
  const [launchTemplateId, setLaunchTemplateId] = useState<number | null>(null);
  const [launchTargetless, setLaunchTargetless] = useState(false);
  const [showHistory, setShowHistory] = useState(true);
  const [chainData, setChainData] = useState<ChainData | null>(null);
  const [engagementReplay, setEngagementReplay] = useState<ReplayStep[]>([]);
  const [runLedger, setRunLedger] = useState<AgentRunLedger | null>(null);
  const activeRunIdRef = useRef<string | null>(null);
  const [ledgerError, setLedgerError] = useState(false);
  const [agentRequestTimeoutMs, setAgentRequestTimeoutMs] = useState(60 * 60_000);
  const [replayUsage, setReplayUsage] = useState<TokenUsage | null>(null);
  const [replayCost, setReplayCost] = useState<number | null>(null);
  const [scenarioCollapsed, setScenarioCollapsed] = useState(false);
  // Right-hand run panel: application graph with findings, review queue, details.
  const [showRunPanel, setShowRunPanel] = useState(true);
  const [runPanelTab, setRunPanelTab] = useState<'graph' | 'review' | 'traffic' | 'control' | 'workspace' | 'browser' | 'details'>('graph');
  const [browserTakeOverNonce, setBrowserTakeOverNonce] = useState(0);
  const [runAsset, setRunAsset] = useState<{ asset_id: number; host: string; value: string } | null>(null);
  const [runAssetState, setRunAssetState] = useState<'idle' | 'loading' | 'missing'>('idle');
  const [capabilityMap, setCapabilityMap] = useState<CapabilityMapState | null>(null);
  const [mapCollapsed, setMapCollapsed] = useState(false);
  const [authSessionInfo, setAuthSessionInfo] = useState<{
    authenticated?: boolean | null;
    cookie_count?: number;
    target?: string;
  } | null>(null);
  const [pendingConfirmation, setPendingConfirmation] = useState<PendingToolConfirmation | null>(null);
  const [confirmBusy, setConfirmBusy] = useState(false);
  // Other approvals waiting in this session besides the one shown.
  const [pendingCount, setPendingCount] = useState(0);
  // Turbo: this session's approval requests are accepted automatically.
  const [turbo, setTurbo] = useState(false);
  const [turboBusy, setTurboBusy] = useState(false);
  const [liveCost, setLiveCost] = useState<number | null>(null);
  const [spendLimit, setSpendLimit] = useState<number | null>(null);
  const [pendingLoadSessionId, setPendingLoadSessionId] = useState<string | null>(null);
  const messagesEndRef = useRef<HTMLDivElement>(null);
  const lastAgentActivityRef = useRef<number>(Date.now());
  const toolInFlightRef = useRef(false);
  const liveStepsRef = useRef<StatusUpdate[]>([]);

  // ── Oracle state ─────────────────────────────────────────────────
  const [findings, setFindings] = useState<OracleFinding[]>([]);
  const [findingsLoading, setFindingsLoading] = useState(false);
  const [filterCat, setFilterCat] = useState<string>('all');
  const [opesQuestion, setOpesQuestion] = useState('');
  const [opesMessages, setOpesMessages] = useState<OpesMessage[]>([]);
  const [opesLoading, setOpesLoading] = useState(false);
  const opesEndRef = useRef<HTMLDivElement>(null);
  const [cveLookupId, setCveLookupId] = useState('');
  const [cveLookup, setCveLookup] = useState<{ cve: unknown; analysis: unknown; exploitation: unknown; analysis_status?: string; analysis_error?: string } | null>(null);
  const [cveLookupLoading, setCveLookupLoading] = useState(false);
  const [cveLookupError, setCveLookupError] = useState<string | null>(null);
  const [cveLookupStatus, setCveLookupStatus] = useState<string | null>(null);

  const { toast } = useToast();
  // Starting or controlling runs needs analyst or higher; viewers keep read
  // access (the backend enforces the same rule). An unknown user is not
  // treated as a viewer, so the page works while auth loads.
  const { user: authUser } = useAuth();
  const viewerOnly = !!authUser && !authUser.is_superuser
    && authUser.role !== 'admin' && authUser.role !== 'analyst';
  const viewerOnlyRef = useRef(viewerOnly);
  viewerOnlyRef.current = viewerOnly;
  const refuseViewer = (): boolean => {
    if (!viewerOnlyRef.current) return false;
    toast({
      title: 'Read-only access',
      description: 'Starting or controlling agent runs needs the analyst role.',
      variant: 'destructive',
    });
    return true;
  };

  // ── URL prefill ────────────────────────────────────────────────
  useEffect(() => {
    const t = searchParams.get('target');
    const p = searchParams.get('playbook');
    const q = searchParams.get('question');
    const m = searchParams.get('mode');
    const auto = searchParams.get('autostart');
    const tab = searchParams.get('tab');
    if (t != null && t !== '') setTarget(decodeURIComponent(t));
    if (p != null && p !== '') setSelectedPlaybookId(decodeURIComponent(p));
    if (q != null && q !== '') { setQuestion(decodeURIComponent(q)); setUrlPrefilled(true); }
    if (m === 'assist' || m === 'agent' || m === 'pilot') {
      setMode(m);
      if (m === 'pilot') setSelectedPlaybookId('custom');
    }
    const llm = searchParams.get('llm');
    if (llm) {
      const ids = llm.split(',').map((x) => parseInt(x, 10)).filter((x) => Number.isFinite(x) && x > 0);
      setLlmChain(ids.length ? {
        ids, rotate: searchParams.get('llm_rotate') === '1',
        ...(searchParams.get('llm_rotation') === 'round_robin' ? { rotation: 'round_robin' as const } : {}),
      } : null);
    }
    const tpl = searchParams.get('template');
    if (tpl && Number(tpl) > 0) setLaunchTemplateId(Number(tpl));
    if (searchParams.get('targetless') === '1') setLaunchTargetless(true);
    if (auto === '1' || auto === 'true') setPendingAutostart(true);
    // Handle tab param
    if (tab === 'cve' || tab === 'opes') setActiveTab(tab);
    // Preserve links to the former Findings tab.
    if (tab === 'findings' || searchParams.get('view') === 'oracle') setActiveTab('opes');
  }, [searchParams]);

  const scrollToBottom = () => messagesEndRef.current?.scrollIntoView({ behavior: 'smooth' });
  useEffect(() => { scrollToBottom(); }, [messages, liveSteps]);
  useEffect(() => { if (pendingConfirmation) scrollToBottom(); }, [pendingConfirmation]);
  useEffect(() => { liveStepsRef.current = liveSteps; }, [liveSteps]);
  useEffect(() => {
    if (activeTab === 'opes') opesEndRef.current?.scrollIntoView({ behavior: 'smooth' });
  }, [activeTab, opesMessages, opesLoading]);

  useEffect(() => {
    if (!sessionId) return;
    let active = true;
    let failures = 0;
    const refresh = () => {
      api.getAgentRunLedger(sessionId)
        .then((value: AgentRunLedger) => {
          if (!active) return;
          failures = 0;
          setLedgerError(false);
          setRunLedger(value);
          if (loading && value.run_id) {
            if (value.status === 'running' || value.status === 'stalled') {
              activeRunIdRef.current = value.run_id;
            } else if (activeRunIdRef.current === value.run_id &&
                       ['completed', 'partial', 'cancelled', 'error', 'interrupted', 'paused'].includes(value.status)) {
              // A terminal receipt is authoritative even if the WebSocket's
              // final response was lost. Do not leave the controls locked.
              setLoading(false);
              setLiveSteps([]);
              toolInFlightRef.current = false;
              activeRunIdRef.current = null;
            }
          }
        })
        .catch(() => {
          if (!active) return;
          failures += 1;
          // A new session may briefly return 404 before the first message is saved.
          if (loading && failures >= 2) setLedgerError(true);
        });
    };
    refresh();
    if (!loading) return () => { active = false; };
    const timer = setInterval(refresh, 5000);
    return () => { active = false; clearInterval(timer); };
  }, [sessionId, loading]);

  // The asset this run assesses, for the application graph in the run panel.
  const runHost = authSessionInfo?.target || target.trim() || runLedger?.actions?.[0]?.target || '';
  const runStatus = runLedger?.status || '';
  const hasMap = !!capabilityMap;
  useEffect(() => {
    if (!sessionId || !(runLedger?.run_id || hasMap)) { setRunAsset(null); setRunAssetState('idle'); return; }
    let active = true;
    setRunAssetState((prev) => (prev === 'idle' ? 'loading' : prev));
    api.getAgentRunAsset(sessionId, runHost || undefined)
      .then((value) => { if (active) { setRunAsset(value); setRunAssetState('idle'); } })
      .catch(() => { if (active) { setRunAsset(null); setRunAssetState('missing'); } });
    return () => { active = false; };
  }, [sessionId, runLedger?.run_id, runStatus, hasMap, runHost]);

  // Poll the analyst queue even with WebSocket connected so approvals are
  // restored after a reconnect that missed the original event.
  useEffect(() => {
    if (!sessionId || !loading) return;
    let active = true;
    const refresh = () => {
      api.listAgentConfirmations({ session_id: sessionId })
        .then((items: PendingToolConfirmation[]) => {
          if (!active) return;
          const next = Array.isArray(items) ? items.find(item => item.token) : undefined;
          setPendingCount(Array.isArray(items) ? items.filter(item => item.token).length : 0);
          setPendingConfirmation(previous => {
            if (!next) return null;
            if (previous?.token === next.token) {
              const sameReview = !next.ai_review || previous.ai_review?.reason === next.ai_review.reason;
              if (sameReview && (previous.risk || !next.risk)) return previous;
              return { ...previous, ai_review: next.ai_review ?? previous.ai_review, risk: next.risk ?? previous.risk };
            }
            lastAgentActivityRef.current = Date.now();
            return {
              token: next.token,
              tool_name: next.tool_name,
              tool_args: next.tool_args || {},
              message: `Tool '${next.tool_name}' requires operator approval before continuing.`,
              ai_review: next.ai_review,
              risk: next.risk,
              rule_id: next.rule_id,
              reason_class: next.reason_class,
              untrusted: next.untrusted,
            };
          });
        })
        .catch(() => { /* Keep any WebSocket approval visible on a polling error. */ });
    };
    refresh();
    const timer = setInterval(refresh, 2500);
    return () => { active = false; clearInterval(timer); };
  }, [sessionId, loading]);

  const hasInFlightTool = () => {
    if (toolInFlightRef.current) return true;
    const steps = liveStepsRef.current;
    for (let i = steps.length - 1; i >= 0; i--) {
      const t = steps[i]?.type;
      if (t === 'tool_complete') return false;
      if (t === 'tool_start') return true;
    }
    return false;
  };

  // ── Agent status + playbooks + conversations ───────────────────
  useEffect(() => {
    api.getAgentStatus()
      .then((data: { available?: boolean; hint?: string; price_limit_usd?: number; request_timeout_seconds?: number }) => {
        setAgentAvailable(data?.available ?? false);
        setAgentStatusHint(data?.hint ?? null);
        if (typeof data?.price_limit_usd === 'number' && data.price_limit_usd > 0) {
          setSpendLimit(data.price_limit_usd);
        }
        if (typeof data?.request_timeout_seconds === 'number' && data.request_timeout_seconds > 0) {
          setAgentRequestTimeoutMs(data.request_timeout_seconds * 1000);
        }
      })
      .catch((err: unknown) => {
        setAgentAvailable(false);
        setAgentStatusHint(getApiErrorMessage(err as Error, 'Could not reach agent status.'));
      });
  }, []);

  useEffect(() => {
    if (mode !== 'pilot') { setPilotStatus(null); return; }
    let active = true;
    const refresh = () => api.getAgentPilotStatus()
      .then((status) => { if (active) setPilotStatus(status); })
      .catch(() => { if (active) setPilotStatus({ ready: false, egress_ready: false, redis_ready: false }); });
    refresh();
    const timer = setInterval(refresh, 15000);
    return () => { active = false; clearInterval(timer); };
  }, [mode]);

  useEffect(() => {
    if (agentAvailable) {
      api.getAgentPlaybooks().then(setPlaybooks).catch(() => setPlaybooks([]));
      loadConversations();
      if (!sessionId) setSessionId(crypto.randomUUID());
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [agentAvailable]);

  const loadConversations = useCallback(() => {
    const filters = categoryFilter === 'all' ? undefined
      : { categoryId: categoryFilter === 'none' ? 0 : Number(categoryFilter) };
    api.getAgentConversations(50, filters)
      .then((data: ConversationSummary[]) => setConversations(data || []))
      .catch(() => setConversations([]));
  }, [categoryFilter]);

  useEffect(() => {
    api.getRunCategories().then(setRunCategories).catch(() => setRunCategories([]));
  }, []);

  useEffect(() => {
    loadConversations();
  }, [loadConversations]);

  // ── WebSocket ─────────────────────────────────────────────────
  const connectWebSocket = useCallback((sid: string) => {
    void (async () => {
      if (
        wsRef.current &&
        (wsRef.current.readyState === WebSocket.OPEN || wsRef.current.readyState === WebSocket.CONNECTING)
      ) {
        return;
      }
      if (wsFailCountRef.current >= 5) { setConnectionMode('rest'); return; }
      // The run socket starts and steers runs; viewers read through REST.
      if (viewerOnlyRef.current) { setConnectionMode('rest'); return; }

      setConnectionMode('connecting');
      const token = await api.ensureFreshToken();
      if (!token) { setConnectionMode('rest'); return; }
      if (
        wsRef.current &&
        (wsRef.current.readyState === WebSocket.OPEN || wsRef.current.readyState === WebSocket.CONNECTING)
      ) {
        return;
      }

      const url = api.getAgentWebSocketUrl(sid);
      const ws = new WebSocket(url);
      wsRef.current = ws;
      wsAuthenticatedRef.current = false;

      ws.onopen = () => { ws.send(JSON.stringify({ type: 'init', token })); };
      ws.onmessage = (event) => {
        try { handleWsMessageRef.current(JSON.parse(event.data), sid); } catch { /* ignore */ }
      };
      ws.onerror = () => { /* onclose retries / falls back */ };
      ws.onclose = () => {
        if (wsRef.current !== ws) return;
        const wasAuth = wsAuthenticatedRef.current;
        wsRef.current = null;
        wsAuthenticatedRef.current = false;
        if (wasAuth) {
          setTimeout(() => connectWebSocket(sid), 1000);
          return;
        }
        wsFailCountRef.current += 1;
        if (wsFailCountRef.current >= 5) {
          setConnectionMode('rest');
          return;
        }
        setTimeout(() => connectWebSocket(sid), 800 * wsFailCountRef.current);
      };
    })();
  }, []);

  const handleWsMessage = useCallback((data: Record<string, unknown>, sid: string) => {
    const msgType = data.type as string;
    // Any agent progress resets the idle UI timeout (deep_crawl can run many minutes).
    if (
      [
        'thinking', 'tool_start', 'tool_complete', 'response', 'error',
        'cancelled', 'cost', 'steered', 'compacted',
        'pending_confirmation', 'capability_map_update', 'auth_session_update',
        'attack_scenario_update', 'authenticated', 'run_status', 'pong',
      ].includes(msgType)
    ) {
      lastAgentActivityRef.current = Date.now();
    }
    if (msgType === 'tool_start') {
      toolInFlightRef.current = true;
    } else if (msgType === 'tool_complete' || msgType === 'response' || msgType === 'error' || msgType === 'cancelled') {
      toolInFlightRef.current = false;
    }
    if (msgType === 'authenticated') {
      wsAuthenticatedRef.current = true; setConnectionMode('websocket');
    } else if (['thinking', 'tool_start', 'tool_complete'].includes(msgType)) {
      setLiveSteps(prev => [...prev, data as unknown as StatusUpdate]);
    } else if (msgType === 'attack_scenario_update') {
      if (data.chain) setChainData(data.chain as ChainData);
    } else if (msgType === 'capability_map_update') {
      setCapabilityMap({
        quality_score: data.quality_score as number | undefined,
        ready_for_attack: data.ready_for_attack as boolean | undefined,
        capabilities: data.capabilities as string[] | undefined,
        ranked_hunt_queue: data.ranked_hunt_queue as CapabilityMapState['ranked_hunt_queue'],
        authenticated: data.authenticated as boolean | null | undefined,
        api_sample_count: data.api_sample_count as number | undefined,
        discovered_link_count: data.discovered_link_count as number | undefined,
      });
    } else if (msgType === 'auth_session_update') {
      setAuthSessionInfo({
        authenticated: data.authenticated as boolean | null | undefined,
        cookie_count: data.cookie_count as number | undefined,
        target: data.target as string | undefined,
      });
    } else if (msgType === 'pending_confirmation') {
      setPendingConfirmation({
        token: String(data.token || ''),
        tool_name: String(data.tool_name || 'tool'),
        tool_args: (data.tool_args as Record<string, unknown>) || {},
        expires_at: data.expires_at as number | undefined,
        message: data.message as string | undefined,
        risk: (data.risk as ApprovalRisk | null | undefined) ?? null,
        rule_id: (data.rule_id as string | null | undefined) ?? null,
        reason_class: (data.reason_class as string | null | undefined) ?? null,
        untrusted: (data.untrusted as UntrustedCodeSummary | null | undefined) ?? null,
      });
    } else if (msgType === 'cost') {
      if (typeof data.cost_usd === 'number') setLiveCost(data.cost_usd);
      if (typeof data.limit_usd === 'number') setSpendLimit(data.limit_usd);
      if (data.capped) {
        toast({
          title: 'Spend cap reached',
          description: `Stopped at $${Number(data.cost_usd || 0).toFixed(4)} of $${Number(data.limit_usd || 0).toFixed(2)}.`,
        });
      }
    } else if (msgType === 'steered') {
      toast({
        title: 'Steer queued',
        description: String(data.message || 'Operator instruction will apply on the next think turn.'),
      });
    } else if (msgType === 'specialist_question') {
      // A specialist paused on ask_operator: same flow as the lead agent's questions.
      setRunPanelTab('control');
      toast({
        title: `${String(data.specialist || 'A specialist')} is waiting for you`,
        description: String(data.question || 'Answer it in Run control.'),
      });
    } else if (msgType === 'shared_browser') {
      // P10: a human-verification step or a change of browser control.
      if (data.event === 'human_verification_required') {
        setRunPanelTab('browser');
        toast({
          title: 'The agent needs a human in its browser',
          description: 'Take over in the Browser tab, complete the check, then hand back.',
        });
      }
    } else if (msgType === 'compacted') {
      toast({
        title: 'Context compacted',
        description: String(data.brief || 'Older steps were summarized to keep the hunt in-window.'),
      });
    } else if (msgType === 'response') {
      setLiveSteps([]); setLoading(false);
      if (typeof data.cost_usd === 'number') setLiveCost(data.cost_usd);
      if (typeof data.price_limit_usd === 'number') setSpendLimit(data.price_limit_usd);
      appendAgentMessage({
        answer: data.answer as string,
        current_phase: data.current_phase as string,
        task_complete: data.task_complete as boolean,
        execution_trace_summary: data.execution_trace_summary as string,
        awaiting_approval: data.awaiting_approval as boolean,
        approval_request: data.approval_request as Record<string, unknown>,
        awaiting_question: data.awaiting_question as boolean,
        question_request: data.question_request as Record<string, unknown>,
        engagement_replay: data.engagement_replay as ReplayStep[] | undefined,
        token_usage: data.token_usage as TokenUsage | undefined,
        cost_usd: data.cost_usd as number | undefined,
      });
      if (typeof data.warning === 'string' && data.warning.trim()) {
        toast({
          title: 'AI provider degraded',
          description: data.warning,
        });
      }
      if (data.awaiting_question) setPendingAnswer(true);
      loadConversations();
      if (sid) api.getAgentSessionChain(sid, true).then(setChainData).catch(() => {});
    } else if (msgType === 'cancelled') {
      setLiveSteps([]); setLoading(false);
      const msg = (data.message as string) || 'Stopped by operator.';
      toast({ title: 'Stopped', description: msg });
      setMessages((prev) => {
        if (prev.some((m) => typeof m.content === 'string' && m.content.startsWith('Stopped by operator'))) {
          return prev;
        }
        return [...prev, {
          id: `agent-${Date.now()}`, role: 'agent' as const, content: msg,
        }];
      });
    } else if (msgType === 'queued') {
      // f4a: past the org's running-run limit; the run starts when a slot frees.
      setLoading(false);
      toast({ title: 'Run queued', description: (data.message as string) || undefined });
    } else if (msgType === 'run_status') {
      if (data.run_in_progress === true) setLoading(true);
    } else if (msgType === 'error') {
      setLiveSteps([]); setLoading(false);
      const errMsg = (data.message as string) || 'Unknown error';
      toast({ variant: 'destructive', title: 'Agent error', description: errMsg });
      appendAgentMessage({ answer: `Error: ${errMsg}` });
    }
    // Stable handler read through handleWsMessageRef; state is set via updaters.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  handleWsMessageRef.current = handleWsMessage;

  useEffect(() => () => {
    const ws = wsRef.current;
    wsRef.current = null;
    ws?.close();
  }, []);

  useEffect(() => {
    if (sessionId && agentAvailable) connectWebSocket(sessionId);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [sessionId, agentAvailable]);

  useEffect(() => {
    const interval = setInterval(() => {
      if (wsRef.current?.readyState === WebSocket.OPEN) wsRef.current.send(JSON.stringify({ type: 'ping' }));
    }, 25000);
    return () => clearInterval(interval);
  }, []);

  const loadingTimeoutRef = useRef<ReturnType<typeof setInterval> | null>(null);
  // While a tool is in-flight (deep_crawl / nuclei / interceptor), only apply a
  // hard wall-clock ceiling — never idle-timeout mid-tool. Idle applies only
  // when there is no running tool_start in the live step stream.
  const AGENT_IDLE_TIMEOUT_MS = 20 * 60_000;
  const AGENT_HARD_TIMEOUT_MS = agentRequestTimeoutMs + 5 * 60_000;

  useEffect(() => {
    // Don't timeout while waiting on operator tool confirmation / phase approval.
    if (loading && !pendingConfirmation) {
      lastAgentActivityRef.current = Date.now();
      const startedAt = Date.now();
      loadingTimeoutRef.current = setInterval(() => {
        const now = Date.now();
        const inFlight = hasInFlightTool();
        if (inFlight) {
          toolInFlightRef.current = true;
          // Long-running tool still active — keep waiting until hard ceiling.
          if (now - startedAt < AGENT_HARD_TIMEOUT_MS) return;
          setLoading(false); setLiveSteps([]);
          toolInFlightRef.current = false;
          if (sessionId) api.getAgentRunLedger(sessionId).then(setRunLedger).catch(() => {});
          toast({
            variant: 'destructive',
            title: 'Timeout',
            description: 'The page stopped waiting. Review Work performed for saved actions and the run status.',
          });
          appendAgentMessage({
            answer: 'The page stopped waiting after the configured run limit. Review Work performed for saved actions and the run status.',
          });
          return;
        }
        if (now - lastAgentActivityRef.current < AGENT_IDLE_TIMEOUT_MS) return;
        if (now - startedAt < AGENT_IDLE_TIMEOUT_MS) return;
        setLoading(false); setLiveSteps([]);
        toolInFlightRef.current = false;
        if (sessionId) api.getAgentRunLedger(sessionId).then(setRunLedger).catch(() => {});
        toast({
          variant: 'destructive',
          title: 'Timeout',
          description: 'No live update for 20 minutes. Review Work performed for the saved run status.',
        });
        appendAgentMessage({
          answer: 'No live update for 20 minutes. Review Work performed for saved actions and the run status.',
        });
      }, 15_000);
    } else if (loadingTimeoutRef.current) {
      clearInterval(loadingTimeoutRef.current); loadingTimeoutRef.current = null;
    }
    return () => { if (loadingTimeoutRef.current) clearInterval(loadingTimeoutRef.current); };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [loading, pendingConfirmation, agentRequestTimeoutMs, sessionId]);

  // ── Message helpers ───────────────────────────────────────────
  const appendAgentMessage = (payload: {
    answer: string; current_phase?: string; task_complete?: boolean;
    execution_trace_summary?: string; awaiting_approval?: boolean;
    approval_request?: Record<string, unknown>; awaiting_question?: boolean;
    question_request?: Record<string, unknown>;
    engagement_replay?: ReplayStep[];
    token_usage?: TokenUsage;
    cost_usd?: number;
  }) => {
    setMessages((prev) => [...prev, {
      id: `agent-${Date.now()}`, role: 'agent', content: payload.answer || '(No response)',
      phase: payload.current_phase, taskComplete: payload.task_complete,
      traceSummary: payload.execution_trace_summary, awaitingApproval: payload.awaiting_approval,
      approvalRequest: payload.approval_request, awaitingQuestion: payload.awaiting_question,
      questionRequest: payload.question_request,
    }]);
    if (payload.engagement_replay) setEngagementReplay(payload.engagement_replay);
    if (payload.token_usage) setReplayUsage(payload.token_usage);
    if (payload.cost_usd != null) setReplayCost(payload.cost_usd);
  };

  const sendViaWs = (msgObj: Record<string, unknown>): boolean => {
    if (wsRef.current?.readyState === WebSocket.OPEN && wsAuthenticatedRef.current) {
      wsRef.current.send(JSON.stringify(msgObj)); return true;
    }
    return false;
  };

  const waitForAgentSocket = async (ms = 5000): Promise<boolean> => {
    const deadline = Date.now() + ms;
    while (Date.now() < deadline) {
      if (wsRef.current?.readyState === WebSocket.OPEN && wsAuthenticatedRef.current) {
        return true;
      }
      if (wsFailCountRef.current >= 5) return false;
      await new Promise((r) => setTimeout(r, 150));
    }
    return Boolean(
      wsRef.current?.readyState === WebSocket.OPEN && wsAuthenticatedRef.current
    );
  };

  const applyPolledConversation = (conv: {
    messages?: { role: string; content: string }[];
    current_phase?: string;
    engagement_replay?: ReplayStep[];
    token_usage?: TokenUsage;
    cost_usd?: number;
  }) => {
    const agentMsg = [...(conv.messages || [])].reverse().find(
      (m) => m.role === 'agent',
    );
    appendAgentMessage({
      answer: agentMsg?.content || '(No response)',
      current_phase: conv.current_phase,
      engagement_replay: conv.engagement_replay,
      token_usage: conv.token_usage,
      cost_usd: conv.cost_usd,
    });
    loadConversations();
  };

  const isHttpTimeoutError = (err: unknown): boolean => {
    const ax = err as { response?: { status?: number }; code?: string; message?: string };
    return (
      ax?.response?.status === 504
      || ax?.code === 'ECONNABORTED'
      || /timed out/i.test(ax?.message || '')
    );
  };

  const pollAgentConversation = async (sid: string) => {
    const deadline = Date.now() + agentRequestTimeoutMs + 5 * 60_000;
    while (Date.now() < deadline) {
      if (stopRequestedRef.current) return null;
      await new Promise((r) => setTimeout(r, 2500));
      try {
        const conv = await api.getAgentConversation(sid);
        const agentMsg = [...(conv.messages || [])].reverse().find(
          (m: { role: string }) => m.role === 'agent',
        );
        if (agentMsg) return conv;
      } catch {
        /* keep polling — conversation row may lag the insert */
      }
    }
    throw new Error('The agent passed its configured run limit. Review Work performed for saved actions.');
  };

  const [planning, setPlanning] = useState(false);
  const planOrgRef = useRef<number | null>(null);

  /** The agent drafts a step plan for a goal; it renders as step cards
   *  the operator can trim and save as a workflow. Nothing runs. */
  const persistWorkflowPlan = (sid: string, planId: string, goal: string, state: WorkflowPlanState) => {
    api.saveWorkflowPlanMessage(sid, planId, {
      goal,
      organization_id: state.organizationId,
      plan: state.plan,
      warnings: state.warnings,
      saved_workflow_id: state.savedWorkflowId,
    })
      .then(() => loadConversations())
      .catch((err: unknown) => toast({
        variant: 'destructive', title: 'Plan not saved to this chat',
        description: getApiErrorMessage(err as Error),
      }));
  };

  const draftWorkflowPlan = async (goal: string) => {
    if (refuseViewer()) return;
    goal = goal.trim();
    if (!goal || planning) return;
    const sid = sessionId || crypto.randomUUID();
    if (!sessionId) setSessionId(sid);
    setMessages((prev) => [...prev, { id: `user-${Date.now()}`, role: 'user', content: `Plan a workflow: ${goal}` }]);
    setQuestion('');
    setPlanning(true);
    try {
      if (planOrgRef.current == null) {
        const orgs = await api.getOrganizations();
        planOrgRef.current = orgs?.[0]?.id ?? null;
      }
      const res = await api.draftWorkflowPlan(goal, planOrgRef.current ?? undefined);
      const planId = crypto.randomUUID();
      const state: WorkflowPlanState = { plan: res.plan, warnings: res.warnings || [], organizationId: res.organization_id };
      setMessages((prev) => [...prev, {
        id: `plan-${planId}`, role: 'agent', content: '', planId, planGoal: goal, workflowPlan: state,
      }]);
      persistWorkflowPlan(sid, planId, goal, state);
    } catch (err: unknown) {
      setMessages((prev) => [...prev, {
        id: `plan-err-${Date.now()}`, role: 'agent',
        content: `Could not draft a workflow plan: ${getApiErrorMessage(err as Error)}`,
      }]);
    } finally {
      setPlanning(false);
    }
  };

  const updateWorkflowPlan = (message: Message, next: WorkflowPlanState) => {
    setMessages((prev) => prev.map((m) => (m.id === message.id ? { ...m, workflowPlan: next } : m)));
    if (sessionId && message.planId) persistWorkflowPlan(sessionId, message.planId, message.planGoal || '', next);
  };

  const handleUpload = async (files: FileList | null) => {
    if (!files?.length) return;
    const sid = sessionId || crypto.randomUUID();
    if (!sessionId) setSessionId(sid);
    setUploading(true);
    try {
      for (const file of Array.from(files).slice(0, 10 - attachments.length)) {
        const saved = await api.uploadAgentWorkspaceFile(sid, file);
        setAttachments((prev) => [...prev.filter((a) => a.path !== saved.path), saved]);
      }
    } catch (err: unknown) {
      toast({ variant: 'destructive', title: 'Upload refused', description: getApiErrorMessage(err as Error, 'Upload failed') });
    } finally {
      setUploading(false);
      if (uploadInputRef.current) uploadInputRef.current.value = '';
    }
  };

  const pickMention = (item: MentionResult) => {
    setQuestion((prev) => insertMention(prev, item.label));
    setMentionRefs((prev) => (prev.some((m) => m.type === item.type && m.id === item.id) || prev.length >= 10
      ? prev : [...prev, item]));
  };

  const mentionQuery = !loading && mode !== 'pilot' ? mentionQueryOf(question) : null;

  const handleSend = async () => {
    if (refuseViewer()) return;
    const q = question.trim();
    const planGoal = q.match(/^\/workflow\b\s*([\s\S]*)$/i);
    if (planGoal && !loading) {
      if (planGoal[1].trim()) void draftWorkflowPlan(planGoal[1]);
      else toast({ title: 'Describe the workflow', description: 'e.g. /workflow find exposed admin panels and open tickets for their owners' });
      return;
    }
    const usePreset = mode !== 'pilot' && selectedPlaybookId !== 'custom';
    if (!usePreset && !q) return;
    if (!loading && mode === 'pilot' && pilotStatus?.ready !== true) {
      toast({ variant: 'destructive', title: 'Pilot controls unavailable',
        description: 'Wait for the worker egress and shared request gate to be ready.' });
      return;
    }
    if (!loading && mode === 'pilot' && !target.trim()) {
      toast({ variant: 'destructive', title: 'Pilot preflight incomplete',
        description: 'Enter one FQDN or HTTPS URL with a public IP.' });
      return;
    }

    const sid = sessionId || crypto.randomUUID();

    if (loading) {
      if (!q) return;
      setMessages((prev) => [...prev, {
        id: `steer-${Date.now()}`,
        role: 'user',
        content: `Steer: ${q}`,
      }]);
      setQuestion('');
      const sent = sendViaWs({ type: 'steer', message: q });
      if (!sent) {
        try {
          await api.steerAgentRun(sid, q);
          toast({ title: 'Steer queued', description: 'The agent will pick this up on the next think turn.' });
        } catch (err: unknown) {
          toast({ variant: 'destructive', title: 'Steer failed', description: getApiErrorMessage(err as Error) });
        }
      }
      return;
    }

    const bodyReplayPaths = mode === 'pilot' ? [] : bodyReplayPathsText.split(/[\n,]/).map((value) => value.trim()).filter(Boolean);
    const storedXssCleanupPaths = mode === 'pilot' ? [] : storedXssCleanupPathsText.split(/[\n,]/).map((value) => value.trim()).filter(Boolean);
    const ownerOnlyResources = (mode === 'pilot' ? [] : ownerOnlyText.split('\n').filter(Boolean)).map((line) => {
      const [resource, owner, other, ...extra] = line.split('|').map((value) => value.trim());
      return { target: resource, owner_identity: owner, other_identity: other, valid: !extra.length && Boolean(resource && owner && other) };
    });
    if (bodyReplayPaths.length > 8 || storedXssCleanupPaths.length > 8 || ownerOnlyResources.length > 8 || ownerOnlyResources.some((row) => !row.valid)) {
      toast({ variant: 'destructive', title: 'Invalid assessment policy',
        description: 'Use at most eight POST paths, eight stored XSS cleanup paths, and eight owner-only lines in URL | owner | other format.' });
      return;
    }
    const assessmentPolicy = bodyReplayPaths.length || storedXssCleanupPaths.length || ownerOnlyResources.length || authLoginPath.trim()
      ? { body_replay_paths: bodyReplayPaths,
          stored_xss_cleanup_paths: storedXssCleanupPaths,
          auth_login_path: authLoginPath.trim() || undefined,
          owner_only_resources: ownerOnlyResources.map((row) => ({
            target: row.target, owner_identity: row.owner_identity, other_identity: row.other_identity,
          })) }
      : undefined;

    if (!sessionId) setSessionId(sid);

    const displayContent = mode === 'pilot'
      ? `${q}\nTarget: ${target.trim()}`
      : usePreset
      ? `${playbooks.find((p) => p.id === selectedPlaybookId)?.name ?? selectedPlaybookId}${target.trim() ? ` — ${target.trim()}` : ''}${q ? `\nOperator note: ${q}` : ''}`
      : q;

    setMessages((prev) => [...prev, { id: `user-${Date.now()}`, role: 'user', content: displayContent }]);
    setQuestion('');
    setUrlPrefilled(false); activeRunIdRef.current = null; setLoading(true); setLiveSteps([]);
    stopRequestedRef.current = false;

    try {
      if (pendingAnswer && sid) {
        setPendingAnswer(false);
        const sent = sendViaWs({ type: 'answer', answer: q || displayContent });
        if (!sent) {
          const data = await api.answerAgentQuestion(sid, q || displayContent);
          setLoading(false); appendAgentMessage(data);
          if (typeof data.warning === 'string' && data.warning.trim()) {
            toast({ title: 'AI provider degraded', description: data.warning });
          }
          if (data.awaiting_question) setPendingAnswer(true);
          loadConversations();
        }
      } else {
        const wsMsg: Record<string, unknown> = { type: 'query', question: mode === 'pilot' ? displayContent : (usePreset ? displayContent : q), mode };
        const contextFiles = mode !== 'pilot' ? attachments.map((a) => a.path) : [];
        const contextMentions = mode !== 'pilot' ? mentionRefs.map((m) => ({ type: m.type, id: m.id })) : [];
        if (contextFiles.length) wsMsg.attachments = contextFiles;
        if (contextMentions.length) wsMsg.mentions = contextMentions;
        setAttachments([]);
        setMentionRefs([]);
        if (mode === 'pilot') wsMsg.pilot = { target: target.trim() };
        if (mode === 'agent' && assessmentMode === 'deep') wsMsg.assessment_mode = 'deep';
        if (mode !== 'pilot' && assessmentPolicy) wsMsg.assessment_policy = assessmentPolicy;
        if (mode !== 'pilot' && target.trim()) wsMsg.target = target.trim();
        if (usePreset) wsMsg.playbook_id = selectedPlaybookId;
        const chainForRun = llmChain;
        if (chainForRun) {
          wsMsg.llm_profile_ids = chainForRun.ids;
          wsMsg.llm_rotate = chainForRun.rotate;
          if (chainForRun.rotation) wsMsg.llm_rotation = chainForRun.rotation;
          setLlmChain(null);
        }
        if (pendingLoadSessionId) {
          wsMsg.load_session_id = pendingLoadSessionId;
          setPendingLoadSessionId(null);
        }
        const templateForRun = launchTemplateId;
        const targetlessForRun = launchTargetless;
        if (templateForRun) wsMsg.template_id = templateForRun;
        if (targetlessForRun) wsMsg.targetless = true;
        setLaunchTemplateId(null);
        setLaunchTargetless(false);
        await waitForAgentSocket(5000);
        const sent = sendViaWs(wsMsg);
        if (!sent) {
          const data = await api.queryAgent(mode === 'pilot' ? displayContent : (usePreset ? displayContent : q), sid, {
            ...(usePreset ? { playbookId: selectedPlaybookId } : {}),
            ...(mode !== 'pilot' && target.trim() ? { target: target.trim() } : {}),
            mode,
            ...(mode === 'agent' && assessmentMode === 'deep' ? { assessmentMode: 'deep' as const } : {}),
            ...(mode === 'pilot' ? { pilot: { target: target.trim() } } : {}),
            ...(mode !== 'pilot' ? { assessmentPolicy } : {}),
            ...(pendingLoadSessionId ? { loadSessionId: pendingLoadSessionId } : {}),
            ...(chainForRun ? { llmProfileIds: chainForRun.ids, llmRotate: chainForRun.rotate, llmRotation: chainForRun.rotation } : {}),
            ...(templateForRun ? { templateId: templateForRun } : {}),
            ...(targetlessForRun ? { targetless: true } : {}),
            ...(contextFiles.length ? { attachments: contextFiles } : {}),
            ...(contextMentions.length ? { mentions: contextMentions } : {}),
          });
          setPendingLoadSessionId(null);
          if (data.session_id) setSessionId(data.session_id);
          const waitSid = data.session_id || sid;
          if (
            data.running
            || (
              !data.answer
              && !data.error
              && !data.task_complete
              && !data.awaiting_approval
              && !data.awaiting_question
            )
          ) {
            toast({
              title: 'Hunt running',
              description: 'REST fallback — progress appears in Work performed and tool approvals are polled. A Live badge means WebSocket is working.',
            });
            const conv = await pollAgentConversation(waitSid);
            setLoading(false);
            if (!conv) return;
            applyPolledConversation(conv);
            return;
          }
          setLoading(false);
          appendAgentMessage(data);
          if (typeof data.warning === 'string' && data.warning.trim()) {
            toast({ title: 'AI provider degraded', description: data.warning });
          }
          if (data.awaiting_question) setPendingAnswer(true);
          if (data.error) toast({ variant: 'destructive', title: 'Agent error', description: data.error });
          if (typeof data.cost_usd === 'number') setLiveCost(data.cost_usd);
          if (typeof data.price_limit_usd === 'number') setSpendLimit(data.price_limit_usd);
          loadConversations();
        }
      }
    } catch (err: unknown) {
      if (stopRequestedRef.current) {
        setLoading(false);
        return;
      }
      if (isHttpTimeoutError(err) && sid) {
        toast({
          title: 'Hunt may still be running',
          description: 'The proxy closed the HTTP request. Waiting on this session instead of failing.',
        });
        try {
          const conv = await pollAgentConversation(sid);
          setLoading(false);
          if (!conv) return;
          applyPolledConversation(conv);
          return;
        } catch (pollErr: unknown) {
          setLoading(false);
          const msg = getApiErrorMessage(pollErr as Error, 'Hunt did not finish');
          toast({ variant: 'destructive', title: 'Error', description: msg });
          appendAgentMessage({ answer: `Error: ${msg}` });
          return;
        }
      }
      setLoading(false);
      const msg = getApiErrorMessage(err as Error, 'Failed to send');
      toast({ variant: 'destructive', title: 'Error', description: msg });
      appendAgentMessage({ answer: `Error: ${msg}` });
    }
  };

  const handleCompact = async () => {
    if (refuseViewer()) return;
    const sid = sessionId;
    if (!sid) return;
    const sent = sendViaWs({ type: 'compact' });
    if (!sent) {
      try {
        await api.compactAgentRun(sid);
        toast({ title: 'Compact queued', description: 'Older steps will be summarized on the next think turn.' });
      } catch (err: unknown) {
        toast({ variant: 'destructive', title: 'Compact failed', description: getApiErrorMessage(err as Error) });
      }
    }
  };

  const applyHuntAsContext = async (sourceSessionId: string) => {
    const sid = sessionId;
    if (!sid || sourceSessionId === sid) {
      toast({ title: 'Already this session', description: 'Open a new conversation first, then load this hunt as context.' });
      return;
    }
    if (loading) {
      const sent = sendViaWs({ type: 'load', source_session_id: sourceSessionId });
      if (!sent) {
        try {
          await api.loadPriorHunt(sid, sourceSessionId);
        } catch (err: unknown) {
          toast({ variant: 'destructive', title: 'Load failed', description: getApiErrorMessage(err as Error) });
          return;
        }
      }
      toast({ title: 'Prior hunt queued', description: 'The agent will use that session as context on the next think turn.' });
      return;
    }
    setPendingLoadSessionId(sourceSessionId);
    toast({ title: 'Will load as context', description: 'The next Send will inject a compact brief from that hunt.' });
  };

  useEffect(() => {
    if (!sessionId) { setTurbo(false); return; }
    let active = true;
    api.getAgentTurbo(sessionId)
      .then(state => { if (active) setTurbo(Boolean(state?.enabled)); })
      .catch(() => { if (active) setTurbo(false); });
    return () => { active = false; };
  }, [sessionId]);

  const handleTurbo = async () => {
    if (refuseViewer()) return;
    if (!sessionId || turboBusy) return;
    const next = !turbo;
    setTurboBusy(true);
    try {
      const state = await api.setAgentTurbo(sessionId, next);
      setTurbo(Boolean(state.enabled));
      toast({
        title: state.enabled ? 'Turbo on' : 'Turbo off',
        description: state.enabled
          ? `Approval requests in this run are accepted automatically and recorded as turbo. ${state.never_auto}`
          : 'Approval requests wait for an operator again.',
      });
    } catch (e) {
      toast({ variant: 'destructive', title: 'Could not change turbo', description: getApiErrorMessage(e) });
    } finally {
      setTurboBusy(false);
    }
  };

  const decideAllPending = async (approved: boolean) => {
    if (!sessionId) return;
    setConfirmBusy(true);
    try {
      const result = await api.batchDecideAgentConfirmations({
        session_id: sessionId, approved, reason: approved ? 'Approved in batch' : 'Denied in batch',
      });
      setPendingConfirmation(null);
      setPendingCount(0);
      toast({
        title: approved ? 'Approved all' : 'Denied all',
        description: `${(result.decided || []).length} request(s) ${approved ? 'approved' : 'denied'}.`,
      });
    } catch (e) {
      toast({ variant: 'destructive', title: 'Batch decision failed', description: getApiErrorMessage(e) });
    } finally {
      setConfirmBusy(false);
    }
  };

  const handleStop = async () => {
    if (!loading) return;
    if (refuseViewer()) return;
    stopRequestedRef.current = true;
    const sid = sessionId;
    const sent = sendViaWs({ type: 'stop' });
    if (!sent && sid) {
      try {
        await api.stopAgentRun(sid);
      } catch {
        /* backend may already have finished; UI still unblocks */
      }
      toast({ title: 'Stopped', description: 'Cancelling the agent run so it stops spending tokens.' });
    }
    setLoading(false);
    setLiveSteps([]);
    toolInFlightRef.current = false;
  };

  // ── Auto-start (deep link with ?autostart=1) ───────────────────
  useEffect(() => {
    if (!pendingAutostart || autostartFiredRef.current) return;
    if (mode === 'pilot') { setPendingAutostart(false); return; }
    if (!agentAvailable || loading) return;
    const ready = selectedPlaybookId !== 'custom' || question.trim().length > 0;
    if (!ready) return;

    const fire = () => {
      if (autostartFiredRef.current) return;
      autostartFiredRef.current = true;
      setPendingAutostart(false);
      handleSend();
    };
    // Prefer the WebSocket (streams progress, no timeout). If it hasn't
    // authenticated shortly, fall back to whatever connection is up.
    if (connectionMode === 'websocket') { fire(); return; }
    const t = setTimeout(fire, 15000);
    return () => clearTimeout(t);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [pendingAutostart, agentAvailable, loading, connectionMode, selectedPlaybookId, question, mode]);

  const handleApprove = async (decision: 'approve' | 'modify' | 'abort', modification?: string) => {
    if (refuseViewer()) return;
    if (!sessionId || loading) return;
    activeRunIdRef.current = null; setLoading(true); setLiveSteps([]); setShowModifyInput(false); setModifyInput('');
    const sent = sendViaWs({ type: 'approval', decision, modification });
    if (!sent) {
      try {
        const data = await api.approveAgent(sessionId, decision, modification);
        setLoading(false); appendAgentMessage(data);
        if (data.awaiting_question) setPendingAnswer(true);
        loadConversations();
      } catch (err: unknown) {
        setLoading(false);
        toast({ variant: 'destructive', title: 'Error', description: getApiErrorMessage(err as Error) });
      }
    }
  };

  const loadConversation = async (sid: string) => {
    try {
      const data = await api.getAgentConversation(sid);
      setSessionId(sid);
      const restored: Message[] = (data.messages || []).map((m: StoredMessage, i: number) => {
        const wp = m.workflow_plan;
        if (wp && m.plan_id) {
          const prevUser = data.messages[i - 1] as StoredMessage | undefined;
          return {
            id: `plan-${m.plan_id}`, role: 'agent' as const, content: m.content,
            planId: m.plan_id,
            planGoal: prevUser?.content?.replace(/^Plan a workflow:\s*/, '') || '',
            workflowPlan: {
              plan: wp.plan, warnings: wp.warnings || [], organizationId: wp.organization_id,
              savedWorkflowId: wp.saved_workflow_id ?? undefined,
            },
          };
        }
        return {
          id: `${m.role}-${i}`, role: m.role as MessageRole, content: m.content,
          phase: m.role === 'agent' ? data.current_phase : undefined,
        };
      });
      setMessages(restored); setPendingAnswer(false);
      setEngagementReplay((data.engagement_replay as ReplayStep[]) || []);
      setReplayUsage((data.token_usage as TokenUsage) || null);
      setReplayCost(typeof data.cost_usd === 'number' ? data.cost_usd : null);
      api.getAgentRunLedger(sid).then(setRunLedger).catch(() => setRunLedger(null));
      api.getAgentSessionChain(sid, true).then(setChainData).catch(() => setChainData(null));
    } catch {
      toast({ variant: 'destructive', title: 'Error', description: 'Could not load conversation' });
    }
  };

  // Deep link: /agent?session=<id> opens that run (used by findings grouping).
  const deepLinkedSession = useRef<string | null>(null);
  useEffect(() => {
    const sid = searchParams.get('session');
    if (!sid || deepLinkedSession.current === sid) return;
    deepLinkedSession.current = sid;
    loadConversation(sid);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [searchParams]);

  const togglePin = async (c: ConversationSummary) => {
    try {
      await api.updateAgentConversation(c.session_id, { pinned: !c.pinned });
      loadConversations();
    } catch {
      toast({ variant: 'destructive', title: 'Error', description: 'Could not update conversation' });
    }
  };

  const saveRename = async () => {
    if (!renaming || !renaming.title.trim()) { setRenaming(null); return; }
    try {
      await api.updateAgentConversation(renaming.sid, { title: renaming.title.trim() });
      setRenaming(null);
      loadConversations();
    } catch {
      toast({ variant: 'destructive', title: 'Error', description: 'Could not rename conversation' });
    }
  };

  const setRunCategory = async (sid: string, value: string) => {
    try {
      await api.updateAgentConversation(sid, value === 'none' ? { clear_category: true } : { category_id: Number(value) });
      loadConversations();
    } catch {
      toast({ variant: 'destructive', title: 'Error', description: 'Could not set the category' });
    }
  };

  const addRunCategory = async () => {
    const name = window.prompt('New run category name');
    if (!name || !name.trim()) return;
    try {
      const cat = await api.createRunCategory({ name: name.trim() });
      setRunCategories((prev) => [...prev, cat].sort((a, b) => a.name.localeCompare(b.name)));
    } catch {
      toast({ variant: 'destructive', title: 'Error', description: 'Could not create the category (name in use?)' });
    }
  };

  const toggleSelected = (sid: string) => setSelectedRuns((prev) => {
    const next = new Set(prev);
    if (next.has(sid)) next.delete(sid); else next.add(sid);
    return next;
  });

  const batchDeleteSelected = async () => {
    const ids = Array.from(selectedRuns);
    if (!ids.length || !window.confirm(`Delete ${ids.length} conversation(s) and their work records?`)) return;
    try {
      const res = await api.batchDeleteAgentConversations(ids);
      setSelectedRuns(new Set());
      if (sessionId && res.deleted.includes(sessionId)) startNewConversation();
      toast({
        title: `Deleted ${res.deleted.length}`,
        description: res.refused.length ? `${res.refused.length} refused (running or not yours)` : undefined,
      });
      loadConversations();
    } catch {
      toast({ variant: 'destructive', title: 'Error', description: 'Batch delete failed' });
    }
  };

  const batchStopSelected = async () => {
    const ids = Array.from(selectedRuns);
    if (!ids.length) return;
    try {
      const res = await api.batchStopAgentSessions(ids);
      toast({ title: `Stopped ${res.stopped.length}`, description: `${res.not_running.length} were not running` });
      loadConversations();
    } catch {
      toast({ variant: 'destructive', title: 'Error', description: 'Batch stop failed' });
    }
  };

  const deleteConversation = async (sid: string) => {
    try {
      await api.deleteAgentConversation(sid);
      setConversations((prev) => prev.filter((c) => c.session_id !== sid));
      if (sessionId === sid) startNewConversation();
    } catch {
      toast({ variant: 'destructive', title: 'Error', description: 'Could not delete conversation' });
    }
  };

  const startNewConversation = () => {
    setMessages([]); setPendingAnswer(false); setLiveSteps([]); setChainData(null);
    setRunLedger(null);
    setEngagementReplay([]); setReplayUsage(null); setReplayCost(null);
    setShowModifyInput(false); setModifyInput('');
    setLiveCost(null); setPendingLoadSessionId(null);
    if (wsRef.current) {
      const ws = wsRef.current;
      wsRef.current = null;
      ws.close();
    }
    wsAuthenticatedRef.current = false; wsFailCountRef.current = 0;
    setSessionId(crypto.randomUUID()); setConnectionMode('connecting');
  };

  // ── Oracle functions ─────────────────────────────────────────
  const loadFindings = useCallback(async () => {
    setFindingsLoading(true);
    try { const data = await api.oracleGetFindings(); setFindings(data?.findings ?? []); }
    catch { /* silently fail */ }
    finally { setFindingsLoading(false); }
  }, []);

  useEffect(() => { loadFindings(); }, [loadFindings]);

  const handleCveLookup = async () => {
    const raw = cveLookupId.trim().toUpperCase();
    if (!raw) return;
    if (!/^CVE-\d{4}-\d{4,7}$/.test(raw)) { setCveLookupError('Please enter a CVE id in the form CVE-YYYY-NNNN.'); return; }
    setCveLookupError(null); setCveLookupLoading(true); setCveLookupStatus('Fetching CVE intelligence…');
    const slowTimer = setTimeout(() => setCveLookupStatus('Ingesting this CVE on demand (first lookup may take 30–60s)…'), 5000);
    try {
      const data = await api.oracleCveLookup(raw);
      setCveLookup(data);
    } catch (err: unknown) {
      const msg = (err as { response?: { data?: { detail?: string } }; message?: string })?.response?.data?.detail
        ?? (err as { message?: string })?.message ?? 'Oracle is unavailable.';
      setCveLookupError(msg); setCveLookup(null);
      toast({ variant: 'destructive', title: 'CVE lookup failed', description: msg });
    } finally {
      clearTimeout(slowTimer); setCveLookupStatus(null); setCveLookupLoading(false);
    }
  };

  const sendOpesQuestion = async (suggestion?: string) => {
    const text = (suggestion ?? opesQuestion).trim();
    if (!text || opesLoading) return;
    const history = opesMessages
      .filter((message, index) => !message.error && !(message.role === 'user' && opesMessages[index + 1]?.error))
      .slice(-6)
      .map(({ role, content }) => ({ role, content }));
    setOpesMessages((current) => [...current, { id: crypto.randomUUID(), role: 'user', content: text }]);
    setOpesQuestion('');
    setOpesLoading(true);
    try {
      const result = await api.oracleChat(text, history);
      setOpesMessages((current) => [...current, {
        id: crypto.randomUUID(), role: 'assistant',
        content: result.answer?.trim() || 'OPES did not return an answer. Please try again.',
      }]);
    } catch (err) {
      setOpesMessages((current) => [...current, {
        id: crypto.randomUUID(), role: 'assistant', error: true,
        content: getApiErrorMessage(err, 'OPES is unavailable right now. Please try again.'),
      }]);
    } finally {
      setOpesLoading(false);
    }
  };

  const filteredFindings = findings.filter((f) => filterCat === 'all' || f.opes.category === filterCat);
  const countByCategory = (cat: string) => findings.filter((f) => f.opes.category === cat).length;

  // ── Render helpers ────────────────────────────────────────────
  const connectionBadge = () => {
    switch (connectionMode) {
      case 'websocket':  return <Badge variant="outline" className="text-green-500 border-green-500 gap-1 text-xs"><Wifi className="h-3 w-3" /> Live</Badge>;
      case 'rest':       return <Badge variant="outline" className="text-yellow-500 border-yellow-500 gap-1 text-xs"><WifiOff className="h-3 w-3" /> REST</Badge>;
      case 'connecting': return <Badge variant="outline" className="text-muted-foreground gap-1 text-xs"><Loader2 className="h-3 w-3 animate-spin" /> Connecting</Badge>;
      default:           return <Badge variant="outline" className="text-red-500 border-red-500 gap-1 text-xs"><WifiOff className="h-3 w-3" /> Offline</Badge>;
    }
  };

  // Neo-style live step timeline — accumulates all agent steps as they stream in
  const renderLiveSteps = () => {
    if (!loading && liveSteps.length === 0) return null;

    const toolStepCount = liveSteps.filter(s => s.type === 'tool_start').length;
    const completedCount = liveSteps.filter(s => s.type === 'tool_complete' && s.success).length;
    const latestStep = liveSteps[liveSteps.length - 1];

    return (
      <div className="rounded-lg border border-primary/20 bg-primary/5 overflow-hidden">
        {/* Header bar */}
        <div className="flex items-center gap-2 px-3 py-2 border-b border-primary/20 bg-primary/10">
          <Loader2 className="h-3.5 w-3.5 animate-spin text-primary shrink-0" />
          <span className="text-xs font-semibold text-primary">Agent working</span>
          {(liveCost != null || (spendLimit != null && spendLimit > 0)) && (
            <span className="flex items-center gap-0.5 text-[10px] font-mono tabular-nums text-muted-foreground">
              <DollarSign className="h-3 w-3" />
              ${(liveCost ?? 0).toFixed(3)}
              {spendLimit != null && spendLimit > 0 ? ` / $${spendLimit.toFixed(2)}` : ''}
            </span>
          )}
          {liveSteps.length > 0 && (
            <div className="flex items-center gap-3 text-[10px] text-muted-foreground">
              {toolStepCount > 0 && (
                <span className="flex items-center gap-1">
                  <Terminal className="h-3 w-3" /> {completedCount}/{toolStepCount} tools
                </span>
              )}
              <span>{liveSteps.filter(s => s.type === 'thinking').length} thoughts</span>
            </div>
          )}
          <Button
            type="button"
            size="sm"
            variant="outline"
            disabled={!sessionId || turboBusy || viewerOnly}
            className={`h-6 px-2 text-[11px] ml-auto shrink-0 ${turbo
              ? 'border-amber-500/60 text-amber-300 bg-amber-500/10 hover:bg-amber-500/20'
              : ''}`}
            onClick={handleTurbo}
            title={turbo
              ? 'Turbo is on: approval requests in this run are accepted automatically. Click to turn off.'
              : 'Turbo: accept this run\'s approval requests automatically (RoE, DELETE and protected tools still wait).'}
          >
            <Zap className="h-3 w-3 mr-1" />
            {turbo ? 'Turbo on' : 'Turbo'}
          </Button>
          <Button
            type="button"
            size="sm"
            variant="outline"
            className="h-6 px-2 text-[11px] shrink-0"
            onClick={handleCompact}
            disabled={viewerOnly}
            title="Compact older steps"
          >
            <Minimize2 className="h-3 w-3 mr-1" />
            Compact
          </Button>
          <Button
            type="button"
            size="sm"
            variant="outline"
            className="h-6 px-2 text-[11px] shrink-0 border-red-500/40 text-red-400 hover:bg-red-500/10 hover:text-red-300"
            onClick={handleStop}
            disabled={viewerOnly}
          >
            <Square className="h-3 w-3 fill-current mr-1" />
            Stop
          </Button>
        </div>

        {/* Step feed */}
        <div className="max-h-[220px] overflow-y-auto">
          {liveSteps.length === 0 && (
            <div className="flex items-center gap-2 px-3 py-2.5 text-muted-foreground">
              <Loader2 className="h-3.5 w-3.5 animate-spin shrink-0" />
              <span className="text-xs">Initialising…</span>
            </div>
          )}
          {liveSteps.map((step, i) => {
            const isLatest = i === liveSteps.length - 1;
            const isPast = !isLatest;
            return (
              <div
                key={i}
                className={cn(
                  'flex items-start gap-2.5 px-3 py-2 border-b border-border/40 last:border-b-0',
                  isLatest ? 'bg-muted/50' : 'opacity-50'
                )}
              >
                {/* Step icon */}
                <div className="mt-0.5 shrink-0">
                  {step.type === 'thinking' && (
                    isLatest
                      ? <Brain className="h-3.5 w-3.5 text-blue-400 animate-pulse" />
                      : <Brain className="h-3.5 w-3.5 text-blue-400/60" />
                  )}
                  {step.type === 'tool_start' && (
                    isLatest
                      ? <Terminal className="h-3.5 w-3.5 text-violet-400 animate-pulse" />
                      : <Terminal className="h-3.5 w-3.5 text-violet-400/60" />
                  )}
                  {step.type === 'tool_complete' && (
                    step.success
                      ? <CheckCircle className="h-3.5 w-3.5 text-green-500" />
                      : <AlertCircle className="h-3.5 w-3.5 text-red-500" />
                  )}
                </div>

                {/* Step content */}
                <div className="flex-1 min-w-0">
                  {step.type === 'thinking' && (
                    <>
                      <div className="flex items-center gap-1.5 flex-wrap">
                        <span className="text-[11px] font-semibold text-foreground/80">
                          {step.iteration != null ? `Step ${step.iteration}` : 'Thinking'}
                        </span>
                        {step.phase && (
                          <Badge variant="outline" className="text-[9px] h-4 px-1.5" style={{ borderColor: '#6366f1', color: '#6366f1' }}>
                            {step.phase.replace(/_/g, ' ')}
                          </Badge>
                        )}
                      </div>
                      {step.thought && (
                        <p className="text-[11px] text-muted-foreground mt-0.5 line-clamp-2 leading-relaxed">
                          {step.thought}
                        </p>
                      )}
                    </>
                  )}
                  {step.type === 'tool_start' && (
                    <div className="flex items-center gap-1.5 flex-wrap">
                      <span className="text-[11px] text-foreground/70">Running</span>
                      <code className="text-[10px] bg-muted px-1.5 py-0.5 rounded font-mono text-violet-300">
                        {step.tool_name}
                      </code>
                    </div>
                  )}
                  {step.type === 'tool_complete' && (
                    <>
                      <div className="flex items-center gap-1.5 flex-wrap">
                        <code className="text-[10px] bg-muted px-1.5 py-0.5 rounded font-mono text-foreground/80">
                          {step.tool_name}
                        </code>
                        <span className={cn('text-[11px]', step.success ? 'text-green-400' : 'text-red-400')}>
                          {step.success ? 'completed' : 'failed'}
                        </span>
                      </div>
                      {step.output_summary && (
                        <p className="text-[10px] text-muted-foreground mt-0.5 line-clamp-1">
                          {step.output_summary}
                        </p>
                      )}
                    </>
                  )}
                </div>
              </div>
            );
          })}
        </div>

        {/* Latest step highlight at bottom if loading */}
        {loading && latestStep && (
          <div className="px-3 py-1.5 bg-muted/30 border-t border-primary/20 flex items-center gap-1.5">
            <Zap className="h-3 w-3 text-primary shrink-0" />
            <span className="text-[10px] text-muted-foreground truncate">
              {latestStep.type === 'thinking' && latestStep.thought
                ? latestStep.thought
                : latestStep.type === 'tool_start'
                ? `Running ${latestStep.tool_name}…`
                : latestStep.type === 'tool_complete'
                ? `${latestStep.tool_name} ${latestStep.success ? 'done' : 'failed'}`
                : 'Working…'
              }
            </span>
          </div>
        )}
      </div>
    );
  };

  // ── Agent picker (one header control, Open WebUI style) ─────
  type AgentKey = 'prowl' | 'pilot' | 'assist' | 'cve' | 'opes';
  const AGENTS: { key: AgentKey; label: string; hint: string }[] = [
    { key: 'prowl', label: 'Prowl', hint: 'Autonomous assessment of a target' },
    { key: 'pilot', label: 'Prowl · bounded pilot', hint: 'Anonymous, rate-limited first pass' },
    { key: 'assist', label: 'Assist', hint: 'Questions about your attack surface' },
    { key: 'cve', label: 'CVE lookup', hint: 'Exploitation evidence for one CVE' },
    { key: 'opes', label: 'OPES', hint: 'Prioritised open CVE findings' },
  ];
  const agentKey: AgentKey = activeTab === 'cve' ? 'cve' : activeTab === 'opes' ? 'opes'
    : mode === 'pilot' ? 'pilot' : mode === 'assist' ? 'assist' : 'prowl';
  const selectAgent = (value: string) => {
    const key = value as AgentKey;
    if (key === 'cve' || key === 'opes') { handleTabChange(key); return; }
    if (activeTab !== 'chat') handleTabChange('chat');
    const nextMode = key === 'prowl' ? 'agent' : key;
    if (nextMode === mode) return;
    if ((messages.length || pendingLoadSessionId) && (nextMode === 'pilot' || mode === 'pilot')) {
      startNewConversation();
    }
    setMode(nextMode);
    if (nextMode === 'pilot') setSelectedPlaybookId('custom');
  };
  const hasRun = activeTab === 'chat' && !!(runLedger?.run_id || capabilityMap || engagementReplay.length);
  const panelOpen = hasRun && showRunPanel;

  // ── Render ────────────────────────────────────────────────────
  return (
    <MainLayout>
      <div className="flex h-full min-h-0">
        {/* ── Left sidebar: conversations ── */}
        {showHistory && (
          <aside className="hidden w-64 shrink-0 flex-col border-r bg-muted/20 md:flex" aria-label="Conversations">
            <div className="p-3">
              <Button variant="outline" className="w-full justify-start gap-2" onClick={() => { if (activeTab !== 'chat') handleTabChange('chat'); startNewConversation(); }}>
                <Plus className="h-4 w-4" /> New chat
              </Button>
            </div>
            <div className="flex items-center gap-1.5 px-4 pb-1 text-[11px] font-medium uppercase tracking-wide text-muted-foreground">
              <History className="h-3 w-3" /> History
              <Link href="/agent/automation" className="ml-auto normal-case tracking-normal hover:text-foreground" title="Templates, triggers and archives">
                <Settings2 className="h-3 w-3" />
              </Link>
            </div>
            <div className="flex items-center gap-1 px-3 pb-1">
              <Select value={categoryFilter} onValueChange={setCategoryFilter}>
                <SelectTrigger className="h-7 flex-1 text-xs" aria-label="Filter by category"><SelectValue /></SelectTrigger>
                <SelectContent>
                  <SelectItem value="all">All categories</SelectItem>
                  <SelectItem value="none">Uncategorized</SelectItem>
                  {runCategories.map((cat) => <SelectItem key={cat.id} value={String(cat.id)}>{cat.name}</SelectItem>)}
                </SelectContent>
              </Select>
              <Button variant="ghost" size="icon" className="h-7 w-7" title="New category" onClick={addRunCategory}>
                <Plus className="h-3 w-3" />
              </Button>
            </div>
            {selectedRuns.size > 0 && (
              <div className="flex items-center gap-1 px-3 pb-1 text-[11px]">
                <span className="flex-1 text-muted-foreground">{selectedRuns.size} selected</span>
                <Button variant="outline" size="sm" className="h-6 px-2 text-[11px]" onClick={batchStopSelected}>Stop</Button>
                <Button variant="outline" size="sm" className="h-6 px-2 text-[11px]" onClick={batchDeleteSelected}>Delete</Button>
                <BatchRunActions sessionIds={Array.from(selectedRuns)} categories={runCategories} onDone={loadConversations} />
                <Button variant="ghost" size="sm" className="h-6 px-2 text-[11px]" onClick={() => setSelectedRuns(new Set())}>Clear</Button>
              </div>
            )}
            <div className="flex-1 space-y-0.5 overflow-y-auto px-2 pb-3">
  {conversations.length === 0 && <p className="text-xs text-muted-foreground p-2">No conversations yet.</p>}
  {conversations.map((c) => (
    <div
      key={c.session_id}
      className={`group flex items-center gap-1.5 rounded-md px-2 py-1.5 cursor-pointer text-sm hover:bg-muted/60 transition-colors ${c.session_id === sessionId ? 'bg-muted' : ''}`}
      onClick={() => { if (activeTab !== 'chat') handleTabChange('chat'); loadConversation(c.session_id); }}
    >
      <input
        type="checkbox"
        className="h-3 w-3 shrink-0"
        aria-label="Select conversation"
        checked={selectedRuns.has(c.session_id)}
        onClick={(e) => e.stopPropagation()}
        onChange={() => toggleSelected(c.session_id)}
      />
      <div className="flex-1 min-w-0">
        {renaming?.sid === c.session_id ? (
          <Input
            autoFocus
            className="h-6 text-xs"
            value={renaming.title}
            onClick={(e) => e.stopPropagation()}
            onChange={(e) => setRenaming({ sid: c.session_id, title: e.target.value })}
            onKeyDown={(e) => { if (e.key === 'Enter') saveRename(); if (e.key === 'Escape') setRenaming(null); }}
            onBlur={saveRename}
          />
        ) : (
          <p className="truncate font-medium text-xs">
            {c.pinned && <Pin className="mr-1 inline h-2.5 w-2.5" />}
            {c.title || c.session_id.slice(0, 8)}
          </p>
        )}
        <p className="text-[10px] text-muted-foreground">
          {new Date(c.updated_at).toLocaleDateString()} · {c.message_count} msgs
          {c.running ? ' · running' : ''}{c.archived ? ' · archived' : ''}
          {c.category_id ? ` · ${runCategories.find((cat) => cat.id === c.category_id)?.name ?? ''}` : ''}
        </p>
      </div>
      <Badge variant="outline" className="text-[10px] shrink-0">{c.current_phase}</Badge>
      <div className="hidden shrink-0 items-center group-hover:flex" onClick={(e) => e.stopPropagation()}>
        <Button variant="ghost" size="icon" className="h-5 w-5 opacity-50 hover:opacity-100"
          title={c.pinned ? 'Unpin' : 'Pin'} onClick={() => togglePin(c)}>
          {c.pinned ? <PinOff className="h-3 w-3" /> : <Pin className="h-3 w-3" />}
        </Button>
        <Button variant="ghost" size="icon" className="h-5 w-5 opacity-50 hover:opacity-100"
          title="Rename" onClick={() => setRenaming({ sid: c.session_id, title: c.title || '' })}>
          <Pencil className="h-3 w-3" />
        </Button>
        {runCategories.length > 0 && (
          <select
            className="h-5 w-5 cursor-pointer appearance-none rounded bg-transparent text-[0px] opacity-50 hover:opacity-100"
            title="Category"
            value={c.category_id ? String(c.category_id) : 'none'}
            onChange={(e) => setRunCategory(c.session_id, e.target.value)}
            style={{ backgroundImage: 'none' }}
          >
            <option value="none" className="text-xs">No category</option>
            {runCategories.map((cat) => <option key={cat.id} value={String(cat.id)} className="text-xs">{cat.name}</option>)}
          </select>
        )}
      </div>
      <Button variant="ghost" size="icon" className="h-5 w-5 shrink-0 opacity-50 hover:opacity-100"
        title="Use as context for this hunt"
        onClick={(e) => { e.stopPropagation(); applyHuntAsContext(c.session_id); }}>
        <FolderInput className="h-3 w-3" />
      </Button>
      <Button variant="ghost" size="icon" className="h-5 w-5 shrink-0 opacity-50 hover:opacity-100"
        onClick={(e) => { e.stopPropagation(); deleteConversation(c.session_id); }}>
        <Trash2 className="h-3 w-3" />
      </Button>
    </div>
  ))}
            </div>
          </aside>
        )}

        <div className="flex min-w-0 flex-1 flex-col">
          {/* ── Top bar: agent picker and run controls ── */}
          <div className="flex h-12 shrink-0 items-center gap-2 border-b px-3">
            <Button variant="ghost" size="icon" className="h-8 w-8" onClick={() => { setShowHistory(!showHistory); if (!showHistory) loadConversations(); }}
              title={showHistory ? 'Hide conversations' : 'Show conversations'} aria-pressed={showHistory}>
              <PanelLeft className="h-4 w-4" />
            </Button>
            <Select value={agentKey} onValueChange={selectAgent}>
              <SelectTrigger className="h-8 w-auto min-w-[150px] gap-2 border-0 bg-transparent text-sm font-semibold shadow-none focus:ring-0" aria-label="Agent">
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                {AGENTS.map((a) => (
                  <SelectItem key={a.key} value={a.key}
                    disabled={loading && a.key !== agentKey && a.key !== 'cve' && a.key !== 'opes'}>
                    <span title={a.hint}>{a.label}</span>
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>
            <div className="ml-auto flex items-center gap-2">
              {activeTab === 'chat' && (liveCost != null || (spendLimit != null && spendLimit > 0)) && (
                <span className="flex items-center gap-1 font-mono text-[11px] tabular-nums text-muted-foreground">
                  <DollarSign className="h-3 w-3" />
                  ${(liveCost ?? 0).toFixed(3)}
                  {spendLimit != null && spendLimit > 0 ? ` / $${spendLimit.toFixed(2)}` : ''}
                </span>
              )}
              {activeTab === 'chat' && connectionBadge()}
              {hasRun && (
                <Button variant="ghost" size="icon" className="h-8 w-8" onClick={() => setShowRunPanel(!showRunPanel)}
                  title={showRunPanel ? 'Hide run panel' : 'Show application graph and run details'} aria-pressed={showRunPanel}>
                  <PanelRight className="h-4 w-4" />
                </Button>
              )}
            </div>
          </div>

          <div className="flex min-h-0 flex-1">
            {activeTab === 'chat' && (
              <div className="flex min-w-0 flex-1 flex-col">
                {agentAvailable === false && (
                  <div className="mx-auto w-full max-w-3xl px-4 pt-4">
      {agentAvailable === false && (
        <Card className="border-amber-500/50 bg-amber-500/5">
          <CardContent className="pt-4 flex flex-col gap-2">
            <p className="text-sm flex items-center gap-2">
              <AlertCircle className="h-5 w-5 text-amber-500 shrink-0" />
              Agent is not available.
            </p>
            {agentStatusHint && <p className="text-sm text-muted-foreground pl-7">{agentStatusHint}</p>}
            {!agentStatusHint && (
              <p className="text-sm text-muted-foreground pl-7">
                Add an LLM key under Settings → API Keys (Anthropic, OpenAI, DeepSeek, Kimi, or Groq), run local Ollama as fallback, or set the matching env var in the backend .env and restart.
              </p>
            )}
          </CardContent>
        </Card>
      )}
                  </div>
                )}

                {/* Messages */}
                <div className="min-h-0 flex-1 overflow-y-auto">
                  <div className="mx-auto flex min-h-full w-full max-w-3xl flex-col space-y-3 px-4 py-6">
          {messages.length === 0 && (
            <div className="flex flex-1 flex-col items-center justify-center gap-4 py-6 text-center">
              <div className="rounded-full bg-primary/10 p-4">
                <MessageSquare className="h-7 w-7 text-primary/50" />
              </div>
              <div className="space-y-1">
                <p className="text-sm font-medium text-foreground/80">Ask anything about your attack surface</p>
                <p className="text-xs text-muted-foreground">Run scans, analyze CVEs, query assets, or chain attack scenarios</p>
              </div>
              <div className="flex flex-wrap gap-2 justify-center max-w-lg">
                {[
                  'Run a full recon on our primary domain',
                  'What are our highest risk open ports?',
                  'Scan for critical vulnerabilities',
                  'Show exposed subdomains',
                ].map((prompt) => (
                  <button
                    key={prompt}
                    onClick={() => setQuestion(prompt)}
                    disabled={loading || agentAvailable === false}
                    className="text-xs rounded-full border border-border/60 px-3 py-1.5 hover:bg-muted/60 hover:border-primary/40 transition-colors text-muted-foreground hover:text-foreground disabled:opacity-40 disabled:cursor-not-allowed"
                  >
                    {prompt}
                  </button>
                ))}
              </div>
            </div>
          )}
          {messages.map((m) => (
            <div key={m.id} className={`flex flex-col gap-1 ${m.role === 'user' ? 'items-end' : 'items-start'}`}>
              <div className={`rounded-lg px-3 py-2 ${m.workflowPlan ? 'w-full max-w-[720px]' : 'max-w-[85%]'} ${m.role === 'user' ? 'bg-primary text-primary-foreground' : 'bg-muted border'}`}>
                {m.workflowPlan
                  ? <WorkflowPlanCard state={m.workflowPlan} onChange={(next) => updateWorkflowPlan(m, next)} />
                  : m.role === 'agent'
                  ? <AgentMessageContent content={m.content} />
                  : <p className="text-sm whitespace-pre-wrap">{m.content}</p>
                }
                {m.role === 'agent' && m.phase && <Badge variant="outline" className="mt-2 text-xs">{m.phase}</Badge>}
                {m.role === 'agent' && m.taskComplete && (
                  <span className="ml-2 text-xs text-muted-foreground flex items-center gap-1">
                    <CheckCircle className="h-3 w-3" /> Task complete
                  </span>
                )}
                {m.role === 'agent' && m.traceSummary && (
                  <details className="mt-2">
                    <summary className="text-xs cursor-pointer text-muted-foreground">Execution trace</summary>
                    <pre className="text-xs mt-1 p-2 rounded bg-background overflow-x-auto whitespace-pre-wrap">{m.traceSummary}</pre>
                  </details>
                )}
              </div>
              {m.role === 'agent' && m.awaitingQuestion && m.questionRequest && (
                <p className="text-xs text-muted-foreground mt-1">Type your answer below and press Send.</p>
              )}
            </div>
          ))}
          {planning && (
            <div className="flex items-center gap-2 text-xs text-muted-foreground">
              <Loader2 className="h-3.5 w-3.5 animate-spin" /> Drafting a workflow plan…
            </div>
          )}
          {/* Per-tool confirmation (RoE / dangerous tools) */}
          {pendingConfirmation && (
            <div className="rounded-lg border border-orange-500/50 bg-orange-500/8 p-4 space-y-3">
              <div className="flex items-center gap-2">
                <ShieldAlert className="h-5 w-5 text-orange-400 shrink-0" />
                <div>
                  <p className="text-sm font-semibold text-orange-300">Tool requires approval</p>
                  <p className="text-xs text-muted-foreground">
                    {pendingConfirmation.message
                      || `Approve before the agent runs ${pendingConfirmation.tool_name}.`}
                  </p>
                </div>
              </div>
              <div className="rounded-md bg-muted/40 border border-border px-3 py-2">
                <p className="text-[10px] font-semibold uppercase tracking-widest text-muted-foreground mb-0.5">
                  Tool
                </p>
                <div className="flex items-center gap-2 flex-wrap">
                  <p className="text-sm font-mono text-foreground/90">{pendingConfirmation.tool_name}</p>
                  {pendingConfirmation.risk && (
                    <span
                      className={`rounded border px-1.5 py-0.5 text-[10px] font-semibold uppercase tracking-wide ${RISK_BADGE[pendingConfirmation.risk.level] || RISK_BADGE.medium}`}
                      title={pendingConfirmation.risk.factors.join('; ') || 'No risk factors found'}
                    >
                      {pendingConfirmation.risk.level} risk · {pendingConfirmation.risk.score}
                    </span>
                  )}
                  {pendingConfirmation.rule_id && (
                    <span className="rounded border border-border px-1.5 py-0.5 text-[10px] text-muted-foreground">
                      asked by rule {pendingConfirmation.rule_id}
                    </span>
                  )}
                </div>
                {pendingConfirmation.risk && pendingConfirmation.risk.factors.length > 0 && (
                  <p className="mt-1 text-[11px] text-muted-foreground">
                    {pendingConfirmation.risk.factors.join(' · ')}
                  </p>
                )}
                {pendingConfirmation.untrusted && (
                  <div className="mt-2 rounded border border-red-500/40 bg-red-500/10 px-2 py-1.5">
                    <p className="text-[10px] font-semibold uppercase tracking-widest text-red-300">
                      Reason: {pendingConfirmation.untrusted.label}
                    </p>
                    <ul className="mt-1 space-y-0.5">
                      {pendingConfirmation.untrusted.origins.map((item, index) => (
                        <li key={`${item.kind}-${index}`} className="text-xs text-foreground/90">
                          <span className="text-muted-foreground">{item.label}:</span>{' '}
                          <span className="font-mono break-all">{item.origin}</span>
                          {item.detail && <span className="text-muted-foreground"> ({item.detail})</span>}
                        </li>
                      ))}
                    </ul>
                    <p className="mt-1 text-[11px] text-muted-foreground">
                      Only a person can approve this. Turbo, allow rules and autonomous mode do not apply.
                    </p>
                  </div>
                )}
                {pendingConfirmation.ai_review && (
                  <p className="mt-1 text-xs text-orange-200/90">
                    {pendingConfirmation.ai_review.advisory
                      ? `AI reviewer recommends ${pendingConfirmation.ai_review.decision === 'approve' ? 'approving' : 'a closer look'}: `
                      : 'AI reviewer passed this to you: '}
                    {pendingConfirmation.ai_review.reason}
                  </p>
                )}
                {pendingConfirmation.tool_args && (
                  <pre className="mt-2 max-h-40 overflow-auto whitespace-pre-wrap break-all text-xs text-muted-foreground">
                    {JSON.stringify(pendingConfirmation.tool_args, null, 2).slice(0, 2500)}
                  </pre>
                )}
              </div>
              <div className="flex gap-2 flex-wrap">
                <Button
                  size="sm"
                  disabled={confirmBusy}
                  onClick={async () => {
                    if (!pendingConfirmation.token) return;
                    setConfirmBusy(true);
                    try {
                      await api.decideAgentConfirmation(pendingConfirmation.token, true);
                      setPendingConfirmation(null);
                      toast({ title: 'Approved', description: `${pendingConfirmation.tool_name} will continue.` });
                    } catch (e) {
                      toast({
                        variant: 'destructive',
                        title: 'Approval failed',
                        description: getApiErrorMessage(e),
                      });
                    } finally {
                      setConfirmBusy(false);
                    }
                  }}
                  className="h-8 gap-1.5 bg-green-600 hover:bg-green-700 text-white border-0"
                >
                  <CheckCircle className="h-3.5 w-3.5" /> Approve tool
                </Button>
                <Button
                  size="sm"
                  variant="outline"
                  disabled={confirmBusy}
                  onClick={async () => {
                    if (!pendingConfirmation.token) return;
                    setConfirmBusy(true);
                    try {
                      await api.decideAgentConfirmation(pendingConfirmation.token, false, 'Operator denied');
                      setPendingConfirmation(null);
                      toast({ title: 'Denied', description: `${pendingConfirmation.tool_name} blocked.` });
                    } catch (e) {
                      toast({
                        variant: 'destructive',
                        title: 'Deny failed',
                        description: getApiErrorMessage(e),
                      });
                    } finally {
                      setConfirmBusy(false);
                    }
                  }}
                  className="h-8 gap-1.5 border-red-500/40 text-red-400 hover:bg-red-500/10"
                >
                  <XCircle className="h-3.5 w-3.5" /> Deny
                </Button>
                <Button
                  size="sm"
                  variant="outline"
                  disabled={confirmBusy || Boolean(pendingConfirmation.untrusted)}
                  title={pendingConfirmation.untrusted
                    ? 'Target-supplied code is approved one call at a time'
                    : 'Approve, and stop asking in this run for calls like this one (same program and subcommand, or same tool)'}
                  onClick={async () => {
                    if (!pendingConfirmation.token) return;
                    setConfirmBusy(true);
                    try {
                      const result = await api.alwaysAllowAgentConfirmation(pendingConfirmation.token, 'session');
                      setPendingConfirmation(null);
                      toast({
                        title: 'Always allowed in this run',
                        description: result?.rule?.name || pendingConfirmation.tool_name,
                      });
                    } catch (e) {
                      toast({
                        variant: 'destructive',
                        title: 'Cannot always allow',
                        description: getApiErrorMessage(e),
                      });
                    } finally {
                      setConfirmBusy(false);
                    }
                  }}
                  className="h-8 gap-1.5"
                >
                  <CheckCircle2 className="h-3.5 w-3.5" /> Always allow in this run
                </Button>
                {pendingCount > 1 && (
                  <>
                    <Button
                      size="sm"
                      variant="outline"
                      disabled={confirmBusy}
                      onClick={() => decideAllPending(true)}
                      className="h-8 gap-1.5 border-green-600/40 text-green-400 hover:bg-green-600/10"
                    >
                      Approve all {pendingCount}
                    </Button>
                    <Button
                      size="sm"
                      variant="outline"
                      disabled={confirmBusy}
                      onClick={() => decideAllPending(false)}
                      className="h-8 gap-1.5 border-red-500/40 text-red-400 hover:bg-red-500/10"
                    >
                      Deny all {pendingCount}
                    </Button>
                  </>
                )}
              </div>
            </div>
          )}

          {/* Approval gate — shown when agent is paused waiting for human sign-off */}
          {messages.some(m => m.awaitingApproval && m.approvalRequest) && !loading && (() => {
            const approvalMsg = [...messages].reverse().find(m => m.awaitingApproval && m.approvalRequest);
            if (!approvalMsg) return null;
            const req = approvalMsg.approvalRequest!;
            return (
              <div className="rounded-lg border border-amber-500/50 bg-amber-500/8 p-4 space-y-3">
                <div className="flex items-center gap-2">
                  <ShieldQuestion className="h-5 w-5 text-amber-400 shrink-0" />
                  <div>
                    <p className="text-sm font-semibold text-amber-300">Agent awaiting your approval</p>
                    <p className="text-xs text-muted-foreground">Review the proposed action before the agent continues.</p>
                  </div>
                </div>
                {!!req.action && (
                  <div className="rounded-md bg-muted/40 border border-border px-3 py-2">
                    <p className="text-[10px] font-semibold uppercase tracking-widest text-muted-foreground mb-0.5">Proposed action</p>
                    <p className="text-sm text-foreground/90">{String(req.action)}</p>
                  </div>
                )}
                {!!req.description && (
                  <p className="text-xs text-muted-foreground pl-1">{String(req.description)}</p>
                )}
                {showModifyInput && (
                  <div className="space-y-1.5">
                    <p className="text-xs text-muted-foreground">Describe what you&apos;d like changed:</p>
                    <div className="flex gap-2">
                      <input
                        className="flex-1 rounded-md border bg-background px-3 py-1.5 text-sm focus:outline-none focus:ring-1 focus:ring-primary"
                        placeholder="e.g. Only scan ports 80 and 443"
                        value={modifyInput}
                        onChange={e => setModifyInput(e.target.value)}
                        onKeyDown={e => { if (e.key === 'Enter') handleApprove('modify', modifyInput); }}
                        autoFocus
                      />
                      <Button size="sm" onClick={() => handleApprove('modify', modifyInput)} disabled={!modifyInput.trim() || loading || viewerOnly}
                        className="h-8 shrink-0">
                        Submit
                      </Button>
                    </div>
                  </div>
                )}
                <div className="flex gap-2 flex-wrap">
                  <Button size="sm" onClick={() => handleApprove('approve')} disabled={loading || viewerOnly}
                    className="h-8 gap-1.5 bg-green-600 hover:bg-green-700 text-white border-0">
                    <CheckCircle className="h-3.5 w-3.5" /> Approve &amp; continue
                  </Button>
                  <Button size="sm" variant="outline" onClick={() => { setShowModifyInput(!showModifyInput); setModifyInput(''); }}
                    disabled={loading}
                    className="h-8 gap-1.5 border-amber-500/40 text-amber-400 hover:bg-amber-500/10">
                    Modify
                  </Button>
                  <Button size="sm" variant="outline" onClick={() => handleApprove('abort')} disabled={loading || viewerOnly}
                    className="h-8 gap-1.5 border-red-500/40 text-red-400 hover:bg-red-500/10 ml-auto">
                    <XCircle className="h-3.5 w-3.5" /> Abort
                  </Button>
                </div>
              </div>
            );
          })()}

          {/* Live step timeline */}
          {renderLiveSteps()}

          <div ref={messagesEndRef} />
                  </div>
                </div>

                {/* Composer */}
                <div className="shrink-0 px-4 pb-4">
                  <div className="mx-auto w-full max-w-3xl space-y-2">
      {mode === 'pilot' && (
        <p className={`text-xs ${pilotStatus?.ready ? 'text-muted-foreground' : 'text-amber-400'}`}>
        Anonymous first pass · exact host, prioritized TCP/UDP ports · HTTP GET/HEAD/OPTIONS only · 1 probe/second · 500 total · 2 hours.{' '}
          {pilotStatus === null ? 'Checking pilot controls…' : pilotStatus.ready
            ? 'Pilot controls ready.'
            : `Pilot unavailable: ${!pilotStatus.egress_ready ? 'worker egress IP' : 'Redis'} is not configured.`}
        </p>
      )}

      {urlPrefilled && <p className="text-xs text-muted-foreground">Pre-filled from link — press Send to start.</p>}
      {pendingLoadSessionId && (
        <p className="text-xs text-muted-foreground flex items-center gap-1.5">
          <FolderInput className="h-3 w-3" />
          Next send will load hunt {pendingLoadSessionId.slice(0, 8)} as context.
          <button
            type="button"
            className="underline"
            onClick={() => setPendingLoadSessionId(null)}
          >
            clear
          </button>
        </p>
      )}
      {viewerOnly && (
        <p className="text-xs text-muted-foreground">
          Read-only access: you can review runs and findings. Starting or controlling agent runs needs the analyst role.
        </p>
      )}
      {loading && !viewerOnly && (
        <p className="text-xs text-muted-foreground">Hunt is running — type a redirect and press Send to steer without stopping.</p>
      )}
                    {mentionQuery !== null && <MentionSuggestions query={mentionQuery} onPick={pickMention} />}
                    <div className="rounded-2xl border bg-card p-2 shadow-sm focus-within:ring-1 focus-within:ring-ring">
                      <ComposerChips
                        attachments={attachments}
                        mentions={mentionRefs}
                        onRemoveAttachment={(path) => setAttachments((prev) => prev.filter((a) => a.path !== path))}
                        onRemoveMention={(item) => setMentionRefs((prev) => prev.filter((m) => !(m.type === item.type && m.id === item.id)))}
                      />
                      <div className="flex gap-2">
      <Textarea
        placeholder={
          loading
            ? 'Steer this hunt — e.g. stop fuzzing /admin, the app is GraphQL…'
            : pendingAnswer
            ? 'Type your answer to the agent…'
            : selectedPlaybookId === 'custom'
            ? 'Ask a question or describe a task…'
            : 'Add a note or leave blank to run the preset'
        }
        value={question}
        onChange={(e) => setQuestion(e.target.value)}
        onKeyDown={(e) => { if (e.key === 'Enter' && !e.shiftKey) { e.preventDefault(); handleSend(); } }}
        rows={2}
        className="min-h-[44px] resize-none border-0 bg-transparent text-sm shadow-none focus-visible:ring-0"
        disabled={agentAvailable === false || viewerOnly}
      />
      {mode !== 'pilot' && !loading && !viewerOnly && (
        <>
          <input ref={uploadInputRef} type="file" multiple className="hidden"
            onChange={(e) => handleUpload(e.target.files)} />
          <Button
            type="button"
            size="icon"
            variant="ghost"
            className="shrink-0 h-auto py-3"
            title="Attach files to this session (the agent reads text files; binaries can go to Ghidra). Type @ to mention a finding, asset or session."
            onClick={() => uploadInputRef.current?.click()}
            disabled={uploading || agentAvailable === false}
          >
            {uploading ? <Loader2 className="h-4 w-4 animate-spin" /> : <Paperclip className="h-4 w-4" />}
          </Button>
        </>
      )}
      {loading && !viewerOnly && (
        <Button
          onClick={handleStop}
          size="icon"
          variant="outline"
          className="shrink-0 h-auto py-3 border-red-500/40 text-red-400 hover:bg-red-500/10"
          title="Stop this run"
        >
          <Square className="h-4 w-4 fill-current" />
        </Button>
      )}
      <Button
        onClick={handleSend}
        disabled={
          agentAvailable === false
          || viewerOnly
          || (mode === 'pilot' && pilotStatus?.ready !== true)
          || (loading ? !question.trim() : (mode === 'pilot' ? (!question.trim() || !target.trim()) : (selectedPlaybookId === 'custom' ? !question.trim() : false)))
        }
        size="icon"
        className="shrink-0 h-auto py-3"
        title={loading ? 'Steer this hunt' : 'Send'}
      >
        <Send className="h-4 w-4" />
      </Button>
                      </div>
                      <div className="flex flex-wrap items-center gap-2 border-t px-1 pt-2">
        {mode === 'agent' && (
          <Select value={assessmentMode} onValueChange={(v) => setAssessmentMode(v as 'standard' | 'deep')} disabled={loading}>
            <SelectTrigger
              className="h-7 text-xs w-auto min-w-[95px] border-dashed bg-transparent"
              title="Deep: the model chooses steps after recon on larger budgets. Same scope and publication gates."
            >
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              <SelectItem value="standard">Standard depth</SelectItem>
              <SelectItem value="deep">Deep depth</SelectItem>
            </SelectContent>
          </Select>
        )}

        <Select value={selectedPlaybookId} onValueChange={setSelectedPlaybookId} disabled={mode === 'pilot'}>
          <SelectTrigger className="h-7 text-xs w-auto min-w-[100px] border-dashed bg-transparent">
            <SelectValue placeholder="Custom" />
          </SelectTrigger>
          <SelectContent>
            <SelectItem value="custom">Custom</SelectItem>
            {playbooks.map((p) => <SelectItem key={p.id} value={p.id}>{p.name}</SelectItem>)}
          </SelectContent>
        </Select>

        <Button
          type="button"
          variant="outline"
          size="sm"
          className="h-7 text-xs border-dashed bg-transparent"
          disabled={loading || planning || !question.trim() || viewerOnly}
          onClick={() => draftWorkflowPlan(question.replace(/^\/workflow\b\s*/i, ''))}
          title="Have the agent plan this as a reusable workflow (step cards you can save). Or type /workflow <goal>."
        >
          {planning ? <Loader2 className="mr-1 h-3 w-3 animate-spin" /> : <Workflow className="mr-1 h-3 w-3" />}
          Plan workflow
        </Button>

        {(mode === 'agent' || selectedPlaybookId !== 'custom' || mode === 'pilot') && (
          <Input
          placeholder={mode === 'pilot' ? 'FQDN or https://public-ip' : 'target (optional)'}
            value={target}
            onChange={(e) => setTarget(e.target.value)}
            disabled={loading || agentAvailable === false}
            className="h-7 text-xs w-40 border-dashed bg-transparent"
          />
        )}

        {mode !== 'pilot' && <details className="text-xs text-muted-foreground">
          <summary className="cursor-pointer">Assessment policy</summary>
          <div className="mt-2 space-y-2 w-80">
            <p>Exact-host GET and browser reads need no POST replay path. Analyst tool approvals may still apply. POST replay can change data, so list only paths with a rollback or reset plan; omitted POST checks remain open as blocked coverage.</p>
            <p>For an authenticated crawl, enter its login path. The backend must have TARGET_USER and TARGET_PASS configured. Login is approval-gated; those values stay out of the agent prompt.</p>
            <Input
              aria-label="Authenticated login path"
              placeholder="/login (leave blank for anonymous crawl)"
              value={authLoginPath}
              onChange={(event) => setAuthLoginPath(event.target.value)}
              disabled={loading}
              className="h-7 text-xs"
            />
            <Textarea
              aria-label="Approved POST replay paths"
              placeholder="Approved POST test paths, one per line (enables form XSS and captured body checks)"
              value={bodyReplayPathsText}
              onChange={(event) => setBodyReplayPathsText(event.target.value)}
              disabled={loading}
              className="text-xs min-h-16"
            />
            <Textarea
              aria-label="Owner-only resources"
              placeholder="Owner-only resource: URL | owner identity | other identity"
              value={ownerOnlyText}
              onChange={(event) => setOwnerOnlyText(event.target.value)}
              disabled={loading}
              className="text-xs min-h-16"
            />
            <Textarea
              aria-label="Stored XSS cleanup paths"
              placeholder="Approved DELETE cleanup paths for stored XSS canaries, one per line"
              value={storedXssCleanupPathsText}
              onChange={(event) => setStoredXssCleanupPathsText(event.target.value)}
              disabled={loading}
              className="text-xs min-h-16"
            />
          </div>
        </details>}

        {sessionId && (
          <span className="ml-auto text-[10px] text-muted-foreground/50 font-mono tabular-nums">
            {sessionId.slice(0, 8)}
          </span>
        )}
        {(liveCost != null || (spendLimit != null && spendLimit > 0)) && (
          <span className="flex items-center gap-1 text-[10px] font-mono tabular-nums text-muted-foreground">
            <DollarSign className="h-3 w-3" />
            ${(liveCost ?? 0).toFixed(3)}
            {spendLimit != null && spendLimit > 0 ? ` / $${spendLimit.toFixed(2)}` : ''}
          </span>
        )}
        <Button
          type="button"
          variant="ghost"
          size="sm"
          className="h-7 px-2 text-xs"
          onClick={handleCompact}
          disabled={!sessionId || agentAvailable === false}
          title="Compact older steps (CAI /compact)"
        >
          <Minimize2 className="h-3.5 w-3.5 mr-1" />
          Compact
        </Button>
                      </div>
                    </div>
                  </div>
                </div>
              </div>
            )}

            {activeTab === 'cve' && (
              <div className="min-w-0 flex-1 overflow-auto p-6">
                <div className="mx-auto max-w-5xl space-y-4">
    <Card>
      <CardHeader>
        <CardTitle className="flex items-center gap-2 text-base">
          <Search className="h-5 w-5 text-primary" />
          CVE Quick Lookup
        </CardTitle>
        <CardDescription>
          Get exploitability intelligence for any CVE — analyst brief, attack path classification, exploitation evidence, and preconditions.
        </CardDescription>
      </CardHeader>
      <CardContent className="space-y-4">
        <div className="flex gap-2">
          <Input
            placeholder="CVE-2026-0300"
            value={cveLookupId}
            onChange={(e) => setCveLookupId(e.target.value)}
            onKeyDown={(e) => { if (e.key === 'Enter') { e.preventDefault(); handleCveLookup(); } }}
            disabled={cveLookupLoading}
            className="font-mono"
          />
          <Button onClick={handleCveLookup} disabled={cveLookupLoading || !cveLookupId.trim()} className="shrink-0">
            {cveLookupLoading ? <Loader2 className="h-4 w-4 animate-spin" /> : <Search className="h-4 w-4" />}
            <span className="ml-1.5">Analyze</span>
          </Button>
        </div>

        {cveLookupError && (
          <div className="rounded-lg border border-red-500/40 bg-red-500/5 p-3 text-sm text-red-400 flex items-start gap-2">
            <AlertTriangle className="h-4 w-4 mt-0.5 shrink-0" />
            <div><p className="font-medium">Lookup failed</p><p className="text-xs opacity-90">{cveLookupError}</p></div>
          </div>
        )}

        {cveLookupLoading && cveLookupStatus && (
          <div className="rounded-lg border bg-muted/30 p-3 text-sm flex items-center gap-2">
            <Loader2 className="h-4 w-4 animate-spin shrink-0" />
            <p className="text-muted-foreground">{cveLookupStatus}</p>
          </div>
        )}

        {cveLookup && <CveLookupResult data={cveLookup as Parameters<typeof CveLookupResult>[0]['data']} />}

        {!cveLookup && !cveLookupError && !cveLookupLoading && (
          <div className="rounded-lg border border-dashed bg-muted/10 p-8 text-center space-y-2">
            <Search className="h-8 w-8 text-muted-foreground mx-auto" />
            <p className="text-sm font-medium text-muted-foreground">Enter a CVE ID above to get started</p>
            <p className="text-xs text-muted-foreground">
              Returns an analyst brief, attack path, exploitation evidence, and preconditions. First lookup for a new CVE may take 30–60 s.
            </p>
          </div>
        )}
      </CardContent>
    </Card>
                </div>
              </div>
            )}

            {activeTab === 'opes' && (
              <div className="min-w-0 flex-1 overflow-auto p-6">
                <div className="mx-auto max-w-5xl space-y-4">
    <Card>
      <CardHeader className="flex flex-row items-start justify-between gap-4">
        <div>
          <CardTitle className="flex items-center gap-2 text-base">
            <Brain className="h-5 w-5 text-primary" /> Chat with OPES
          </CardTitle>
          <CardDescription className="mt-1">
            Ask about open findings, OPES scores, exploitability, and what to fix first.
          </CardDescription>
        </div>
        {opesMessages.length > 0 && (
          <Button variant="outline" size="sm" onClick={() => { setOpesMessages([]); setOpesQuestion(''); }} disabled={opesLoading}>
            <Plus className="h-4 w-4 mr-1" /> New conversation
          </Button>
        )}
      </CardHeader>
      <CardContent className="space-y-4">
        <div role="log" aria-label="OPES conversation" aria-live="polite" className="min-h-[260px] max-h-[55vh] overflow-y-auto rounded-lg border bg-muted/10 p-4 space-y-4">
          {opesMessages.length === 0 && (
            <div className="flex min-h-[220px] flex-col items-center justify-center gap-4 text-center">
              <Brain className="h-8 w-8 text-primary" />
              <div>
                <p className="text-sm font-medium">Ask OPES about your findings</p>
                <p className="text-xs text-muted-foreground mt-1">Explore priorities, scores, and the evidence behind them.</p>
              </div>
              <div className="flex flex-wrap justify-center gap-2">
                {[
                  'Which open findings should we prioritize first?',
                  'Why are our highest OPES findings ranked that way?',
                  'Which findings have unknown exploit preconditions?',
                ].map((prompt) => (
                  <Button key={prompt} variant="outline" size="sm" className="h-auto max-w-full whitespace-normal text-left" onClick={() => sendOpesQuestion(prompt)} disabled={opesLoading}>
                    {prompt}
                  </Button>
                ))}
              </div>
            </div>
          )}
          {opesMessages.map((message) => (
            <div key={message.id} className={cn('flex', message.role === 'user' && 'justify-end')}>
              <div className={cn(
                'max-w-[90%] rounded-lg px-4 py-3 text-sm whitespace-pre-wrap break-words',
                message.role === 'user' ? 'bg-primary text-primary-foreground' : 'border bg-background',
                message.error && 'border-destructive/50 text-destructive',
              )}>
                {message.role === 'assistant' && <p className="mb-1 text-xs font-semibold text-primary">OPES</p>}
                {message.content}
              </div>
            </div>
          ))}
          {opesLoading && (
            <div className="flex items-center gap-2 text-sm text-muted-foreground" role="status">
              <Loader2 className="h-4 w-4 animate-spin" /> OPES is checking the findings…
            </div>
          )}
          <div ref={opesEndRef} />
        </div>
        <form onSubmit={(event) => { event.preventDefault(); sendOpesQuestion(); }} className="flex items-end gap-2">
          <Textarea
            aria-label="Ask OPES"
            placeholder="Ask OPES about your findings…"
            value={opesQuestion}
            onChange={(event) => setOpesQuestion(event.target.value)}
            onKeyDown={(event) => {
              if (event.key === 'Enter' && !event.shiftKey) {
                event.preventDefault();
                sendOpesQuestion();
              }
            }}
            rows={2}
            disabled={opesLoading}
          />
          <Button type="submit" disabled={opesLoading || !opesQuestion.trim()}>
            {opesLoading ? <Loader2 className="h-4 w-4 animate-spin" /> : <Send className="h-4 w-4" />}
            <span className="ml-2">Send</span>
          </Button>
        </form>
      </CardContent>
    </Card>

    <details className="group rounded-lg border bg-card p-4">
      <summary className="cursor-pointer text-sm font-medium">Browse findings ({findings.length})</summary>
      <Card className="mt-4">
        <CardHeader>
          <div className="flex items-center justify-between">
            <div>
              <CardTitle className="flex items-center gap-2 text-base">
                <ShieldAlert className="h-5 w-5 text-primary" />
                Browse Oracle findings
                {findings.length > 0 && (
                  <Badge variant="secondary" className="h-5 px-1.5 text-[10px]">{findings.length}</Badge>
                )}
              </CardTitle>
              <CardDescription className="mt-1">
                Oracle-enriched CVE findings across your assets, ranked by OPES exploitability score.
              </CardDescription>
            </div>
            <div className="flex items-center gap-2">
              {/* Oracle OPES category strip */}
              {findings.length > 0 && (
                <div className="hidden sm:flex items-center gap-1.5">
                  {(['urgent', 'critical', 'high', 'medium', 'low', 'informational'] as const).map((cat) => {
                    const count = countByCategory(cat);
                    if (count === 0) return null;
                    return (
                      <button
                        key={cat}
                        onClick={() => setFilterCat(cat)}
                        className="flex items-center gap-1 hover:opacity-80 transition-opacity"
                      >
                        <CategoryBadge cat={cat} />
                        <span className="text-xs font-semibold">{count}</span>
                      </button>
                    );
                  })}
                </div>
              )}
              <Button
                variant="outline" size="sm" className="h-8 gap-1.5"
                onClick={loadFindings}
                disabled={findingsLoading}
              >
                <RefreshCw className={cn('h-3.5 w-3.5', findingsLoading && 'animate-spin')} />
                Refresh
              </Button>
            </div>
          </div>
        </CardHeader>
        <CardContent className="space-y-4">
          {/* Category filter buttons */}
          <div className="flex gap-2 flex-wrap">
            {['all', 'urgent', 'critical', 'high', 'medium', 'low', 'informational'].map((c) => (
              <Button key={c} size="sm" variant={filterCat === c ? 'default' : 'outline'}
                onClick={() => setFilterCat(c)} className="h-7 px-2.5 text-xs">
                {c === 'all' ? `All (${findings.length})` : <><CategoryBadge cat={c} /><span className="ml-1">{countByCategory(c)}</span></>}
              </Button>
            ))}
          </div>

          {findingsLoading && findings.length === 0 ? (
            <div className="flex items-center justify-center py-12 gap-2 text-muted-foreground">
              <Loader2 className="h-5 w-5 animate-spin" />
              <span className="text-sm">Loading findings…</span>
            </div>
          ) : findings.length === 0 ? (
            <div className="rounded-lg border border-dashed bg-muted/10 p-8 text-center space-y-2">
              <ShieldAlert className="h-8 w-8 text-muted-foreground mx-auto" />
              <p className="text-sm font-medium text-muted-foreground">No findings yet</p>
              <p className="text-xs text-muted-foreground">Oracle enrichment runs automatically after scans complete.</p>
            </div>
          ) : (
            <OpenFindingsTable
              findings={filteredFindings.sort((a, b) => b.opes.score - a.opes.score)}
              onSelect={() => {}}
            />
          )}
        </CardContent>
      </Card>
    </details>
                </div>
              </div>
            )}

            {/* ── Right panel: what this run found ── */}
            {panelOpen && (
              <aside className="hidden w-[480px] shrink-0 flex-col border-l lg:flex 2xl:w-[620px]" aria-label="Run results">
                <Tabs value={runPanelTab} onValueChange={(v) => setRunPanelTab(v as 'graph' | 'review' | 'traffic' | 'control' | 'workspace' | 'browser' | 'details')} className="flex min-h-0 flex-1 flex-col">
                  <div className="flex h-11 shrink-0 items-center border-b px-3">
                    <TabsList className="h-8">
                      <TabsTrigger value="graph" className="text-xs">Graph &amp; findings</TabsTrigger>
                      <TabsTrigger value="review" className="text-xs">Review</TabsTrigger>
                      <TabsTrigger value="traffic" className="text-xs">Traffic</TabsTrigger>
                      <TabsTrigger value="control" className="text-xs">Control</TabsTrigger>
                      <TabsTrigger value="workspace" className="text-xs">Files</TabsTrigger>
                      <TabsTrigger value="browser" className="text-xs">Browser</TabsTrigger>
                      <TabsTrigger value="details" className="text-xs">Details</TabsTrigger>
                    </TabsList>
                  </div>
                  <TabsContent value="graph" className="mt-0 min-h-0 flex-1 overflow-y-auto p-3">
                    {runAsset ? (
                      <AppGraphView assetId={runAsset.asset_id} sessionId={sessionId || undefined} compact
                        refreshKey={`${runLedger?.status || ''}:${runLedger?.coverage?.published_findings ?? 0}:${runLedger?.coverage?.actions ?? 0}`} />
                    ) : (
                      <p className="p-4 text-sm text-muted-foreground">
                        {runAssetState === 'loading'
                          ? 'Finding the asset for this run…'
                          : 'The graph appears once the run has a target that is in your inventory and the crawl has mapped it.'}
                      </p>
                    )}
                  </TabsContent>
                  <TabsContent value="review" className="mt-0 min-h-0 flex-1 space-y-4 overflow-y-auto p-3">
                    {sessionId && runLedger?.run_id ? (
                      <>
                        <FindingValidationPanel sessionId={sessionId} refreshKey={`${runLedger.run_id}:${runLedger.status}`} />
                        <ReviewQueuePanel sessionId={sessionId} refreshKey={`${runLedger.run_id}:${runLedger.status}`} />
                      </>
                    ) : (
                      <p className="p-4 text-sm text-muted-foreground">Candidates to review appear once the run starts.</p>
                    )}
                    {runAsset && (
                      <Link href={`/assets/${runAsset.asset_id}`} className="block text-xs text-primary hover:underline">
                        Open {runAsset.value} in inventory
                      </Link>
                    )}
                  </TabsContent>
                  <TabsContent value="traffic" className="mt-0 min-h-0 flex-1 overflow-y-auto p-3">
                    {sessionId && runPanelTab === 'traffic' ? (
                      <TrafficPanel sessionId={sessionId} />
                    ) : (
                      <p className="p-4 text-sm text-muted-foreground">Recorded traffic appears once the run starts.</p>
                    )}
                  </TabsContent>
                  <TabsContent value="control" className="mt-0 min-h-0 flex-1 space-y-4 overflow-y-auto p-3">
                    {sessionId ? (
                      <>
                        <RunControlPanel sessionId={sessionId} runActive={loading}
                          onTakeOverBrowser={() => { setRunPanelTab('browser'); setBrowserTakeOverNonce((n) => n + 1); }} />
                        <EgressCard sessionId={sessionId} runActive={loading} />
                        {runPanelTab === 'control' && <EngineMemoryPanel sessionId={sessionId} runActive={loading} />}
                      </>
                    ) : (
                      <p className="p-4 text-sm text-muted-foreground">Run control is available once a session starts.</p>
                    )}
                  </TabsContent>
                  <TabsContent value="workspace" className="mt-0 min-h-0 flex-1 overflow-y-auto p-3">
                    {sessionId && runPanelTab === 'workspace' ? (
                      <WorkspacePanel sessionId={sessionId} refreshKey={`${runLedger?.status || ''}:${runLedger?.coverage?.actions ?? 0}:${attachments.length}`} />
                    ) : (
                      <p className="p-4 text-sm text-muted-foreground">Session files appear once a session starts.</p>
                    )}
                  </TabsContent>
                  <TabsContent value="browser" className="mt-0 min-h-0 flex-1 space-y-4 overflow-y-auto p-3">
                    {sessionId && runPanelTab === 'browser' ? (
                      <BrowserPanel sessionId={sessionId} takeOverNonce={browserTakeOverNonce} />
                    ) : (
                      <p className="p-4 text-sm text-muted-foreground">The shared browser is available once a session starts.</p>
                    )}
                  </TabsContent>
                  <TabsContent value="details" className="mt-0 min-h-0 flex-1 space-y-4 overflow-y-auto p-3">
                    {sessionId && runPanelTab === 'details' && (
                      <RunObjectsPanel
                        sessionId={sessionId}
                        runActive={loading}
                        onOpenSession={(sid) => { loadConversations(); loadConversation(sid); }}
                      />
                    )}
                    {runLedger?.run_id && <RunLedgerPanel run={runLedger} />}
                    {ledgerError && loading && (
                      <p className="text-xs text-amber-400" role="status">
                        The work record is unavailable right now. The assessment may still be running; check the server and database logs.
                      </p>
                    )}
                    {sessionId && runLedger?.run_id && <CaptureSessionPanel sessionId={sessionId} />}
                    {engagementReplay.length > 0 && (
                      <EngagementReplay steps={engagementReplay} tokenUsage={replayUsage} costUsd={replayCost} />
                    )}
                    {capabilityMap && (
                      <CapabilityMapPanel
                        map={capabilityMap}
                        authSession={authSessionInfo}
                        collapsed={mapCollapsed}
                        onToggleCollapse={() => setMapCollapsed(!mapCollapsed)}
                      />
                    )}
                    <AttackScenarioPanel
                      chainData={chainData} loading={loading}
                      runLedger={runLedger}
                      recordedActions={runLedger?.coverage?.actions || 0}
                      collapsed={scenarioCollapsed}
                      onToggleCollapse={() => setScenarioCollapsed(!scenarioCollapsed)}
                    />
                  </TabsContent>
                </Tabs>
              </aside>
            )}
          </div>
        </div>
      </div>
    </MainLayout>
  );
}

export default function AgentPage() {
  return (
    <Suspense fallback={<div className="min-h-screen bg-background" />}>
      <AgentPageContent />
    </Suspense>
  );
}
