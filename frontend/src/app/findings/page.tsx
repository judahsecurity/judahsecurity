'use client';

import { useEffect, useRef, useState } from 'react';
import { MainLayout } from '@/components/layout/MainLayout';
import { Header } from '@/components/layout/Header';
import { Card, CardContent } from '@/components/ui/card';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { Badge } from '@/components/ui/badge';
import {
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from '@/components/ui/table';
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogHeader,
  DialogTitle,
} from '@/components/ui/dialog';
import {
  Sheet,
  SheetContent,
  SheetDescription,
  SheetHeader,
  SheetTitle,
} from '@/components/ui/sheet';
import {
  Shield,
  Search,
  Download,
  Loader2,
  ExternalLink,
  ChevronLeft,
  ChevronRight,
  Filter,
  AlertCircle,
  Clock,
  Tag,
  FileCode,
  Target,
  Activity,
  User,
  Calendar,
  Info,
  CheckCircle,
  XCircle,
  Users,
  Flame,
  TrendingUp,
  Sparkles,
  ArrowUpDown,
  RefreshCw,
  Ticket,
  ShieldCheck,
  ShieldOff,
  Bug,
  Copy,
  Bot,
  AlertTriangle,
  Gauge,
} from 'lucide-react';
import Link from 'next/link';
import { api, getApiErrorMessage, isTargetOutOfScopeError } from '@/lib/api';
import { useToast } from '@/hooks/use-toast';
import { BulkReportStateMenu } from '@/components/findings/BulkReportStateMenu';
import { formatDate, cn } from '@/lib/utils';
import { RemediationPanel } from '@/components/remediation/RemediationPanel';
import { type AgentDetection } from '@/components/findings/DemonstratedChain';
import { type ScannerDetection } from '@/components/findings/DetectionPanel';
import { FindingDetailWorkspace } from '@/components/findings/FindingDetailWorkspace';
import { FindingGroupsView } from '@/components/findings/FindingGroupsView';
import { PoeBadge } from '@/components/findings/FindingEvidencePanel';
import { RiskAssessmentPanel, raStatusLabel, type RiskAssessment } from '@/components/findings/RiskAssessmentPanel';
import {
  RiskFactorTriagePanel,
  type BusinessAppSummary,
  type RiskFactorsView,
} from '@/components/findings/RiskFactorTriagePanel';
import { Checkbox } from '@/components/ui/checkbox';
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select';
import { DropdownMenu, DropdownMenuContent, DropdownMenuItem, DropdownMenuTrigger } from '@/components/ui/dropdown-menu';
import { JiraProjectPicker } from '@/components/integrations/JiraProjectPicker';
import { useI18n, tr, type MessageKey } from '@/i18n';

type Severity = 'critical' | 'high' | 'medium' | 'low' | 'info';

interface DelphiKEV {
  cve_id: string;
  vendor_project?: string;
  product?: string;
  vulnerability_name?: string;
  date_added?: string;
  short_description?: string;
  required_action?: string;
  due_date?: string;
  known_ransomware_use?: string;
  notes?: string;
}

interface DelphiEPSS {
  score: number;
  percentile: number;
  /** display_label replaced 'bucket' — informational only, not used in scoring */
  display_label?: string;
  /** Legacy field kept for backward-compat with old enrichment records */
  bucket?: string;
  date?: string;
  informational_only?: boolean;
  scoring_note?: string;
}

/** Exploitation-likelihood factor breakdown (each normalized 0..1). */
interface DelphiFactors {
  /** Severity magnitude = cvss_score / 10 */
  severity?: number;
  /** Exploitability conditions = AV x AC x AT x PR x UI */
  exploitability?: number;
  /** Reachability from asset exposure (internet-facing / live / WAF) */
  reachability?: number;
  /** Detection confidence (exploit_confirmed .. version_only) */
  confidence?: number;
  cvss_score?: number;
}

interface DelphiEnrichment {
  kev?: DelphiKEV | null;
  epss?: DelphiEPSS | null;
  priority?: 'critical' | 'high' | 'elevated' | 'moderate' | 'low' | 'none';
  /** 0-100 exploitation-likelihood score that drives the priority tier. */
  likelihood_score?: number;
  priority_reason?: string;
  priority_signals?: string[];
  factors?: DelphiFactors;
  enriched_at?: string;
}

interface Finding {
  id: number;
  title: string;
  name?: string;
  template_id: string;
  severity: string;
  host: string;
  matched_at?: string;
  description?: string;
  references?: string[];
  reference?: string[];
  tags?: string[];
  created_at: string;
  updated_at?: string;
  first_detected?: string;
  last_detected?: string;
  // Extended metadata
  cvss_score?: number;
  cvss_vector?: string;
  cve_id?: string;
  cwe_id?: string;
  status?: string;
  assigned_to?: string;
  evidence?: string;
  proof_of_concept?: string;
  remediation?: string;
  impact?: string;
  steps_to_reproduce?: string;
  affected_component?: string;
  agent_detection?: AgentDetection;
  risk_assessment?: RiskAssessment;
  detection?: ScannerDetection;
  remediation_deadline?: string;
  detected_by?: string;
  matcher_name?: string;
  asset_id?: number;
  organization_id?: number;
  scan_id?: number;
  resolved_at?: string;
  validation_status?: string;
  last_validation_verdict?: string;
  last_validated_at?: string;
  // Latest asset screenshot for analyst visual context
  screenshot_id?: number | null;
  screenshot_page_title?: string | null;
  screenshot_captured_at?: string | null;
  // Delphi (CISA KEV + FIRST EPSS) enrichment
  delphi?: DelphiEnrichment;
  // Aegis Oracle enrichment — denormalised payload persisted by the
  // backend's oracle_enrichment_service. Either a full Phase A+B+OPES
  // analysis (mode='full'), Phase-A intrinsic only (mode='intrinsic'), or
  // ASM-native non-CVE analysis (mode='generic_finding').
  oracle?: OracleEnrichment;
  // Severity evaluation (Likelihood × Impact): effective 1–4 factor values
  // and the analyst triage state. Reasons come from /risk-factors.
  sev_business_impact?: number | null;
  sev_network_location?: number | null;
  sev_vulnerability_severity?: number | null;
  sev_skill_level?: number | null;
  sev_ease_of_discovery?: number | null;
  sev_ease_of_exploit?: number | null;
  sev_awareness?: number | null;
  sev_exploit_realism?: string | null;
  sev_score?: number | null;
  sev_level?: string | null;
  sev_status?: 'triaged' | 'needs_analyst' | 'incomplete' | null;
  sev_pending?: number | null;
  business_app?: BusinessAppSummary | null;
  // Proof strength (backend finding_proof.proof_fields)
  verification_level?: string | null;
  poe_level?: number | null;
  poe_label?: string | null;
  poe_basis?: string | null;
  last_replay_verdict?: string | null;
  last_replay_at?: string | null;
  evidence_count?: number | null;
  evidence_digest?: string | null;
  evidence_stale?: string[];
  report_state?: string | null;
  confidence_rationale?: string | null;
  counterevidence?: string | null;
}

interface OracleEnrichment {
  mode: 'full' | 'intrinsic' | 'generic_finding';
  enriched_at?: string;
  analysis_status?: string;
  analysis_error?: string;
  finding_class?: string;
  opes_score?: number;
  opes_category?: 'urgent' | 'critical' | 'high' | 'medium' | 'low' | 'informational';
  opes_label?: string;
  opes_confidence?: 'high' | 'medium' | 'low';
  attack_path_class?: string;
  recommendation_text?: string;
  contextual_assessment?: ContextualAssessment;
  exploitation_evidence?: Record<string, any>;
  analyst_brief?: {
    title?: string;
    attack_vector_summary?: string;
    real_world_likelihood?: string;
    exploitability_score?: number;
    exploitability_tier?: string;
  };
}

interface EvidenceObservation {
  signal_path?: string;
  value?: string;
  source?: string;
  scope?: string;
  observed_at?: string;
  valid_until?: string;
  freshness?: 'fresh' | 'stale' | 'error' | 'unsupported' | 'unknown';
  error?: string;
}

interface ComponentObservation {
  name: string;
  version?: string;
  installed?: boolean;
  enabled?: boolean;
  used?: boolean;
  idle_on_demand?: boolean;
  executing?: boolean;
  attacker_reachable?: boolean;
}

interface ContextualAssessment {
  state?: 'conditions_met' | 'needs_evidence' | 'documented_path_blocked' | 'conditional';
  summary?: string;
  attacker_starting_position?: string;
  affected_component?: string;
  realistic_workflow?: string;
  input_source?: string;
  attacker_influence?: string;
  required_capability?: string;
  resulting_capability?: string;
  components?: ComponentObservation[];
  preconditions?: Array<{
    precondition?: { id?: string; description?: string; verification_method?: string };
    status?: 'satisfied' | 'unsatisfied' | 'unknown';
    reason?: string;
    evidence?: EvidenceObservation[];
  }>;
  paths?: Array<{
    path?: { id?: string; name?: string; description?: string; resulting_capability?: string };
    status?: 'satisfied' | 'unsatisfied' | 'unknown';
    reason?: string;
    blocking_condition?: string;
  }>;
  transitions?: Array<{
    transition?: { id?: string; description?: string; from_position?: string; target?: string; resulting_capability?: string };
    access_status?: 'satisfied' | 'unsatisfied' | 'unknown';
    capability_status?: 'satisfied' | 'unsatisfied' | 'unknown';
    status?: 'satisfied' | 'unsatisfied' | 'unknown';
    reason?: string;
  }>;
  missing_checks?: string[];
}

type SortMode = 'opes' | 'risk' | 'severity' | 'delphi' | 'recent' | 'cvss';

const RISK_LEVEL_STYLE: Record<string, string> = {
  critical: 'bg-red-500/15 text-red-400 border-red-500/30',
  high: 'bg-orange-500/15 text-orange-400 border-orange-500/30',
  medium: 'bg-yellow-500/15 text-yellow-400 border-yellow-500/30',
  low: 'bg-blue-500/15 text-blue-400 border-blue-500/30',
  informational: 'bg-muted text-muted-foreground',
};

const opesSortRank: Record<string, number> = {
  urgent: 0,
  critical: 1,
  high: 2,
  medium: 3,
  low: 4,
  informational: 5,
  info: 5,
};

/** Effective priority for display/sort: OPES category, else scanner severity. */
function effectivePriority(finding: {
  severity?: string;
  oracle?: { opes_category?: string; opes_score?: number | null } | null;
}): string {
  const opes = finding.oracle?.opes_category?.toLowerCase();
  if (opes) return opes === 'urgent' ? 'critical' : opes;
  const sev = (finding.severity || 'info').toLowerCase();
  return sev === 'info' ? 'informational' : sev;
}

function priorityBadgeLabel(category: string): string {
  if (category === 'informational' || category === 'info') return 'info';
  return category;
}

// Matches the backend's TIER_RANK in delphi_enrichment_service.py.
const delphiPriorityRank: Record<string, number> = {
  critical: 0,
  high: 1,
  elevated: 2,
  moderate: 3,
  low: 4,
  none: 5,
};

const delphiPriorityStyle: Record<string, { label: string; className: string }> = {
  critical: { get label() { return tr('common.delphiCritical'); }, className: 'bg-red-600/20 text-red-400 border-red-600/40' },
  high: { get label() { return tr('common.delphiHigh'); }, className: 'bg-orange-500/20 text-orange-400 border-orange-500/40' },
  elevated: { get label() { return tr('common.delphiElevated'); }, className: 'bg-amber-500/20 text-amber-400 border-amber-500/40' },
  moderate: { get label() { return tr('common.delphiModerate'); }, className: 'bg-yellow-500/20 text-yellow-400 border-yellow-500/40' },
  low: { get label() { return tr('common.delphiLow'); }, className: 'bg-blue-500/20 text-blue-400 border-blue-500/40' },
};

function isRansomwareKev(kev?: DelphiKEV | null): boolean {
  const v = (kev?.known_ransomware_use || '').toLowerCase();
  return v === 'known' || v === 'yes';
}

// OPES priority styles — match the colour scheme used on the dedicated
// /oracle page so badges read consistently across the app.
// "urgent" is a manual-only override; the engine never auto-assigns it.
const opesCategoryStyle: Record<string, { label: string; className: string }> = {
  urgent:       { get label() { return tr('common.opesUrgent'); },       className: 'bg-purple-600/20 text-purple-300 border-purple-600/40' },
  critical:     { get label() { return tr('common.opesCritical'); },     className: 'bg-red-600/20 text-red-300 border-red-600/40' },
  high:         { get label() { return tr('common.opesHigh'); },         className: 'bg-orange-500/20 text-orange-300 border-orange-500/40' },
  medium:       { get label() { return tr('common.opesMedium'); },       className: 'bg-yellow-500/20 text-yellow-300 border-yellow-500/40' },
  low:          { get label() { return tr('common.opesLow'); },          className: 'bg-blue-500/20 text-blue-300 border-blue-500/40' },
  informational:{ get label() { return tr('common.opesInfo'); },         className: 'bg-muted text-muted-foreground border-muted-foreground/30' },
};

const contextualStateStyle: Record<string, { label: string; className: string }> = {
  conditions_met: { get label() { return tr('common.conditionsMet'); }, className: 'border-red-500/40 text-red-300 bg-red-500/10' },
  needs_evidence: { get label() { return tr('common.needsEvidence'); }, className: 'border-yellow-500/40 text-yellow-300 bg-yellow-500/10' },
  documented_path_blocked: { get label() { return tr('findings.documentedPathsBlocked'); }, className: 'border-blue-500/40 text-blue-300 bg-blue-500/10' },
  conditional: { get label() { return tr('common.conditional'); }, className: 'border-orange-500/40 text-orange-300 bg-orange-500/10' },
};

function globalEvidenceSummary(evidence?: Record<string, any>): string[] {
  if (!evidence) return [];
  const lines: string[] = [];
  const kev = Array.isArray(evidence.in_kev_sources) ? evidence.in_kev_sources : [];
  if (kev.length) lines.push(tr('findings.evKnownExploited', { sources: kev.join(', ') }));
  if (evidence.ransomware_associated) lines.push(tr('findings.evRansomware'));
  if (evidence.breach_confirmed) lines.push(evidence.breach_incident_count ? tr('findings.evBreachCount', { count: evidence.breach_incident_count }) : tr('findings.evBreach'));
  if (evidence.vulncheck_reported_exploited) lines.push(tr('findings.evVulnCheck'));
  if (evidence.metasploit_available) lines.push(tr('findings.evMetasploit'));
  if (evidence.public_poc_found) lines.push(evidence.public_poc_count ? tr('findings.evPublicPocCount', { count: evidence.public_poc_count }) : tr('findings.evPublicPoc'));
  if (evidence.attacker_discoverability_tier) lines.push(tr('findings.evDiscoverability', { tier: String(evidence.attacker_discoverability_tier).replace(/_/g, ' ') }));
  return lines;
}

const componentStateFields: Array<[
  'installed' | 'enabled' | 'used' | 'idle_on_demand' | 'executing' | 'attacker_reachable',
  MessageKey,
]> = [
  ['installed', 'findings.csInstalled'],
  ['enabled', 'findings.csEnabled'],
  ['used', 'findings.csUsed'],
  ['idle_on_demand', 'findings.csOnDemand'],
  ['executing', 'findings.csExecuting'],
  ['attacker_reachable', 'findings.csReachable'],
];

function OracleBadge({ oracle, compact = false }: { oracle?: OracleEnrichment; compact?: boolean }) {
  if (!oracle || !oracle.opes_category) return null;
  const style = opesCategoryStyle[oracle.opes_category] ?? opesCategoryStyle.informational;
  const score = oracle.opes_score != null ? ` · ${oracle.opes_score.toFixed(1)}` : '';
  const title = [
    `${style.label}${score}`,
    oracle.opes_label,
    oracle.attack_path_class ? `Attack path: ${oracle.attack_path_class}` : null,
    oracle.opes_confidence ? `Confidence: ${oracle.opes_confidence}` : null,
  ].filter(Boolean).join(' · ');
  return (
    <Badge
      variant="outline"
      className={cn('text-[10px] px-1.5 py-0 h-5 border font-semibold', style.className, compact ? '' : '')}
      title={title}
    >
      <Sparkles className="h-3 w-3 mr-0.5" />
      {style.label}{score}
    </Badge>
  );
}

// OracleEnrichmentPanel renders the Aegis Oracle analysis attached to a
// vulnerability. Falls back to a small "no analysis yet" card with an
// "Analyze with Oracle" button so an analyst can request enrichment
// on demand. When enrichment already exists, the button refreshes it
// (force=true) so the analyst can re-run after asset signals change.
function OracleEnrichmentPanel({
  finding,
  onUpdate,
}: {
  finding: Finding | null;
  onUpdate: (oracle: OracleEnrichment) => void;
}) {
  const { t } = useI18n();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const { toast } = useToast();

  if (!finding) return null;

  const oracle = finding.oracle;
  const canEnrich = !!finding.id;

  async function runEnrich(force: boolean) {
    if (!finding || !finding.id) return;
    if (!canEnrich) {
      setError(t('findings.oracleCannotRunAnalysisFor'));
      return;
    }
    setBusy(true);
    setError(null);
    try {
      // The single-vuln route returns a summary, but the persisted payload
      // on the row carries the full narrative. Re-fetch the vulnerability
      // would be cleaner but we already get the most useful fields on the
      // response; merge them and trust the next list reload for the full
      // recommendation text.
      const summary = await api.oracleEnrichVulnerability(finding.id, force);
      // We optimistically reflect the new headline data; full narrative
      // becomes available the next time findings are reloaded from /api.
      onUpdate({
        ...(oracle ?? { mode: finding.cve_id ? 'intrinsic' : 'generic_finding' }),
        mode: (summary.mode as OracleEnrichment['mode']) || (finding.cve_id ? 'intrinsic' : 'generic_finding'),
        enriched_at: summary.enriched_at ?? new Date().toISOString(),
        analysis_status: summary.analysis_status ?? oracle?.analysis_status,
        analysis_error: summary.analysis_error ?? oracle?.analysis_error,
        opes_score: summary.opes_score ?? oracle?.opes_score,
        opes_category: (summary.opes_category as OracleEnrichment['opes_category']) ?? oracle?.opes_category,
        opes_label: summary.opes_label ?? oracle?.opes_label,
        opes_confidence: (summary.opes_confidence as OracleEnrichment['opes_confidence']) ?? oracle?.opes_confidence,
        attack_path_class: summary.attack_path_class ?? oracle?.attack_path_class,
        contextual_assessment: summary.contextual_assessment ?? oracle?.contextual_assessment,
        exploitation_evidence: summary.exploitation_evidence ?? oracle?.exploitation_evidence,
        recommendation_text: summary.recommendation_text ?? oracle?.recommendation_text,
        analyst_brief: summary.analyst_brief ?? oracle?.analyst_brief,
      });
      toast({
        title: t('findings.oracleAnalysisUpdated'),
        description: summary.opes_category
          ? `${summary.opes_category} · ${summary.opes_label ?? ''}`
          : t('findings.phaseAAnalysisFetchedNo'),
      });
    } catch (err: any) {
      const msg = err?.response?.data?.detail ?? err?.message ?? t('common.oracleIsUnavailable');
      setError(msg);
      toast({ variant: 'destructive', title: t('findings.oracleEnrichmentFailed'), description: msg });
    } finally {
      setBusy(false);
    }
  }

  // No enrichment yet — show a call-to-action card.
  if (!oracle) {
    return (
      <div className="space-y-2">
        <p className="text-sm font-medium flex items-center gap-2 text-orange-300">
          <Sparkles className="h-4 w-4" /> {t('common.aegisOracle')}
        </p>
        <div className="rounded-lg border bg-orange-500/5 border-orange-500/30 p-3 text-sm">
          <p className="text-muted-foreground">
            {t('findings.noOracleAnalysisOnThis')}
          </p>
          <div className="mt-3 flex items-center gap-2">
            <Button size="sm" disabled={busy || !canEnrich} onClick={() => runEnrich(false)}>
              {busy ? <Loader2 className="h-3.5 w-3.5 mr-1.5 animate-spin" /> : <Sparkles className="h-3.5 w-3.5 mr-1.5" />}
              {t('findings.analyzeWithOracle')}
            </Button>
            {error && <span className="text-xs text-red-400">{error}</span>}
          </div>
        </div>
      </div>
    );
  }

  // Enrichment present — render the OPES headline, attack path, analyst brief
  // summary, and the recommendation narrative.
  const style = oracle.opes_category ? opesCategoryStyle[oracle.opes_category] : null;
  const context = oracle.contextual_assessment;
  const contextStyle = context?.state ? contextualStateStyle[context.state] : null;
  const globalEvidence = globalEvidenceSummary(oracle.exploitation_evidence);
  return (
    <div className="space-y-2">
      <div className="flex items-center justify-between gap-2 flex-wrap">
        <p className="text-sm font-medium flex items-center gap-2 text-orange-300">
          <Sparkles className="h-4 w-4" /> {t('common.aegisOracle')}
          {oracle.mode === 'intrinsic' && (
            <Badge variant="outline" className="text-[10px] border-yellow-500/40 text-yellow-300">
              {t('findings.phaseAOnlyNoAsset')}
            </Badge>
          )}
          {oracle.mode === 'generic_finding' && (
            <Badge variant="outline" className="text-[10px] border-blue-500/40 text-blue-300">
              {t('common.asmFinding')}
            </Badge>
          )}
        </p>
        <Button size="sm" variant="outline" disabled={busy || !canEnrich} onClick={() => runEnrich(true)}>
          {busy ? <Loader2 className="h-3.5 w-3.5 mr-1.5 animate-spin" /> : <RefreshCw className="h-3.5 w-3.5 mr-1.5" />}
          {t('common.refresh')}
        </Button>
      </div>

      <div className="rounded-lg border bg-orange-500/5 border-orange-500/30 p-3 space-y-3">
        {oracle.analysis_status === 'failed' && oracle.analysis_error && (
          <div className="rounded border border-red-500/40 bg-red-500/5 p-2 text-xs text-red-300">
            {oracle.analysis_error}
          </div>
        )}

        {/* Headline row: OPES category + score + label + confidence */}
        <div className="flex items-center gap-2 flex-wrap">
          {style && oracle.opes_category && (
            <Badge variant="outline" className={cn('text-xs font-semibold', style.className)}>
              {style.label}
              {oracle.opes_score != null && ` · ${oracle.opes_score.toFixed(1)}`}
            </Badge>
          )}
          {oracle.opes_label && <span className="text-sm">{oracle.opes_label}</span>}
          {oracle.opes_confidence && (
            <span className="text-xs text-muted-foreground">{t('findings.confidence', { opes_confidence: oracle.opes_confidence })}</span>
          )}
          {oracle.attack_path_class && (
            <Badge variant="outline" className="text-[10px]">
              {oracle.attack_path_class.replace(/_/g, ' ')}
            </Badge>
          )}
        </div>

        {context && (
          <div className="rounded-md border border-orange-500/20 bg-background/30 p-3 space-y-3">
            <div className="flex items-start justify-between gap-2 flex-wrap">
              <div>
                <p className="text-xs font-semibold uppercase tracking-wide text-orange-300">{t('findings.contextualExploitability')}</p>
                {context.summary && <p className="mt-1 text-xs text-foreground/80">{context.summary}</p>}
              </div>
              {contextStyle && (
                <Badge variant="outline" className={cn('text-[10px]', contextStyle.className)}>
                  {contextStyle.label}
                </Badge>
              )}
            </div>

            <div className="grid gap-2 text-xs sm:grid-cols-2">
              {context.attacker_starting_position && <div><span className="text-muted-foreground">{t('common.attackerStarts')}</span> {context.attacker_starting_position}</div>}
              {context.affected_component && <div><span className="text-muted-foreground">{t('common.affectedComponent')}</span> {context.affected_component}</div>}
              {context.input_source && <div><span className="text-muted-foreground">{t('common.inputSource')}</span> {context.input_source}</div>}
              {context.attacker_influence && <div><span className="text-muted-foreground">{t('common.attackerControls')}</span> {context.attacker_influence}</div>}
              {context.required_capability && <div><span className="text-muted-foreground">{t('common.requiredCapability')}</span> {context.required_capability.replace(/_/g, ' ')}</div>}
              {context.resulting_capability && <div><span className="text-muted-foreground">Result:</span> {context.resulting_capability}</div>}
            </div>
            {context.realistic_workflow && (
              <div className="text-xs">
                <p className="text-muted-foreground">{t('common.practicalWorkflow')}</p>
                <p className="mt-0.5 text-foreground/90">{context.realistic_workflow}</p>
              </div>
            )}

            {!!context.components?.length && (
              <div className="space-y-2">
                <p className="text-[10px] font-semibold uppercase tracking-wide text-muted-foreground">{t('findings.observedComponentState')}</p>
                {context.components.map((component, index) => (
                  <div key={`${component.name}-${index}`} className="rounded border border-border/60 p-2">
                    <p className="text-xs font-medium">{component.name}{component.version ? ` ${component.version}` : ''}</p>
                    <div className="mt-1 flex flex-wrap gap-1">
                      {componentStateFields.map(([field, label]) => {
                        const value = component[field];
                        return (
                          <Badge
                            key={field}
                            variant="outline"
                            className={cn(
                              'text-[9px] font-normal',
                              value === true && 'border-green-500/40 text-green-300',
                              value === false && 'border-blue-500/40 text-blue-300',
                              value == null && 'border-muted-foreground/20 text-muted-foreground',
                            )}
                          >
                            {t(label)}: {value === true ? t('common.yes2') : value === false ? t('common.no2') : t('common.unknown2')}
                          </Badge>
                        );
                      })}
                    </div>
                  </div>
                ))}
              </div>
            )}

            {!!context.paths?.length && (
              <div className="space-y-1">
                <p className="text-[10px] font-semibold uppercase tracking-wide text-muted-foreground">{t('findings.documentedExploitPaths')}</p>
                {context.paths.map((path, index) => (
                  <div key={path.path?.id ?? index} className="text-xs border-l-2 border-border pl-2">
                    <span className="font-medium">{path.path?.name ?? t('attackScenarioPanel.path', { value: index + 1 })}</span>
                    <span className="text-muted-foreground"> · {path.status ?? t('common.unknown2')}</span>
                    {path.reason && <p className="text-foreground/70">{path.reason}</p>}
                  </div>
                ))}
              </div>
            )}

            {!!context.transitions?.length && (
              <div className="space-y-1">
                <p className="text-[10px] font-semibold uppercase tracking-wide text-muted-foreground">{t('common.attackTransitions')}</p>
                {context.transitions.map((transition, index) => (
                  <div key={transition.transition?.id ?? index} className="text-xs">
                    <span className="font-medium">{transition.transition?.description || transition.transition?.id || t('findings.transition', { value: index + 1 })}</span>
                    <p className="text-muted-foreground">
                      {t('common.access')} {transition.access_status ?? t('common.unknown2')} {t('common.capability')} {transition.capability_status ?? t('common.unknown2')} {t('common.result')} {transition.status ?? t('common.unknown2')}
                    </p>
                  </div>
                ))}
              </div>
            )}

            {!!context.preconditions?.length && (
              <details className="text-xs">
                <summary className="cursor-pointer text-muted-foreground hover:text-foreground">{t('common.prerequisiteEvidence')}</summary>
                <div className="mt-2 space-y-2">
                  {context.preconditions.map((item, index) => (
                    <div key={item.precondition?.id ?? index} className="border-l-2 border-border pl-2">
                      <p><span className="font-medium">{item.precondition?.description || item.precondition?.id}</span> · {item.status ?? t('common.unknown2')}</p>
                      {item.reason && <p className="text-muted-foreground">{item.reason}</p>}
                      {item.evidence?.map((evidence, evidenceIndex) => (
                        <p key={evidenceIndex} className="text-[10px] text-muted-foreground">
                          {evidence.source || t('common.unknownSource')} · {evidence.freshness || t('common.unknownFreshness')}
                          {evidence.observed_at ? ' ' + t('findings.observed', { observed_at: formatDate(evidence.observed_at) }) : ''}
                        </p>
                      ))}
                    </div>
                  ))}
                </div>
              </details>
            )}

            {!!context.missing_checks?.length && (
              <div className="rounded border border-yellow-500/30 bg-yellow-500/5 p-2 text-xs">
                <p className="font-medium text-yellow-300">{t('findings.evidenceStillNeeded')}</p>
                {context.missing_checks.map((check, index) => <p key={index} className="mt-1 text-foreground/80">• {check}</p>)}
              </div>
            )}
          </div>
        )}

        {globalEvidence.length > 0 && (
          <div className="rounded-md border border-purple-500/20 bg-purple-500/5 p-3 text-xs">
            <p className="font-semibold uppercase tracking-wide text-purple-300">{t('findings.globalThreatIntelligence')}</p>
            <p className="mt-1 text-[10px] text-muted-foreground">{t('findings.observedGloballyKeptSeparateFrom')}</p>
            <div className="mt-2 space-y-1">
              {globalEvidence.map((line) => <p key={line}>• {line}</p>)}
            </div>
          </div>
        )}

        {/* Analyst brief highlights — single attack-vector summary + likelihood line */}
        {oracle.analyst_brief?.attack_vector_summary && (
          <div className="border-l-2 border-orange-500/50 pl-2 text-xs">
            <p className="text-foreground/90">{oracle.analyst_brief.attack_vector_summary}</p>
          </div>
        )}

        {/* Recommendation narrative — section-headed, monospace so the
            ATTACK PATH / EVIDENCE / NEXT STEPS structure stays legible. */}
        {oracle.recommendation_text && (
          <details className="text-xs" open>
            <summary className="text-muted-foreground cursor-pointer hover:text-foreground">
              {t('common.recommendationNarrative')}
            </summary>
            <pre className="mt-2 whitespace-pre-wrap font-mono leading-relaxed text-foreground/80 text-[11px]">
              {oracle.recommendation_text}
            </pre>
          </details>
        )}

        {oracle.enriched_at && (
          <p className="text-[10px] text-muted-foreground">
            {t('findings.enriched', { enriched_at: formatDate(oracle.enriched_at) })}
          </p>
        )}
      </div>
    </div>
  );
}

function DelphiBadges({ delphi, compact = false }: { delphi?: DelphiEnrichment; compact?: boolean }) {
  const { t } = useI18n();
  const hasPriority = !!delphi?.priority && delphi.priority !== 'none';
  if (!delphi || (!delphi.kev && !delphi.epss && !hasPriority)) return null;
  const ransomware = isRansomwareKev(delphi.kev);
  return (
    <div className={cn('flex items-center gap-1 flex-wrap', compact ? '' : 'mt-1')}>
      {delphi.kev && (
        <Badge
          variant="outline"
          className={cn(
            'text-[10px] px-1.5 py-0 h-5 border',
            ransomware
              ? 'bg-red-600/20 text-red-300 border-red-600/40'
              : 'bg-red-500/15 text-red-400 border-red-500/30'
          )}
          title={
            ransomware
              ? t('findings.onCisaKevKnownRansomware')
              : delphi.kev.date_added ? t('findings.onCisaKevAdded', { date: delphi.kev.date_added }) : t('findings.onCisaKev')
          }
        >
          <Flame className="h-3 w-3 mr-0.5" />
          {ransomware ? t('dashboard.delphi.kevRansomware') : t('common.cisaKev')}
        </Badge>
      )}
      {delphi.epss && (
        <Badge
          variant="outline"
          className="text-[10px] px-1.5 py-0 h-5 border bg-muted/40 text-muted-foreground border-muted-foreground/20"
          title={t('findings.epssInformationalOnlyNotUsed', { value: delphi.epss.score.toFixed(3), value2: (delphi.epss.percentile * 100).toFixed(1) })}
        >
          <TrendingUp className="h-3 w-3 mr-0.5 opacity-60" />
          EPSS {(delphi.epss.percentile * 100).toFixed(0)}%
          <Info className="h-2.5 w-2.5 ml-0.5 opacity-60" />
        </Badge>
      )}
      {delphi.priority && delphi.priority !== 'none' && delphiPriorityStyle[delphi.priority] && (
        <Badge
          variant="outline"
          className={cn('text-[10px] px-1.5 py-0 h-5 border', delphiPriorityStyle[delphi.priority].className)}
          title={delphi.priority_reason || ''}
        >
          <Sparkles className="h-3 w-3 mr-0.5" />
          {compact
            ? delphi.priority.charAt(0).toUpperCase() + delphi.priority.slice(1)
            : delphiPriorityStyle[delphi.priority].label}
          {typeof delphi.likelihood_score === 'number' && (
            <span className="ml-1 font-mono opacity-80">{delphi.likelihood_score}</span>
          )}
        </Badge>
      )}
    </div>
  );
}

/**
 * Exploitation-likelihood breakdown for the finding detail panel: the 0-100
 * score plus the four factors that produced it (severity, exploitability,
 * reachability, detection confidence). Rendered only when a computed score is
 * present (KEV/breach findings floored by facts still show it).
 */
function DelphiLikelihood({ delphi }: { delphi?: DelphiEnrichment }) {
  const { t } = useI18n();
  if (!delphi || typeof delphi.likelihood_score !== 'number') return null;
  const score = delphi.likelihood_score;
  const f = delphi.factors || {};

  const scoreColor =
    score >= 80 ? 'text-red-400' :
    score >= 60 ? 'text-orange-400' :
    score >= 40 ? 'text-amber-400' :
    score >= 20 ? 'text-yellow-400' : 'text-blue-400';
  const barColor =
    score >= 80 ? 'bg-red-500' :
    score >= 60 ? 'bg-orange-500' :
    score >= 40 ? 'bg-amber-500' :
    score >= 20 ? 'bg-yellow-500' : 'bg-blue-500';

  const factorRows: { label: string; value?: number; hint: string }[] = [
    { label: t('dashboard.breakdown.group.severity'), value: f.severity, hint: t('findings.cvssBaseScore10') },
    { label: t('common.exploitability'), value: f.exploitability, hint: t('findings.attackVectorComplexityPrivilegesUser') },
    { label: t('common.reachability'), value: f.reachability, hint: t('findings.assetExposureInternetFacingLive') },
    { label: t('common.detectionConfidence'), value: f.confidence, hint: t('findings.howConfirmedTheVulnerableFeature') },
  ];

  return (
    <div className="rounded-lg border border-purple-500/20 bg-purple-500/5 p-3 space-y-2.5">
      <div className="flex items-center justify-between">
        <div>
          <p className="text-xs text-muted-foreground uppercase tracking-wider">{t('common.exploitationLikelihood')}</p>
          <p className="text-[11px] text-muted-foreground">
            {t('findings.scoreSeverityXExploitabilityX')}
          </p>
        </div>
        <div className="text-right">
          <span className={cn('text-2xl font-bold font-mono', scoreColor)}>{score}</span>
          <span className="text-sm text-muted-foreground">/100</span>
        </div>
      </div>
      <div className="h-1.5 bg-muted rounded-full overflow-hidden">
        <div className={cn('h-full', barColor)} style={{ width: `${Math.min(100, Math.max(0, score))}%` }} />
      </div>
      {factorRows.some((r) => typeof r.value === 'number') && (
        <div className="space-y-1.5 pt-1">
          {factorRows.map((r) => (
            <div key={r.label} className="flex items-center gap-2" title={r.hint}>
              <span className="text-xs text-muted-foreground w-36 shrink-0">{r.label}</span>
              <div className="flex-1 h-1 bg-muted rounded-full overflow-hidden">
                <div
                  className="h-full bg-purple-400/70"
                  style={{ width: `${Math.round((r.value ?? 0) * 100)}%` }}
                />
              </div>
              <span className="text-[11px] font-mono text-muted-foreground w-9 text-right">
                {typeof r.value === 'number' ? r.value.toFixed(2) : '—'}
              </span>
            </div>
          ))}
        </div>
      )}
      {delphi.priority_signals && delphi.priority_signals.length > 0 && (
        <div className="flex flex-wrap gap-1 pt-1">
          {delphi.priority_signals.map((sig) => (
            <span
              key={sig}
              className="text-[10px] px-1.5 py-0.5 rounded bg-muted/60 text-muted-foreground font-mono"
            >
              {sig}
            </span>
          ))}
        </div>
      )}
      <p className="text-[11px] text-muted-foreground pt-0.5">
        {t('findings.drivenByConfirmedExploitationCisa')}
      </p>
    </div>
  );
}

const severities: Severity[] = ['critical', 'high', 'medium', 'low', 'info'];

const severityConfig: Record<Severity, { color: string; bgColor: string; textColor: string; borderColor: string }> = {
  critical: { 
    color: 'bg-red-600', 
    bgColor: 'bg-red-600/10', 
    textColor: 'text-red-400',
    borderColor: 'border-red-600/30'
  },
  high: { 
    color: 'bg-orange-500', 
    bgColor: 'bg-orange-500/10', 
    textColor: 'text-orange-400',
    borderColor: 'border-orange-500/30'
  },
  medium: { 
    color: 'bg-yellow-500', 
    bgColor: 'bg-yellow-500/10', 
    textColor: 'text-yellow-400',
    borderColor: 'border-yellow-500/30'
  },
  low: { 
    color: 'bg-green-500', 
    bgColor: 'bg-green-500/10', 
    textColor: 'text-green-400',
    borderColor: 'border-green-500/30'
  },
  info: { 
    color: 'bg-blue-500', 
    bgColor: 'bg-blue-500/10', 
    textColor: 'text-blue-400',
    borderColor: 'border-blue-500/30'
  },
};

const statusConfig: Record<string, { label: string; color: string }> = {
  open: { get label() { return tr('common.open'); }, color: 'bg-red-600/20 text-red-400 border-red-600/30' },
  in_progress: { get label() { return tr('common.inProgress'); }, color: 'bg-yellow-600/20 text-yellow-400 border-yellow-600/30' },
  resolved: { get label() { return tr('dashboard.remediation.resolved'); }, color: 'bg-green-600/20 text-green-400 border-green-600/30' },
  mitigated: { get label() { return tr('common.mitigated'); }, color: 'bg-cyan-600/20 text-cyan-400 border-cyan-600/30' },
  accepted: { get label() { return tr('common.riskAccepted'); }, color: 'bg-blue-600/20 text-blue-400 border-blue-600/30' },
  false_positive: { get label() { return tr('common.falsePositive2'); }, color: 'bg-gray-600/20 text-gray-400 border-gray-600/30' },
};

export default function FindingsPage() {
  const { t: tl } = useI18n();
  const [findings, setFindings] = useState<Finding[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [searchQuery, setSearchQuery] = useState('');
  const [selectedSeverity, setSelectedSeverity] = useState<Severity | null>(null);
  const [selectedFinding, setSelectedFinding] = useState<Finding | null>(null);
  const [stats, setStats] = useState<any>(null);
  const [remediationData, setRemediationData] = useState<any>(null);
  const [loadingRemediation, setLoadingRemediation] = useState(false);
  const [selectedFindingIds, setSelectedFindingIds] = useState<Set<number>>(new Set());
  const [bulkUpdating, setBulkUpdating] = useState(false);
  const [assignDialogOpen, setAssignDialogOpen] = useState(false);
  const [assignee, setAssignee] = useState('');
  const [sortMode, setSortMode] = useState<SortMode>('opes');
  const [groupBy, setGroupBy] = useState<'none' | 'run' | 'asset'>('none');
  const [onlyKev, setOnlyKev] = useState(false);
  const [onlyAgent, setOnlyAgent] = useState(false);
  const [onlyNeedsTriage, setOnlyNeedsTriage] = useState(false);
  const [severityEvalBusy, setSeverityEvalBusy] = useState(false);
  const [oracleBatchBusy, setOracleBatchBusy] = useState(false);
  const findingReviewDirty = useRef(false);
  const topTableScroll = useRef<HTMLDivElement>(null);
  const tableScroll = useRef<HTMLDivElement>(null);
  const scrollFindingColumns = (direction: -1 | 1) => {
    const element = tableScroll.current;
    if (element) {
      element.scrollBy({ left: direction * Math.max(240, element.clientWidth - 424), behavior: 'smooth' });
    }
  };
  const { toast } = useToast();

  // Generate Nuclei Template state
  const [generateTemplateOpen, setGenerateTemplateOpen] = useState(false);
  const [generatingTemplate, setGeneratingTemplate] = useState(false);
  const [generateTemplateCveId, setGenerateTemplateCveId] = useState('');
  const [generateTemplateEvidence, setGenerateTemplateEvidence] = useState('');
  const [firstOrgId, setFirstOrgId] = useState<number | null>(null);

  // Jira ticket state
  const [jiraDialogOpen, setJiraDialogOpen] = useState(false);
  const [jiraDialogMode, setJiraDialogMode] = useState<'create' | 'associate'>('create');
  const [jiraIssueTypes, setJiraIssueTypes] = useState<{ id: string; name: string }[]>([]);
  const [jiraHasIntegration, setJiraHasIntegration] = useState<boolean | null>(null);
  const [jiraProjectKey, setJiraProjectKey] = useState('');
  const [jiraIssueType, setJiraIssueType] = useState('Bug');
  const [jiraIncludeEvidence, setJiraIncludeEvidence] = useState(true);
  const [jiraIncludeRemediation, setJiraIncludeRemediation] = useState(true);
  const [jiraIncludeEnrichment, setJiraIncludeEnrichment] = useState(true);
  const [jiraCreating, setJiraCreating] = useState(false);
  const [jiraExistingTickets, setJiraExistingTickets] = useState<import('@/lib/api').JiraTicket[]>([]);
  const [jiraAssociateKey, setJiraAssociateKey] = useState('');
  const [jiraDisconnecting, setJiraDisconnecting] = useState<number | null>(null);
  const [jiraRefreshing, setJiraRefreshing] = useState<number | null>(null);

  // ServiceNow push / sync state
  const [snowDialogOpen, setSnowDialogOpen] = useState(false);
  const [snowDialogMode, setSnowDialogMode] = useState<'push' | 'associate'>('push');
  const [snowHasIntegration, setSnowHasIntegration] = useState<boolean | null>(null);
  const [snowSyncEnabled, setSnowSyncEnabled] = useState(false);
  const [snowDeliveries, setSnowDeliveries] = useState<import('@/lib/api').ServiceNowDelivery[]>([]);
  const [snowPushing, setSnowPushing] = useState(false);
  const [snowDisconnecting, setSnowDisconnecting] = useState<number | null>(null);
  const [snowRefreshing, setSnowRefreshing] = useState<number | null>(null);
  const [snowAssociateKey, setSnowAssociateKey] = useState('');
  const [snowIncludeEvidence, setSnowIncludeEvidence] = useState(true);
  const [snowIncludeRemediation, setSnowIncludeRemediation] = useState(true);
  const [snowIncludeEnrichment, setSnowIncludeEnrichment] = useState(true);

  // HackerOne report linking state
  const [h1DialogOpen, setH1DialogOpen] = useState(false);
  const [h1HasIntegration, setH1HasIntegration] = useState<boolean | null>(null);
  const [h1Links, setH1Links] = useState<import('@/lib/api').HackerOneReportLink[]>([]);
  const [h1AssociateKey, setH1AssociateKey] = useState('');
  const [h1Linking, setH1Linking] = useState(false);
  const [h1Disconnecting, setH1Disconnecting] = useState<number | null>(null);
  const [h1Refreshing, setH1Refreshing] = useState<number | null>(null);

  const openServiceNowDialog = async (finding: Finding) => {
    setSnowDialogOpen(true);
    setSnowDialogMode('push');
    setSnowDeliveries([]);
    setSnowAssociateKey('');
    const orgId = finding.organization_id;
    if (!orgId) {
      toast({
        title: tl('findings.couldNotLoadServicenowData'),
        description: tl('findings.thisFindingHasNoAssociated'),
        variant: 'destructive',
      });
      setSnowDialogOpen(false);
      return;
    }
    try {
      const [integrationData, deliveriesData] = await Promise.all([
        api.getServiceNowIntegration(orgId).catch(() => null),
        api.getServiceNowDeliveriesForVulnerability(finding.id, orgId),
      ]);
      setSnowHasIntegration(integrationData !== null && integrationData.is_active);
      setSnowSyncEnabled(!!integrationData?.sync_enabled);
      setSnowDeliveries(deliveriesData);
    } catch (err: any) {
      if (err?.response?.status === 404) {
        setSnowHasIntegration(false);
      } else {
        toast({ title: tl('findings.couldNotLoadServicenowData'), description: getApiErrorMessage(err), variant: 'destructive' });
        setSnowDialogOpen(false);
      }
    }
  };

  const handlePushServiceNow = async () => {
    if (!selectedFinding) return;
    setSnowPushing(true);
    try {
      const delivery = await api.pushServiceNowVulnerability(selectedFinding.id, {
        include_evidence: snowIncludeEvidence,
        include_remediation: snowIncludeRemediation,
        include_enrichment: snowIncludeEnrichment,
      }, selectedFinding.organization_id);
      const label = delivery.snow_number || delivery.snow_sys_id || `delivery #${delivery.id}`;
      toast({
        title: tl('findings.pushedToServicenow', { label }),
        description: delivery.snow_url || `HTTP ${delivery.http_status ?? 'OK'}`,
      });
      setSnowDeliveries((prev) => [delivery, ...prev]);
    } catch (err) {
      toast({ title: tl('findings.failedToPushToServicenow'), description: getApiErrorMessage(err), variant: 'destructive' });
    } finally {
      setSnowPushing(false);
    }
  };

  const handleAssociateServiceNow = async () => {
    if (!selectedFinding || !snowAssociateKey.trim()) return;
    setSnowPushing(true);
    try {
      const key = snowAssociateKey.trim();
      const looksLikeSysId = /^[0-9a-f]{32}$/i.test(key);
      const delivery = await api.associateServiceNowDelivery(
        selectedFinding.id,
        looksLikeSysId ? { sys_id: key } : { number: key.toUpperCase() },
        selectedFinding.organization_id,
      );
      const label = delivery.snow_number || delivery.snow_sys_id || `#${delivery.id}`;
      toast({ title: tl('findings.linkedServicenowRecord', { label }) });
      setSnowDeliveries((prev) => [delivery, ...prev]);
      setSnowAssociateKey('');
      setSnowDialogMode('push');
    } catch (err) {
      toast({ title: tl('findings.failedToAssociate'), description: getApiErrorMessage(err), variant: 'destructive' });
    } finally {
      setSnowPushing(false);
    }
  };

  const handleRefreshServiceNow = async (deliveryId: number) => {
    setSnowRefreshing(deliveryId);
    try {
      const result = await api.refreshServiceNowDelivery(deliveryId, selectedFinding?.organization_id);
      toast({
        title: result.validation_queued ? tl('findings.closeValidationQueued') : tl('common.statusRefreshed'),
        description: result.message,
      });
      if (selectedFinding?.organization_id) {
        const deliveries = await api.getServiceNowDeliveriesForVulnerability(
          selectedFinding.id,
          selectedFinding.organization_id,
        );
        setSnowDeliveries(deliveries);
      }
    } catch (err) {
      toast({ title: tl('settings.delphi.refreshFailed'), description: getApiErrorMessage(err), variant: 'destructive' });
    } finally {
      setSnowRefreshing(null);
    }
  };

  const handleDisconnectServiceNow = async (deliveryId: number, label: string) => {
    setSnowDisconnecting(deliveryId);
    try {
      await api.disconnectServiceNowDelivery(deliveryId, selectedFinding?.organization_id);
      toast({ title: tl('findings.servicenowDeliveryDisconnected', { label }) });
      setSnowDeliveries((prev) => prev.filter((d) => d.id !== deliveryId));
    } catch (err) {
      toast({ title: tl('findings.failedToDisconnect'), description: getApiErrorMessage(err), variant: 'destructive' });
    } finally {
      setSnowDisconnecting(null);
    }
  };

  const openHackerOneDialog = async (finding: Finding) => {
    setH1DialogOpen(true);
    setH1Links([]);
    setH1AssociateKey('');
    const orgId = finding.organization_id;
    if (!orgId) {
      toast({
        title: tl('findings.couldNotLoadHackeroneData'),
        description: tl('findings.thisFindingHasNoAssociated'),
        variant: 'destructive',
      });
      setH1DialogOpen(false);
      return;
    }
    try {
      const [integrations, links] = await Promise.all([
        api.getHackerOneIntegrations(orgId).catch(() => []),
        api.getHackerOneReportsForVulnerability(finding.id, orgId),
      ]);
      const active = (integrations || []).filter((i) => i.is_active);
      setH1HasIntegration(active.length > 0);
      setH1Links(links || []);
    } catch (err) {
      toast({ title: tl('findings.couldNotLoadHackeroneData'), description: getApiErrorMessage(err), variant: 'destructive' });
    }
  };

  const handleAssociateHackerOne = async () => {
    if (!selectedFinding || !h1AssociateKey.trim()) return;
    setH1Linking(true);
    try {
      const link = await api.associateHackerOneReport(
        selectedFinding.id,
        h1AssociateKey.trim(),
        selectedFinding.organization_id,
      );
      toast({ title: tl('findings.linkedHackeroneReport', { hackerone_report_id: link.hackerone_report_id }) });
      setH1AssociateKey('');
      setH1Links((prev) => [link, ...prev.filter((l) => l.id !== link.id)]);
      // Refresh finding so status mapping is reflected
      if (selectedFinding.id) {
        try {
          const updated = await api.getVulnerability(selectedFinding.id);
          setSelectedFinding({ ...selectedFinding, ...updated });
        } catch { /* ignore */ }
      }
    } catch (err) {
      toast({ title: tl('findings.failedToLinkReport'), description: getApiErrorMessage(err), variant: 'destructive' });
    } finally {
      setH1Linking(false);
    }
  };

  const handleRefreshHackerOne = async (linkId: number) => {
    setH1Refreshing(linkId);
    try {
      const updated = await api.refreshHackerOneReport(linkId, selectedFinding?.organization_id);
      setH1Links((prev) => prev.map((l) => (l.id === linkId ? updated : l)));
      toast({ title: tl('findings.refreshedReport', { hackerone_report_id: updated.hackerone_report_id }), description: updated.hackerone_state || undefined });
      if (selectedFinding?.id) {
        try {
          const finding = await api.getVulnerability(selectedFinding.id);
          setSelectedFinding({ ...selectedFinding, ...finding });
        } catch { /* ignore */ }
      }
    } catch (err) {
      toast({ title: tl('settings.delphi.refreshFailed'), description: getApiErrorMessage(err), variant: 'destructive' });
    } finally {
      setH1Refreshing(null);
    }
  };

  const handleDisconnectHackerOne = async (linkId: number, reportId: string) => {
    setH1Disconnecting(linkId);
    try {
      await api.disconnectHackerOneReport(linkId, selectedFinding?.organization_id);
      toast({ title: tl('findings.disconnectedHackeroneReport', { reportId }) });
      setH1Links((prev) => prev.filter((l) => l.id !== linkId));
    } catch (err) {
      toast({ title: tl('findings.failedToDisconnect'), description: getApiErrorMessage(err), variant: 'destructive' });
    } finally {
      setH1Disconnecting(null);
    }
  };

  // Open Jira ticket dialog for a finding
  const openJiraDialog = async (finding: Finding, mode: 'create' | 'associate' = 'create') => {
    setJiraDialogOpen(true);
    setJiraDialogMode(mode);
    setJiraProjectKey('');
    setJiraIssueType('Bug');
    setJiraExistingTickets([]);
    setJiraAssociateKey('');

    // Use the finding's org so admin/superuser accounts (often with no
    // organization_id) load the correct client's Jira integration.
    const orgId = finding.organization_id;
    if (!orgId) {
      toast({
        title: tl('findings.couldNotLoadJiraData'),
        description: tl('findings.thisFindingHasNoAssociated2'),
        variant: 'destructive',
      });
      setJiraDialogOpen(false);
      return;
    }

    try {
      const [integrationData, ticketsData] = await Promise.all([
        api.getJiraIntegration(orgId).catch(() => null),
        api.getJiraTicketsForVulnerability(finding.id, orgId),
      ]);
      // Integration endpoint 404 means not configured; other errors still mean
      // we may have tickets but no usable integration for create.
      setJiraHasIntegration(integrationData !== null);
      setJiraExistingTickets(ticketsData);

      const savedProject = integrationData?.default_project_key || '';
      const savedIssueType = integrationData?.default_issue_type || 'Bug';
      setJiraProjectKey(savedProject);
      setJiraIssueType(savedIssueType);

      if (savedProject) {
        const typesData = await api.getJiraIssueTypes(savedProject, orgId);
        setJiraIssueTypes(typesData.issue_types);
        const typeExists = typesData.issue_types.some((t) => t.name === savedIssueType);
        if (!typeExists && typesData.issue_types.length > 0) {
          setJiraIssueType(typesData.issue_types[0].name);
        }
      }
    } catch (err: any) {
      if (err?.response?.status === 404) {
        setJiraHasIntegration(false);
      } else {
        toast({ title: tl('findings.couldNotLoadJiraData'), description: getApiErrorMessage(err), variant: 'destructive' });
        setJiraDialogOpen(false);
      }
    }
  };

  const handleAssociateJiraTicket = async () => {
    if (!selectedFinding || !jiraAssociateKey.trim()) return;
    setJiraCreating(true);
    try {
      const ticket = await api.associateJiraTicket(
        selectedFinding.id,
        jiraAssociateKey.trim(),
        undefined,
        selectedFinding.organization_id,
      );
      toast({ title: tl('findings.ticketLinked', { jira_issue_key: ticket.jira_issue_key }) });
      setJiraExistingTickets((prev) => [ticket, ...prev]);
      setJiraAssociateKey('');
    } catch (err) {
      toast({ title: tl('findings.failedToAssociateTicket'), description: getApiErrorMessage(err), variant: 'destructive' });
    } finally {
      setJiraCreating(false);
    }
  };

  const handleDisconnectJiraTicket = async (ticketId: number, issueKey: string) => {
    setJiraDisconnecting(ticketId);
    try {
      await api.disconnectJiraTicket(ticketId, selectedFinding?.organization_id);
      toast({ title: tl('findings.ticketDisconnected', { issueKey }) });
      setJiraExistingTickets((prev) => prev.filter((t) => t.id !== ticketId));
    } catch (err) {
      toast({ title: tl('findings.failedToDisconnect'), description: getApiErrorMessage(err), variant: 'destructive' });
    } finally {
      setJiraDisconnecting(null);
    }
  };

  const handleRefreshJiraTicket = async (ticketId: number) => {
    setJiraRefreshing(ticketId);
    try {
      const updated = await api.refreshJiraTicketStatus(ticketId, selectedFinding?.organization_id);
      setJiraExistingTickets((prev) => prev.map((t) => (t.id === ticketId ? updated : t)));
    } catch (err) {
      toast({ title: tl('findings.couldNotRefreshTicketStatus'), description: getApiErrorMessage(err), variant: 'destructive' });
    } finally {
      setJiraRefreshing(null);
    }
  };

  const handleJiraProjectChange = async (key: string) => {
    setJiraProjectKey(key);
    setJiraIssueTypes([]);
    if (!key) return;
    try {
      const data = await api.getJiraIssueTypes(key, selectedFinding?.organization_id);
      setJiraIssueTypes(data.issue_types);
      if (data.issue_types.length > 0) setJiraIssueType(data.issue_types[0].name);
    } catch {
      // silently ignore; user can still type
    }
  };

  const handleCreateJiraTicket = async () => {
    if (!selectedFinding || !jiraProjectKey) return;
    setJiraCreating(true);
    try {
      const ticket = await api.createJiraTicket(selectedFinding.id, {
        project_key: jiraProjectKey,
        issue_type: jiraIssueType || 'Bug',
        include_evidence: jiraIncludeEvidence,
        include_remediation: jiraIncludeRemediation,
        include_enrichment: jiraIncludeEnrichment,
      }, selectedFinding.organization_id);
      toast({
        title: tl('findings.jiraTicketCreated', { jira_issue_key: ticket.jira_issue_key }),
        description: tl('findings.viewAt', { jira_issue_url: ticket.jira_issue_url }),
      });
      setJiraExistingTickets((prev) => [ticket, ...prev]);
    } catch (err) {
      toast({ title: tl('findings.failedToCreateTicket'), description: getApiErrorMessage(err), variant: 'destructive' });
    } finally {
      setJiraCreating(false);
    }
  };

  // Fetch remediation playbook when a finding is selected
  const fetchRemediation = async (findingId: number) => {
    setLoadingRemediation(true);
    setRemediationData(null);
    try {
      const data = await api.getRemediationForFinding(findingId);
      if (openFindingIdRef.current === findingId) setRemediationData(data);
    } catch (err) {
      console.error('Failed to fetch remediation:', err);
      // Silently fail - will show fallback remediation
    } finally {
      if (openFindingIdRef.current === findingId) setLoadingRemediation(false);
    }
  };

  // Handle finding selection
  const handleSelectFinding = (finding: Finding) => {
    openFindingIdRef.current = finding.id;
    setSelectedFinding(finding);
    fetchRemediation(finding.id);
    // FindingDetailWorkspace loads the full record and review version together.
  };

  // Handle status change
  const [updatingStatus, setUpdatingStatus] = useState(false);
  
  const handleStatusChange = async (findingId: number, newStatus: string) => {
    setUpdatingStatus(true);
    try {
      await api.updateVulnerability(findingId, { status: newStatus });
      toast({
        title: tl('common.statusUpdated'),
        description: tl('findings.findingMarkedAs', { value: statusConfig[newStatus]?.label || newStatus }),
      });
      // Update local state
      setFindings(prev => prev.map(f => 
        f.id === findingId ? { ...f, status: newStatus } : f
      ));
      // Update selected finding if it's the one being changed
      if (selectedFinding?.id === findingId) {
        setSelectedFinding(prev => prev ? { ...prev, status: newStatus } : null);
      }
      // Refresh stats
      const summaryData = await api.getFindingsSummary();
      setStats(summaryData);
    } catch (err: any) {
      console.error('Failed to update status:', err);
      toast({
        title: tl('common.error'),
        description: tl('common.failedToUpdateStatusError', { error: err.message || tl('common.unknownError') }),
        variant: 'destructive',
      });
    } finally {
      setUpdatingStatus(false);
    }
  };

  // Handle inline status change from table dropdown
  const handleInlineStatusChange = async (findingId: number, newStatus: string, e?: React.MouseEvent) => {
    if (e) {
      e.stopPropagation();
    }
    await handleStatusChange(findingId, newStatus);
  };

    // ── Finding validation (native detector / steps replay) ─────────────────────
  const [validationResult, setValidationResult] = useState<any>(null);
  const [validating, setValidating] = useState(false);
  const [askingLeo, setAskingLeo] = useState(false);
  const [detectionIssueText, setDetectionIssueText] = useState('');
  const [loggingIssue, setLoggingIssue] = useState(false);
  const [detectionFeedback, setDetectionFeedback] = useState<any>(null);
  const [refiningTemplate, setRefiningTemplate] = useState(false);
  const [templatePattern, setTemplatePattern] = useState<any>(null);
  const openFindingIdRef = useRef<number | null>(null);

  // Load the latest validation result whenever a finding is opened.
  useEffect(() => {
    openFindingIdRef.current = selectedFinding?.id ?? null;
    setDetectionIssueText('');
    setDetectionFeedback(null);
    setTemplatePattern(null);
    if (!selectedFinding) {
      setValidationResult(null);
      return;
    }
    const findingId = selectedFinding.id;
    let cancelled = false;
    (async () => {
      try {
        const res = await api.getValidationResult(findingId);
        if (!cancelled) {
          setValidationResult(res || null);
          // If a run is still in progress, resume polling.
          if (res && (res.status === 'queued' || res.status === 'running')) {
            pollValidation(findingId);
          }
        }
      } catch {
        if (!cancelled) setValidationResult(null);
      }
    })();
    // Surface any pattern-based suppression recommendation/rule for this template.
    if (selectedFinding.template_id) {
      (async () => {
        try {
          const rows = await api.getDetectionSuppressions({
            template_id: selectedFinding.template_id,
            include_coverage: true,
            limit: 1,
          });
          if (!cancelled) setTemplatePattern(Array.isArray(rows) && rows.length ? rows[0] : null);
        } catch {
          if (!cancelled) setTemplatePattern(null);
        }
      })();
    }
    return () => {
      cancelled = true;
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [selectedFinding?.id]);

  const pollValidation = async (findingId: number) => {
    // Poll up to ~15 minutes (5s interval) for the agent to finish.
    for (let i = 0; i < 180; i++) {
      await new Promise((r) => setTimeout(r, 5000));
      if (openFindingIdRef.current !== findingId) return; // user navigated away
      let res: any;
      try {
        res = await api.getValidationResult(findingId);
      } catch {
        continue;
      }
      if (openFindingIdRef.current !== findingId) return;
      setValidationResult(res);
      if (res && (res.status === 'completed' || res.status === 'failed')) {
        return;
      }
    }
  };

  const handleValidateFinding = async () => {
    if (!selectedFinding) return;
    const findingId = selectedFinding.id;
    setValidating(true);
    try {
      const initial = await api.validateFinding(findingId);
      setValidationResult(initial);
      toast({
        title: tl('common.validationQueued'),
        description:
          tl('findings.replayingTheOriginalDetectionSteps'),
      });
      await pollValidation(findingId);
    } catch (err: any) {
      toast({
        title: tl('findings.couldNotStartValidation'),
        description: getApiErrorMessage(err),
        variant: 'destructive',
      });
    } finally {
      setValidating(false);
    }
  };

  const pollLeo = async (findingId: number) => {
    for (let i = 0; i < 90; i++) {
      await new Promise((r) => setTimeout(r, 4000));
      if (openFindingIdRef.current !== findingId) return;
      let fresh: Finding;
      try {
        fresh = await api.getVulnerability(findingId);
      } catch {
        continue;
      }
      if (openFindingIdRef.current !== findingId) return;
      setSelectedFinding(fresh);
      setFindings((prev) => prev.map((f) => (f.id === findingId ? { ...f, ...fresh } : f)));
      const status = (fresh.risk_assessment?.status || '').toLowerCase();
      if (status === 'complete' || status === 'failed') return;
    }
  };

  const handleAskLeo = async () => {
    if (!selectedFinding) return;
    const findingId = selectedFinding.id;
    setAskingLeo(true);
    try {
      await api.askLeo(findingId);
      setSelectedFinding((prev) =>
        prev && prev.id === findingId
          ? { ...prev, risk_assessment: { ...(prev.risk_assessment || {}), status: 'queued' } }
          : prev
      );
      toast({
        title: tl('common.leoQueued'),
        description: tl('findings.scoringTheDemonstratedPacketNo'),
      });
      await pollLeo(findingId);
    } catch (err: unknown) {
      toast({
        title: tl('findings.couldNotStartLeo'),
        description: getApiErrorMessage(err),
        variant: 'destructive',
      });
    } finally {
      setAskingLeo(false);
    }
  };

  const handleLogDetectionIssue = async () => {
    if (!selectedFinding) return;
    const logic =
      detectionIssueText.trim() ||
      validationResult?.template_logic_issue ||
      tl('findings.templateFalsePositiveDefault');
    setLoggingIssue(true);
    try {
      const fb = await api.createDetectionFeedback(selectedFinding.id, {
        logic_issue: logic,
        verdict: 'false_positive',
      });
      setDetectionFeedback(fb);
      toast({
        title: tl('findings.detectionIssueLogged'),
        description: tl('findings.recordedALogicIssueFor', { template_id: fb.template_id }),
      });
      // A new FP signal may have crossed the pattern threshold — refresh the callout.
      if (selectedFinding.template_id) {
        try {
          const rows = await api.getDetectionSuppressions({
            template_id: selectedFinding.template_id,
            include_coverage: true,
            limit: 1,
          });
          setTemplatePattern(Array.isArray(rows) && rows.length ? rows[0] : null);
        } catch {
          /* non-fatal */
        }
      }
    } catch (err: any) {
      toast({
        title: tl('findings.couldNotLogDetectionIssue'),
        description: getApiErrorMessage(err),
        variant: 'destructive',
      });
    } finally {
      setLoggingIssue(false);
    }
  };

  // Generate a more accurate template from the validated mis-detection.
  const handleRefineTemplate = async () => {
    if (!selectedFinding || !firstOrgId) return;
    const issue =
      detectionIssueText.trim() || validationResult?.template_logic_issue;
    if (!issue) {
      toast({
        title: tl('findings.noDetectionLogicIssueTo'),
        description: tl('findings.describeTheFlawedDetectionLogic'),
        variant: 'destructive',
      });
      return;
    }
    if (!selectedFinding.template_id) {
      toast({
        title: tl('findings.noTemplateOnThisFinding'),
        description: tl('findings.refinementNeedsTheMatchedTemplate'),
        variant: 'destructive',
      });
      return;
    }
    setRefiningTemplate(true);
    try {
      const resp = await api.post('/nuclei-templates/refine', {
        organization_id: firstOrgId,
        template_id: selectedFinding.template_id,
        template_logic_issue: issue,
        target: selectedFinding.matched_at || selectedFinding.host || undefined,
        evidence: validationResult?.evidence || undefined,
        reasoning: validationResult?.reasoning || undefined,
        cve_ids: selectedFinding.cve_id ? [selectedFinding.cve_id] : undefined,
        vulnerability_id: selectedFinding.id,
        recheck: true,
      });
      toast({
        title: tl('findings.refinedTemplateCreated'),
        description: `${resp.data?.template_id}: ${resp.data?.refinement_note || tl('findings.savedAsDraftReview')}`,
      });
    } catch (err: any) {
      const outOfScope = isTargetOutOfScopeError(err);
      toast({
        title: outOfScope ? tl('common.targetOutsideScope') : tl('common.refinementFailed'),
        description: outOfScope
          ? `${getApiErrorMessage(err)} ${tl('common.targetOutsideScopeHint')}`
          : getApiErrorMessage(err),
        variant: 'destructive',
      });
    } finally {
      setRefiningTemplate(false);
    }
  };

  const copyUpstreamReport = async () => {
    const report = detectionFeedback?.upstream_report;
    if (!report) return;
    try {
      await navigator.clipboard.writeText(report);
      toast({ title: tl('common.copied'), description: tl('findings.upstreamReportCopiedToClipboard') });
    } catch {
      toast({ title: tl('common.copyFailed'), description: tl('findings.couldNotAccessClipboard'), variant: 'destructive' });
    }
  };

  // Handle bulk status change
  const handleBulkStatusChange = async (newStatus: string) => {
    if (selectedFindingIds.size === 0) return;
    
    setBulkUpdating(true);
    try {
      await api.bulkUpdateVulnerabilities({
        vulnerability_ids: Array.from(selectedFindingIds),
        status: newStatus,
      });
      toast({
        title: tl('findings.bulkUpdateComplete'),
        description: tl('findings.updatedFindingsTo', { size: selectedFindingIds.size, value: statusConfig[newStatus]?.label || newStatus }),
      });
      // Update local state
      setFindings(prev => prev.map(f => 
        selectedFindingIds.has(f.id) ? { ...f, status: newStatus } : f
      ));
      setSelectedFindingIds(new Set());
      // Refresh stats
      const summaryData = await api.getFindingsSummary();
      setStats(summaryData);
    } catch (err: any) {
      console.error('Failed to bulk update:', err);
      toast({
        title: tl('common.error'),
        description: tl('findings.failedToBulkUpdateError', { error: err.message || tl('common.unknownError') }),
        variant: 'destructive',
      });
    } finally {
      setBulkUpdating(false);
    }
  };

  // One ZIP holding each selected finding's evidence bundle plus a manifest.
  const handleBulkEvidenceDownload = async () => {
    if (selectedFindingIds.size === 0) return;
    setBulkUpdating(true);
    try {
      const { blob, sha256, skipped } = await api.downloadFindingsEvidenceBundle(Array.from(selectedFindingIds));
      const link = document.createElement('a');
      link.href = URL.createObjectURL(blob);
      link.download = `findings-evidence-${new Date().toISOString().split('T')[0]}.zip`;
      link.click();
      setTimeout(() => URL.revokeObjectURL(link.href), 5000);
      toast({
        title: tl('findings.evidenceZipDownloaded'),
        description: `${skipped ? `${skipped} finding(s) skipped; see manifest.json. ` : ''}${sha256 ? `SHA-256 ${sha256.slice(0, 16)}…` : ''}`,
      });
    } catch (err: any) {
      toast({ variant: 'destructive', title: tl('findings.evidenceZipFailed'), description: getApiErrorMessage(err) });
    } finally {
      setBulkUpdating(false);
    }
  };

  // Handle bulk assignment
  const handleBulkAssign = async () => {
    if (selectedFindingIds.size === 0 || !assignee.trim()) return;
    
    setBulkUpdating(true);
    try {
      await api.bulkUpdateVulnerabilities({
        vulnerability_ids: Array.from(selectedFindingIds),
        assigned_to: assignee.trim(),
      });
      toast({
        title: tl('common.assignmentComplete'),
        description: tl('findings.assignedFindingsTo', { size: selectedFindingIds.size, assignee }),
      });
      // Update local state
      setFindings(prev => prev.map(f => 
        selectedFindingIds.has(f.id) ? { ...f, assigned_to: assignee.trim() } : f
      ));
      setSelectedFindingIds(new Set());
      setAssignDialogOpen(false);
      setAssignee('');
    } catch (err: any) {
      console.error('Failed to assign:', err);
      toast({
        title: tl('common.error'),
        description: tl('findings.failedToAssignError', { error: err.message || tl('common.unknownError') }),
        variant: 'destructive',
      });
    } finally {
      setBulkUpdating(false);
    }
  };

  // Handle single assignment from dialog
  const handleAssignFinding = async (findingId: number, assigneeValue: string) => {
    try {
      await api.updateVulnerability(findingId, { assigned_to: assigneeValue || undefined });
      toast({
        title: tl('common.assignmentUpdated'),
        description: assigneeValue ? tl('findings.assignedTo', { assigneeValue }) : tl('common.assignmentRemoved'),
      });
      // Update local state
      setFindings(prev => prev.map(f => 
        f.id === findingId ? { ...f, assigned_to: assigneeValue || undefined } : f
      ));
      if (selectedFinding?.id === findingId) {
        setSelectedFinding(prev => prev ? { ...prev, assigned_to: assigneeValue || undefined } : null);
      }
    } catch (err: any) {
      toast({
        title: tl('common.error'),
        description: tl('findings.failedToUpdateAssignmentError', { error: err.message || tl('common.unknownError') }),
        variant: 'destructive',
      });
    }
  };

  // Toggle selection for a single finding
  const toggleFindingSelection = (findingId: number, e?: React.MouseEvent) => {
    if (e) {
      e.stopPropagation();
    }
    setSelectedFindingIds(prev => {
      const newSet = new Set(prev);
      if (newSet.has(findingId)) {
        newSet.delete(findingId);
      } else {
        newSet.add(findingId);
      }
      return newSet;
    });
  };

  // Toggle all visible findings
  const toggleAllFindings = () => {
    if (selectedFindingIds.size === filteredFindings.length) {
      setSelectedFindingIds(new Set());
    } else {
      setSelectedFindingIds(new Set(filteredFindings.map(f => f.id)));
    }
  };

  const fetchData = async () => {
    setLoading(true);
    setError(null);
    try {
      // Fetch findings and summary in parallel
      const [findingsData, summaryData] = await Promise.all([
        api.getFindings({
          // Top chips filter by OPES priority score (scanner severity as unscored fallback)
          opes_category: selectedSeverity || undefined,
          detected_by: onlyAgent ? 'agent' : undefined,
          limit: 100,
        }),
        api.getFindingsSummary(),
      ]);

      // Handle both array and paginated responses
      const items = Array.isArray(findingsData) ? findingsData : (findingsData.items || []);
      setFindings(items);
      setStats(summaryData);
    } catch (err: any) {
      console.error('Failed to fetch findings:', err);
      // Provide more specific error message
      const errorMessage = err.response?.data?.detail || err.message || tl('errors.failedToFetchFindings');
      setError(errorMessage);
      toast({
        title: tl('common.error'),
        description: tl('findings.failedToFetchFindings', { errorMessage }),
        variant: 'destructive',
      });
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    fetchData();
    // Grab the first org for template generation
    api.getOrganizations().then((orgs: any[]) => {
      if (orgs?.length) setFirstOrgId(orgs[0].id);
    }).catch(() => {});
  }, [selectedSeverity, onlyAgent]);

  const handleSearch = (query: string) => {
    setSearchQuery(query);
  };

  const handleSeverityFilter = (severity: Severity | null) => {
    setSelectedSeverity(severity === selectedSeverity ? null : severity);
  };

  const handleOracleBatchEnrich = async () => {
    setOracleBatchBusy(true);
    try {
      const result = await api.oracleEnrichBatch(200, false);
      if (result.queued) {
        toast({
          title: tl('findings.oracleBatchEnrichmentQueued'),
          description: tl('findings.vulnerabilitiesQueuedForBackgroundAnalysis', { selected: result.selected }),
        });
      } else if (result.selected === 0) {
        toast({ title: tl('findings.nothingToEnrich'), description: result.message ?? tl('findings.allOpenVulnerabilitiesAreAlready') });
      } else {
        toast({
          title: tl('findings.oracleEnrichmentComplete'),
          description: tl('findings.enrichedCachedErrorsRefreshTo', { value: result.enriched ?? 0, value2: result.skipped_cached ?? 0, value3: result.errors ?? 0 }),
        });
        // Refresh in place so updated rows show their new OPES badges.
        try {
          const refreshed = await api.getVulnerabilities({ limit: 500 });
          if (Array.isArray(refreshed)) {
            setFindings(refreshed as Finding[]);
          }
        } catch {
          // Non-fatal — the user can refresh manually.
        }
      }
    } catch (err: any) {
      const msg = err?.response?.data?.detail ?? err?.message ?? tl('common.oracleIsUnavailable');
      toast({ variant: 'destructive', title: tl('findings.oracleBatchFailed'), description: msg });
    } finally {
      setOracleBatchBusy(false);
    }
  };

  const copyFindingId = async (id: number) => {
    try {
      await navigator.clipboard.writeText(String(id));
      toast({ title: tl('findings.idCopied', { id }) });
    } catch {
      toast({ variant: 'destructive', title: tl('findings.copyIdFailed') });
    }
  };

  // Server-side export: every finding matching the current filters, not
  // just the page that is loaded.
  const handleExport = async (format: 'csv' | 'json') => {
    try {
      const res = await api.exportFindings({
        format,
        opes_category: selectedSeverity || undefined,
        detected_by: onlyAgent ? 'agent' : undefined,
        q: searchQuery.trim() || undefined,
        kev: onlyKev || undefined,
        exclude_triaged: onlyNeedsTriage || undefined,
      });
      const url = window.URL.createObjectURL(res.blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = res.filename;
      document.body.appendChild(a);
      a.click();
      window.URL.revokeObjectURL(url);
      document.body.removeChild(a);
      toast({
        title: tl('findings.exportDone', { count: res.total }),
        description: res.truncated ? tl('findings.exportTruncated') : undefined,
        variant: res.truncated ? 'destructive' : undefined,
      });
    } catch (err) {
      toast({ title: tl('common.exportFailed'), description: getApiErrorMessage(err, tl('errors.exportFailed')), variant: 'destructive' });
    }
  };

  // Severity order for sorting (lower = higher priority)
  const severityOrder: Record<string, number> = {
    critical: 0,
    high: 1,
    medium: 2,
    low: 3,
    info: 4,
  };

  // Filter findings by search query
  const filteredFindings = findings
    .filter((f) => {
      const searchLower = searchQuery.toLowerCase();
      const matchesSearch =
        `#${f.id}` === searchLower.trim() ||
        (f.title || f.name || '').toLowerCase().includes(searchLower) ||
        (f.host || '').toLowerCase().includes(searchLower) ||
        (f.template_id || '').toLowerCase().includes(searchLower) ||
        (f.description || '').toLowerCase().includes(searchLower) ||
        (f.cve_id || '').toLowerCase().includes(searchLower);
      if (!matchesSearch) return false;
      if (onlyKev && !f.delphi?.kev) return false;
      if (onlyAgent && (f.detected_by || '').toLowerCase() !== 'agent') return false;
      if (onlyNeedsTriage && f.sev_status === 'triaged') return false;
      return true;
    })
    .sort((a, b) => {
      if (sortMode === 'opes') {
        const aRank = opesSortRank[effectivePriority(a)] ?? 5;
        const bRank = opesSortRank[effectivePriority(b)] ?? 5;
        if (aRank !== bRank) return aRank - bRank;
        const aScore = a.oracle?.opes_score ?? -1;
        const bScore = b.oracle?.opes_score ?? -1;
        if (aScore !== bScore) return bScore - aScore;
      }
      if (sortMode === 'risk') {
        const aS = a.sev_score ?? -1;
        const bS = b.sev_score ?? -1;
        if (aS !== bS) return bS - aS;
      }
      if (sortMode === 'delphi') {
        const aRansom = isRansomwareKev(a.delphi?.kev) ? 0 : 1;
        const bRansom = isRansomwareKev(b.delphi?.kev) ? 0 : 1;
        if (aRansom !== bRansom) return aRansom - bRansom;
        const aKev = a.delphi?.kev ? 0 : 1;
        const bKev = b.delphi?.kev ? 0 : 1;
        if (aKev !== bKev) return aKev - bKev;
        const aRank = delphiPriorityRank[a.delphi?.priority || 'none'] ?? 5;
        const bRank = delphiPriorityRank[b.delphi?.priority || 'none'] ?? 5;
        if (aRank !== bRank) return aRank - bRank;
        const aScore = a.delphi?.likelihood_score ?? -1;
        const bScore = b.delphi?.likelihood_score ?? -1;
        if (aScore !== bScore) return bScore - aScore;
        const aCvss = a.cvss_score ?? 0;
        const bCvss = b.cvss_score ?? 0;
        if (aCvss !== bCvss) return bCvss - aCvss;
        // Fall through to severity tie-break
      }
      if (sortMode === 'recent') {
        const aT = new Date(a.last_detected || a.first_detected || a.created_at).getTime();
        const bT = new Date(b.last_detected || b.first_detected || b.created_at).getTime();
        return bT - aT;
      }
      if (sortMode === 'cvss') {
        const aS = a.cvss_score ?? -1;
        const bS = b.cvss_score ?? -1;
        if (aS !== bS) return bS - aS;
      }
      const orderA = severityOrder[a.severity?.toLowerCase()] ?? 5;
      const orderB = severityOrder[b.severity?.toLowerCase()] ?? 5;
      return orderA - orderB;
    });

  const kevCount = findings.filter((f) => f.delphi?.kev).length;
  const ransomwareCount = findings.filter((f) => isRansomwareKev(f.delphi?.kev)).length;
  const agentCount = findings.filter((f) => (f.detected_by || '').toLowerCase() === 'agent').length;
  const needsTriageCount = findings.filter((f) => f.sev_status !== 'triaged').length;

  // Keep the table row in step with the triage panel after a save.
  const applyRiskView = (findingId: number, view: RiskFactorsView, businessApp?: BusinessAppSummary | null) => {
    const patch: Partial<Finding> = {
      sev_score: view.score ?? null,
      sev_level: view.level ?? null,
      sev_status: view.status,
      sev_pending: view.needs_analyst.length,
      sev_exploit_realism: view.exploit_realism?.tier ?? null,
    };
    for (const [key, f] of Object.entries(view.factors)) {
      (patch as Record<string, unknown>)[`sev_${key}`] = f.score;
    }
    if (businessApp !== undefined) patch.business_app = businessApp;
    setFindings((prev) => prev.map((f) => (f.id === findingId ? { ...f, ...patch } : f)));
    setSelectedFinding((prev) => (prev && prev.id === findingId ? { ...prev, ...patch } : prev));
  };

  const handleSeverityEvaluateAll = async () => {
    setSeverityEvalBusy(true);
    try {
      const { queued } = await api.runSeverityEvaluation({ only_missing: false });
      toast({
        title: tl('findings.severityEvaluationStarted'),
        description: tl('findings.openFindingQueuedRefreshIn', { queued }),
      });
    } catch (err) {
      toast({ title: tl('findings.couldNotStartSeverityEvaluation'), description: getApiErrorMessage(err), variant: 'destructive' });
    } finally {
      setSeverityEvalBusy(false);
    }
  };

  // Priority chip counts — OPES category (falls back to scanner severity when unscored)
  const opesCounts = stats?.by_opes_category || {};
  const severityCounts: Record<Severity, number> = {
    critical: opesCounts.critical || 0,
    high: opesCounts.high || 0,
    medium: opesCounts.medium || 0,
    low: opesCounts.low || 0,
    info: opesCounts.informational || opesCounts.info || 0,
  };

  const totalCount = stats?.total || findings.length;

  const getSeverityBadgeClass = (severity: string) => {
    const config = severityConfig[severity.toLowerCase() as Severity];
    return config 
      ? `${config.bgColor} ${config.textColor} ${config.borderColor} border` 
      : 'bg-gray-600/20 text-gray-400 border-gray-600/30 border';
  };

  const getStatusBadge = (status: string) => {
    const config = statusConfig[status] || statusConfig.open;
    return (
      <Badge className={`${config.color} border`}>
        {config.label}
      </Badge>
    );
  };

  return (
    <MainLayout>
      <Header title={tl('nav.findings')} subtitle={tl('findings.securityVulnerabilitiesAndIssuesDiscovered')} />

      <div className="p-6 space-y-6">
        {/* Priority Filter Pills — OPES score (scanner severity only when unscored) */}
        <div className="space-y-2">
          <p className="text-xs text-muted-foreground">
            {tl('findings.filterByOpesPriorityScore')}
          </p>
          <div className="flex flex-wrap gap-2">
          <button
            onClick={() => handleSeverityFilter(null)}
            className={cn(
              'rounded-full px-4 py-2 text-sm font-medium transition-all',
              !selectedSeverity
                ? 'bg-primary text-primary-foreground'
                : 'bg-secondary text-muted-foreground hover:bg-secondary/80'
            )}
          >
            {tl('common.all')}{totalCount})
          </button>
          {severities.map((severity) => {
            const config = severityConfig[severity];
            return (
              <button
                key={severity}
                onClick={() => handleSeverityFilter(severity)}
                className={cn(
                  'rounded-full px-4 py-2 text-sm font-medium transition-all flex items-center gap-2',
                  selectedSeverity === severity
                    ? 'bg-primary text-primary-foreground'
                    : 'bg-secondary text-muted-foreground hover:bg-secondary/80'
                )}
              >
                <span className={cn('w-2 h-2 rounded-full', config.color)} />
                <span className="capitalize">{severity}</span>
                <span className={cn('text-xs px-1.5 py-0.5 rounded-full', config.bgColor, config.textColor)}>
                  {severityCounts[severity]}
                </span>
              </button>
            );
          })}
          </div>
        </div>

        {/* Search and Actions */}
        <div className="flex gap-4 flex-wrap">
          <div className="relative flex-1 min-w-[250px] max-w-md">
            <Search className="absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-muted-foreground" />
            <Input
              placeholder={tl('findings.searchFindingsByTitleHost')}
              value={searchQuery}
              onChange={(e) => handleSearch(e.target.value)}
              className="pl-10 bg-secondary/50 border-border"
            />
          </div>
          <div className="flex items-center gap-2 flex-wrap">
            <Select value={sortMode} onValueChange={(v) => setSortMode(v as SortMode)}>
              <SelectTrigger className="h-9 w-[200px] text-sm">
                <ArrowUpDown className="h-4 w-4 mr-2" />
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="opes">
                  <span className="flex items-center gap-2">
                    <Sparkles className="h-3.5 w-3.5 text-orange-400" />
                    {tl('findings.sortOpesPriority')}
                  </span>
                </SelectItem>
                <SelectItem value="risk">{tl('findings.sortRiskLI')}</SelectItem>
                <SelectItem value="severity">{tl('findings.sortScannerSeverity')}</SelectItem>
                <SelectItem value="delphi">
                  <span className="flex items-center gap-2">
                    <Sparkles className="h-3.5 w-3.5 text-purple-400" />
                    {tl('findings.sortDelphiLikelihood')}
                  </span>
                </SelectItem>
                <SelectItem value="cvss">{tl('findings.sortCvssScore')}</SelectItem>
                <SelectItem value="recent">{tl('findings.sortMostRecent')}</SelectItem>
              </SelectContent>
            </Select>
            <Select value={groupBy} onValueChange={(v) => setGroupBy(v as 'none' | 'run' | 'asset')}>
              <SelectTrigger className="h-9 w-[170px] text-sm">
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="none">{tl('common.groupNone')}</SelectItem>
                <SelectItem value="run">{tl('findings.groupByAgentRun')}</SelectItem>
                <SelectItem value="asset">{tl('findings.groupByAsset')}</SelectItem>
              </SelectContent>
            </Select>
            <Button
              variant={onlyKev ? 'default' : 'outline'}
              size="sm"
              onClick={() => setOnlyKev((v) => !v)}
              title={tl('findings.showOnlyFindingsOnThe')}
            >
              <Flame className="h-4 w-4 mr-2" />
              {tl('common.kevOnly')} {kevCount > 0 && <span className="ml-1 text-xs opacity-70">({kevCount})</span>}
            </Button>
            <Button
              variant={onlyAgent ? 'default' : 'outline'}
              size="sm"
              onClick={() => setOnlyAgent((v) => !v)}
              title={tl('findings.showOnlyFindingsDemonstratedBy')}
            >
              <Bot className="h-4 w-4 mr-2" />
              {tl('common.agentDetections')} {agentCount > 0 && <span className="ml-1 text-xs opacity-70">({agentCount})</span>}
            </Button>
            <Button
              variant={onlyNeedsTriage ? 'default' : 'outline'}
              size="sm"
              onClick={() => setOnlyNeedsTriage((v) => !v)}
              title={tl('findings.showFindingsWhoseRiskFactors')}
            >
              <AlertTriangle className="h-4 w-4 mr-2" />
              {tl('common.needsTriage')} {needsTriageCount > 0 && <span className="ml-1 text-xs opacity-70">({needsTriageCount})</span>}
            </Button>
            <Button
              variant="outline"
              size="sm"
              onClick={handleSeverityEvaluateAll}
              disabled={severityEvalBusy}
              title={tl('findings.reRunSeverityEvaluationLikelihood')}
            >
              {severityEvalBusy ? <Loader2 className="h-4 w-4 mr-2 animate-spin" /> : <Gauge className="h-4 w-4 mr-2" />}
              {tl('common.evaluateSeverity')}
            </Button>
            <Button variant="outline" size="sm">
              <Filter className="h-4 w-4 mr-2" />
              {tl('common.moreFilters')}
            </Button>
            <DropdownMenu>
              <DropdownMenuTrigger asChild>
                <Button variant="outline" size="sm">
                  <Download className="h-4 w-4 mr-2" />
                  {tl('common.exportReport')}
                </Button>
              </DropdownMenuTrigger>
              <DropdownMenuContent align="end">
                <DropdownMenuItem onClick={() => handleExport('csv')}>{tl('findings.exportCsv')}</DropdownMenuItem>
                <DropdownMenuItem onClick={() => handleExport('json')}>{tl('findings.exportJson')}</DropdownMenuItem>
              </DropdownMenuContent>
            </DropdownMenu>
            <Button
              variant="outline"
              size="sm"
              onClick={handleOracleBatchEnrich}
              disabled={oracleBatchBusy}
              title={tl('findings.runAegisOracleAnalysisOn')}
            >
              {oracleBatchBusy ? (
                <Loader2 className="h-4 w-4 mr-2 animate-spin" />
              ) : (
                <Sparkles className="h-4 w-4 mr-2 text-orange-400" />
              )}
              {tl('findings.enrichWithOracle')}
            </Button>
          </div>
        </div>

        {/* Delphi summary strip */}
        {(kevCount > 0 || findings.some((f) => f.delphi?.epss)) && (
          <Card className="border-purple-500/20 bg-purple-500/5">
            <CardContent className="p-3 flex items-center gap-4 flex-wrap text-sm">
              <div className="flex items-center gap-2">
                <Sparkles className="h-4 w-4 text-purple-400" />
                <span className="font-medium">{tl('common.delphiEnrichment')}</span>
                <span className="text-muted-foreground">{tl('findings.kevCvssAnalysisBreachIntel')}</span>
              </div>
              <div className="flex items-center gap-3 ml-auto flex-wrap">
                {ransomwareCount > 0 && (
                  <span className="flex items-center gap-1 text-red-300">
                    <Flame className="h-3.5 w-3.5" />
                    {tl('findings.knownRansomwareCount', { ransomwareCount })}
                  </span>
                )}
                {kevCount > 0 && (
                  <span className="flex items-center gap-1 text-red-400">
                    <Flame className="h-3.5 w-3.5" />
                    {tl('findings.onCisaKev', { kevCount })}
                  </span>
                )}
                <span className="flex items-center gap-1 text-muted-foreground" title={tl('findings.epssIsFetchedForReference')}>
                  <TrendingUp className="h-3.5 w-3.5 opacity-50" />
                  {tl('findings.withEpssReference', { count: findings.filter((f) => f.delphi?.epss).length })}
                </span>
              </div>
            </CardContent>
          </Card>
        )}

        {/* Error State */}
        {error && (
          <Card className="border-red-600/30 bg-red-600/10">
            <CardContent className="p-4 flex items-center gap-3">
              <AlertCircle className="h-5 w-5 text-red-400" />
              <div>
                <p className="text-red-400 font-medium">{tl('findings.failedToLoadFindings')}</p>
                <p className="text-sm text-muted-foreground">{error}</p>
              </div>
              <Button variant="outline" size="sm" onClick={fetchData} className="ml-auto">
                {tl('common.retry')}
              </Button>
            </CardContent>
          </Card>
        )}

        {/* Bulk Actions Bar */}
        {selectedFindingIds.size > 0 && (
          <Card className="border-primary/30 bg-primary/5">
            <CardContent className="p-4 flex items-center gap-4 flex-wrap">
              <div className="flex items-center gap-2">
                <CheckCircle className="h-5 w-5 text-primary" />
                <span className="font-medium">{tl('agent.selected', { size: selectedFindingIds.size })}</span>
              </div>
              <div className="flex-1" />
              <div className="flex items-center gap-2 flex-wrap">
                <span className="text-sm text-muted-foreground mr-2">{tl('common.changeStatus')}</span>
                <Button 
                  variant="outline" 
                  size="sm" 
                  onClick={() => handleBulkStatusChange('in_progress')}
                  disabled={bulkUpdating}
                  className="border-yellow-600/30 hover:bg-yellow-600/20"
                >
                  {bulkUpdating ? <Loader2 className="h-4 w-4 animate-spin mr-1" /> : null}
                  {tl('common.inProgress')}
                </Button>
                <Button 
                  variant="outline" 
                  size="sm" 
                  onClick={() => handleBulkStatusChange('resolved')}
                  disabled={bulkUpdating}
                  className="border-green-600/30 hover:bg-green-600/20"
                >
                  {bulkUpdating ? <Loader2 className="h-4 w-4 animate-spin mr-1" /> : null}
                  {tl('dashboard.remediation.resolved')}
                </Button>
                <Button 
                  variant="outline" 
                  size="sm" 
                  onClick={() => handleBulkStatusChange('mitigated')}
                  disabled={bulkUpdating}
                  className="border-cyan-600/30 hover:bg-cyan-600/20"
                >
                  {bulkUpdating ? <Loader2 className="h-4 w-4 animate-spin mr-1" /> : null}
                  {tl('common.mitigated')}
                </Button>
                <Button 
                  variant="outline" 
                  size="sm" 
                  onClick={() => handleBulkStatusChange('false_positive')}
                  disabled={bulkUpdating}
                  className="border-gray-600/30 hover:bg-gray-600/20"
                >
                  {bulkUpdating ? <Loader2 className="h-4 w-4 animate-spin mr-1" /> : null}
                  {tl('common.falsePositive2')}
                </Button>
                <div className="h-6 w-px bg-border mx-2" />
                <Button
                  variant="outline"
                  size="sm"
                  onClick={handleBulkEvidenceDownload}
                  disabled={bulkUpdating}
                  title={tl('findings.oneZipWithEachSelected')}
                >
                  <Download className="h-4 w-4 mr-1" />
                  {tl('common.evidenceZip')}
                </Button>
                <BulkReportStateMenu findingIds={Array.from(selectedFindingIds)} disabled={bulkUpdating}
                  onDone={() => setSelectedFindingIds(new Set())} />
                <Button 
                  variant="outline" 
                  size="sm" 
                  onClick={() => setAssignDialogOpen(true)}
                  disabled={bulkUpdating}
                >
                  <Users className="h-4 w-4 mr-1" />
                  {tl('common.assign')}
                </Button>
                <Button 
                  variant="ghost" 
                  size="sm" 
                  onClick={() => setSelectedFindingIds(new Set())}
                >
                  <XCircle className="h-4 w-4 mr-1" />
                  {tl('common.clear')}
                </Button>
              </div>
            </CardContent>
          </Card>
        )}

        {groupBy !== 'none' && (
          <FindingGroupsView
            by={groupBy}
            onOpenFinding={(id) => {
              const hit = findings.find((f) => f.id === id);
              if (hit) handleSelectFinding(hit);
              else toast({ title: tl('findings.findingNotInTheCurrent'), description: tl('findings.clearFiltersOrSearchFor') });
            }}
          />
        )}

        {/* Findings Table */}
        <Card className="overflow-hidden border-border/70">
          <div className="flex flex-wrap items-center justify-between gap-2 border-b border-border/70 bg-muted/20 px-4 py-3">
            <div className="flex items-center gap-2">
              <span className="text-sm font-semibold">{tl('common.findingQueue')}</span>
              <span className="rounded-full bg-secondary px-2 py-0.5 text-xs tabular-nums text-muted-foreground">
                {tl('findings.shown', { filteredFindingsCount: filteredFindings.length })}
              </span>
            </div>
            <div className="flex items-center gap-2">
              <span className="text-xs text-muted-foreground">{tl('findings.oneValuePerColumn')}</span>
              <Button
                type="button"
                variant="outline"
                size="icon"
                className="h-7 w-7"
                aria-label={tl('findings.scrollToEarlierColumns')}
                onClick={() => scrollFindingColumns(-1)}
              >
                <ChevronLeft className="h-4 w-4" />
              </Button>
              <Button
                type="button"
                variant="outline"
                size="icon"
                className="h-7 w-7"
                aria-label={tl('findings.scrollToLaterColumns')}
                onClick={() => scrollFindingColumns(1)}
              >
                <ChevronRight className="h-4 w-4" />
              </Button>
            </div>
          </div>
          <div
            ref={topTableScroll}
            className="overflow-x-auto border-b border-border/70"
            aria-label={tl('findings.scrollFindingColumns')}
            onScroll={(event) => {
              if (tableScroll.current && tableScroll.current.scrollLeft !== event.currentTarget.scrollLeft) {
                tableScroll.current.scrollLeft = event.currentTarget.scrollLeft;
              }
            }}
          >
            <div className="h-px w-[3813px]" />
          </div>
          <div
            ref={tableScroll}
            className="relative w-full overflow-x-auto"
            onScroll={(event) => {
              if (topTableScroll.current && topTableScroll.current.scrollLeft !== event.currentTarget.scrollLeft) {
                topTableScroll.current.scrollLeft = event.currentTarget.scrollLeft;
              }
            }}
          >
            <table className="w-[3813px] table-fixed caption-bottom text-sm">
            <colgroup>
              {[44, 380, 210, 135, 190, 100, 120, 100, 100, 95, 105, 100, 155, 80, 100, 95, 175, 110, 120, 120, 190, 100, 80, 125, 95, 120, 120, 125, 180, 44].map((width, index) => (
                <col key={index} style={{ width }} />
              ))}
            </colgroup>
            <TableHeader className="bg-muted/30 [&_th]:h-10 [&_th]:px-3 [&_th]:text-[11px] [&_th]:font-semibold [&_th]:uppercase [&_th]:tracking-wider">
              <TableRow>
                <TableHead className="sticky left-0 z-20 bg-muted">
                  <Checkbox
                    checked={filteredFindings.length > 0 && selectedFindingIds.size === filteredFindings.length}
                    onCheckedChange={toggleAllFindings}
                    aria-label={tl('common.selectAll')}
                  />
                </TableHead>
                <TableHead className="sticky left-[44px] z-20 border-r border-border/70 bg-muted">{tl('common.finding')}</TableHead>
                <TableHead>{tl('common.host')}</TableHead>
                <TableHead>{tl('common.status')}</TableHead>
                <TableHead>{tl('common.assigned')}</TableHead>
                <TableHead>{tl('common.priority')}</TableHead>
                <TableHead>{tl('common.opesLevel')}</TableHead>
                <TableHead>{tl('common.opesScore')}</TableHead>
                <TableHead>{tl('common.riskLevel2')}</TableHead>
                <TableHead>{tl('findings.riskScore100')}</TableHead>
                <TableHead>{tl('common.triage')}</TableHead>
                <TableHead>{tl('common.pendingFactors')}</TableHead>
                <TableHead>CVE</TableHead>
                <TableHead>CVSS</TableHead>
                <TableHead>{tl('common.source')}</TableHead>
                <TableHead>{tl('common.agentSteps')}</TableHead>
                <TableHead>{tl('common.proofPoe')}</TableHead>
                <TableHead>{tl('common.lastRetest')}</TableHead>
                <TableHead>{tl('common.reportState')}</TableHead>
                <TableHead>{tl('common.scannerSeverity')}</TableHead>
                <TableHead>{tl('common.app')}</TableHead>
                <TableHead>{tl('common.appId')}</TableHead>
                <TableHead>KEV</TableHead>
                <TableHead>{tl('common.ransomware2')}</TableHead>
                <TableHead>{tl('common.epssScore')}</TableHead>
                <TableHead>{tl('common.epssPercentile')}</TableHead>
                <TableHead>{tl('common.delphiPriority')}</TableHead>
                <TableHead>{tl('common.delphiLikelihood')}</TableHead>
                <TableHead>{tl('common.detected')}</TableHead>
                <TableHead><span className="sr-only">{tl('common.openFinding')}</span></TableHead>
              </TableRow>
            </TableHeader>
            <TableBody className="[&_td]:px-3 [&_td]:py-3">
              {loading ? (
                <TableRow>
                  <TableCell colSpan={30} className="text-center !py-12">
                    <div className="flex flex-col items-center gap-2">
                      <Loader2 className="h-8 w-8 animate-spin text-primary" />
                      <p className="text-muted-foreground">{tl('common.loadingFindings2')}</p>
                    </div>
                  </TableCell>
                </TableRow>
              ) : filteredFindings.length === 0 ? (
                <TableRow>
                  <TableCell colSpan={30} className="text-center !py-12">
                    <div className="flex flex-col items-center gap-2">
                      <Shield className="h-12 w-12 text-muted-foreground/50" />
                      <p className="text-muted-foreground">
                        {searchQuery 
                          ? tl('findings.noFindingsMatchYourSearch') 
                          : tl('findings.noFindingsDiscoveredYetRun')}
                      </p>
                    </div>
                  </TableCell>
                </TableRow>
              ) : (
                filteredFindings.map((finding) => (
                  <TableRow
                    key={finding.id}
                    className={cn(
                      "group cursor-pointer border-border/50 transition-colors hover:bg-primary/[0.04]",
                      selectedFindingIds.has(finding.id) && "bg-primary/[0.07]"
                    )}
                    onClick={() => handleSelectFinding(finding)}
                  >
                    <TableCell
                      className={cn(
                        'sticky left-0 z-10 bg-card group-hover:bg-secondary/40',
                        selectedFindingIds.has(finding.id) && 'bg-primary/[0.07]'
                      )}
                      onClick={(event) => event.stopPropagation()}
                    >
                      <Checkbox
                        checked={selectedFindingIds.has(finding.id)}
                        onCheckedChange={() => toggleFindingSelection(finding.id)}
                        aria-label={tl('findings.selectFinding', { id: finding.id })}
                      />
                    </TableCell>
                    <TableCell className={cn(
                      'sticky left-[44px] z-10 border-r border-border/70 bg-card group-hover:bg-secondary/40',
                      selectedFindingIds.has(finding.id) && 'bg-primary/[0.07]'
                    )}>
                      <div className="flex items-start gap-2">
                        <button
                          type="button"
                          className="min-w-0 flex-1 break-words text-left font-medium leading-5 text-foreground hover:text-primary focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-primary"
                          onClick={(event) => {
                            event.stopPropagation();
                            handleSelectFinding(finding);
                          }}
                        >
                          {finding.title || finding.name || finding.template_id}
                        </button>
                        <button
                          type="button"
                          className="shrink-0 rounded px-1 font-mono text-xs leading-5 text-muted-foreground hover:bg-secondary hover:text-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-primary"
                          title={tl('findings.copyId', { id: finding.id })}
                          aria-label={tl('findings.copyId', { id: finding.id })}
                          onClick={(event) => {
                            event.stopPropagation();
                            copyFindingId(finding.id);
                          }}
                        >
                          #{finding.id}
                        </button>
                      </div>
                    </TableCell>
                    <TableCell>
                      {finding.host ? (
                        <a
                          href={`https://${finding.host}`}
                          target="_blank"
                          rel="noopener noreferrer"
                          className="flex min-w-0 items-center gap-1 text-primary hover:underline"
                          title={finding.host}
                          onClick={(event) => event.stopPropagation()}
                        >
                          <span className="truncate">{finding.host}</span>
                          <ExternalLink className="h-3 w-3 shrink-0" />
                        </a>
                      ) : <span className="text-muted-foreground">—</span>}
                    </TableCell>
                    <TableCell onClick={(event) => event.stopPropagation()}>
                      <Select
                        value={finding.status || 'open'}
                        onValueChange={(value) => handleInlineStatusChange(finding.id, value)}
                      >
                        <SelectTrigger className="h-8 w-full text-xs"><SelectValue /></SelectTrigger>
                        <SelectContent>
                          <SelectItem value="open"><span className="flex items-center gap-2"><span className="h-2 w-2 rounded-full bg-red-500" />{tl('common.open')}</span></SelectItem>
                          <SelectItem value="in_progress"><span className="flex items-center gap-2"><span className="h-2 w-2 rounded-full bg-yellow-500" />{tl('common.inProgress')}</span></SelectItem>
                          <SelectItem value="resolved"><span className="flex items-center gap-2"><span className="h-2 w-2 rounded-full bg-green-500" />{tl('dashboard.remediation.resolved')}</span></SelectItem>
                          <SelectItem value="mitigated"><span className="flex items-center gap-2"><span className="h-2 w-2 rounded-full bg-cyan-500" />{tl('common.mitigated')}</span></SelectItem>
                          <SelectItem value="accepted"><span className="flex items-center gap-2"><span className="h-2 w-2 rounded-full bg-blue-500" />{tl('common.riskAccepted')}</span></SelectItem>
                          <SelectItem value="false_positive"><span className="flex items-center gap-2"><span className="h-2 w-2 rounded-full bg-gray-500" />{tl('common.falsePositive2')}</span></SelectItem>
                        </SelectContent>
                      </Select>
                    </TableCell>
                    <TableCell className="text-sm" title={finding.assigned_to || undefined}>
                      <span className="block truncate">{finding.assigned_to || '—'}</span>
                    </TableCell>
                    <TableCell>
                      {(() => {
                        const label = priorityBadgeLabel(effectivePriority(finding));
                        return <Badge className={cn('w-fit capitalize', getSeverityBadgeClass(label === 'info' ? 'info' : label))}>{label}</Badge>;
                      })()}
                    </TableCell>
                    <TableCell className="capitalize">
                      {finding.oracle?.opes_category || '—'}
                    </TableCell>
                    <TableCell className="font-mono tabular-nums">
                      {finding.oracle?.opes_score != null ? finding.oracle.opes_score.toFixed(1) : '—'}
                    </TableCell>
                    <TableCell>
                      {finding.sev_level ? (
                        <Badge variant="outline" className={cn('w-fit capitalize', RISK_LEVEL_STYLE[finding.sev_level])}>
                          {finding.sev_level === 'informational' ? tl('common.info') : finding.sev_level}
                        </Badge>
                      ) : <span className="text-muted-foreground">—</span>}
                    </TableCell>
                    <TableCell className="font-mono tabular-nums">
                      {finding.sev_score != null ? finding.sev_score.toFixed(1) : '—'}
                    </TableCell>
                    <TableCell>
                      {finding.sev_status === 'triaged' ? (
                        <span className="text-xs text-green-400">{tl('common.triaged')}</span>
                      ) : finding.sev_status ? (
                        <span className="text-xs text-amber-400">{tl('common.needsScoring')}</span>
                      ) : <span className="text-muted-foreground">—</span>}
                    </TableCell>
                    <TableCell className="font-mono tabular-nums" title={tl('findings.riskFactorsAwaitingAnalystInput')}>
                      {finding.sev_status && finding.sev_pending != null ? finding.sev_pending : '—'}
                    </TableCell>
                    <TableCell className="font-mono text-xs text-primary" title={finding.cve_id || undefined}>
                      <span className="block truncate">{finding.cve_id || '—'}</span>
                    </TableCell>
                    <TableCell className="font-mono tabular-nums">
                      {finding.cvss_score != null ? finding.cvss_score.toFixed(1) : '—'}
                    </TableCell>
                    <TableCell className="capitalize">{finding.detected_by || '—'}</TableCell>
                    <TableCell className="font-mono tabular-nums">
                      {finding.agent_detection?.step_count != null ? finding.agent_detection.step_count : '—'}
                    </TableCell>
                    <TableCell title={finding.poe_basis || undefined}>
                      <PoeBadge level={finding.poe_level} title={finding.poe_basis || undefined} />
                      {!!finding.evidence_stale?.length && <span className="ml-1 text-xs text-amber-600" title={finding.evidence_stale.join(' ')}>{tl('common.stale')}</span>}
                    </TableCell>
                    <TableCell className="capitalize">{finding.last_replay_verdict || '—'}</TableCell>
                    <TableCell className="capitalize">{finding.report_state && finding.report_state !== 'none' ? finding.report_state : '—'}</TableCell>
                    <TableCell className="capitalize">{finding.severity || '—'}</TableCell>
                    <TableCell title={finding.business_app?.name || undefined}>
                      <span className="block truncate">{finding.business_app?.name || '—'}</span>
                    </TableCell>
                    <TableCell className="font-mono text-xs" title={finding.business_app?.app_id || undefined}>
                      <span className="block truncate">{finding.business_app?.app_id || '—'}</span>
                    </TableCell>
                    <TableCell>
                      {finding.delphi?.kev ? <span className="text-red-400">{tl('common.yes')}</span> : finding.delphi ? tl('common.no') : '—'}
                    </TableCell>
                    <TableCell>
                      {isRansomwareKev(finding.delphi?.kev) ? (
                        <span className="text-red-400">{tl('common.known')}</span>
                      ) : finding.delphi?.kev ? tl('common.no') : '—'}
                    </TableCell>
                    <TableCell className="font-mono tabular-nums" title={tl('findings.epssIsInformationalAndDoes')}>
                      {finding.delphi?.epss ? finding.delphi.epss.score.toFixed(3) : '—'}
                    </TableCell>
                    <TableCell className="font-mono tabular-nums" title={tl('findings.epssIsInformationalAndDoes')}>
                      {finding.delphi?.epss ? `${(finding.delphi.epss.percentile * 100).toFixed(1)}%` : '—'}
                    </TableCell>
                    <TableCell className="capitalize" title={finding.delphi?.priority_reason || undefined}>
                      {finding.delphi?.priority && finding.delphi.priority !== 'none' ? finding.delphi.priority : '—'}
                    </TableCell>
                    <TableCell className="font-mono tabular-nums">
                      {finding.delphi?.likelihood_score != null ? finding.delphi.likelihood_score : '—'}
                    </TableCell>
                    <TableCell className="text-xs tabular-nums text-muted-foreground">
                      {formatDate(finding.first_detected || finding.created_at)}
                    </TableCell>
                    <TableCell>
                      <ChevronRight className="h-4 w-4 text-muted-foreground/60 transition-transform group-hover:translate-x-0.5 group-hover:text-primary" />
                    </TableCell>
                  </TableRow>
                ))
              )}
            </TableBody>
          </table>
          </div>
        </Card>

        {/* Finding Detail Flyout */}
        <Sheet
          open={!!selectedFinding}
          onOpenChange={(open) => {
            if (!open) {
              if (findingReviewDirty.current && !window.confirm(tl('findings.discardUnsavedAnalystReviewChanges'))) return;
              findingReviewDirty.current = false;
              setSelectedFinding(null);
            }
          }}
        >
          <SheetContent
            side="right"
            className="w-full sm:max-w-[96vw] xl:max-w-6xl overflow-y-auto"
          >
            <SheetHeader>
              <div className="flex items-center gap-2 flex-wrap pr-8">
                {(() => {
                  const priority = selectedFinding
                    ? effectivePriority(selectedFinding)
                    : 'info';
                  const label = priorityBadgeLabel(priority);
                  const score = selectedFinding?.oracle?.opes_score;
                  return (
                    <Badge className={getSeverityBadgeClass(label === 'info' ? 'info' : label)}>
                      {label}
                      {score != null ? ' ' + tl('findings.opes', { value: score.toFixed(1) }) : ''}
                    </Badge>
                  );
                })()}
                {selectedFinding?.oracle?.opes_category &&
                  selectedFinding.severity &&
                  selectedFinding.severity.toLowerCase() !==
                    priorityBadgeLabel(effectivePriority(selectedFinding)) && (
                    <Badge variant="outline" className="text-muted-foreground">
                      Scanner: {selectedFinding.severity}
                    </Badge>
                  )}
                {selectedFinding?.status && getStatusBadge(selectedFinding.status)}
                {selectedFinding?.cvss_score != null && (
                  <Badge variant="outline" className="font-mono">
                    CVSS: {selectedFinding.cvss_score.toFixed(1)}
                  </Badge>
                )}
                {raStatusLabel(selectedFinding?.risk_assessment) && (
                  <Badge variant="outline">
                    {raStatusLabel(selectedFinding?.risk_assessment)}
                  </Badge>
                )}
              </div>
              <div className="flex items-start justify-between mt-2 gap-3 pr-8 flex-wrap">
                <SheetTitle className="text-xl text-left">
                  {selectedFinding?.title || selectedFinding?.name || selectedFinding?.template_id}
                </SheetTitle>
                <DropdownMenu>
                  <DropdownMenuTrigger asChild><Button size="sm" variant="outline" className="shrink-0"><Ticket className="mr-2 h-4 w-4" />{tl('findings.createLinkTicket')}</Button></DropdownMenuTrigger>
                  <DropdownMenuContent align="end">
                    <DropdownMenuItem onSelect={() => selectedFinding && openJiraDialog(selectedFinding)}>{tl('common.jira')}</DropdownMenuItem>
                    <DropdownMenuItem onSelect={() => selectedFinding && openServiceNowDialog(selectedFinding)}>{tl('common.servicenow')}</DropdownMenuItem>
                    <DropdownMenuItem onSelect={() => selectedFinding && openHackerOneDialog(selectedFinding)}>{tl('common.hackerone')}</DropdownMenuItem>
                  </DropdownMenuContent>
                </DropdownMenu>
              </div>
              <SheetDescription className="text-left">
                {tl('findings.reviewTheFindingInspectIts')}
              </SheetDescription>
            </SheetHeader>

            {selectedFinding && <FindingDetailWorkspace
              key={selectedFinding.id}
              finding={selectedFinding}
              onDirtyChange={(dirty) => { findingReviewDirty.current = dirty; }}
              onRefreshFinding={(full) => {
                setSelectedFinding((previous) => previous?.id === full.id ? { ...previous, ...full } : previous);
                setFindings((previous) => previous.map((item) => item.id === full.id ? { ...item, ...full } : item));
              }}
              onOpenFinding={async (id) => {
                if (findingReviewDirty.current && !window.confirm(tl('findings.leaveThisFindingAndDiscard'))) return;
                try {
                  const full = await api.getVulnerability(id);
                  findingReviewDirty.current = false;
                  handleSelectFinding(full);
                } catch (error) { toast({ title: tl('findings.couldNotLoadFinding'), description: getApiErrorMessage(error), variant: 'destructive' }); }
              }}
              metadata={<>
              {/* Quick Info Grid */}
              <div className="grid gap-3">
                <div className="flex items-start gap-2">
                  <Target className="h-4 w-4 text-muted-foreground mt-0.5" />
                  <div>
                    <p className="text-xs text-muted-foreground">{tl('common.host')}</p>
                    {selectedFinding?.asset_id ? (
                      <Link href={`/assets/${selectedFinding.asset_id}`} target="_blank" rel="noopener noreferrer" className="text-sm text-primary hover:underline break-all">
                        {selectedFinding.host || tl('findings.asset', { asset_id: selectedFinding.asset_id })} ↗
                      </Link>
                    ) : <p className="text-sm break-all">{selectedFinding?.host || tl('findings.noLinkedAsset')}</p>}
                  </div>
                </div>

                <div className="flex items-start gap-2">
                  <FileCode className="h-4 w-4 text-muted-foreground mt-0.5" />
                  <div>
                    <p className="text-xs text-muted-foreground">{tl('common.templateId')}</p>
                    <p className="text-sm font-mono">{selectedFinding?.template_id || '-'}</p>
                  </div>
                </div>

                <div className="flex items-start gap-2">
                  <Activity className="h-4 w-4 text-muted-foreground mt-0.5" />
                  <div>
                    <p className="text-xs text-muted-foreground">{tl('common.detectedBy')}</p>
                    <p className="text-sm">{selectedFinding?.detected_by || tl('common.nuclei')}</p>
                  </div>
                </div>

                {selectedFinding?.cve_id && (
                  <div className="flex items-start gap-2">
                    <AlertCircle className="h-4 w-4 text-muted-foreground mt-0.5" />
                    <div>
                      <p className="text-xs text-muted-foreground">{tl('common.cveId')}</p>
                      <a
                        href={`https://nvd.nist.gov/vuln/detail/${selectedFinding.cve_id}`}
                        target="_blank"
                        rel="noopener noreferrer"
                        className="text-sm text-primary hover:underline flex items-center gap-1"
                      >
                        {selectedFinding.cve_id}
                        <ExternalLink className="h-3 w-3" />
                      </a>
                    </div>
                  </div>
                )}

                {selectedFinding?.cwe_id && (
                  <div className="flex items-start gap-2">
                    <Info className="h-4 w-4 text-muted-foreground mt-0.5" />
                    <div>
                      <p className="text-xs text-muted-foreground">{tl('common.cweId')}</p>
                      <a
                        href={`https://cwe.mitre.org/data/definitions/${selectedFinding.cwe_id.replace('CWE-', '')}.html`}
                        target="_blank"
                        rel="noopener noreferrer"
                        className="text-sm text-primary hover:underline flex items-center gap-1"
                      >
                        {selectedFinding.cwe_id}
                        <ExternalLink className="h-3 w-3" />
                      </a>
                    </div>
                  </div>
                )}

                {selectedFinding?.cvss_vector && (
                  <div className="flex items-start gap-2">
                    <Shield className="h-4 w-4 text-muted-foreground mt-0.5" />
                    <div>
                      <p className="text-xs text-muted-foreground">{tl('common.cvssVector')}</p>
                      <p className="text-sm font-mono text-xs">{selectedFinding.cvss_vector}</p>
                    </div>
                  </div>
                )}

                <div className="flex items-start gap-2">
                  <User className="h-4 w-4 text-muted-foreground mt-0.5" />
                  <div className="flex-1">
                    <p className="text-xs text-muted-foreground mb-1">{tl('common.assignedTo')}</p>
                    <div className="flex items-center gap-2">
                      <Input
                        placeholder={tl('findings.enterEmailOrName')}
                        defaultValue={selectedFinding?.assigned_to || ''}
                        className="h-8 text-sm"
                        onBlur={(e) => {
                          if (selectedFinding && e.target.value !== (selectedFinding.assigned_to || '')) {
                            handleAssignFinding(selectedFinding.id, e.target.value);
                          }
                        }}
                        onKeyDown={(e) => {
                          if (e.key === 'Enter') {
                            const input = e.target as HTMLInputElement;
                            if (selectedFinding && input.value !== (selectedFinding.assigned_to || '')) {
                              handleAssignFinding(selectedFinding.id, input.value);
                            }
                            input.blur();
                          }
                        }}
                      />
                    </div>
                  </div>
                </div>
              </div>

              {/* Timestamps */}
              <div className="flex flex-wrap gap-4 text-sm">
                <div className="flex items-center gap-2 text-muted-foreground">
                  <Clock className="h-4 w-4" />
                  <span>{tl('findings.firstDetected', { value: formatDate(selectedFinding?.first_detected || selectedFinding?.created_at || '') })}</span>
                </div>
                {selectedFinding?.last_detected && selectedFinding.last_detected !== selectedFinding.first_detected && (
                  <div className="flex items-center gap-2 text-muted-foreground">
                    <Calendar className="h-4 w-4" />
                    <span>{tl('findings.lastDetected', { last_detected: formatDate(selectedFinding.last_detected) })}</span>
                  </div>
                )}
                {selectedFinding?.resolved_at && (
                  <div className="flex items-center gap-2 text-green-400">
                    <Clock className="h-4 w-4" />
                    <span>Resolved: {formatDate(selectedFinding.resolved_at)}</span>
                  </div>
                )}
              </div>
              </>}
              overview={<>
              {selectedFinding?.delphi &&
                (selectedFinding.delphi.kev ||
                  selectedFinding.delphi.epss ||
                  (selectedFinding.delphi.priority && selectedFinding.delphi.priority !== 'none')) && (
                <div className="space-y-2">
                  <p className="text-sm font-medium flex items-center gap-2 text-purple-300">
                    <Sparkles className="h-4 w-4" />
                    {tl('common.delphiPriority2')}
                    {selectedFinding.delphi.priority && selectedFinding.delphi.priority !== 'none' &&
                      delphiPriorityStyle[selectedFinding.delphi.priority] && (
                        <Badge
                          variant="outline"
                          className={cn('ml-1', delphiPriorityStyle[selectedFinding.delphi.priority].className)}
                        >
                          {delphiPriorityStyle[selectedFinding.delphi.priority].label}
                        </Badge>
                      )}
                  </p>
                  {selectedFinding.delphi.priority_reason && (
                    <p className="text-sm text-muted-foreground">{selectedFinding.delphi.priority_reason}</p>
                  )}
                  <DelphiLikelihood delphi={selectedFinding.delphi} />
                  <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
                    {selectedFinding.delphi.kev && (
                      <div className={cn(
                        'rounded-lg border p-3 space-y-1',
                        isRansomwareKev(selectedFinding.delphi.kev)
                          ? 'border-red-600/40 bg-red-600/10'
                          : 'border-red-500/30 bg-red-500/5'
                      )}>
                        <div className="flex items-center gap-2">
                          <Flame className="h-4 w-4 text-red-400" />
                          <p className="text-sm font-medium text-red-300">{tl('findings.cisaKnownExploitedVulnerabilities')}</p>
                        </div>
                        {selectedFinding.delphi.kev.vulnerability_name && (
                          <p className="text-sm">{selectedFinding.delphi.kev.vulnerability_name}</p>
                        )}
                        {(selectedFinding.delphi.kev.vendor_project || selectedFinding.delphi.kev.product) && (
                          <p className="text-xs text-muted-foreground">
                            {selectedFinding.delphi.kev.vendor_project} {selectedFinding.delphi.kev.product}
                          </p>
                        )}
                        {selectedFinding.delphi.kev.short_description && (
                          <p className="text-xs text-muted-foreground line-clamp-3">
                            {selectedFinding.delphi.kev.short_description}
                          </p>
                        )}
                        <div className="flex items-center gap-3 text-xs pt-1">
                          {selectedFinding.delphi.kev.date_added && (
                            <span className="text-muted-foreground">Added: {selectedFinding.delphi.kev.date_added}</span>
                          )}
                          {selectedFinding.delphi.kev.due_date && (
                            <span className="text-yellow-400">{tl('findings.cisaDue', { due_date: selectedFinding.delphi.kev.due_date })}</span>
                          )}
                          {isRansomwareKev(selectedFinding.delphi.kev) && (
                            <Badge variant="outline" className="bg-red-600/20 text-red-300 border-red-600/40 text-[10px]">
                              {tl('findings.knownRansomwareUse')}
                            </Badge>
                          )}
                        </div>
                        {selectedFinding.delphi.kev.required_action && (
                          <p className="text-xs text-red-200/90 pt-1">
                            <span className="font-medium">{tl('common.requiredAction')}</span> {selectedFinding.delphi.kev.required_action}
                          </p>
                        )}
                      </div>
                    )}
                    {selectedFinding.delphi.epss && (
                      <div className="rounded-lg border border-border bg-muted/20 p-3 space-y-2">
                        <div className="flex items-center justify-between gap-2">
                          <div className="flex items-center gap-2">
                            <TrendingUp className="h-4 w-4 text-muted-foreground" />
                            <p className="text-sm font-medium text-muted-foreground">{tl('findings.firstEpssReferenceOnly')}</p>
                          </div>
                          <Badge variant="outline" className="text-[10px] px-1.5 h-4 text-muted-foreground border-muted-foreground/30">
                            {tl('findings.notUsedInScoring')}
                          </Badge>
                        </div>
                        <div className="grid grid-cols-3 gap-2 text-center">
                          <div>
                            <p className="text-xs text-muted-foreground">{tl('common.score')}</p>
                            <p className="text-lg font-mono text-muted-foreground">{selectedFinding.delphi.epss.score.toFixed(3)}</p>
                          </div>
                          <div>
                            <p className="text-xs text-muted-foreground">{tl('common.percentile')}</p>
                            <p className="text-lg font-mono text-muted-foreground">{(selectedFinding.delphi.epss.percentile * 100).toFixed(1)}%</p>
                          </div>
                          <div>
                            <p className="text-xs text-muted-foreground">{tl('common.tier')}</p>
                            <p className="text-sm text-muted-foreground">
                              {selectedFinding.delphi.epss.display_label ?? selectedFinding.delphi.epss.bucket}
                            </p>
                          </div>
                        </div>
                        <div className="h-1 bg-muted rounded-full overflow-hidden">
                          <div
                            className="h-full bg-muted-foreground/40"
                            style={{ width: `${Math.min(100, selectedFinding.delphi.epss.percentile * 100)}%` }}
                          />
                        </div>
                        <p className="text-xs text-muted-foreground">
                          {tl('findings.epssIsAProbabilistic30')}
                          {selectedFinding.delphi.epss.date && ' ' + tl('findings.scoreDate', { date: selectedFinding.delphi.epss.date })}
                        </p>
                      </div>
                    )}
                  </div>
                </div>
              )}

              {/* Aegis Oracle enrichment panel — OPES priority + analyst brief
                  + recommendation narrative. Includes an inline "Analyze" button
                  to run/refresh the enrichment on demand. */}
              <OracleEnrichmentPanel
                finding={selectedFinding}
                onUpdate={(updated) => {
                  if (!selectedFinding) return;
                  setSelectedFinding({ ...selectedFinding, oracle: updated });
                  setFindings((prev) =>
                    prev.map((f) => (f.id === selectedFinding.id ? { ...f, oracle: updated } : f)),
                  );
                }}
              />
              </>}
              riskTriage={(reloadReview, onDirtyChange) => <RiskFactorTriagePanel
                findingId={selectedFinding.id}
                assetId={selectedFinding.asset_id}
                businessApp={selectedFinding.business_app ?? null}
                onDirtyChange={onDirtyChange}
                onUpdated={(view, businessApp) => {
                  applyRiskView(selectedFinding.id, view, businessApp);
                  void reloadReview();
                }}
              />}
              remediation={<>
              {/* Structured playbook — narrative recommendation is in FindingWriteup */}
              {(loadingRemediation ||
                remediationData?.has_playbook ||
                remediationData?.cwe ||
                selectedFinding?.remediation_deadline) && (
              <div className="space-y-2">
                <p className="text-sm font-medium text-green-400 flex items-center gap-2">
                  <Shield className="h-4 w-4" />
                  {tl('common.remediationGuidance')}
                  {selectedFinding?.remediation_deadline && (
                    <Badge variant="outline" className="text-yellow-400 border-yellow-400/30 ml-2">
                      Due: {formatDate(selectedFinding.remediation_deadline)}
                    </Badge>
                  )}
                </p>
                {loadingRemediation ? (
                  <div className="flex items-center justify-center py-8">
                    <Loader2 className="h-6 w-6 animate-spin text-muted-foreground" />
                  </div>
                ) : (
                  <RemediationPanel 
                    playbook={remediationData?.has_playbook ? remediationData.playbook : undefined}
                    fallbackRemediation={
                      selectedFinding?.remediation
                        ? undefined
                        : remediationData?.remediation
                    }
                    cwe={remediationData?.cwe}
                    cweId={remediationData?.cwe_id || selectedFinding?.cwe_id}
                  />
                )}
              </div>
              )}
              {/* Generate Nuclei Template CTA */}
              {selectedFinding && (selectedFinding.cve_id || selectedFinding.template_id) && (
                <div className="flex items-center gap-2 p-2.5 rounded-lg border border-purple-500/20 bg-purple-500/5">
                  <FileCode className="h-4 w-4 text-purple-400 shrink-0" />
                  <div className="flex-1 min-w-0">
                    <p className="text-xs text-purple-300 font-medium">{tl('nav.detectionCoverage')}</p>
                    <p className="text-xs text-muted-foreground">
                      {tl('findings.generateOrManageACustom')}
                    </p>
                  </div>
                  <Button
                    size="sm"
                    variant="outline"
                    className="shrink-0 text-xs border-purple-500/30 text-purple-300 hover:bg-purple-500/10 gap-1"
                    onClick={() => {
                      setGenerateTemplateCveId(selectedFinding?.cve_id || '');
                      setGenerateTemplateEvidence(selectedFinding?.evidence || selectedFinding?.matched_at || '');
                      setGenerateTemplateOpen(true);
                    }}
                  >
                    <Sparkles className="h-3 w-3" />
                    {tl('common.generateTemplate')}
                  </Button>
                </div>
              )}
              </>}
              assessment={
              <RiskAssessmentPanel
                assessment={selectedFinding?.risk_assessment}
                asking={askingLeo}
                onAskLeo={handleAskLeo}
              />
              }
              validation={<>
              {/* Validate with agent */}
              <div className="space-y-3 pt-4 border-t border-border">
                <div className="flex items-center justify-between gap-2">
                  <p className="text-sm font-medium flex items-center gap-2">
                    <ShieldCheck className="h-4 w-4" />
                    {tl('common.detectionValidation')}
                  </p>
                  <Button
                    size="sm"
                    variant="outline"
                    onClick={handleValidateFinding}
                    disabled={
                      validating ||
                      validationResult?.status === 'queued' ||
                      validationResult?.status === 'running'
                    }
                  >
                    {validating ||
                    validationResult?.status === 'queued' ||
                    validationResult?.status === 'running' ? (
                      <>
                        <Loader2 className="h-4 w-4 animate-spin mr-2" />
                        {tl('common.reValidating')}
                      </>
                    ) : (
                      <>
                        <ShieldCheck className="h-4 w-4 mr-2" />
                        {tl('common.reValidateFinding')}
                      </>
                    )}
                  </Button>
                </div>
                <p className="text-xs text-muted-foreground">
                  {tl('findings.replaysTheOriginalDetectionPath')}
                </p>

                {templatePattern && (
                  <Link
                    href="/detection-patterns"
                    className={cn(
                      'flex items-start gap-2 rounded-md border p-3 text-sm transition-colors hover:bg-muted/50',
                      templatePattern.status === 'approved'
                        ? 'border-red-600/30 bg-red-600/10'
                        : templatePattern.status === 'recommended'
                        ? 'border-amber-600/30 bg-amber-600/10'
                        : 'border-border'
                    )}
                  >
                    <ShieldOff className="h-4 w-4 mt-0.5 shrink-0" />
                    <div className="space-y-0.5">
                      {templatePattern.status === 'approved' ? (
                        <p className="font-medium">
                          {tl('findings.suppressionApprovedForThisTemplate')}
                        </p>
                      ) : templatePattern.status === 'recommended' ? (
                        <p className="font-medium">
                          {tl('findings.falsePositivePatternDetectedAcross')}
                          {templatePattern.host_count} {tl('findings.hostSSuppressionRecommendedFor')}
                        </p>
                      ) : (
                        <p className="font-medium">{tl('findings.suppressionRecommendationDismissedForThis')}</p>
                      )}
                      <p className="text-xs text-muted-foreground">
                        {tl('findings.viewInDetectionPatterns', { value: templatePattern.validation_coverage
                          ? `${templatePattern.validation_coverage.validated}/${templatePattern.validation_coverage.open} open findings validated. `
                          : '' })}
                        <ChevronRight className="inline h-3 w-3" />
                      </p>
                    </div>
                  </Link>
                )}

                {(validationResult?.status === 'queued' ||
                  validationResult?.status === 'running') && (
                  <div className="flex items-center gap-2 text-sm text-muted-foreground">
                    <Loader2 className="h-4 w-4 animate-spin" />
                    {tl('findings.agentIsReTestingThe')}
                  </div>
                )}

                {validationResult?.status === 'failed' && (
                  <div className="space-y-2 text-sm text-amber-600 dark:text-amber-400">
                    <p>{tl('findings.validationCouldNotCompleteNo')}</p>
                    {validationResult.error && <details><summary className="cursor-pointer">{tl('common.technicalDetails')}</summary><pre className="mt-2 whitespace-pre-wrap break-words text-xs">{validationResult.error}</pre></details>}
                  </div>
                )}

                {validationResult?.status === 'completed' && validationResult?.verdict && (
                  <div className="space-y-2 rounded-md border border-border p-3">
                    <div className="flex items-center gap-2 flex-wrap">
                      {validationResult.verdict === 'confirmed' && (
                        <Badge className="bg-red-600/20 text-red-400 border-red-600/30">
                          <CheckCircle className="h-3 w-3 mr-1" /> {tl('common.confirmed')}
                        </Badge>
                      )}
                      {validationResult.verdict === 'false_positive' && (
                        <Badge className="bg-gray-600/20 text-gray-400 border-gray-600/30">
                          <XCircle className="h-3 w-3 mr-1" /> {tl('common.falsePositive2')}
                        </Badge>
                      )}
                      {validationResult.verdict === 'needs_more_evidence' && (
                        <Badge className="bg-yellow-600/20 text-yellow-400 border-yellow-600/30">
                          <AlertCircle className="h-3 w-3 mr-1" /> {tl('findings.needsMoreEvidence')}
                        </Badge>
                      )}
                      {validationResult.still_open === true && (
                        <Badge className="bg-orange-600/20 text-orange-300 border-orange-600/30">
                          {tl('common.stillOpen')}
                        </Badge>
                      )}
                      {validationResult.still_open === false && (
                        <Badge className="bg-green-600/20 text-green-400 border-green-600/30">
                          {tl('findings.noLongerOpen')}
                        </Badge>
                      )}
                      {validationResult.logical_mismatch && (
                        <Badge className="bg-purple-600/20 text-purple-300 border-purple-600/30">
                          {tl('common.logicalMismatch')}
                        </Badge>
                      )}
                      {validationResult.confidence && (
                        <span className="text-xs text-muted-foreground">
                          confidence: {validationResult.confidence}
                        </span>
                      )}
                      {validationResult.recommended_severity && (
                        <span className="text-xs text-muted-foreground">
                          {tl('common.recommendedSeverity')} {validationResult.recommended_severity}
                        </span>
                      )}
                    </div>
                    {validationResult.reasoning && (
                      <p className="text-sm">{validationResult.reasoning}</p>
                    )}
                    {validationResult.evidence && (
                      <pre className="text-xs bg-muted/50 rounded p-2 whitespace-pre-wrap break-words max-h-48 overflow-auto">
                        {validationResult.evidence}
                      </pre>
                    )}

                    {validationResult.verdict === 'false_positive' && (
                      <div className="space-y-2 pt-2 border-t border-border">
                        <p className="text-sm font-medium flex items-center gap-2">
                          <Bug className="h-4 w-4" />
                          {tl('findings.logDetectionLogicIssue')}
                        </p>
                        <textarea
                          className="w-full text-sm rounded-md border border-border bg-background p-2 min-h-[72px]"
                          placeholder={tl('findings.describeTheFlawedDetectionLogic2')}
                          value={
                            detectionIssueText ||
                            validationResult.template_logic_issue ||
                            ''
                          }
                          onChange={(e) => setDetectionIssueText(e.target.value)}
                        />
                        <div className="flex flex-wrap gap-2">
                          <Button
                            size="sm"
                            variant="outline"
                            onClick={handleLogDetectionIssue}
                            disabled={loggingIssue}
                          >
                            {loggingIssue ? (
                              <Loader2 className="h-4 w-4 animate-spin mr-2" />
                            ) : (
                              <Bug className="h-4 w-4 mr-2" />
                            )}
                            {tl('findings.logDetectionIssue')}
                          </Button>
                          <Button
                            size="sm"
                            variant="outline"
                            onClick={handleRefineTemplate}
                            disabled={refiningTemplate || !selectedFinding?.template_id}
                            className="border-purple-600/30 hover:bg-purple-600/20"
                          >
                            {refiningTemplate ? (
                              <Loader2 className="h-4 w-4 animate-spin mr-2" />
                            ) : (
                              <Sparkles className="h-4 w-4 mr-2" />
                            )}
                            {tl('findings.generateRefinedTemplate')}
                          </Button>
                          <Button
                            size="sm"
                            variant="outline"
                            onClick={() =>
                              selectedFinding &&
                              handleStatusChange(selectedFinding.id, 'false_positive')
                            }
                            disabled={
                              updatingStatus || selectedFinding?.status === 'false_positive'
                            }
                            className="border-gray-600/30 hover:bg-gray-600/20"
                          >
                            {tl('findings.markFindingFalsePositive')}
                          </Button>
                        </div>

                        {detectionFeedback?.upstream_report && (
                          <div className="space-y-1">
                            <div className="flex items-center justify-between">
                              <p className="text-xs font-medium text-muted-foreground">
                                {tl('findings.upstreamNucleiReport')}
                              </p>
                              <Button size="sm" variant="ghost" onClick={copyUpstreamReport}>
                                <Copy className="h-3 w-3 mr-1" /> {tl('common.copy')}
                              </Button>
                            </div>
                            <pre className="text-xs bg-muted/50 rounded p-2 whitespace-pre-wrap break-words max-h-64 overflow-auto">
                              {detectionFeedback.upstream_report}
                            </pre>
                          </div>
                        )}
                      </div>
                    )}
                  </div>
                )}
              </div>
              </>}
              statusActions={<label className="block space-y-1 text-xs text-muted-foreground">{tl('common.findingStatus')}
                  <select aria-label={tl('findings.findingRemediationStatus')} value={selectedFinding?.status || 'open'} disabled={updatingStatus} className="w-full rounded-md border border-input bg-background p-2 text-sm text-foreground" onChange={(event) => selectedFinding && handleStatusChange(selectedFinding.id, event.target.value)}>
                    {Object.entries(statusConfig).map(([value, config]) => <option key={value} value={value}>{config.label}</option>)}
                  </select>
                </label>}
            />}
          </SheetContent>
        </Sheet>

        {/* Bulk Assignment Dialog */}
        <Dialog open={assignDialogOpen} onOpenChange={setAssignDialogOpen}>
          <DialogContent className="max-w-md">
            <DialogHeader>
              <DialogTitle className="flex items-center gap-2">
                <Users className="h-5 w-5" />
                {tl('common.assignFindings')}
              </DialogTitle>
              <DialogDescription>
                {tl('findings.assignSelectedFindingSTo', { size: selectedFindingIds.size })}
              </DialogDescription>
            </DialogHeader>
            <div className="space-y-4 py-4">
              <div className="space-y-2">
                <label className="text-sm font-medium">{tl('common.assignee')}</label>
                <Input
                  placeholder={tl('findings.enterEmailOrName')}
                  value={assignee}
                  onChange={(e) => setAssignee(e.target.value)}
                  className="w-full"
                />
              </div>
              <div className="flex justify-end gap-2">
                <Button
                  variant="outline"
                  onClick={() => {
                    setAssignDialogOpen(false);
                    setAssignee('');
                  }}
                >
                  {tl('common.cancel')}
                </Button>
                <Button
                  onClick={handleBulkAssign}
                  disabled={bulkUpdating || !assignee.trim()}
                >
                  {bulkUpdating ? (
                    <Loader2 className="h-4 w-4 animate-spin mr-2" />
                  ) : (
                    <Users className="h-4 w-4 mr-2" />
                  )}
                  {tl('common.assign')}
                </Button>
              </div>
            </div>
          </DialogContent>
        </Dialog>

        {/* Jira Dialog — Create / Associate */}
        <Dialog open={jiraDialogOpen} onOpenChange={(v) => { if (!jiraCreating) setJiraDialogOpen(v); }}>
          <DialogContent className="max-w-lg max-h-[90vh] overflow-y-auto">
            <DialogHeader>
              <DialogTitle className="flex items-center gap-2">
                <div className="w-6 h-6 rounded bg-[#0052CC] flex items-center justify-center shrink-0">
                  <svg viewBox="0 0 24 24" fill="white" className="w-4 h-4">
                    <path d="M11.571 11.429 6.286 6.143A.857.857 0 0 0 5.07 7.357l4.071 4.072-4.07 4.071a.857.857 0 0 0 1.213 1.214l5.285-5.286a.857.857 0 0 0 0-1.214zm4.286 0-5.286-5.286a.857.857 0 0 0-1.214 1.214l4.072 4.072-4.072 4.071a.857.857 0 0 0 1.214 1.214l5.286-5.286a.857.857 0 0 0 0-1.214z" />
                  </svg>
                </div>
                {tl('common.jira')}
              </DialogTitle>
              <DialogDescription className="truncate">{selectedFinding?.title || selectedFinding?.name}</DialogDescription>
            </DialogHeader>

            {/* Mode tabs */}
            {jiraHasIntegration !== false && (
              <div className="flex gap-1 border-b border-border pb-2">
                {(['create', 'associate'] as const).map((m) => (
                  <button
                    key={m}
                    onClick={() => setJiraDialogMode(m)}
                    className={cn(
                      'px-3 py-1 text-sm rounded-md transition-colors',
                      jiraDialogMode === m
                        ? 'bg-[#0052CC]/20 text-[#4C9AFF] border border-[#0052CC]/30'
                        : 'text-muted-foreground hover:text-foreground hover:bg-muted/50',
                    )}
                  >
                    {m === 'create' ? tl('findings.createNewTicket') : tl('findings.linkExistingTicket')}
                  </button>
                ))}
              </div>
            )}

            <div className="space-y-4 py-2">
              {jiraHasIntegration === false ? (
                <div className="rounded-lg border border-yellow-500/30 bg-yellow-500/10 p-4 text-sm space-y-2">
                  <p className="text-yellow-300 font-medium flex items-center gap-2">
                    <AlertCircle className="h-4 w-4" />{tl('findings.jiraNotConfigured')}
                  </p>
                  <p className="text-muted-foreground">
                    {tl('findings.setUpTheJiraIntegration')}
                    <a href="/integrations" className="text-primary underline">{tl('common.integrationsPage')}</a>.
                  </p>
                </div>
              ) : (
                <>
                  {/* Active linked tickets */}
                  {jiraExistingTickets.length > 0 && (
                    <div className="space-y-1.5">
                      <p className="text-xs font-medium text-muted-foreground uppercase tracking-wider">{tl('common.linkedTickets')}</p>
                      <div className="space-y-1.5">
                        {jiraExistingTickets.map((t) => (
                          <div key={t.id} className="flex items-center gap-2 rounded border border-border px-2 py-1.5 text-sm">
                            <a href={t.jira_issue_url} target="_blank" rel="noopener noreferrer" className="flex items-center gap-1.5 text-[#4C9AFF] hover:underline flex-1 min-w-0">
                              <ExternalLink className="h-3 w-3 shrink-0" />
                              <span className="font-mono">{t.jira_issue_key}</span>
                            </a>
                            {t.jira_status && (
                              <Badge variant="outline" className="text-[10px] h-4 px-1 shrink-0">{t.jira_status}</Badge>
                            )}
                            {t.jira_assignee && (
                              <span className="text-xs text-muted-foreground shrink-0 hidden sm:inline">{t.jira_assignee}</span>
                            )}
                            {t.is_associated && (
                              <Badge variant="outline" className="text-[10px] h-4 px-1 shrink-0 text-muted-foreground">{tl('common.linked')}</Badge>
                            )}
                            <button
                              onClick={() => handleRefreshJiraTicket(t.id)}
                              disabled={jiraRefreshing === t.id}
                              className="text-muted-foreground hover:text-foreground"
                              title={tl('findings.refreshStatusFromJira')}
                            >
                              {jiraRefreshing === t.id
                                ? <Loader2 className="h-3 w-3 animate-spin" />
                                : <RefreshCw className="h-3 w-3" />}
                            </button>
                            <button
                              onClick={() => handleDisconnectJiraTicket(t.id, t.jira_issue_key)}
                              disabled={jiraDisconnecting === t.id}
                              className="text-muted-foreground hover:text-red-400"
                              title={tl('common.disconnectTicket')}
                            >
                              {jiraDisconnecting === t.id
                                ? <Loader2 className="h-3 w-3 animate-spin" />
                                : <XCircle className="h-3 w-3" />}
                            </button>
                          </div>
                        ))}
                      </div>
                    </div>
                  )}

                  {/* Create mode */}
                  {jiraDialogMode === 'create' && (
                    <>
                      <div className="space-y-1.5">
                        <label className="text-sm font-medium">{tl('common.project')}</label>
                        <JiraProjectPicker
                          orgId={selectedFinding?.organization_id}
                          value={jiraProjectKey}
                          enabled={jiraHasIntegration === true}
                          onChange={(key) => handleJiraProjectChange(key)}
                          placeholder={tl('findings.searchEGItvmOr')}
                        />
                        <p className="text-[11px] text-muted-foreground">
                          {tl('findings.tipSearchByKey')}<span className="font-mono">ITVM</span>{tl('findings.orNameVulnerabilityManagement')}
                        </p>
                      </div>
                      <div className="space-y-1.5">
                        <label className="text-sm font-medium">{tl('common.issueType')}</label>
                        {jiraIssueTypes.length > 0 ? (
                          <Select value={jiraIssueType} onValueChange={setJiraIssueType}>
                            <SelectTrigger><SelectValue /></SelectTrigger>
                            <SelectContent>
                              {jiraIssueTypes.map((t) => (
                                <SelectItem key={t.id} value={t.name}>{t.name}</SelectItem>
                              ))}
                            </SelectContent>
                          </Select>
                        ) : (
                          <Input placeholder={tl('common.bug')} value={jiraIssueType} onChange={(e) => setJiraIssueType(e.target.value)} />
                        )}
                      </div>
                      <div className="space-y-2 pt-1">
                        <p className="text-xs font-medium text-muted-foreground uppercase tracking-wider">{tl('findings.includeInTicket')}</p>
                        {[
                          { label: tl('findings.evidenceProofOfConcept'), value: jiraIncludeEvidence, set: setJiraIncludeEvidence },
                          { label: tl('common.remediationPlaybook'), value: jiraIncludeRemediation, set: setJiraIncludeRemediation },
                          { label: tl('findings.delphiKevEpssOracleOpes'), value: jiraIncludeEnrichment, set: setJiraIncludeEnrichment },
                        ].map(({ label, value, set }) => (
                          <label key={label} className="flex items-center gap-2 cursor-pointer text-sm">
                            <Checkbox checked={value} onCheckedChange={(v) => set(!!v)} className="shrink-0" />
                            {label}
                          </label>
                        ))}
                      </div>
                    </>
                  )}

                  {/* Associate mode */}
                  {jiraDialogMode === 'associate' && (
                    <div className="space-y-3">
                      <p className="text-sm text-muted-foreground">
                        {tl('findings.enterAnExistingJiraIssue')}
                      </p>
                      <div className="space-y-1.5">
                        <label className="text-sm font-medium">{tl('findings.jiraIssueKey')}</label>
                        <Input
                          placeholder={tl('common.eGSec123')}
                          value={jiraAssociateKey}
                          onChange={(e) => setJiraAssociateKey(e.target.value.toUpperCase())}
                          onKeyDown={(e) => e.key === 'Enter' && handleAssociateJiraTicket()}
                        />
                      </div>
                    </div>
                  )}
                </>
              )}
            </div>

            <div className="flex justify-end gap-2 pt-2 border-t border-border">
              <Button variant="outline" onClick={() => setJiraDialogOpen(false)} disabled={jiraCreating}>
                {jiraHasIntegration === false ? tl('common.close') : tl('common.cancel')}
              </Button>
              {jiraHasIntegration !== false && jiraDialogMode === 'create' && (
                <Button onClick={handleCreateJiraTicket} disabled={jiraCreating || !jiraProjectKey} className="bg-[#0052CC] hover:bg-[#0065FF] text-white">
                  {jiraCreating ? <Loader2 className="h-4 w-4 animate-spin mr-2" /> : <Ticket className="h-4 w-4 mr-2" />}
                  {tl('common.createIssue')}
                </Button>
              )}
              {jiraHasIntegration !== false && jiraDialogMode === 'associate' && (
                <Button onClick={handleAssociateJiraTicket} disabled={jiraCreating || !jiraAssociateKey.trim()} className="bg-[#0052CC] hover:bg-[#0065FF] text-white">
                  {jiraCreating ? <Loader2 className="h-4 w-4 animate-spin mr-2" /> : <Ticket className="h-4 w-4 mr-2" />}
                  {tl('common.linkTicket')}
                </Button>
              )}
            </div>
          </DialogContent>
        </Dialog>

        {/* ServiceNow push / sync dialog */}
        <Dialog open={snowDialogOpen} onOpenChange={setSnowDialogOpen}>
          <DialogContent className="max-w-md">
            <DialogHeader>
              <DialogTitle className="flex items-center gap-2">
                <div className="w-6 h-6 rounded bg-[#81B5A1] flex items-center justify-center shrink-0">
                  <Shield className="w-4 h-4 text-[#1B3C34]" />
                </div>
                {tl('common.servicenow')}
              </DialogTitle>
              <DialogDescription className="truncate">{selectedFinding?.title || selectedFinding?.name}</DialogDescription>
            </DialogHeader>

            {snowHasIntegration !== false && (
              <div className="flex gap-1 border-b border-border pb-2">
                {(['push', 'associate'] as const).map((m) => (
                  <button
                    key={m}
                    onClick={() => setSnowDialogMode(m)}
                    className={cn(
                      'px-3 py-1 text-sm rounded-md transition-colors',
                      snowDialogMode === m
                        ? 'bg-[#81B5A1]/20 text-[#81B5A1] border border-[#81B5A1]/30'
                        : 'text-muted-foreground hover:text-foreground hover:bg-muted/50',
                    )}
                  >
                    {m === 'push' ? tl('common.pushFinding') : tl('common.linkExisting')}
                  </button>
                ))}
              </div>
            )}

            <div className="space-y-4 py-2">
              {snowHasIntegration === false ? (
                <div className="rounded-lg border border-yellow-500/30 bg-yellow-500/10 p-4 text-sm space-y-2">
                  <p className="text-yellow-300 font-medium flex items-center gap-2">
                    <AlertCircle className="h-4 w-4" />{tl('findings.servicenowNotConfigured')}
                  </p>
                  <p className="text-muted-foreground">
                    {tl('findings.setUpTheServicenowIntegration')}
                    <a href="/integrations" className="text-primary underline">{tl('common.integrationsPage')}</a>.
                  </p>
                </div>
              ) : (
                <>
                  {snowDeliveries.length > 0 && (
                    <div className="space-y-1.5">
                      <p className="text-xs font-medium text-muted-foreground uppercase tracking-wider">{tl('common.linkedRecords')}</p>
                      <div className="space-y-1.5">
                        {snowDeliveries.map((d) => {
                          const label = d.snow_number || d.snow_sys_id || `#${d.id}`;
                          return (
                            <div key={d.id} className="rounded border border-border px-2 py-1.5 text-sm space-y-1">
                              <div className="flex items-center gap-2">
                                {d.snow_url ? (
                                  <a href={d.snow_url} target="_blank" rel="noopener noreferrer" className="flex items-center gap-1.5 text-[#81B5A1] hover:underline flex-1 min-w-0">
                                    <ExternalLink className="h-3 w-3 shrink-0" />
                                    <span className="font-mono truncate">{label}</span>
                                  </a>
                                ) : (
                                  <span className="font-mono flex-1 truncate">{label}</span>
                                )}
                                {d.snow_state_label && (
                                  <Badge variant="outline" className="text-[10px] h-4 px-1 shrink-0">{d.snow_state_label}</Badge>
                                )}
                                {snowSyncEnabled && (
                                  <button
                                    onClick={() => handleRefreshServiceNow(d.id)}
                                    disabled={snowRefreshing === d.id}
                                    className="text-muted-foreground hover:text-foreground"
                                    title={tl('findings.refreshFromServicenowMayQueue')}
                                  >
                                    {snowRefreshing === d.id
                                      ? <Loader2 className="h-3 w-3 animate-spin" />
                                      : <RefreshCw className="h-3 w-3" />}
                                  </button>
                                )}
                                <button
                                  onClick={() => handleDisconnectServiceNow(d.id, label)}
                                  disabled={snowDisconnecting === d.id}
                                  className="text-muted-foreground hover:text-red-400"
                                  title={tl('common.disconnectDelivery')}
                                >
                                  {snowDisconnecting === d.id
                                    ? <Loader2 className="h-3 w-3 animate-spin" />
                                    : <XCircle className="h-3 w-3" />}
                                </button>
                              </div>
                              {d.pending_close_validation && (
                                <p className="text-[11px] text-yellow-400">{tl('findings.closeClaimValidationInProgress')}</p>
                              )}
                              {d.last_close_validation_verdict && !d.pending_close_validation && (
                                <p className="text-[11px] text-muted-foreground">
                                  {tl('findings.lastCloseValidation', { last_close_validation_verdict: d.last_close_validation_verdict })}
                                </p>
                              )}
                            </div>
                          );
                        })}
                      </div>
                    </div>
                  )}

                  {snowDialogMode === 'push' && snowDeliveries.length === 0 && (
                    <div className="space-y-2">
                      <p className="text-xs font-medium text-muted-foreground uppercase tracking-wider">{tl('findings.includeInPayload')}</p>
                      {[
                        { label: tl('findings.evidenceProofOfConcept'), value: snowIncludeEvidence, set: setSnowIncludeEvidence },
                        { label: tl('nav.remediation'), value: snowIncludeRemediation, set: setSnowIncludeRemediation },
                        { label: tl('findings.delphiOracleEnrichment'), value: snowIncludeEnrichment, set: setSnowIncludeEnrichment },
                      ].map(({ label, value, set }) => (
                        <label key={label} className="flex items-center gap-2 cursor-pointer text-sm">
                          <Checkbox checked={value} onCheckedChange={(v) => set(!!v)} className="shrink-0" />
                          {label}
                        </label>
                      ))}
                    </div>
                  )}

                  {snowDialogMode === 'associate' && (
                    <div className="space-y-3">
                      <p className="text-sm text-muted-foreground">
                        {tl('findings.linkAnExistingServicenowIncident')}
                      </p>
                      <Input
                        placeholder={tl('findings.inc0012345OrSysId')}
                        value={snowAssociateKey}
                        onChange={(e) => setSnowAssociateKey(e.target.value)}
                        onKeyDown={(e) => e.key === 'Enter' && handleAssociateServiceNow()}
                      />
                    </div>
                  )}
                </>
              )}
            </div>

            <div className="flex justify-end gap-2 pt-2 border-t border-border">
              <Button variant="outline" onClick={() => setSnowDialogOpen(false)} disabled={snowPushing}>
                {snowHasIntegration === false ? tl('common.close') : tl('common.cancel')}
              </Button>
              {snowHasIntegration !== false && snowDialogMode === 'push' && (
                <Button
                  onClick={handlePushServiceNow}
                  disabled={snowPushing || snowDeliveries.length > 0}
                  className="bg-[#81B5A1] hover:bg-[#6FA38F] text-[#1B3C34]"
                >
                  {snowPushing ? <Loader2 className="h-4 w-4 animate-spin mr-2" /> : <Shield className="h-4 w-4 mr-2" />}
                  {snowDeliveries.length > 0 ? tl('common.alreadyLinked') : tl('common.pushFinding')}
                </Button>
              )}
              {snowHasIntegration !== false && snowDialogMode === 'associate' && (
                <Button
                  onClick={handleAssociateServiceNow}
                  disabled={snowPushing || !snowAssociateKey.trim()}
                  className="bg-[#81B5A1] hover:bg-[#6FA38F] text-[#1B3C34]"
                >
                  {snowPushing ? <Loader2 className="h-4 w-4 animate-spin mr-2" /> : <Shield className="h-4 w-4 mr-2" />}
                  {tl('common.linkRecord')}
                </Button>
              )}
            </div>
          </DialogContent>
        </Dialog>

        {/* HackerOne report link dialog */}
        <Dialog open={h1DialogOpen} onOpenChange={(v) => { if (!h1Linking) setH1DialogOpen(v); }}>
          <DialogContent className="max-w-md">
            <DialogHeader>
              <DialogTitle className="flex items-center gap-2">
                <div className="w-6 h-6 rounded bg-[#494649] flex items-center justify-center shrink-0">
                  <Bug className="w-4 h-4 text-white" />
                </div>
                {tl('common.hackerone')}
              </DialogTitle>
              <DialogDescription className="truncate">{selectedFinding?.title || selectedFinding?.name}</DialogDescription>
            </DialogHeader>

            <div className="space-y-4 py-2">
              {h1HasIntegration === false ? (
                <div className="rounded-lg border border-yellow-500/30 bg-yellow-500/10 p-4 text-sm space-y-2">
                  <p className="text-yellow-300 font-medium flex items-center gap-2">
                    <AlertCircle className="h-4 w-4" />{tl('findings.hackeroneNotConfigured')}
                  </p>
                  <p className="text-muted-foreground">
                    {tl('findings.setUpTheHackeroneIntegration')}
                    <a href="/integrations" className="text-primary underline">{tl('common.integrationsPage')}</a>.
                  </p>
                </div>
              ) : (
                <>
                  {h1Links.length > 0 && (
                    <div className="space-y-1.5">
                      <p className="text-xs font-medium text-muted-foreground uppercase tracking-wider">{tl('common.linkedReports')}</p>
                      <div className="space-y-1.5">
                        {h1Links.map((l) => (
                          <div key={l.id} className="flex items-center gap-2 rounded border border-border px-2 py-1.5 text-sm">
                            <a
                              href={l.hackerone_report_url}
                              target="_blank"
                              rel="noopener noreferrer"
                              className="flex items-center gap-1.5 text-primary hover:underline flex-1 min-w-0"
                            >
                              <ExternalLink className="h-3 w-3 shrink-0" />
                              <span className="font-mono truncate">#{l.hackerone_report_id}</span>
                            </a>
                            {l.hackerone_state && (
                              <Badge variant="outline" className="text-[10px] h-4 px-1 shrink-0">{l.hackerone_state}</Badge>
                            )}
                            {l.hackerone_severity && (
                              <Badge variant="outline" className="text-[10px] h-4 px-1 shrink-0 capitalize">{l.hackerone_severity}</Badge>
                            )}
                            {l.is_associated && (
                              <Badge variant="outline" className="text-[10px] h-4 px-1 shrink-0 text-muted-foreground">{tl('common.linked')}</Badge>
                            )}
                            <button
                              onClick={() => handleRefreshHackerOne(l.id)}
                              disabled={h1Refreshing === l.id}
                              className="text-muted-foreground hover:text-foreground"
                              title={tl('findings.refreshStatusFromHackerone')}
                            >
                              {h1Refreshing === l.id
                                ? <Loader2 className="h-3 w-3 animate-spin" />
                                : <RefreshCw className="h-3 w-3" />}
                            </button>
                            <button
                              onClick={() => handleDisconnectHackerOne(l.id, l.hackerone_report_id)}
                              disabled={h1Disconnecting === l.id}
                              className="text-muted-foreground hover:text-red-400"
                              title={tl('common.disconnectReport')}
                            >
                              {h1Disconnecting === l.id
                                ? <Loader2 className="h-3 w-3 animate-spin" />
                                : <XCircle className="h-3 w-3" />}
                            </button>
                          </div>
                        ))}
                      </div>
                    </div>
                  )}

                  <div className="space-y-3">
                    <p className="text-sm text-muted-foreground">
                      {tl('findings.linkAnExistingHackeroneReport')}
                    </p>
                    <div className="space-y-1.5">
                      <label className="text-sm font-medium">{tl('findings.reportIdOrUrl')}</label>
                      <Input
                        placeholder={tl('findings.eG1234567OrHttps')}
                        value={h1AssociateKey}
                        onChange={(e) => setH1AssociateKey(e.target.value)}
                        onKeyDown={(e) => e.key === 'Enter' && handleAssociateHackerOne()}
                      />
                    </div>
                  </div>
                </>
              )}
            </div>

            <div className="flex justify-end gap-2 pt-2 border-t border-border">
              <Button variant="outline" onClick={() => setH1DialogOpen(false)} disabled={h1Linking}>
                {h1HasIntegration === false ? tl('common.close') : tl('common.cancel')}
              </Button>
              {h1HasIntegration !== false && (
                <Button
                  onClick={handleAssociateHackerOne}
                  disabled={h1Linking || !h1AssociateKey.trim()}
                  className="bg-[#494649] hover:bg-[#5a5759] text-white"
                >
                  {h1Linking ? <Loader2 className="h-4 w-4 animate-spin mr-2" /> : <Bug className="h-4 w-4 mr-2" />}
                  {tl('common.linkReport')}
                </Button>
              )}
            </div>
          </DialogContent>
        </Dialog>

        {/* Generate Nuclei Template Dialog */}
        <Dialog open={generateTemplateOpen} onOpenChange={setGenerateTemplateOpen}>
          <DialogContent className="max-w-lg">
            <DialogHeader>
              <DialogTitle className="flex items-center gap-2">
                <Sparkles className="h-4 w-4 text-purple-400" />
                {tl('findings.generateNucleiTemplate')}
              </DialogTitle>
              <DialogDescription>
                {tl('findings.theAiWillGenerateA')}
              </DialogDescription>
            </DialogHeader>
            <div className="space-y-3 text-sm">
              <div className="space-y-1">
                <label className="text-xs font-medium">{tl('common.cveId')}</label>
                <Input
                  placeholder="CVE-2024-12345"
                  value={generateTemplateCveId}
                  onChange={e => setGenerateTemplateCveId(e.target.value.toUpperCase())}
                />
              </div>
              <div className="space-y-1">
                <label className="text-xs font-medium">{tl('findings.affectedUrlMatchedEvidence')} <span className="text-muted-foreground">(optional)</span></label>
                <Input
                  placeholder="/path/to/vulnerable/endpoint"
                  value={generateTemplateEvidence}
                  onChange={e => setGenerateTemplateEvidence(e.target.value)}
                />
              </div>
              <p className="text-xs text-muted-foreground p-2 rounded border border-purple-500/20 bg-purple-500/5 text-purple-400">
                {tl('findings.templateWillBeSavedTo')} <strong>{tl('common.nucleiTemplates')}</strong> {tl('findings.asADraftReviewThe')}
              </p>
            </div>
            <div className="flex justify-end gap-2 pt-2 border-t border-border">
              <Button variant="outline" onClick={() => setGenerateTemplateOpen(false)} disabled={generatingTemplate}>
                {tl('common.cancel')}
              </Button>
              <Button
                onClick={async () => {
                  if (!firstOrgId) {
                    toast({ title: tl('findings.noOrganizationFound'), variant: 'destructive' });
                    return;
                  }
                  const runGenerate = async (force: boolean) => {
                    setGeneratingTemplate(true);
                    try {
                      const resp = await api.post('/nuclei-templates/generate', {
                        organization_id: firstOrgId,
                        cve_id: generateTemplateCveId.trim() || undefined,
                        vulnerability_description: selectedFinding?.description || undefined,
                        affected_url: generateTemplateEvidence.trim() || undefined,
                        affected_product: selectedFinding?.detected_by || undefined,
                        force,
                      });
                      toast({
                        title: tl('common.templateGenerated'),
                        description: tl('findings.savedAsDraftViewIn', { template_id: resp.data.template_id }),
                      });
                      setGenerateTemplateOpen(false);
                    } catch (err: any) {
                      const detail = err?.response?.data?.detail;
                      if (err?.response?.status === 409 && detail?.error === 'template_already_exists') {
                        setGeneratingTemplate(false);
                        const proceed = window.confirm(tl('findings.generateACustomSecondaryTemplate', { message: detail.message }));
                        if (proceed) return runGenerate(true);
                        toast({ title: tl('findings.templateAlreadyExists'), description: detail.message });
                        return;
                      }
                      const msg = typeof detail === 'string' ? detail : (detail?.message || err.message);
                      toast({ title: tl('common.generationFailed'), description: msg, variant: 'destructive' });
                    } finally {
                      setGeneratingTemplate(false);
                    }
                  };
                  await runGenerate(false);
                }}
                disabled={generatingTemplate || (!generateTemplateCveId.trim() && !selectedFinding?.description)}
                className="gap-1.5 bg-purple-600 hover:bg-purple-700"
              >
                {generatingTemplate ? <Loader2 className="h-4 w-4 animate-spin" /> : <Sparkles className="h-4 w-4" />}
                {generatingTemplate ? tl('common.generating') : tl('common.generate')}
              </Button>
            </div>
          </DialogContent>
        </Dialog>
      </div>
    </MainLayout>
  );
}
