"use client";

import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Badge } from "@/components/ui/badge";
import type { ScenarioSurface } from "./TrustBoundaryMap";
import { useI18n } from '@/i18n';

export type AgentRunLedger = {
  run_id: string | null;
  status: string;
  reason?: string;
  started_at?: string;
  coverage: {
    actions: number;
    by_status: Record<string, number>;
    duration_seconds?: number;
    repeated_tool_target_actions?: number;
    fingerprinted_tool_calls?: number;
    exact_repeated_tool_calls?: number;
    failure_groups?: Array<{ tool_name: string; status: string; count: number; reason: string }>;
    model_calls?: number;
    test_actions?: number;
    completed_by_stage?: Record<string, number>;
    hypotheses_by_state?: Record<string, number>;
    untested_stages?: string[];
    published_findings: number;
  };
  actions: Array<{
    id: string;
    tool_name: string;
    target: string;
    status: string;
    detail?: string;
    started_at: string;
    ended_at?: string;
    evidence_ids?: string[];
  }>;
  hypotheses?: Array<{
    id: string;
    title: string;
    specialist: string;
    state: string;
    attempts: number;
    blocked_reason?: string;
    evidence_ids?: string[];
  }>;
  input_testing?: {
    inputs: number;
    inputs_paired?: number;
    manual_baselines?: number;
    checks: number;
    attempted: number;
    probed: number;
    tested_clean: number;
    proof_signals?: number;
    candidate_handoffs_pending?: number;
    service_candidate_handoffs_pending?: number;
    candidates: number;
    all_candidates?: number;
    all_verified?: number;
    all_published?: number;
    unlinked_candidates?: number;
    verified: number;
    published: number;
    open: number;
    capture_needed?: number;
    by_class: Record<string, { checks: number; probed: number; verified: number }>;
    open_rows: Array<{ method: string; path: string; parameter: string; test_type: string; status: string; reason: string }>;
    handoff_rows?: Array<{ coverage_cell_id: string; method: string; path: string; parameter: string; test_type: string; evidence_id: string; evidence_source: string; error: string }>;
  };
  scenario_surface?: ScenarioSurface;
};

export function RunLedgerPanel({ run }: { run: AgentRunLedger | null }) {
  const { t } = useI18n();
  if (!run?.run_id) return null;
  const counts = run.coverage?.by_status || {};
  return (
    <Card>
      <CardHeader className="pb-2">
        <CardTitle className="flex items-center gap-2 text-sm">
          {t('common.workPerformed')}
          <Badge variant="outline" className="ml-auto capitalize">{run.status}</Badge>
        </CardTitle>
      </CardHeader>
      <CardContent className="space-y-2 text-xs">
        <p className="text-muted-foreground">
          {t('runLedgerPanel.actionsCompletedFailedInterruptedSkipped', { value: run.coverage?.actions || 0, value2: counts.completed || 0, value3: counts.failed || 0, value4: counts.interrupted || 0, value5: counts.skipped || 0, value6: run.coverage?.published_findings || 0 })}
        </p>
        <p className="text-muted-foreground">
          {t('runLedgerPanel.minElapsedModelCalls', { value: Math.round((run.coverage?.duration_seconds || 0) / 60), value2: run.coverage?.model_calls || 0 })} {run.coverage?.fingerprinted_tool_calls
            ? t('runLedgerPanel.exactRepeatCallsAmongFingerprinted', { value: run.coverage.exact_repeated_tool_calls || 0, fingerprinted_tool_calls: run.coverage.fingerprinted_tool_calls })
            : t('runLedgerPanel.exactRepeatsUnavailableForThis')}
        </p>
        <p className="text-muted-foreground">
          {t('runLedgerPanel.additionalSameToolHostCalls', { value: run.coverage?.repeated_tool_target_actions || 0 })}
        </p>
        {Boolean(run.coverage?.failure_groups?.length) && (
          <div className="rounded-md border border-border/60 px-2.5 py-2 space-y-1">
            <p className="font-medium text-foreground">{t('runLedgerPanel.failedAndInterruptedActionsBy')}</p>
            {run.coverage!.failure_groups!.map((group, index) => (
              <p key={`${group.tool_name}:${group.status}:${group.reason}:${index}`} className="text-muted-foreground break-words">
                {group.count} × {group.tool_name} · {group.status} · {group.reason}
              </p>
            ))}
          </div>
        )}
        {run.coverage?.completed_by_stage && (
          <p className="text-muted-foreground">
            {t('runLedgerPanel.completedByStage')} {Object.entries(run.coverage.completed_by_stage)
              .map(([stage, count]) => `${stage === "http_requests" ? "logged HTTP exchanges" : stage.replaceAll("_", " ")} ${count}`).join(" · ")}
          </p>
        )}
        <p className="text-muted-foreground">
          {t('runLedgerPanel.loggedHttpExchangesExcludeRequests')}
        </p>
        {Boolean(run.input_testing?.checks) && (
          <div className="rounded-md border border-border/60 px-2.5 py-2 space-y-1">
            <p className="font-medium text-foreground">{t('common.inputTesting')}</p>
            <p className="text-muted-foreground">
              {t('runLedgerPanel.inputsPairedGetInputsClass', { inputs: run.input_testing!.inputs, value: run.input_testing!.inputs_paired || 0, value2: run.input_testing!.manual_baselines ? ' ' + t('runLedgerPanel.manualBaselines', { count: run.input_testing!.manual_baselines }) : '', checks: run.input_testing!.checks, attempted: run.input_testing!.attempted, probed: run.input_testing!.probed, value3: run.input_testing!.capture_needed || 0, value4: run.input_testing!.all_candidates ?? run.input_testing!.candidates, value5: run.input_testing!.unlinked_candidates ? ' ' + t('runLedgerPanel.unlinkedCount', { count: run.input_testing!.unlinked_candidates }) : '', value6: run.input_testing!.all_verified ?? run.input_testing!.verified, value7: run.input_testing!.all_published ?? run.input_testing!.published, open: run.input_testing!.open })}
            </p>
            {Boolean(run.input_testing!.proof_signals) && (
              <p className={run.input_testing!.candidate_handoffs_pending ? "text-amber-400" : "text-muted-foreground"}>
                {t('runLedgerPanel.positiveProofSignalsAwaitingCandidate', { proof_signals: run.input_testing!.proof_signals, value: run.input_testing!.candidate_handoffs_pending || 0, value2: run.input_testing!.service_candidate_handoffs_pending ? ' · ' + t('runLedgerPanel.requireScopedServiceHandoff', { count: run.input_testing!.service_candidate_handoffs_pending }) : "" })}
              </p>
            )}
            {(run.input_testing!.handoff_rows || []).slice(0, 5).map((row) => (
              <p key={`${row.coverage_cell_id}-${row.evidence_id}`} className="text-amber-400">
                {t('runLedgerPanel.handoffPendingReceipt', { method: row.method, path: row.path, parameter: row.parameter, test_type: row.test_type, evidence_source: row.evidence_source, evidence_id: row.evidence_id, value: row.error ? ` · ${row.error}` : "" })}
              </p>
            ))}
            <p className="text-muted-foreground">
              {Object.entries(run.input_testing!.by_class).map(([kind, row]) =>
                `${kind.replaceAll('_', ' ')} ${row.probed}/${row.checks} probed`
              ).join(' · ')}
            </p>
            {run.input_testing!.open_rows.slice(0, 5).map((row, index) => (
              <p key={`${row.method}-${row.path}-${row.parameter}-${row.test_type}-${index}`} className="text-amber-400">
                Open: {row.method} {row.path} {row.parameter} · {row.test_type} · {row.status}{row.reason ? ` · ${row.reason}` : ''}
              </p>
            ))}
          </div>
        )}
        {run.hypotheses?.length ? (
          <div className="space-y-1">
            <p className="font-medium text-foreground">{t('common.hypothesisCoverage')}</p>
            <p className="text-muted-foreground">
              {Object.entries(run.coverage?.hypotheses_by_state || {})
                .map(([state, count]) => `${state.replaceAll("_", " ")} ${count}`).join(" · ")}
            </p>
            <div className="max-h-44 overflow-y-auto space-y-1">
              {run.hypotheses.map((hypothesis) => (
                <div key={hypothesis.id} className="rounded-md border border-border/60 px-2.5 py-1.5">
                  <span className="text-foreground">{hypothesis.title || hypothesis.id}</span>
                  <span className="text-muted-foreground"> · {hypothesis.state.replaceAll("_", " ")}</span>
                  {hypothesis.blocked_reason && <p className="text-muted-foreground">{hypothesis.blocked_reason}</p>}
                  {hypothesis.evidence_ids?.length ? (
                    <p className="text-muted-foreground">{t('runLedgerPanel.evidenceIds', { value: hypothesis.evidence_ids.join(", ") })}</p>
                  ) : null}
                </div>
              ))}
            </div>
          </div>
        ) : null}
        {!(["running", "stalled"].includes(run.status)) && Boolean(run.coverage?.untested_stages?.length) && (
          <p className="text-amber-400">
            {t('runLedgerPanel.noCompletedActionsRecordedFor', { value: run.coverage.untested_stages!.map((stage) => stage.replaceAll("_", " ")).join(", ") })}
          </p>
        )}
        {run.reason && <p className="text-muted-foreground">{t('runLedgerPanel.runEnded', { reason: run.reason })}</p>}
        {!run.coverage?.test_actions && (
          <p className="text-amber-400">{t('runLedgerPanel.noTestActionWasRecorded')}</p>
        )}
        <div className="max-h-80 overflow-y-auto space-y-1">
          {run.actions.map((action) => (
            <div key={action.id} className="rounded-md border border-border/60 px-2.5 py-2">
              <div className="flex items-center gap-2">
                <span className="font-mono text-foreground">{action.tool_name}</span>
                <Badge variant="outline" className="ml-auto capitalize">{action.status}</Badge>
              </div>
              {action.target && <p className="text-muted-foreground">{action.target}</p>}
              {action.detail && <p className="text-muted-foreground">{action.detail}</p>}
              {action.evidence_ids?.length ? (
                <p className="text-muted-foreground">{t('runLedgerPanel.evidenceIds', { value: action.evidence_ids.join(", ") })}</p>
              ) : null}
            </div>
          ))}
        </div>
        <p className="text-muted-foreground">{t('runLedgerPanel.completedActionsShowExecutionCoverage')}</p>
      </CardContent>
    </Card>
  );
}
