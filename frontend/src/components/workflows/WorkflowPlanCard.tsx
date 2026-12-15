'use client';

import { useState } from 'react';
import Link from 'next/link';
import { Check, Copy, ExternalLink, Hand, Loader2, Trash2, Wrench, AlertTriangle } from 'lucide-react';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { api, getApiErrorMessage } from '@/lib/api';
import { cn } from '@/lib/utils';
import { useI18n } from '@/i18n';

export interface PlanStep {
  id: string;
  title: string;
  description?: string;
  role?: string;
  tool_id?: string | null;
  tools?: string[];
  inputs?: string[];
  outputs?: string[];
  params?: Record<string, unknown>;
  action?: string;
}

export interface WorkflowPlan {
  title: string;
  summary?: string;
  inputs?: { name: string; type: string; description?: string }[];
  steps: PlanStep[];
}

export interface WorkflowPlanState {
  plan: WorkflowPlan;
  warnings: string[];
  organizationId: number;
  savedWorkflowId?: number;
}

function Chip({ children }: { children: React.ReactNode }) {
  return (
    <span className="inline-flex items-center rounded-md border border-border/70 bg-background/60 px-1.5 py-0.5 font-mono text-[11px] text-foreground/80">
      {children}
    </span>
  );
}

function IoRow({ label, children }: { label: string; children: React.ReactNode }) {
  return (
    <div className="grid grid-cols-[64px_1fr] items-start gap-2 py-0.5">
      <span className="pt-0.5 text-[11px] text-muted-foreground">{label}</span>
      <div className="flex flex-wrap gap-1.5">{children}</div>
    </div>
  );
}

export function WorkflowPlanCard({
  state,
  onChange,
}: {
  state: WorkflowPlanState;
  onChange: (next: WorkflowPlanState) => void;
}) {
  const { t: tl } = useI18n();
  const { plan, warnings, organizationId, savedWorkflowId } = state;
  const [name, setName] = useState(plan.title);
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [copied, setCopied] = useState(false);
  const saved = savedWorkflowId != null;

  const removeStep = (id: string) => {
    if (plan.steps.length <= 1) return;
    // Warnings name steps by number; they are recomputed when the plan is saved.
    onChange({ ...state, warnings: [], plan: { ...plan, steps: plan.steps.filter((s) => s.id !== id) } });
  };

  const save = async () => {
    setSaving(true);
    setError(null);
    try {
      const res = await api.createWorkflowFromPlan(organizationId, plan, name.trim() || plan.title);
      onChange({ ...state, warnings: res.warnings || [], savedWorkflowId: res.workflow.id });
    } catch (e) {
      setError(getApiErrorMessage(e as Error));
    } finally {
      setSaving(false);
    }
  };

  const copy = async () => {
    try {
      await navigator.clipboard.writeText(JSON.stringify(plan, null, 2));
      setCopied(true);
      setTimeout(() => setCopied(false), 1500);
    } catch {
      /* clipboard blocked; nothing to do */
    }
  };

  return (
    <div className="w-full space-y-3">
      <div>
        <p className="text-[10px] font-semibold uppercase tracking-widest text-muted-foreground">{tl('common.workflowPlan')}</p>
        <p className="text-sm font-semibold">{plan.title}</p>
        {plan.summary && <p className="mt-0.5 text-xs text-muted-foreground">{plan.summary}</p>}
        {!!plan.inputs?.length && (
          <div className="mt-2">
            <IoRow label={tl('common.runInputs')}>
              {plan.inputs.map((p) => <Chip key={p.name}>{p.name}</Chip>)}
            </IoRow>
          </div>
        )}
      </div>

      <ol className="space-y-2">
        {plan.steps.map((step, i) => {
          const runnable = !!step.tool_id;
          return (
            <li key={step.id} className="group rounded-xl border bg-card p-3 shadow-sm">
              <div className="flex items-start justify-between gap-2">
                <p className="text-sm font-semibold leading-snug">
                  <span className="mr-1.5 font-normal text-muted-foreground">{i + 1} |</span>
                  {step.title}
                </p>
                <div className="flex shrink-0 items-center gap-1">
                  {step.role && (
                    <span className="inline-flex items-center gap-1 rounded-full border px-2 py-0.5 text-[11px] text-muted-foreground">
                      <Wrench className="h-3 w-3" />
                      {step.role}
                    </span>
                  )}
                  {!saved && plan.steps.length > 1 && (
                    <button
                      type="button"
                      onClick={() => removeStep(step.id)}
                      className="rounded p-1 text-muted-foreground opacity-0 hover:text-red-400 group-hover:opacity-100 focus:opacity-100"
                      title={tl('common.removeStep')}
                      aria-label={tl('workflowPlanCard.removeStep', { value: i + 1 })}
                    >
                      <Trash2 className="h-3.5 w-3.5" />
                    </button>
                  )}
                </div>
              </div>
              {step.description && (
                <p className="mt-1.5 text-xs leading-relaxed text-muted-foreground">{step.description}</p>
              )}

              <p className="mt-2.5 text-[10px] font-semibold uppercase tracking-widest text-muted-foreground">{tl('settings.agent.tools')}</p>
              <div className="mt-1 flex flex-wrap gap-1.5">
                {(step.tools?.length ? step.tools : ['None']).map((t, ti) => (
                  <span
                    key={t}
                    className={cn(
                      'rounded-md px-2 py-0.5 text-xs font-medium',
                      runnable && ti === 0
                        ? 'bg-emerald-500/15 text-emerald-300'
                        : 'bg-sky-500/15 text-sky-300'
                    )}
                  >
                    {t}
                  </span>
                ))}
                {runnable && step.params?.dry_run === true && (
                  <span
                    className="inline-flex items-center rounded-md border border-sky-500/40 px-2 py-0.5 text-[11px] text-sky-300"
                    title={tl('workflowPlanCard.listsWhatItWouldDo')}
                  >
                    {tl('common.dryRun')}
                  </span>
                )}
                {!runnable && (
                  <span
                    className="inline-flex items-center gap-1 rounded-md border border-amber-500/40 px-2 py-0.5 text-[11px] text-amber-300"
                    title={tl('workflowPlanCard.noBuiltInToolRuns')}
                  >
                    <Hand className="h-3 w-3" /> {tl('common.manualStep')}
                  </span>
                )}
              </div>

              {(!!step.inputs?.length || !!step.outputs?.length || step.action) && (
                <div className="mt-2.5 border-t pt-2">
                  {!!step.inputs?.length && (
                    <IoRow label={tl('common.inputs')}>{step.inputs.map((n) => <Chip key={n}>{n}</Chip>)}</IoRow>
                  )}
                  {!!step.outputs?.length && (
                    <IoRow label={tl('common.outputs')}>{step.outputs.map((n) => <Chip key={n}>{n}</Chip>)}</IoRow>
                  )}
                  {step.action && (
                    <IoRow label={tl('common.action')}>
                      <span className="text-xs font-medium text-primary">{step.action}</span>
                    </IoRow>
                  )}
                </div>
              )}
            </li>
          );
        })}
      </ol>

      {!!warnings.length && (
        <ul className="space-y-1 rounded-md border border-amber-500/30 bg-amber-500/5 px-3 py-2">
          {warnings.map((w) => (
            <li key={w} className="flex gap-1.5 text-[11px] text-amber-200/90">
              <AlertTriangle className="mt-0.5 h-3 w-3 shrink-0" />
              {w}
            </li>
          ))}
        </ul>
      )}

      <div className="flex flex-wrap items-center gap-2 border-t pt-3">
        {saved ? (
          <Button asChild size="sm">
            <Link href={`/workflows/${savedWorkflowId}`}>
              <ExternalLink className="mr-1.5 h-3.5 w-3.5" /> {tl('workflowPlanCard.openInWorkflowBuilder')}
            </Link>
          </Button>
        ) : (
          <>
            <Input
              value={name}
              onChange={(e) => setName(e.target.value)}
              className="h-8 w-56 text-xs"
              aria-label={tl('common.workflowName')}
              disabled={saving}
            />
            <Button size="sm" onClick={save} disabled={saving}>
              {saving && <Loader2 className="mr-1.5 h-3.5 w-3.5 animate-spin" />}
              {tl('workflowPlanCard.saveAsWorkflow')}
            </Button>
          </>
        )}
        <Button
          size="icon"
          variant="ghost"
          className="ml-auto h-8 w-8"
          onClick={copy}
          title={tl('workflowPlanCard.copyPlanJson')}
          aria-label={tl('workflowPlanCard.copyPlanJson')}
        >
          {copied ? <Check className="h-4 w-4" /> : <Copy className="h-4 w-4" />}
        </Button>
      </div>
      {error && <p className="text-xs text-red-400">{error}</p>}
    </div>
  );
}
