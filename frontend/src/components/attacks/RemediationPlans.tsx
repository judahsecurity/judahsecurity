'use client';

import { useEffect, useMemo, useState } from 'react';
import { CheckCircle2, CircleDashed, GitFork, Network, ShieldCheck, ShieldPlus, Wrench } from 'lucide-react';
import { cn, formatDate } from '@/lib/utils';
import type { AttackPath, ExistingControl, RemediationActionKind, RemediationSummary } from './types';
import { PORT_STATE_META } from './types';
import { TierBadge } from './PriorityPathList';

const KIND_META: Record<RemediationActionKind, { label: string; icon: typeof Network; color: string }> = {
  network: { label: 'Network', icon: Network, color: '#22c55e' },
  compensating: { label: 'Compensating', icon: ShieldPlus, color: '#38bdf8' },
  patch: { label: 'Patch', icon: Wrench, color: '#a78bfa' },
};

/**
 * Alternative plans that break the organisation's open attack paths.
 * A path counts as broken only once every open finding on it is covered.
 */
export function RemediationPlans({
  summary,
  paths,
  onOpenPath,
}: {
  summary?: RemediationSummary;
  paths: AttackPath[];
  onOpenPath: (pathId: string) => void;
}) {
  const plans = useMemo(() => summary?.plans || [], [summary]);
  const pathsTotal = summary?.paths_total || 0;
  const existing = summary?.existing_controls || [];
  const contained = summary?.paths_contained || 0;
  const [planId, setPlanId] = useState(plans[0]?.id || '');
  useEffect(() => {
    if (!plans.some((p) => p.id === planId)) setPlanId(plans[0]?.id || '');
  }, [plans, planId]);
  const plan = plans.find((p) => p.id === planId) || plans[0];
  const pathById = useMemo(() => new Map(paths.map((p) => [p.id, p])), [paths]);

  if (!plan) {
    return (
      <div className="flex-1 overflow-y-auto px-6 py-4">
        <div className="flex flex-col items-center justify-center gap-2 py-16 text-center text-muted-foreground">
          <GitFork className="mb-2 h-8 w-8 opacity-40" />
          <p className="text-sm font-medium text-foreground">No open attack paths</p>
          <p className="max-w-md text-xs leading-relaxed">
            {contained
              ? `The remaining ${contained === 1 ? 'path is' : `${contained} paths are`} held by existing controls below.`
              : 'Every path is resolved, so there is nothing to break.'}
          </p>
        </div>
        <ExistingControls controls={existing} />
      </div>
    );
  }

  const broken = new Set(plan.broken_path_ids);
  const planPaths = [...plan.broken_path_ids, ...plan.remaining_path_ids];

  return (
    <div className="flex min-h-0 flex-1 overflow-hidden">
      <aside className="w-[260px] shrink-0 space-y-2 border-r border-border px-4 py-4">
        <p className="mb-3 text-xs text-muted-foreground">
          Different ways to break the {pathsTotal} open path{pathsTotal === 1 ? '' : 's'}, best first.
          {contained ? ` ${contained} more ${contained === 1 ? 'is' : 'are'} already held by filtered or closed ports.` : ''}
        </p>
        {plans.map((p) => (
          <button
            key={p.id}
            type="button"
            onClick={() => setPlanId(p.id)}
            className={cn(
              'w-full rounded-md border px-3 py-2.5 text-left transition-colors',
              p.id === plan.id
                ? 'border-emerald-500/50 bg-emerald-500/10'
                : 'border-border/60 bg-card/30 hover:bg-muted/40'
            )}
          >
            <div className="flex items-center justify-between gap-2">
              <span className="text-sm font-semibold">{p.label}</span>
              <span className="text-xs tabular-nums text-muted-foreground">
                {p.paths_broken}/{pathsTotal}
              </span>
            </div>
            <p className="mt-0.5 text-xs text-muted-foreground">{p.title}</p>
          </button>
        ))}
      </aside>

      <div className="min-w-0 flex-1 overflow-y-auto px-6 py-4">
        <div className="mb-4 flex flex-wrap items-center gap-3">
          <h2 className="text-lg font-semibold">{plan.label}</h2>
          {plan.recommended ? (
            <span className="rounded-full border border-emerald-500/40 bg-emerald-500/10 px-2 py-0.5 text-xs text-emerald-300">
              Recommended
            </span>
          ) : null}
          <span className="text-sm text-muted-foreground">{plan.title}</span>
        </div>

        <div className="mb-5 grid grid-cols-3 gap-3">
          <Stat label="Paths broken" value={`${plan.paths_broken}/${pathsTotal}`} />
          <Stat label="Actions" value={String(plan.actions.length)} />
          <Stat label="Estimated effort" value={plan.effort_label} />
        </div>

        <h3 className="mb-2 text-xs font-semibold uppercase tracking-wide text-slate-400">Actions</h3>
        <ol className="mb-6 space-y-2">
          {plan.actions.map((a, i) => {
            const meta = KIND_META[a.kind];
            const Icon = meta.icon;
            return (
              <li key={a.id} className="flex gap-3 rounded-md border border-border/60 bg-card/30 px-3 py-3">
                <span
                  className="mt-0.5 flex h-8 w-8 shrink-0 items-center justify-center rounded-full"
                  style={{ background: `${meta.color}22`, color: meta.color }}
                >
                  <Icon className="h-4 w-4" />
                </span>
                <div className="min-w-0 flex-1">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="text-xs tabular-nums text-muted-foreground">{i + 1}.</span>
                    <p className="text-sm font-medium">{a.title}</p>
                  </div>
                  <p className="mt-1 text-xs leading-relaxed text-muted-foreground">{a.detail}</p>
                  <div className="mt-2 flex flex-wrap gap-x-4 gap-y-1 text-[11px] text-muted-foreground">
                    <span style={{ color: meta.color }}>{meta.label}</span>
                    <span>Effort: {a.effort}</span>
                    <span>
                      {a.finding_ids.length} finding{a.finding_ids.length === 1 ? '' : 's'}
                    </span>
                    <span>
                      On {a.path_ids.length} path{a.path_ids.length === 1 ? '' : 's'}
                    </span>
                  </div>
                </div>
              </li>
            );
          })}
        </ol>

        <ExistingControls controls={existing} />

        <h3 className="mb-2 text-xs font-semibold uppercase tracking-wide text-slate-400">Paths</h3>
        <div className="space-y-1.5">
          {planPaths.map((id) => {
            const p = pathById.get(id);
            if (!p) return null;
            const isBroken = broken.has(id);
            return (
              <button
                key={id}
                type="button"
                onClick={() => onOpenPath(id)}
                className="flex w-full items-center gap-3 rounded-md border border-border/60 bg-card/30 px-3 py-2 text-left hover:bg-muted/40"
              >
                {isBroken ? (
                  <CheckCircle2 className="h-4 w-4 shrink-0 text-emerald-400" />
                ) : (
                  <CircleDashed className="h-4 w-4 shrink-0 text-muted-foreground" />
                )}
                <span className="min-w-0 flex-1 truncate text-sm">{p.title}</span>
                <span className="shrink-0 text-xs text-muted-foreground">{isBroken ? 'Broken' : 'Still open'}</span>
                <TierBadge path={p} className="shrink-0" />
              </button>
            );
          })}
        </div>
      </div>
    </div>
  );
}

/** Controls already in place: ports the internet can no longer reach. */
function ExistingControls({ controls }: { controls: ExistingControl[] }) {
  if (!controls.length) return null;
  return (
    <>
      <h3 className="mb-2 text-xs font-semibold uppercase tracking-wide text-slate-400">Already in place</h3>
      <ul className="mb-6 space-y-2">
        {controls.map((c) => {
          const color = PORT_STATE_META[c.state].color;
          return (
            <li key={c.id} className="flex gap-3 rounded-md border border-dashed border-border/70 px-3 py-3">
              <span
                className="mt-0.5 flex h-8 w-8 shrink-0 items-center justify-center rounded-full"
                style={{ background: `${color}22`, color }}
              >
                <ShieldCheck className="h-4 w-4" />
              </span>
              <div className="min-w-0 flex-1">
                <p className="text-sm font-medium">{c.title}</p>
                <p className="mt-1 text-xs leading-relaxed text-muted-foreground">{c.detail}</p>
                <div className="mt-2 flex flex-wrap gap-x-4 gap-y-1 text-[11px] text-muted-foreground">
                  <span style={{ color }}>{c.verified ? 'Verified by nmap' : 'From port scan'}</span>
                  {c.checked_at ? <span>Checked {formatDate(c.checked_at)}</span> : null}
                  <span>
                    {c.finding_ids.length} finding{c.finding_ids.length === 1 ? '' : 's'}
                  </span>
                  <span>
                    On {c.path_ids.length} path{c.path_ids.length === 1 ? '' : 's'}
                  </span>
                </div>
              </div>
            </li>
          );
        })}
      </ul>
    </>
  );
}

function Stat({ label, value }: { label: string; value: string }) {
  return (
    <div className="rounded-md border border-border/70 bg-muted/30 px-4 py-3">
      <p className="text-[11px] font-semibold uppercase tracking-wide text-slate-400">{label}</p>
      <p className="mt-1 text-lg font-semibold tabular-nums">{value}</p>
    </div>
  );
}
