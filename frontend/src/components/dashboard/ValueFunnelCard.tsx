'use client';

import { useEffect, useMemo, useState } from 'react';
import Link from 'next/link';
import { ArrowRight, Bot, Loader2 } from 'lucide-react';
import { api } from '@/lib/api';
import { cn } from '@/lib/utils';
import { useI18n, tr } from '@/i18n';

export interface ValueFunnel {
  open_critical_high: number;
  likely_exploitable: number;
  not_scored: number;
  prioritized: number;
  agent_tested: number;
  proven: number;
  proven_outside_priority: number;
  proven_finding_ids: number[];
}

export interface FunnelSummary {
  input_critical: number;
  input_high: number;
  output_critical: number;
  output_high: number;
  input_total: number;
}

function fmt(n: number): string {
  return n.toLocaleString();
}

function pct(part: number, whole: number): string {
  if (!whole) return '0%';
  const p = (part / whole) * 100;
  if (p > 0 && p < 0.1) return '<0.1%';
  if (p < 100 && p > 99.9) return '99.9%';
  // Near the ends, rounding to a whole number misleads ("99%" for 99.2%).
  if (p >= 99 || p < 10) return `${p.toFixed(1)}%`;
  return `${Math.round(p)}%`;
}

// ── Leadership view ──────────────────────────────────────────────────────────
// Outcomes first, in plain words, on linear scales: how much noise Judah
// removed, how much needs attention, how much is proven, and how much of the
// prioritized work has actually been validated.

// Stages grouped into Judah's two zones: exploitability intelligence narrows
// the alerts, then the agent attacks and proves what is left.
interface FunnelStage {
  key: 'open_critical_high' | 'likely_exploitable' | 'prioritized' | 'agent_tested' | 'proven';
  label: string;
  source: string;
  color: string;
  zone: 'scan' | 'intel' | 'agent';
}

const FUNNEL_STAGES: FunnelStage[] = [
  { key: 'open_critical_high', get label() { return tr('valueFunnelCard.scannerCriticalHigh'); }, get source() { return tr('valueFunnelCard.srcEveryAlert'); }, color: '#475569', zone: 'scan' },
  { key: 'likely_exploitable', get label() { return tr('common.exploitationPossible'); }, get source() { return tr('valueFunnelCard.srcKnownExploitation'); }, color: '#3b82f6', zone: 'intel' },
  { key: 'prioritized', get label() { return tr('valueFunnelCard.onBusinessCriticalAssets'); }, get source() { return tr('valueFunnelCard.srcAssetImportance'); }, color: '#6366f1', zone: 'intel' },
  { key: 'agent_tested', get label() { return tr('valueFunnelCard.attackedByJudahAgent'); }, get source() { return tr('valueFunnelCard.srcSafeExploitation'); }, color: '#a855f7', zone: 'agent' },
  { key: 'proven', get label() { return tr('common.provenExploitable'); }, get source() { return tr('valueFunnelCard.srcVerifiedLive'); }, color: '#ef4444', zone: 'agent' },
];

/** Log-scaled band thickness so 1 stays visible next to 137,000. */
function bandThickness(value: number, max: number, height: number): number {
  if (value <= 0) return 2;
  return 6 + (height * 0.88 - 6) * (Math.log(value + 1) / Math.log(Math.max(1, max) + 1));
}

/**
 * One continuous band: flat across each stage's middle, easing into the next.
 * Returns the closed path. Exported for tests.
 */
export function bandPath(thick: number[], width: number, height: number): string {
  const n = thick.length;
  const col = width / n;
  const mid = height / 2;
  const start = (i: number) => (i === 0 ? 0 : i * col + col * 0.32);
  const end = (i: number) => (i === n - 1 ? width : i * col + col * 0.68);
  const top: string[] = [`M0,${mid - thick[0] / 2}`];
  for (let i = 0; i < n; i++) {
    const t = thick[i] / 2;
    if (i > 0) {
      const px = end(i - 1);
      const pt = thick[i - 1] / 2;
      const c = (start(i) - px) / 2;
      top.push(`C${px + c},${mid - pt} ${start(i) - c},${mid - t} ${start(i)},${mid - t}`);
    }
    top.push(`L${end(i)},${mid - t}`);
  }
  const bottom: string[] = [];
  for (let i = n - 1; i >= 0; i--) {
    const t = thick[i] / 2;
    bottom.push(`L${end(i)},${mid + t}`, `L${start(i)},${mid + t}`);
    if (i > 0) {
      const px = end(i - 1);
      const pt = thick[i - 1] / 2;
      const c = (start(i) - px) / 2;
      bottom.push(`C${start(i) - c},${mid + t} ${px + c},${mid + pt} ${px},${mid + pt}`);
    }
  }
  return `${top.join(' ')} ${bottom.join(' ')} Z`;
}

export function ExploitFunnelView({ funnel }: { funnel: ValueFunnel }) {
  const { t } = useI18n();
  const [active, setActive] = useState<number | null>(null);
  const max = Math.max(1, funnel.open_critical_high);
  const n = FUNNEL_STAGES.length;
  const W = 1000;
  const H = 190;
  const col = W / n;
  const path = useMemo(
    () => bandPath(FUNNEL_STAGES.map((s) => bandThickness(funnel[s.key], max, H)), W, H),
    [funnel, max]
  );
  const notTested = Math.max(0, funnel.prioritized - funnel.agent_tested);
  const provenHref =
    funnel.proven === 1 && funnel.proven_finding_ids[0] ? `/findings?id=${funnel.proven_finding_ids[0]}` : '/attacks';

  const notes: Partial<Record<FunnelStage['key'], React.ReactNode>> = {
    likely_exploitable: funnel.not_scored ? t('valueFunnelCard.noCveKept', { value: fmt(funnel.not_scored) }) : null,
    agent_tested: notTested ? (
      <Link href="/agent" className="text-amber-400 hover:underline">
        {t('valueFunnelCard.stillToAttack', { notTested: fmt(notTested) })}
      </Link>
    ) : null,
    proven: funnel.proven_outside_priority ? t('valueFunnelCard.provenBelowPriority', { value: fmt(funnel.proven_outside_priority) }) : null,
  };

  const zoneHeader = (
    <div className="grid grid-cols-5">
      <div />
      <p className="col-span-2 border-b border-blue-500/30 px-3 pb-1.5 text-[11px] font-semibold uppercase tracking-wider text-blue-300/80">
        {t('valueFunnelCard.exploitabilityIntelligence')}
      </p>
      <p className="col-span-2 flex items-center gap-1.5 border-b border-purple-500/50 px-3 pb-1.5 text-[11px] font-semibold uppercase tracking-wider text-purple-300">
        <Bot className="h-3.5 w-3.5" /> {t('common.agenticExploitation')}
      </p>
    </div>
  );

  return (
    <div className="flex flex-col">
      <p className="mb-4 text-sm text-muted-foreground">
        {t('valueFunnelCard.exploitabilityIntelligenceCuts')}
        <span className="font-semibold text-emerald-400">
          {pct(funnel.open_critical_high - funnel.prioritized, funnel.open_critical_high)}
        </span>{t('valueFunnelCard.ofTheNoiseTheJudah')}
        <span className="font-semibold text-red-400">{t('valueFunnelCard.provenExploitable', { proven: fmt(funnel.proven) })}</span>
      </p>

      {zoneHeader}

      <div className="relative" onMouseLeave={() => setActive(null)}>
        {/* Stage columns: number and drop on top; dashed dividers; agent zone tinted */}
        <div className="grid grid-cols-5">
          {FUNNEL_STAGES.map((s, i) => {
            const value = funnel[s.key];
            const prev = i > 0 ? funnel[FUNNEL_STAGES[i - 1].key] : null;
            const dropped = prev !== null ? prev - value : 0;
            const last = i === n - 1;
            const num = (
              <span className={cn('block text-2xl font-semibold tabular-nums', last ? 'text-red-400' : 'text-foreground')}>
                {fmt(value)}
              </span>
            );
            return (
              <div
                key={s.key}
                onMouseEnter={() => setActive(i)}
                className={cn(
                  'px-3 pt-3',
                  i > 0 && 'border-l border-dashed border-border',
                  s.zone === 'agent' && 'bg-purple-500/[0.06]'
                )}
              >
                {last && value ? <Link href={provenHref} className="hover:underline">{num}</Link> : num}
                <span className="block text-sm text-muted-foreground">{s.label}</span>
                <span className="block h-4 text-[11px] tabular-nums text-muted-foreground/70">
                  {dropped > 0 ? `−${fmt(dropped)}` : ''}
                </span>
              </div>
            );
          })}
        </div>

        <div className="relative">
          <div className="pointer-events-none absolute inset-0 grid grid-cols-5">
            {FUNNEL_STAGES.map((s, i) => (
              <div
                key={s.key}
                className={cn(i > 0 && 'border-l border-dashed border-border', s.zone === 'agent' && 'bg-purple-500/[0.06]')}
              />
            ))}
          </div>
          <svg
            viewBox={`0 0 ${W} ${H}`}
            preserveAspectRatio="none"
            className="relative h-[190px] w-full"
            role="img"
            aria-label={t('valueFunnelCard.scannerAlertsNarrowedToProven', { open_critical_high: fmt(funnel.open_critical_high), proven: fmt(funnel.proven) })}
          >
            <defs>
              <linearGradient id="judah-band" x1="0" x2="1" y1="0" y2="0">
                <stop offset="0%" stopColor="#64748b" stopOpacity={0.12} />
                <stop offset="30%" stopColor="#3b82f6" stopOpacity={0.3} />
                <stop offset="60%" stopColor="#6366f1" stopOpacity={0.4} />
                <stop offset="82%" stopColor="#a855f7" stopOpacity={0.6} />
                <stop offset="100%" stopColor="#ef4444" stopOpacity={0.9} />
              </linearGradient>
              <linearGradient id="judah-edge" x1="0" x2="1" y1="0" y2="0">
                <stop offset="0%" stopColor="#64748b" />
                <stop offset="40%" stopColor="#3b82f6" />
                <stop offset="75%" stopColor="#a855f7" />
                <stop offset="100%" stopColor="#ef4444" />
              </linearGradient>
              {active !== null ? (
                <clipPath id="judah-active">
                  <rect x={active * col} y={0} width={col} height={H} />
                </clipPath>
              ) : null}
            </defs>
            <path d={path} fill="url(#judah-band)" />
            {active !== null ? (
              <path d={path} fill={FUNNEL_STAGES[active].color} fillOpacity={0.45} clipPath="url(#judah-active)" />
            ) : null}
            <path d={path} fill="none" stroke="url(#judah-edge)" strokeWidth={1.5} vectorEffect="non-scaling-stroke" />
          </svg>
          {/* Hover targets over the band */}
          <div className="absolute inset-0 grid grid-cols-5">
            {FUNNEL_STAGES.map((s, i) => (
              <div key={s.key} onMouseEnter={() => setActive(i)} title={`${s.label}: ${fmt(funnel[s.key])} · ${s.source}`} />
            ))}
          </div>
        </div>

        <div className="grid grid-cols-5">
          {FUNNEL_STAGES.map((s, i) => (
            <div
              key={s.key}
              onMouseEnter={() => setActive(i)}
              className={cn(
                'min-h-[38px] px-3 pb-2 pt-1',
                i > 0 && 'border-l border-dashed border-border',
                s.zone === 'agent' && 'bg-purple-500/[0.06]'
              )}
            >
              <p className={cn('text-[11px] text-muted-foreground transition-opacity', active === i ? 'opacity-100' : 'opacity-60')}>
                {s.source}
              </p>
              {notes[s.key] ? <p className="mt-0.5 text-[11px] text-muted-foreground">{notes[s.key]}</p> : null}
            </div>
          ))}
        </div>
      </div>

      <p className="mt-3 text-xs text-muted-foreground">{t('valueFunnelCard.bandThicknessIsLogScaled')}</p>
    </div>
  );
}

interface BarPart {
  key: string;
  label: string;
  value: number;
  color: string;
  href?: string;
}

/** One linear 100% bar; slivers stay visible so 1 of 137,000 still shows. */
function ShareBar({ parts, total, height = 'h-4' }: { parts: BarPart[]; total: number; height?: string }) {
  return (
    <div className={cn('flex w-full gap-[2px] overflow-hidden rounded-full bg-muted', height)}>
      {parts
        .filter((p) => p.value > 0)
        .map((p) => (
          <div
            key={p.key}
            title={`${p.label}: ${fmt(p.value)} (${pct(p.value, total)})`}
            style={{ flexGrow: p.value / Math.max(1, total), flexBasis: 0, minWidth: 4, background: p.color }}
          />
        ))}
    </div>
  );
}

function StackedLegend({ parts }: { parts: BarPart[] }) {
  return (
    <ul className="mt-1.5 space-y-0.5 text-xs">
      {parts.map((p) => (
        <li key={p.key} className="flex items-center gap-1.5">
          <span className="h-2 w-2 rounded-sm" style={{ background: p.color }} />
          <span className="text-muted-foreground">{p.label}</span>
          <span className="ml-auto tabular-nums font-medium text-foreground">{fmt(p.value)}</span>
        </li>
      ))}
    </ul>
  );
}

/**
 * Scanner severity vs Judah priority: the scanner bar narrows through a wedge
 * into the share Judah keeps as Critical/High, so the cut reads visually.
 */
export function ReductionView({ summary }: { summary: FunnelSummary }) {
  const { t } = useI18n();
  const total = Math.max(0, summary.input_total);
  const kept = summary.output_critical + summary.output_high;
  const removed = Math.max(0, total - kept);
  const keptPct = total ? Math.max(0.6, Math.min(100, (kept / total) * 100)) : 100;
  const before: BarPart[] = [
    { key: 'sc', label: t('severity.critical'), value: summary.input_critical, color: '#ef4444' },
    { key: 'sh', label: t('severity.high'), value: summary.input_high, color: '#f97316' },
  ];
  const after: BarPart[] = [
    { key: 'jc', label: t('severity.critical'), value: summary.output_critical, color: '#ef4444' },
    { key: 'jh', label: t('severity.high'), value: summary.output_high, color: '#f97316' },
    { key: 'jd', label: t('valueFunnelCard.donTNeedUrgentWork'), value: removed, color: '#334155' },
  ];
  return (
    <div className="flex flex-col">
      <p className="text-3xl font-semibold tabular-nums text-emerald-400">−{pct(removed, total)}</p>
      <p className="mb-4 text-xs text-muted-foreground">
        {t('valueFunnelCard.ofScannerCriticalHighRe', { removed: fmt(removed), total: fmt(total) })}
      </p>
      <p className="mb-1 text-[11px] font-medium uppercase tracking-wide text-muted-foreground">{t('common.scannerSays')}</p>
      <ShareBar parts={before} total={total} height="h-6" />
      <svg viewBox="0 0 100 40" preserveAspectRatio="none" className="h-10 w-full" aria-hidden>
        <defs>
          <linearGradient id="reduction-wedge-r" x1="0" x2="0" y1="0" y2="1">
            <stop offset="0%" stopColor="#f97316" stopOpacity={0.22} />
            <stop offset="100%" stopColor="#ef4444" stopOpacity={0.45} />
          </linearGradient>
        </defs>
        <path d={`M0,0 L100,0 C100,20 ${keptPct},20 ${keptPct},40 L0,40 Z`} fill="url(#reduction-wedge-r)" />
      </svg>
      <ShareBar parts={after} total={total} height="h-6" />
      <p className="mt-1 text-[11px] font-medium uppercase tracking-wide text-muted-foreground">{t('common.judahSays')}</p>
      <StackedLegend parts={after} />
    </div>
  );
}

export function ValidationCoverageView({ funnel }: { funnel: ValueFunnel }) {
  const { t } = useI18n();
  const target = funnel.prioritized;
  const tested = funnel.agent_tested;
  const untested = Math.max(0, target - tested);
  const parts: BarPart[] = [
    { key: 'proven', label: t('common.provenExploitable'), value: funnel.proven, color: '#ef4444' },
    { key: 'not-proven', label: t('valueFunnelCard.testedNotProven'), value: Math.max(0, tested - funnel.proven), color: '#a78bfa' },
    { key: 'untested', label: t('valueFunnelCard.notYetTested'), value: untested, color: '#f59e0b' },
  ];
  return (
    <div className="flex flex-col gap-3">
      <div>
        <p className="text-3xl font-semibold tabular-nums">{pct(tested, target)}</p>
        <p className="text-xs text-muted-foreground">
          {t('valueFunnelCard.ofFindingsThatNeedAttention', { tested: fmt(tested), target: fmt(target) })}
        </p>
      </div>
      <ShareBar parts={parts} total={target} height="h-3" />
      <ul className="space-y-1 text-xs">
        {parts.map((p) => (
          <li key={p.key} className="flex items-center gap-2">
            <span className="h-2.5 w-2.5 rounded-sm" style={{ background: p.color }} />
            <span className="text-muted-foreground">{p.label}</span>
            <span className="ml-auto tabular-nums font-medium text-foreground">{fmt(p.value)}</span>
          </li>
        ))}
      </ul>
      {untested ? (
        <Link
          href="/agent"
          className="inline-flex items-center justify-center gap-1.5 rounded-md border border-amber-500/40 bg-amber-500/10 px-3 py-1.5 text-xs text-amber-300 hover:bg-amber-500/15"
        >
          {t('valueFunnelCard.validateFindingsThatNeedAttention')} <ArrowRight className="h-3.5 w-3.5" />
        </Link>
      ) : null}
    </div>
  );
}

// ── Section ──────────────────────────────────────────────────────────────────

/** Exploit funnel (2/3) beside the severity reduction and validation coverage (1/3), from one request. */
export function ValueFunnelSection({ className }: { className?: string }) {
  const { t } = useI18n();
  const [data, setData] = useState<{ value_funnel?: ValueFunnel; summary?: FunnelSummary } | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    let live = true;
    api
      .getPrioritizationFunnel()
      .then((d) => live && setData(d ?? {}))
      .catch(() => live && setError(t('valueFunnelCard.couldNotLoadThePrioritization')));
    return () => {
      live = false;
    };
  }, [t]);

  const funnel = data?.value_funnel;
  const loading = useMemo(
    () => (
      <div className="flex h-[260px] items-center justify-center text-muted-foreground">
        <Loader2 className="h-5 w-5 animate-spin" />
      </div>
    ),
    []
  );

  return (
    <div className={cn('grid gap-6 lg:grid-cols-3', className)}>
      <section className="rounded-lg border border-border bg-card p-5 lg:col-span-2">
        <div className="mb-2 flex items-baseline justify-between gap-3">
          <h2 className="text-base font-semibold">{t('valueFunnelCard.fromAlertsToProvenExploits')}</h2>
          <Link href="/findings" className="shrink-0 text-xs text-muted-foreground hover:text-foreground">
            {t('common.allFindings')}
          </Link>
        </div>
        {error ? (
          <p className="py-10 text-center text-sm text-muted-foreground">{error}</p>
        ) : !funnel ? (
          loading
        ) : funnel.open_critical_high === 0 ? (
          <p className="py-10 text-center text-sm text-muted-foreground">{t('valueFunnelCard.noOpenCriticalOrHigh')}</p>
        ) : (
          <ExploitFunnelView funnel={funnel} />
        )}
      </section>
      <div className="flex flex-col gap-6">
        <section className="rounded-lg border border-border bg-card p-5">
          <h2 className="mb-3 text-base font-semibold">{t('valueFunnelCard.scannerSeverityVsJudahPriority')}</h2>
          {data?.summary && data.summary.input_total ? (
            <ReductionView summary={data.summary} />
          ) : error ? (
            <p className="py-6 text-center text-sm text-muted-foreground">—</p>
          ) : (
            loading
          )}
        </section>
        <section className="flex-1 rounded-lg border border-border bg-card p-5">
          <h2 className="mb-3 text-base font-semibold">{t('common.validationCoverage')}</h2>
          {funnel && funnel.prioritized ? (
            <ValidationCoverageView funnel={funnel} />
          ) : funnel ? (
            <p className="py-6 text-center text-sm text-muted-foreground">{t('valueFunnelCard.nothingNeedsAttentionRightNow')}</p>
          ) : error ? (
            <p className="py-6 text-center text-sm text-muted-foreground">—</p>
          ) : (
            loading
          )}
        </section>
      </div>
    </div>
  );
}
