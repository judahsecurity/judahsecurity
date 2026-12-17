'use client';

import { useEffect, useMemo, useState } from 'react';
import Link from 'next/link';
import { ArrowRight, Bot, Loader2 } from 'lucide-react';
import { api } from '@/lib/api';
import { cn } from '@/lib/utils';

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
  /** Judged by Judah: a Delphi tier, an OPES category, or proof. */
  scored_total?: number;
  scored_critical?: number;
  scored_high?: number;
  scored_below_priority?: number;
  scored_reduction_pct?: number;
  scored_coverage_pct?: number;
  /** No Judah score yet; never counted as "below priority". */
  unscored_total?: number;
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
  { key: 'open_critical_high', label: 'Scanner Critical & High', source: 'Every scanner and agent alert', color: '#475569', zone: 'scan' },
  { key: 'likely_exploitable', label: 'Exploitation possible', source: 'Known exploitation, EPSS, public exploits', color: '#3b82f6', zone: 'intel' },
  { key: 'prioritized', label: 'On business-critical assets', source: 'Asset importance and exposure', color: '#6366f1', zone: 'intel' },
  { key: 'agent_tested', label: 'Attacked by Judah agent', source: 'Safe exploitation attempts', color: '#a855f7', zone: 'agent' },
  { key: 'proven', label: 'Proven exploitable', source: 'Verified on the live target', color: '#ef4444', zone: 'agent' },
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
    likely_exploitable: funnel.not_scored ? `${fmt(funnel.not_scored)} have no CVE and are kept` : null,
    agent_tested: notTested ? (
      <Link href="/agent" className="text-amber-400 hover:underline">
        {fmt(notTested)} still to attack →
      </Link>
    ) : null,
    proven: funnel.proven_outside_priority ? `+${fmt(funnel.proven_outside_priority)} proven below priority` : null,
  };

  const zoneHeader = (
    <div className="grid grid-cols-5">
      <div />
      <p className="col-span-2 border-b border-blue-500/30 px-3 pb-1.5 text-[11px] font-semibold uppercase tracking-wider text-blue-300/80">
        Exploitability intelligence
      </p>
      <p className="col-span-2 flex items-center gap-1.5 border-b border-purple-500/50 px-3 pb-1.5 text-[11px] font-semibold uppercase tracking-wider text-purple-300">
        <Bot className="h-3.5 w-3.5" /> Agentic exploitation
      </p>
    </div>
  );

  return (
    <div className="flex flex-col">
      <p className="mb-4 text-sm text-muted-foreground">
        Exploitability intelligence cuts{' '}
        <span className="font-semibold text-emerald-400">
          {pct(funnel.open_critical_high - funnel.prioritized, funnel.open_critical_high)}
        </span>{' '}
        of the noise; the Judah agent proves what is real:{' '}
        <span className="font-semibold text-red-400">{fmt(funnel.proven)} proven exploitable</span>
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
            aria-label={`${fmt(funnel.open_critical_high)} scanner alerts narrowed to ${fmt(funnel.proven)} proven exploitable`}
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

      <p className="mt-3 text-xs text-muted-foreground">Band thickness is log-scaled so small counts stay visible. Hover a stage for detail.</p>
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
 * Scanner severity vs Judah priority. Only findings Judah has judged (Delphi
 * tier, OPES category or proof) can be "below priority"; the rest are shown as
 * not yet scored. The scanner bar narrows through a wedge into what is still
 * on the plate: Judah Critical/High plus everything not yet scored.
 */
export function ReductionView({ summary }: { summary: FunnelSummary }) {
  const total = Math.max(0, summary.input_total);
  const scored = summary.scored_total ?? 0;
  const below = summary.scored_below_priority ?? 0;
  const unscored = summary.unscored_total ?? Math.max(0, total - scored);
  const critical = summary.scored_critical ?? 0;
  const high = summary.scored_high ?? 0;
  const remaining = Math.max(0, total - below);
  const remainingPct = total ? Math.max(0.6, Math.min(100, (remaining / total) * 100)) : 100;
  const before: BarPart[] = [
    { key: 'sc', label: 'Critical', value: summary.input_critical, color: '#ef4444' },
    { key: 'sh', label: 'High', value: summary.input_high, color: '#f97316' },
  ];
  const after: BarPart[] = [
    { key: 'jc', label: 'Critical', value: critical, color: '#ef4444' },
    { key: 'jh', label: 'High', value: high, color: '#f97316' },
    { key: 'ju', label: 'Not yet scored', value: unscored, color: '#64748b' },
    { key: 'jd', label: 'Scored below priority', value: below, color: '#334155' },
  ];
  return (
    <div className="flex flex-col">
      {scored ? (
        <>
          <p className="text-3xl font-semibold tabular-nums text-emerald-400">−{summary.scored_reduction_pct != null ? `${summary.scored_reduction_pct}%` : pct(below, scored)}</p>
          <p className="text-xs text-muted-foreground">
            {fmt(below)} of {fmt(scored)} scored scanner Critical & High re-scored below priority
          </p>
        </>
      ) : (
        <>
          <p className="text-3xl font-semibold text-muted-foreground">Not scored yet</p>
          <p className="text-xs text-muted-foreground">Judah has not scored any open scanner Critical & High yet</p>
        </>
      )}
      <p className={cn('mb-4 mt-1 text-xs', unscored ? 'text-amber-400' : 'text-muted-foreground')}>
        {unscored
          ? `${fmt(unscored)} of ${fmt(total)} (${pct(unscored, total)}) not yet scored by Judah`
          : `All ${fmt(total)} scored by Judah`}
      </p>
      <p className="mb-1 text-[11px] font-medium uppercase tracking-wide text-muted-foreground">Scanner says</p>
      <ShareBar parts={before} total={total} height="h-6" />
      <svg viewBox="0 0 100 40" preserveAspectRatio="none" className="h-10 w-full" aria-hidden>
        <defs>
          <linearGradient id="reduction-wedge-r" x1="0" x2="0" y1="0" y2="1">
            <stop offset="0%" stopColor="#f97316" stopOpacity={0.22} />
            <stop offset="100%" stopColor="#ef4444" stopOpacity={0.45} />
          </linearGradient>
        </defs>
        <path d={`M0,0 L100,0 C100,20 ${remainingPct},20 ${remainingPct},40 L0,40 Z`} fill="url(#reduction-wedge-r)" />
      </svg>
      <ShareBar parts={after} total={total} height="h-6" />
      <p className="mt-1 text-[11px] font-medium uppercase tracking-wide text-muted-foreground">Judah says</p>
      <StackedLegend parts={after} />
    </div>
  );
}

export function ValidationCoverageView({ funnel }: { funnel: ValueFunnel }) {
  const target = funnel.prioritized;
  const tested = funnel.agent_tested;
  const untested = Math.max(0, target - tested);
  const parts: BarPart[] = [
    { key: 'proven', label: 'Proven exploitable', value: funnel.proven, color: '#ef4444' },
    { key: 'not-proven', label: 'Tested, not proven', value: Math.max(0, tested - funnel.proven), color: '#a78bfa' },
    { key: 'untested', label: 'Not yet tested', value: untested, color: '#f59e0b' },
  ];
  return (
    <div className="flex flex-col gap-3">
      <div>
        <p className="text-3xl font-semibold tabular-nums">{pct(tested, target)}</p>
        <p className="text-xs text-muted-foreground">
          of findings that need attention have been validated by the agent ({fmt(tested)} of {fmt(target)})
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
          Validate findings that need attention <ArrowRight className="h-3.5 w-3.5" />
        </Link>
      ) : null}
    </div>
  );
}

// ── Section ──────────────────────────────────────────────────────────────────

/** Exploit funnel (2/3) beside the severity reduction and validation coverage (1/3), from one request. */
export function ValueFunnelSection({ className }: { className?: string }) {
  const [data, setData] = useState<{ value_funnel?: ValueFunnel; summary?: FunnelSummary } | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    let live = true;
    api
      .getPrioritizationFunnel()
      .then((d) => live && setData(d ?? {}))
      .catch(() => live && setError('Could not load the prioritization funnel'));
    return () => {
      live = false;
    };
  }, []);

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
          <h2 className="text-base font-semibold">From alerts to proven exploits</h2>
          <Link href="/findings" className="shrink-0 text-xs text-muted-foreground hover:text-foreground">
            All findings
          </Link>
        </div>
        {error ? (
          <p className="py-10 text-center text-sm text-muted-foreground">{error}</p>
        ) : !funnel ? (
          loading
        ) : funnel.open_critical_high === 0 ? (
          <p className="py-10 text-center text-sm text-muted-foreground">No open Critical or High findings.</p>
        ) : (
          <ExploitFunnelView funnel={funnel} />
        )}
      </section>
      <div className="flex flex-col gap-6">
        <section className="rounded-lg border border-border bg-card p-5">
          <h2 className="mb-3 text-base font-semibold">Scanner severity vs Judah priority</h2>
          {data?.summary && data.summary.input_total ? (
            <ReductionView summary={data.summary} />
          ) : error ? (
            <p className="py-6 text-center text-sm text-muted-foreground">—</p>
          ) : (
            loading
          )}
        </section>
        <section className="flex-1 rounded-lg border border-border bg-card p-5">
          <h2 className="mb-3 text-base font-semibold">Validation coverage</h2>
          {funnel && funnel.prioritized ? (
            <ValidationCoverageView funnel={funnel} />
          ) : funnel ? (
            <p className="py-6 text-center text-sm text-muted-foreground">Nothing needs attention right now.</p>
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
