'use client';

import { useEffect, useState } from 'react';
import { Ban, CheckCircle2, HelpCircle, Loader2, ShieldAlert, XCircle } from 'lucide-react';

import { Badge } from '@/components/ui/badge';
import { api } from '@/lib/api';
import { cn } from '@/lib/utils';

type Certainty = 'proven' | 'observed' | 'unknown' | 'blocked';

interface Step {
  kind: 'hop' | 'condition' | 'exploit' | 'impact';
  from?: string | null;
  to?: string | null;
  label: string;
  detail?: string | null;
  certainty: Certainty;
}

interface Check {
  id: string;
  description: string;
  required: boolean;
  status: 'holds' | 'does_not_hold' | 'unknown';
  reason?: string | null;
  observed_value?: string | null;
  evidence_source?: string | null;
  observed_at?: string | null;
  verification?: { tier?: string; tier_reason?: string; status?: string } | null;
}

interface BreakPoint {
  effort: 'config' | 'input' | 'network' | 'patch';
  action: string;
  breaks: string;
  certain: boolean;
  caveat?: string | null;
  evidence?: string | null;
}

interface FixStatus {
  state: 'available' | 'partial' | 'none' | 'unknown';
  package?: string | null;
  versions?: string[];
  sources?: string[];
  reason?: string | null;
}

export interface AnalystViewData {
  verdict: string;
  attack_path: { steps: Step[]; blocked: boolean; proven: boolean; from_graph: boolean; note?: string | null };
  checklist: Check[];
  break_points: BreakPoint[];
  fix?: FixStatus | null;
}

// Line style says how sure we are of each step.
const LINE: Record<Certainty, string> = {
  proven: 'border-t-2 border-emerald-400',
  observed: 'border-t-2 border-slate-300',
  unknown: 'border-t-2 border-dashed border-amber-400',
  blocked: 'border-t-2 border-red-500',
};

const CHIP: Record<Certainty, string> = {
  proven: 'border-emerald-500/50 bg-emerald-500/10',
  observed: 'border-border bg-muted/40',
  unknown: 'border-amber-500/50 border-dashed bg-amber-500/5',
  blocked: 'border-red-500/60 bg-red-500/10 line-through decoration-red-500/70',
};

const EFFORT: Record<BreakPoint['effort'], string> = {
  config: 'Config change',
  input: 'Input validation',
  network: 'Network change',
  patch: 'Patch',
};

function stepNodes(steps: Step[]): { label: string; sub?: string | null; certainty: Certainty }[] {
  // Hops become nodes; conditions, the exploit and the impact follow the last node.
  const nodes: { label: string; sub?: string | null; certainty: Certainty }[] = [];
  steps.forEach((s, i) => {
    if (s.kind === 'hop') {
      if (i === 0 && s.from) nodes.push({ label: s.from, certainty: 'observed' });
      nodes.push({ label: s.to || s.label, sub: [s.label, s.detail].filter(Boolean).join(' · '), certainty: s.certainty });
    } else {
      nodes.push({ label: s.label, sub: s.detail, certainty: s.certainty });
    }
  });
  return nodes;
}

function CheckIcon({ status }: { status: Check['status'] }) {
  if (status === 'holds') return <CheckCircle2 className="h-4 w-4 text-emerald-400 shrink-0" />;
  if (status === 'does_not_hold') return <XCircle className="h-4 w-4 text-red-400 shrink-0" />;
  return <HelpCircle className="h-4 w-4 text-amber-400 shrink-0" />;
}

export function AnalystViewBody({ data }: { data: AnalystViewData }) {
  const nodes = stepNodes(data.attack_path.steps);
  const required = data.checklist.filter((c) => c.required);
  const optional = data.checklist.filter((c) => !c.required);
  return (
    <div className="space-y-4">
      <div className={cn('rounded-lg border p-4', data.attack_path.blocked ? 'border-emerald-500/40' : 'border-primary/40')}>
        <p className="text-xs uppercase tracking-wider text-muted-foreground mb-1 flex items-center gap-1">
          <ShieldAlert className="h-3.5 w-3.5" /> Verdict
        </p>
        <p className="text-base leading-relaxed">{data.verdict}</p>
      </div>

      <div>
        <p className="text-sm font-medium mb-2">Attack path</p>
        <div className="flex flex-wrap items-center gap-y-2 pb-2">
          {nodes.map((n, i) => (
            <div key={i} className="flex items-center">
              {i > 0 && (
                <div className={cn('w-8 shrink-0', LINE[n.certainty])} title={n.certainty} aria-label={n.certainty} />
              )}
              <div className={cn('rounded-md border px-2.5 py-1.5 min-w-[110px] max-w-[220px]', CHIP[n.certainty])}>
                <p className="text-xs font-medium break-words flex items-center gap-1">
                  {n.certainty === 'blocked' && <Ban className="h-3 w-3 text-red-400 shrink-0" />}
                  {n.label}
                </p>
                {n.sub && <p className="text-[10px] text-muted-foreground break-words">{n.sub}</p>}
              </div>
            </div>
          ))}
        </div>
        <div className="flex flex-wrap gap-3 text-[10px] text-muted-foreground">
          {(['proven', 'observed', 'unknown', 'blocked'] as Certainty[]).map((c) => (
            <span key={c} className="flex items-center gap-1">
              <span className={cn('inline-block w-5', LINE[c])} />{c}
            </span>
          ))}
          {data.attack_path.note && <span className="text-amber-400">{data.attack_path.note}</span>}
        </div>
      </div>

      {(data.fix?.state === 'none' || data.fix?.state === 'partial') && (
        <p className="text-sm text-amber-300">
          {data.fix.state === 'none'
            ? `No patched release of ${data.fix.package || 'the affected package'} exists yet`
            : `Some release lines of ${data.fix.package || 'the affected package'} have no patch yet`}
          {data.fix.sources?.length ? ` (${data.fix.sources.join(', ')})` : ''}.
        </p>
      )}

      {data.break_points.length > 0 && (
        <div>
          <p className="text-sm font-medium mb-2">
            {data.attack_path.blocked
              ? 'Already blocked by a condition that does not hold. To remove it anyway:'
              : 'Where to break it (cheapest-looking first)'}
          </p>
          <ol className="space-y-1.5">
            {data.break_points.map((b, i) => (
              <li key={i} className="flex items-start gap-2 text-sm">
                <Badge variant="outline" className="text-[10px] shrink-0">{EFFORT[b.effort]}</Badge>
                <span>
                  {b.action}
                  <span className="block text-xs text-muted-foreground">
                    {b.breaks}
                    {b.certain ? '' : ` — ${b.caveat || 'only if this condition really holds (not verified yet)'}`}
                    {b.evidence && <span className="block">{b.evidence}</span>}
                  </span>
                </span>
              </li>
            ))}
          </ol>
        </div>
      )}

      {data.checklist.length > 0 && (
        <div>
          <p className="text-sm font-medium mb-2">Conditions for this exploit</p>
          <ul className="space-y-1.5">
            {[...required, ...optional].map((c) => (
              <li key={c.id} className="flex items-start gap-2 text-sm">
                <CheckIcon status={c.status} />
                <span className="flex-1">
                  {c.description}
                  {!c.required && <span className="text-xs text-muted-foreground"> (helps, not required)</span>}
                  <span className="block text-xs text-muted-foreground">
                    {c.status === 'holds' ? 'Holds' : c.status === 'does_not_hold' ? 'Does not hold' : 'Not verified'}
                    {c.observed_value ? ` — observed ${c.observed_value}` : ''}
                    {c.evidence_source ? ` (${c.evidence_source}${c.observed_at ? `, ${new Date(c.observed_at).toLocaleDateString()}` : ''})` : ''}
                    {c.status === 'unknown' && c.verification?.tier_reason ? ` · ${c.verification.tier_reason}` : ''}
                  </span>
                </span>
              </li>
            ))}
          </ul>
        </div>
      )}
    </div>
  );
}

export function AnalystView({ findingId, refreshKey }: { findingId: number; refreshKey?: string }) {
  const [data, setData] = useState<AnalystViewData | null>(null);
  const [error, setError] = useState(false);

  useEffect(() => {
    let alive = true;
    setData(null);
    setError(false);
    api.getAnalystView(findingId)
      .then((d) => alive && setData(d))
      .catch(() => alive && setError(true));
    return () => {
      alive = false;
    };
  }, [findingId, refreshKey]);

  if (error) return null;
  if (!data) {
    return (
      <p className="text-xs text-muted-foreground flex items-center gap-2">
        <Loader2 className="h-3.5 w-3.5 animate-spin" /> Building the analyst view…
      </p>
    );
  }
  return <AnalystViewBody data={data} />;
}
