'use client';

import { useCallback, useEffect, useState } from 'react';
import { CheckCircle2, CircleDashed, Loader2, Lock, ServerCog, ShieldCheck, ShieldOff, Wrench } from 'lucide-react';

import { Badge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { useToast } from '@/hooks/use-toast';
import { api, getApiErrorMessage, type VerificationTask } from '@/lib/api';

const TIER_LABEL: Record<VerificationTask['tier'], { label: string; icon: typeof ShieldCheck; className: string }> = {
  read_only: { label: 'Automatic (read-only)', icon: ShieldCheck, className: 'text-emerald-400 border-emerald-500/40' },
  needs_approval: { label: 'Needs approval', icon: Lock, className: 'text-amber-400 border-amber-500/40' },
  needs_host_evidence: { label: 'Needs host evidence', icon: ServerCog, className: 'text-sky-400 border-sky-500/40' },
  runtime_agent: { label: 'Runtime agent (passive)', icon: ServerCog, className: 'text-teal-400 border-teal-500/40' },
  manual: { label: 'Manual', icon: Wrench, className: 'text-muted-foreground' },
  out_of_scope: { label: 'Out of scope', icon: ShieldOff, className: 'text-red-400 border-red-500/40' },
};

function StatusLine({ task }: { task: VerificationTask }) {
  if (task.status === 'verified') {
    return (
      <p className="text-xs text-emerald-300 flex items-start gap-1">
        <CheckCircle2 className="h-3.5 w-3.5 mt-0.5 shrink-0" />
        <span>
          Observed <span className="font-mono">{task.result?.value}</span>
          {task.result?.evidence ? ` — ${task.result.evidence}` : ''}
        </span>
      </p>
    );
  }
  if (task.status === 'inconclusive') {
    return (
      <p className="text-xs text-muted-foreground flex items-start gap-1">
        <CircleDashed className="h-3.5 w-3.5 mt-0.5 shrink-0" />
        <span>Checked, inconclusive{task.result?.evidence ? ` — ${task.result.evidence}` : ''}</span>
      </p>
    );
  }
  if (task.status === 'approved') {
    return (
      <p className="text-xs text-amber-300">
        Approved by {task.approval?.approver || 'an analyst'}: {task.approval?.reason} — Vanguard validation queued
      </p>
    );
  }
  return null;
}

// VerificationPanel lists the preconditions Oracle could not settle, how each
// can be checked under the autonomy rules (read-only runs automatically in
// scope; active checks need one approval with a reason; out of scope never
// runs), and what was observed.
export function VerificationPanel({ findingId }: { findingId: number }) {
  const { toast } = useToast();
  const [data, setData] = useState<Awaited<ReturnType<typeof api.getFindingVerification>> | null>(null);
  const [loading, setLoading] = useState(true);
  const [approving, setApproving] = useState<string | null>(null);
  const [reasons, setReasons] = useState<Record<string, string>>({});

  const load = useCallback(async () => {
    setLoading(true);
    try {
      setData(await api.getFindingVerification(findingId));
    } catch {
      setData(null);
    } finally {
      setLoading(false);
    }
  }, [findingId]);

  useEffect(() => {
    load();
  }, [load]);

  async function approve(task: VerificationTask) {
    const reason = (reasons[task.id] || '').trim();
    if (!reason) {
      toast({ title: 'Add a reason', description: 'Say why this active check is OK to run.', variant: 'destructive' });
      return;
    }
    setApproving(task.id);
    try {
      await api.approveVerificationTask(findingId, task.id, reason);
      toast({ title: 'Check approved', description: 'Vanguard will run it against this finding.' });
      await load();
    } catch (err) {
      toast({ title: 'Approval failed', description: getApiErrorMessage(err), variant: 'destructive' });
    } finally {
      setApproving(null);
    }
  }

  if (loading) {
    return <p className="text-xs text-muted-foreground flex items-center gap-2"><Loader2 className="h-3.5 w-3.5 animate-spin" />Loading verification tasks…</p>;
  }
  if (!data || data.tasks.length === 0) return null;

  return (
    <div className="space-y-2">
      <p className="text-sm font-medium">Preconditions to verify</p>
      {data.last_run?.reasoning && (
        <p className="text-xs text-muted-foreground">Last read-only run: {data.last_run.reasoning}</p>
      )}
      <ul className="space-y-2">
        {data.tasks.map((task) => {
          const tier = TIER_LABEL[task.tier];
          const Icon = tier.icon;
          return (
            <li key={task.key || task.id} className="rounded-lg border p-3 space-y-1.5">
              <div className="flex items-start justify-between gap-2">
                <p className="text-sm">{task.summary || task.signal}</p>
                <Badge variant="outline" className={`text-xs shrink-0 ${tier.className}`} title={task.tier_reason}>
                  <Icon className="h-3 w-3 mr-1" />{tier.label}
                </Badge>
              </div>
              {task.signal && <p className="text-xs font-mono text-muted-foreground">{task.signal}</p>}
              <StatusLine task={task} />
              {task.tier === 'needs_approval' && task.status !== 'approved' && (
                <div className="flex gap-2 pt-1">
                  <Input
                    className="h-8 text-xs"
                    placeholder="Why is this active check OK to run?"
                    value={reasons[task.id] || ''}
                    onChange={(e) => setReasons((r) => ({ ...r, [task.id]: e.target.value }))}
                  />
                  <Button size="sm" className="h-8" disabled={approving === task.id} onClick={() => approve(task)}>
                    {approving === task.id ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : 'Approve & run'}
                  </Button>
                </div>
              )}
              {task.tier !== 'needs_approval' && task.status === 'pending' && (
                <p className="text-xs text-muted-foreground">{task.tier_reason}</p>
              )}
            </li>
          );
        })}
      </ul>
    </div>
  );
}
