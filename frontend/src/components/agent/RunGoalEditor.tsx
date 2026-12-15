'use client';

/**
 * Operator goal CRUD for one run (f4a): add a goal, edit or withdraw an open
 * one. Each change is sent to the planner as a steer; "revive" restarts an
 * ended run through the normal continuation path (it may queue).
 */

import { useState } from 'react';
import { Pencil, Plus, XCircle } from 'lucide-react';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { Label } from '@/components/ui/label';
import { Switch } from '@/components/ui/switch';
import { useToast } from '@/hooks/use-toast';
import { useT } from '@/i18n';
import { api, getApiErrorMessage, type RunGoal, type RunGoalChange } from '@/lib/api';

type Draft = { id: string | null; title: string; verify: string; hosts: string };

const EMPTY: Draft = { id: null, title: '', verify: '', hosts: '' };

export function RunGoalEditor({
  sessionId,
  goals,
  onChanged,
}: {
  sessionId: string;
  goals: RunGoal[];
  onChanged: () => void;
}) {
  const t = useT();
  const { toast } = useToast();
  const [draft, setDraft] = useState<Draft | null>(null);
  const [revive, setRevive] = useState(false);
  const [withdrawFor, setWithdrawFor] = useState<string | null>(null);
  const [reason, setReason] = useState('');
  const [busy, setBusy] = useState(false);

  const followUp = (res: RunGoalChange) => {
    if (res.revived === 'queued') return t('runGoals.queued');
    if (res.revived) return t('runGoals.revived');
    return t('runGoals.steered');
  };

  const run = async (action: () => Promise<RunGoalChange>, title: (id: string) => string) => {
    setBusy(true);
    try {
      const res = await action();
      toast({ title: title(res.id), description: followUp(res) });
      setDraft(null);
      setWithdrawFor(null);
      setReason('');
      onChanged();
    } catch (err) {
      toast({ title: t('runGoals.failed'), description: getApiErrorMessage(err), variant: 'destructive' });
    } finally {
      setBusy(false);
    }
  };

  const save = () => {
    if (!draft) return;
    const hosts = draft.hosts.split(/[\s,]+/).map((h) => h.trim()).filter(Boolean);
    const body = {
      title: draft.title.trim(),
      verify: draft.verify.trim(),
      ...(hosts.length ? { scope: { hosts } } : {}),
      revive,
    };
    if (draft.id) {
      const goalId = draft.id;
      const before = (goals.find((g) => g.id === goalId)?.scope?.hosts ?? []).join(',');
      const scopeChanged = before !== hosts.join(',');
      // Unchanged hosts: keep the goal's scope (it may also hold URLs and asset ids).
      const { scope, ...rest } = body as typeof body & { scope?: unknown };
      void scope;
      const patch = !scopeChanged ? rest : (hosts.length ? body : { ...rest, clear_scope: true });
      run(() => api.updateRunGoal(sessionId, goalId, patch), (id) => t('runGoals.changed', { id }));
    } else {
      run(() => api.addRunGoal(sessionId, body), (id) => t('runGoals.added', { id }));
    }
  };

  const open = goals.filter((g) => g.status === 'open');

  return (
    <div className="space-y-2 border-t pt-2">
      {open.length > 0 && !draft && (
        <div className="flex flex-wrap gap-1">
          {open.map((g) => (
            <span key={g.id} className="inline-flex items-center gap-1">
              <Button variant="ghost" size="sm" className="h-6 px-2 text-[11px]"
                onClick={() => setDraft({ id: g.id, title: g.title, verify: g.verify, hosts: (g.scope?.hosts ?? []).join(', ') })}>
                <Pencil className="h-3 w-3 mr-1" /> {t('runGoals.edit')} {g.id}
              </Button>
              <Button variant="ghost" size="sm" className="h-6 px-2 text-[11px]" onClick={() => setWithdrawFor(g.id)}>
                <XCircle className="h-3 w-3 mr-1" /> {t('runGoals.withdraw')} {g.id}
              </Button>
            </span>
          ))}
        </div>
      )}
      {withdrawFor && (
        <div className="flex gap-2">
          <Input className="h-7 text-xs" placeholder={t('runGoals.withdrawReason')} value={reason}
            onChange={(e) => setReason(e.target.value)} />
          <Button size="sm" className="h-7" disabled={busy}
            onClick={() => run(() => api.withdrawRunGoal(sessionId, withdrawFor, reason.trim(), revive),
              (id) => t('runGoals.withdrawn', { id }))}>
            {t('runGoals.withdraw')}
          </Button>
          <Button size="sm" variant="ghost" className="h-7" onClick={() => setWithdrawFor(null)}>{t('runGoals.cancel')}</Button>
        </div>
      )}
      {draft ? (
        <div className="space-y-2">
          <Input className="h-7 text-xs" placeholder={t('runGoals.titlePlaceholder')} value={draft.title}
            onChange={(e) => setDraft({ ...draft, title: e.target.value })} />
          <Input className="h-7 text-xs" placeholder={t('runGoals.verifyPlaceholder')} value={draft.verify}
            onChange={(e) => setDraft({ ...draft, verify: e.target.value })} />
          <Input className="h-7 text-xs" placeholder={t('runGoals.hostsPlaceholder')} value={draft.hosts}
            onChange={(e) => setDraft({ ...draft, hosts: e.target.value })} />
          <div className="flex items-center gap-2">
            <Button size="sm" className="h-7" disabled={busy || draft.title.trim().length < 3} onClick={save}>
              {t('runGoals.save')}
            </Button>
            <Button size="sm" variant="ghost" className="h-7" onClick={() => setDraft(null)}>{t('runGoals.cancel')}</Button>
          </div>
        </div>
      ) : (
        <Button variant="outline" size="sm" className="h-7 text-[11px]" onClick={() => setDraft({ ...EMPTY })}>
          <Plus className="h-3 w-3 mr-1" /> {t('runGoals.add')}
        </Button>
      )}
      <div className="flex items-center gap-2">
        <Switch id={`goal-revive-${sessionId}`} checked={revive} onCheckedChange={setRevive} />
        <Label htmlFor={`goal-revive-${sessionId}`} className="text-[11px] font-normal">{t('runGoals.revive')}</Label>
      </div>
    </div>
  );
}
