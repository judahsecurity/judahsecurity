'use client';

import { useCallback, useEffect, useState } from 'react';
import { History, Loader2, Plus, RefreshCw, ShieldAlert, Trash2 } from 'lucide-react';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { Label } from '@/components/ui/label';
import { Badge } from '@/components/ui/badge';
import { Switch } from '@/components/ui/switch';
import {
  Table, TableBody, TableCell, TableHead, TableHeader, TableRow,
} from '@/components/ui/table';
import {
  api, getApiErrorMessage, type TargetGateExemption, type TargetGateExemptionChange, type TargetGatePosture,
} from '@/lib/api';
import { useToast } from '@/hooks/use-toast';
import { useI18n } from '@/i18n';

function when(value: string | null): string {
  return value ? new Date(value).toLocaleString() : '';
}

function PostureTile({ label, value, warn, hint }: { label: string; value: number; warn: boolean; hint: string }) {
  return (
    <div className={`rounded-md border p-3 ${warn && value > 0 ? 'border-amber-500/60 bg-amber-500/5' : ''}`} title={hint}>
      <p className="text-xs text-muted-foreground">{label}</p>
      <p className="text-xl font-semibold">{value}</p>
    </div>
  );
}

/**
 * n5 (T61): hosts exempt from the target / scope gate of every agent run in
 * the organization (admin, audited, with history), and the gate posture of
 * unfinished runs.
 */
export function TargetGateCard() {
  const { t } = useI18n();
  const { toast } = useToast();
  const [rows, setRows] = useState<TargetGateExemption[]>([]);
  const [enabled, setEnabled] = useState(true);
  const [posture, setPosture] = useState<TargetGatePosture | null>(null);
  const [history, setHistory] = useState<TargetGateExemptionChange[] | null>(null);
  const [host, setHost] = useState('');
  const [reason, setReason] = useState('');
  const [allowPrivate, setAllowPrivate] = useState(false);
  const [busy, setBusy] = useState(false);
  const [loading, setLoading] = useState(false);

  const load = useCallback(async () => {
    setLoading(true);
    try {
      const [list, gate] = await Promise.all([api.getTargetGateExemptions(), api.getTargetGatePosture()]);
      setRows(list.exemptions);
      setEnabled(list.enabled);
      setPosture(gate);
    } catch (err) {
      toast({ title: t('targetGateCard.couldNotLoadTheTarget'), description: getApiErrorMessage(err), variant: 'destructive' });
    } finally {
      setLoading(false);
    }
  }, [toast, t]);

  useEffect(() => { void load(); }, [load]);

  const add = async () => {
    setBusy(true);
    try {
      const row = await api.addTargetGateExemption({ host: host.trim(), reason: reason.trim(), allow_private: allowPrivate });
      toast({ title: t('targetGateCard.isExempt', { host: row.host }), description: row.notes?.length ? row.notes.join(' ') : undefined });
      setHost('');
      setReason('');
      setAllowPrivate(false);
      await load();
      if (history) setHistory((await api.getTargetGateHistory()).changes);
    } catch (err) {
      toast({ title: t('common.exemptionRefused'), description: getApiErrorMessage(err), variant: 'destructive' });
    } finally {
      setBusy(false);
    }
  };

  const remove = async (row: TargetGateExemption) => {
    const why = window.prompt(t('targetGateCard.whyRemoveTheExemptionFor', { host: row.host }));
    if (!why || why.trim().length < 3) return;
    try {
      await api.removeTargetGateExemption(row.id, why.trim());
      toast({ title: `${row.host} removed` });
      await load();
      if (history) setHistory((await api.getTargetGateHistory()).changes);
    } catch (err) {
      toast({ title: t('settingsMcpServers.couldNotRemove'), description: getApiErrorMessage(err), variant: 'destructive' });
    }
  };

  const toggleHistory = async () => {
    if (history) {
      setHistory(null);
      return;
    }
    try {
      setHistory((await api.getTargetGateHistory()).changes);
    } catch (err) {
      toast({ title: t('common.historyUnavailable'), description: getApiErrorMessage(err), variant: 'destructive' });
    }
  };

  return (
    <Card>
      <CardHeader className="flex flex-row items-start justify-between space-y-0">
        <div className="space-y-1.5">
          <CardTitle className="flex items-center gap-2"><ShieldAlert className="h-5 w-5" /> {t('targetGateCard.targetGateExemptionsAndPosture')}</CardTitle>
          <CardDescription>
            {t('targetGateCard.hostsListedHereJoinThe')}
          </CardDescription>
        </div>
        <Button variant="ghost" size="icon" onClick={() => void load()} aria-label={t('targetGateCard.refreshTargetGate')}>
          {loading ? <Loader2 className="h-4 w-4 animate-spin" /> : <RefreshCw className="h-4 w-4" />}
        </Button>
      </CardHeader>
      <CardContent className="space-y-4">
        {posture && (
          <div className="space-y-2">
            <div className="grid grid-cols-2 md:grid-cols-4 gap-2">
              <PostureTile label={t('common.unfinishedRuns')} value={posture.unfinished_runs} warn={false}
                hint={t('targetGateCard.runsStillRunningAndInside')} />
              <PostureTile label={t('common.ungated')} value={posture.ungated_unfinished_runs} warn
                hint={t('targetGateCard.toolApprovalsOffAutonomousAuto', { approvals_off: posture.ungated_reasons.approvals_off, autonomous_auto_approve: posture.ungated_reasons.autonomous_auto_approve })} />
              <PostureTile label={t('targetGateCard.outsideTheRoe')} value={posture.roe_opt_out_unfinished_runs} warn
                hint={posture.roe.enabled ? t('targetGateCard.roeOnWithoutAgentConfirmation') : t('targetGateCard.rulesOfEngagementAreOff')} />
              <PostureTile label={t('common.inTurbo')} value={posture.turbo_unfinished_runs} warn
                hint={t('targetGateCard.sessionsWhoseApprovalRequestsAre')} />
            </div>
            <p className="text-xs text-muted-foreground">
              {t('common.roe')} {posture.roe.enabled ? t('common.on2') : t('common.off2')}
              {posture.roe.enabled ? (posture.roe.requires_agent_confirmation ? t('targetGateCard.agentConfirmationRequired') : t('targetGateCard.agentConfirmationNotRequired')) : ''}
              {' · ' + t('targetGateCard.activeExemption', { active_exemptions: posture.active_exemptions })}
              {posture.stale_running_rows ? ' ' + t('targetGateCard.runningRowsPastTheirDeadline', { stale_running_rows: posture.stale_running_rows }) : ''}
              {' · ' + t('targetGateCard.observed', { observed_at: when(posture.observed_at) })}
            </p>
          </div>
        )}
        {!enabled && (
          <p className="text-sm text-amber-600">{t('targetGateCard.exemptionsAreSwitchedOffOn')}</p>
        )}
        <div className="grid grid-cols-1 md:grid-cols-6 gap-3 items-end">
          <div className="space-y-1 md:col-span-2"><Label>{t('common.host')}</Label>
            <Input value={host} onChange={(e) => setHost(e.target.value)} placeholder={t('targetGateCard.statusExampleComOrExample')} /></div>
          <div className="space-y-1 md:col-span-3"><Label>{t('common.reason')}</Label>
            <Input value={reason} onChange={(e) => setReason(e.target.value)} placeholder={t('targetGateCard.whoNeedsItAndWhy')} /></div>
          <Button onClick={() => void add()} disabled={busy || !host.trim() || reason.trim().length < 3}>
            {busy ? <Loader2 className="h-4 w-4 animate-spin" /> : <Plus className="h-4 w-4" />} {t('common.add')}
          </Button>
        </div>
        <div className="flex items-center gap-2">
          <Switch checked={allowPrivate} onCheckedChange={setAllowPrivate} />
          <Label>{t('targetGateCard.allowAPrivateAddressRfc')}</Label>
        </div>
        <Table>
          <TableHeader>
            <TableRow>
              <TableHead>{t('common.host')}</TableHead>
              <TableHead>{t('common.reason')}</TableHead>
              <TableHead>{t('common.added')}</TableHead>
              <TableHead className="w-10" />
            </TableRow>
          </TableHeader>
          <TableBody>
            {rows.length === 0 ? (
              <TableRow><TableCell colSpan={4} className="text-muted-foreground">{t('targetGateCard.noExemptionsEveryHostNeeds')}</TableCell></TableRow>
            ) : rows.map((row) => (
              <TableRow key={row.id}>
                <TableCell className="font-mono text-xs">
                  {row.host} {row.allow_private && <Badge variant="outline" className="ml-1">{t('common.private2')}</Badge>}
                  {row.resolved.length > 0 && <span className="block text-muted-foreground">{row.resolved.slice(0, 3).join(', ')}</span>}
                </TableCell>
                <TableCell className="text-xs">{row.reason}</TableCell>
                <TableCell className="text-xs">{row.created_by}<span className="block text-muted-foreground">{when(row.created_at)}</span></TableCell>
                <TableCell>
                  <Button variant="ghost" size="icon" onClick={() => void remove(row)} aria-label={t('targetGateCard.remove', { host: row.host })}>
                    <Trash2 className="h-4 w-4" />
                  </Button>
                </TableCell>
              </TableRow>
            ))}
          </TableBody>
        </Table>
        <Button variant="outline" size="sm" onClick={() => void toggleHistory()}>
          <History className="h-4 w-4 mr-1" /> {history ? t('common.hideHistory') : t('common.showHistory')}
        </Button>
        {history && (
          <div className="max-h-64 overflow-auto rounded-md border text-xs">
            {history.length === 0 ? <p className="p-2 text-muted-foreground">{t('targetGateCard.noChangesYet')}</p> : history.map((change) => (
              <div key={change.id} className="flex gap-2 border-b p-2 last:border-b-0">
                <Badge variant={change.action === 'add' ? 'secondary' : 'outline'}>{change.action}</Badge>
                <span className="font-mono">{change.host}</span>
                <span className="text-muted-foreground">{change.actor} · {when(change.created_at)}</span>
                <span className="flex-1 text-right">{change.reason}</span>
              </div>
            ))}
          </div>
        )}
      </CardContent>
    </Card>
  );
}
