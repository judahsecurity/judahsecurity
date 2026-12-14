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
      toast({ title: 'Could not load the target gate', description: getApiErrorMessage(err), variant: 'destructive' });
    } finally {
      setLoading(false);
    }
  }, [toast]);

  useEffect(() => { void load(); }, [load]);

  const add = async () => {
    setBusy(true);
    try {
      const row = await api.addTargetGateExemption({ host: host.trim(), reason: reason.trim(), allow_private: allowPrivate });
      toast({ title: `${row.host} is exempt`, description: row.notes?.length ? row.notes.join(' ') : undefined });
      setHost('');
      setReason('');
      setAllowPrivate(false);
      await load();
      if (history) setHistory((await api.getTargetGateHistory()).changes);
    } catch (err) {
      toast({ title: 'Exemption refused', description: getApiErrorMessage(err), variant: 'destructive' });
    } finally {
      setBusy(false);
    }
  };

  const remove = async (row: TargetGateExemption) => {
    const why = window.prompt(`Why remove the exemption for ${row.host}?`);
    if (!why || why.trim().length < 3) return;
    try {
      await api.removeTargetGateExemption(row.id, why.trim());
      toast({ title: `${row.host} removed` });
      await load();
      if (history) setHistory((await api.getTargetGateHistory()).changes);
    } catch (err) {
      toast({ title: 'Could not remove', description: getApiErrorMessage(err), variant: 'destructive' });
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
      toast({ title: 'History unavailable', description: getApiErrorMessage(err), variant: 'destructive' });
    }
  };

  return (
    <Card>
      <CardHeader className="flex flex-row items-start justify-between space-y-0">
        <div className="space-y-1.5">
          <CardTitle className="flex items-center gap-2"><ShieldAlert className="h-5 w-5" /> Target gate: exemptions and posture</CardTitle>
          <CardDescription>
            Hosts listed here join the scope of every agent run in this organization without a network-access
            approval. Loopback, link-local, cloud metadata, wildcards broader than a registrable domain and hosts the
            Rules of Engagement exclude are always refused; private addresses only when flagged. Every change needs a
            reason and is kept in the history and the audit log.
          </CardDescription>
        </div>
        <Button variant="ghost" size="icon" onClick={() => void load()} aria-label="Refresh target gate">
          {loading ? <Loader2 className="h-4 w-4 animate-spin" /> : <RefreshCw className="h-4 w-4" />}
        </Button>
      </CardHeader>
      <CardContent className="space-y-4">
        {posture && (
          <div className="space-y-2">
            <div className="grid grid-cols-2 md:grid-cols-4 gap-2">
              <PostureTile label="Unfinished runs" value={posture.unfinished_runs} warn={false}
                hint="Runs still running and inside their deadline" />
              <PostureTile label="Ungated" value={posture.ungated_unfinished_runs} warn
                hint={`Tool approvals off: ${posture.ungated_reasons.approvals_off}; autonomous auto-approve: ${posture.ungated_reasons.autonomous_auto_approve}`} />
              <PostureTile label="Outside the RoE" value={posture.roe_opt_out_unfinished_runs} warn
                hint={posture.roe.enabled ? 'RoE on without agent confirmation' : 'Rules of Engagement are off'} />
              <PostureTile label="In turbo" value={posture.turbo_unfinished_runs} warn
                hint="Sessions whose approval requests are accepted automatically" />
            </div>
            <p className="text-xs text-muted-foreground">
              RoE {posture.roe.enabled ? 'on' : 'off'}
              {posture.roe.enabled ? (posture.roe.requires_agent_confirmation ? ', agent confirmation required' : ', agent confirmation not required') : ''}
              {' · '}{posture.active_exemptions} active exemption{posture.active_exemptions === 1 ? '' : 's'}
              {posture.stale_running_rows ? ` · ${posture.stale_running_rows} running rows past their deadline` : ''}
              {' · '}observed {when(posture.observed_at)}
            </p>
          </div>
        )}
        {!enabled && (
          <p className="text-sm text-amber-600">Exemptions are switched off on this deployment (AGENT_TARGET_GATE_EXEMPTIONS); the list is kept but not applied.</p>
        )}
        <div className="grid grid-cols-1 md:grid-cols-6 gap-3 items-end">
          <div className="space-y-1 md:col-span-2"><Label>Host</Label>
            <Input value={host} onChange={(e) => setHost(e.target.value)} placeholder="status.example.com or *.example.co.uk" /></div>
          <div className="space-y-1 md:col-span-3"><Label>Reason</Label>
            <Input value={reason} onChange={(e) => setReason(e.target.value)} placeholder="Who needs it and why" /></div>
          <Button onClick={() => void add()} disabled={busy || !host.trim() || reason.trim().length < 3}>
            {busy ? <Loader2 className="h-4 w-4 animate-spin" /> : <Plus className="h-4 w-4" />} Add
          </Button>
        </div>
        <div className="flex items-center gap-2">
          <Switch checked={allowPrivate} onCheckedChange={setAllowPrivate} />
          <Label>Allow a private address (RFC 1918 / ULA / CGNAT) for this entry</Label>
        </div>
        <Table>
          <TableHeader>
            <TableRow>
              <TableHead>Host</TableHead>
              <TableHead>Reason</TableHead>
              <TableHead>Added</TableHead>
              <TableHead className="w-10" />
            </TableRow>
          </TableHeader>
          <TableBody>
            {rows.length === 0 ? (
              <TableRow><TableCell colSpan={4} className="text-muted-foreground">No exemptions: every host needs a scope entry or an approval.</TableCell></TableRow>
            ) : rows.map((row) => (
              <TableRow key={row.id}>
                <TableCell className="font-mono text-xs">
                  {row.host} {row.allow_private && <Badge variant="outline" className="ml-1">private</Badge>}
                  {row.resolved.length > 0 && <span className="block text-muted-foreground">{row.resolved.slice(0, 3).join(', ')}</span>}
                </TableCell>
                <TableCell className="text-xs">{row.reason}</TableCell>
                <TableCell className="text-xs">{row.created_by}<span className="block text-muted-foreground">{when(row.created_at)}</span></TableCell>
                <TableCell>
                  <Button variant="ghost" size="icon" onClick={() => void remove(row)} aria-label={`Remove ${row.host}`}>
                    <Trash2 className="h-4 w-4" />
                  </Button>
                </TableCell>
              </TableRow>
            ))}
          </TableBody>
        </Table>
        <Button variant="outline" size="sm" onClick={() => void toggleHistory()}>
          <History className="h-4 w-4 mr-1" /> {history ? 'Hide history' : 'Show history'}
        </Button>
        {history && (
          <div className="max-h-64 overflow-auto rounded-md border text-xs">
            {history.length === 0 ? <p className="p-2 text-muted-foreground">No changes yet.</p> : history.map((change) => (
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
