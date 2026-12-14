'use client';

import { useCallback, useEffect, useState } from 'react';
import Link from 'next/link';
import { Archive, ArrowLeft, FileStack, KeyRound, Pencil, Plus, Tags, Trash2, Zap } from 'lucide-react';
import { MainLayout } from '@/components/layout/MainLayout';
import { Header } from '@/components/layout/Header';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { Label } from '@/components/ui/label';
import { Badge } from '@/components/ui/badge';
import { Switch } from '@/components/ui/switch';
import { Textarea } from '@/components/ui/textarea';
import {
  Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle,
} from '@/components/ui/dialog';
import {
  Select, SelectContent, SelectItem, SelectTrigger, SelectValue,
} from '@/components/ui/select';
import {
  Table, TableBody, TableCell, TableHead, TableHeader, TableRow,
} from '@/components/ui/table';
import {
  api, getApiErrorMessage,
  type RunArchive, type RunArchiveSchedule, type RunCategory, type RunTemplate, type RunTrigger, type RunTriggerFire,
} from '@/lib/api';
import { useToast } from '@/hooks/use-toast';

const EVENT_LABEL: Record<string, string> = {
  'finding.created': 'New finding',
  'run.finished': 'Run finished',
  'asset.added': 'Asset added',
  'retest.verdict': 'Retest verdict',
  interval: 'Every N minutes',
  'goal.met': 'Run goals all proven',
  'run.timeout': 'Run timed out',
  'tool.call': 'Run called a tool',
  'run.created': 'Run started',
};
const POLICY_LABEL: Record<string, string> = {
  parallel: 'Parallel (up to max at once)',
  serial: 'Serial (skip while one runs)',
  merge: 'Merge (hint to the running run)',
};
const SEVERITY_EVENTS = new Set(['finding.created', 'retest.verdict']);

type TriggerDraft = {
  name: string; event_kind: string; min_severity: string; template_id: string;
  cooldown_seconds: string; max_concurrent: string; max_per_day: string;
  interval_minutes: string; jitter_seconds: string; target: string; tool_names: string;
  concurrency_policy: string;
};

type TemplateDraft = {
  id?: number;
  name: string;
  description: string;
  objective_template: string;
  targets: string;
  mode: 'agent' | 'assist';
  assessment_mode: 'standard' | 'deep';
  playbook_id: string;
  category_id: string;
  targetless: boolean;
  price_limit_usd: string;
  // Advanced JSON: the RoE profile (assessment policy) and interception rules.
  assessment_policy: string;
  interception_rules: string;
};

const emptyTemplate = (): TemplateDraft => ({
  name: '', description: '', objective_template: 'Assess {target} for ', targets: '', mode: 'agent',
  assessment_mode: 'standard', playbook_id: '', category_id: 'none', targetless: false, price_limit_usd: '',
  assessment_policy: '', interception_rules: '',
});

function draftFrom(t: RunTemplate): TemplateDraft {
  return {
    id: t.id, name: t.name, description: t.description, objective_template: t.objective_template,
    targets: t.targets.join('\n'), mode: t.mode, assessment_mode: t.assessment_mode === 'deep' ? 'deep' : 'standard',
    playbook_id: t.playbook_id || '', category_id: t.category_id ? String(t.category_id) : 'none',
    targetless: Boolean(t.flags?.targetless), price_limit_usd: t.flags?.price_limit_usd != null ? String(t.flags.price_limit_usd) : '',
    assessment_policy: t.assessment_policy ? JSON.stringify(t.assessment_policy, null, 2) : '',
    interception_rules: t.interception_rules.length ? JSON.stringify(t.interception_rules, null, 2) : '',
  };
}

/** Run templates, event triggers, categories and archives. */
export default function AgentAutomationPage() {
  const { toast } = useToast();
  const [templates, setTemplates] = useState<RunTemplate[]>([]);
  const [triggers, setTriggers] = useState<RunTrigger[]>([]);
  const [categories, setCategories] = useState<RunCategory[]>([]);
  const [archives, setArchives] = useState<RunArchive[]>([]);
  const [editing, setEditing] = useState<TemplateDraft | null>(null);
  const [newTrigger, setNewTrigger] = useState<TriggerDraft | null>(null);
  const [fires, setFires] = useState<{ trigger: RunTrigger; rows: RunTriggerFire[] } | null>(null);
  const [batchDays, setBatchDays] = useState('90');
  const [batchTrim, setBatchTrim] = useState(true);
  const [busy, setBusy] = useState(false);
  const [schedule, setSchedule] = useState<RunArchiveSchedule | null>(null);

  const load = useCallback(async () => {
    const [t, tr, c, a, s] = await Promise.allSettled([
      api.getRunTemplates(), api.getRunTriggers(), api.getRunCategories(), api.getRunArchives(),
      api.getRunArchiveSchedule(),
    ]);
    if (t.status === 'fulfilled') setTemplates(t.value);
    if (tr.status === 'fulfilled') setTriggers(tr.value.triggers);
    if (c.status === 'fulfilled') setCategories(c.value);
    if (a.status === 'fulfilled') setArchives(a.value);
    if (s.status === 'fulfilled') setSchedule(s.value);
  }, []);

  useEffect(() => { load(); }, [load]);

  const fail = (title: string, err: unknown) =>
    toast({ title, description: getApiErrorMessage(err), variant: 'destructive' });

  const saveTemplate = async () => {
    if (!editing) return;
    let policy: Record<string, unknown> | null = null;
    let rules: Record<string, unknown>[] = [];
    try {
      policy = editing.assessment_policy.trim() ? JSON.parse(editing.assessment_policy) : null;
      rules = editing.interception_rules.trim() ? JSON.parse(editing.interception_rules) : [];
    } catch {
      toast({ title: 'Invalid JSON', description: 'Check the RoE profile and interception rules.', variant: 'destructive' });
      return;
    }
    const body: Partial<RunTemplate> = {
      name: editing.name.trim(),
      description: editing.description,
      objective_template: editing.objective_template,
      targets: editing.targets.split(/\s+/).map((x) => x.trim()).filter(Boolean),
      mode: editing.mode,
      assessment_mode: editing.assessment_mode,
      playbook_id: editing.playbook_id.trim() || null,
      category_id: editing.category_id === 'none' ? null : Number(editing.category_id),
      flags: {
        ...(editing.targetless ? { targetless: true } : {}),
        ...(editing.price_limit_usd ? { price_limit_usd: Number(editing.price_limit_usd) } : {}),
      },
      assessment_policy: policy,
      interception_rules: rules,
    };
    setBusy(true);
    try {
      if (editing.id) await api.updateRunTemplate(editing.id, body);
      else await api.createRunTemplate(body);
      setEditing(null);
      load();
    } catch (err) {
      fail('Template', err);
    } finally {
      setBusy(false);
    }
  };

  const createTrigger = async () => {
    if (!newTrigger) return;
    setBusy(true);
    try {
      await api.createRunTrigger({
        name: newTrigger.name.trim(),
        event_kind: newTrigger.event_kind as RunTrigger['event_kind'],
        min_severity: newTrigger.min_severity === 'any' || !SEVERITY_EVENTS.has(newTrigger.event_kind)
          ? '' : newTrigger.min_severity,
        template_id: Number(newTrigger.template_id),
        cooldown_seconds: Number(newTrigger.cooldown_seconds),
        max_concurrent: Number(newTrigger.max_concurrent),
        max_per_day: Number(newTrigger.max_per_day),
        concurrency_policy: newTrigger.concurrency_policy as RunTrigger['concurrency_policy'],
        ...(newTrigger.event_kind === 'interval' ? {
          interval_minutes: Number(newTrigger.interval_minutes),
          jitter_seconds: Number(newTrigger.jitter_seconds || 0),
          target: newTrigger.target.trim() || null,
        } : {}),
        ...(newTrigger.event_kind === 'tool.call' ? {
          tool_names: newTrigger.tool_names.split(/[\s,]+/).map((x) => x.trim()).filter(Boolean),
        } : {}),
      });
      setNewTrigger(null);
      toast({ title: 'Trigger created', description: 'It is disabled until you switch it on.' });
      load();
    } catch (err) {
      fail('Trigger', err);
    } finally {
      setBusy(false);
    }
  };

  const toggleTrigger = async (t: RunTrigger, enabled: boolean) => {
    try {
      await api.updateRunTrigger(t.id, { enabled });
      load();
    } catch (err) {
      fail('Trigger', err);
    }
  };

  const showFires = async (t: RunTrigger) => {
    try {
      setFires({ trigger: t, rows: await api.getRunTriggerFires(t.id) });
    } catch (err) {
      fail('Trigger history', err);
    }
  };

  const renameCategory = async (c: RunCategory) => {
    const name = window.prompt('Category name', c.name);
    if (!name || !name.trim()) return;
    try {
      await api.updateRunCategory(c.id, { name: name.trim(), color: c.color });
      load();
    } catch (err) {
      fail('Category', err);
    }
  };

  const batchArchive = async () => {
    setBusy(true);
    try {
      const res = await api.batchArchiveRuns({ older_than_days: Number(batchDays), trim: batchTrim });
      toast({
        title: `Archived ${res.archived.length} run(s)`,
        description: `${res.skipped.length} skipped, ${res.failed.length} failed`,
        variant: res.failed.length ? 'destructive' : undefined,
      });
      load();
    } catch (err) {
      fail('Batch archive', err);
    } finally {
      setBusy(false);
    }
  };

  const saveSchedule = async (patch: Partial<RunArchiveSchedule>) => {
    try {
      setSchedule(await api.updateRunArchiveSchedule(patch));
    } catch (err) {
      fail('Archive schedule', err);
    }
  };

  const downloadPublicKey = async () => {
    try {
      const info = await api.getRunArchiveSigningKey();
      if (!info.ed25519) {
        toast({ title: 'No public key', description: `Archives carry an HMAC signature only (key ${info.hmac_key_id}).` });
        return;
      }
      const url = URL.createObjectURL(new Blob([info.ed25519.public_key_pem], { type: 'application/x-pem-file' }));
      const link = document.createElement('a');
      link.href = url;
      link.download = 'prowl-archive.pub';
      link.click();
      URL.revokeObjectURL(url);
    } catch (err) {
      fail('Signing key (admin)', err);
    }
  };

  const templateName = (id: number) => templates.find((t) => t.id === id)?.name ?? `#${id}`;

  return (
    <MainLayout>
      <Header title="Run automation" subtitle="Templates, event triggers, categories and archives for agent runs" />
      <div className="p-6 space-y-6">
        <Link href="/agent" className="text-sm text-muted-foreground inline-flex items-center gap-1 hover:underline">
          <ArrowLeft className="h-4 w-4" /> Agent
        </Link>

        <Card>
          <CardHeader className="flex flex-row items-start justify-between space-y-0">
            <div>
              <CardTitle className="flex items-center gap-2"><FileStack className="h-5 w-5" /> Templates</CardTitle>
              <CardDescription>
                Saved launch presets. Pick one in the launch dialog; event triggers start runs from them.
                Templates never bypass scope, RoE or approval gates.
              </CardDescription>
            </div>
            <Button onClick={() => setEditing(emptyTemplate())}><Plus className="h-4 w-4 mr-2" />New template</Button>
          </CardHeader>
          <CardContent>
            {templates.length === 0 ? <p className="text-sm text-muted-foreground">No templates yet.</p> : (
              <Table>
                <TableHeader><TableRow>
                  <TableHead>Name</TableHead><TableHead>Mode</TableHead><TableHead>Targets</TableHead>
                  <TableHead>Rules</TableHead><TableHead className="w-24" />
                </TableRow></TableHeader>
                <TableBody>
                  {templates.map((t) => (
                    <TableRow key={t.id}>
                      <TableCell>
                        <p className="font-medium">{t.name}</p>
                        <p className="text-xs text-muted-foreground line-clamp-1">{t.objective_template}</p>
                      </TableCell>
                      <TableCell><Badge variant="outline">{t.mode}{t.assessment_mode === 'deep' ? ' · deep' : ''}</Badge></TableCell>
                      <TableCell className="text-xs">{t.targets.join(', ') || '—'}</TableCell>
                      <TableCell className="text-xs">{t.interception_rules.length}</TableCell>
                      <TableCell className="text-right">
                        <Button variant="ghost" size="icon" onClick={() => setEditing(draftFrom(t))}><Pencil className="h-4 w-4" /></Button>
                        <Button variant="ghost" size="icon" onClick={async () => {
                          if (!window.confirm(`Delete template ${t.name}?`)) return;
                          try { await api.deleteRunTemplate(t.id); load(); } catch (err) { fail('Template', err); }
                        }}><Trash2 className="h-4 w-4" /></Button>
                      </TableCell>
                    </TableRow>
                  ))}
                </TableBody>
              </Table>
            )}
          </CardContent>
        </Card>

        <Card>
          <CardHeader className="flex flex-row items-start justify-between space-y-0">
            <div>
              <CardTitle className="flex items-center gap-2"><Zap className="h-5 w-5" /> Event triggers</CardTitle>
              <CardDescription>
                Start a run from a template when something happens. The target comes from the event and must be an
                in-scope asset. New triggers are disabled; the admin who enables one is the user its runs start as.
                Conditions include schedules (every N minutes with jitter), run goals met, run timeouts, tool calls and
                new runs; each trigger chooses what happens while one of its runs is still running.
              </CardDescription>
            </div>
            <Button disabled={templates.length === 0} onClick={() => setNewTrigger({
              name: '', event_kind: 'finding.created', min_severity: 'high', template_id: String(templates[0]?.id ?? ''),
              cooldown_seconds: '3600', max_concurrent: '1', max_per_day: '10',
              interval_minutes: '1440', jitter_seconds: '300', target: '', tool_names: '',
              concurrency_policy: 'parallel',
            })}><Plus className="h-4 w-4 mr-2" />New trigger</Button>
          </CardHeader>
          <CardContent>
            {triggers.length === 0 ? <p className="text-sm text-muted-foreground">No triggers.</p> : (
              <Table>
                <TableHeader><TableRow>
                  <TableHead>Name</TableHead><TableHead>Event</TableHead><TableHead>Template</TableHead>
                  <TableHead>Limits</TableHead><TableHead>Last fired</TableHead><TableHead>On</TableHead><TableHead className="w-24" />
                </TableRow></TableHeader>
                <TableBody>
                  {triggers.map((t) => (
                    <TableRow key={t.id}>
                      <TableCell className="font-medium">{t.name}</TableCell>
                      <TableCell className="text-xs">
                        {t.event_kind === 'interval' && t.interval_minutes
                          ? `Every ${t.interval_minutes} min${t.jitter_seconds ? ` (+≤${t.jitter_seconds}s)` : ''}`
                          : (EVENT_LABEL[t.event_kind] ?? t.event_kind)}
                        {t.min_severity ? ` ≥ ${t.min_severity}` : ''}
                        {t.event_kind === 'tool.call' && t.tool_names?.length ? `: ${t.tool_names.join(', ')}` : ''}
                        {t.target ? <span className="block text-muted-foreground">{t.target}</span> : null}
                        {t.next_due_at ? (
                          <span className="block text-muted-foreground">next {new Date(t.next_due_at + 'Z').toLocaleString()}</span>
                        ) : null}
                      </TableCell>
                      <TableCell className="text-xs">{templateName(t.template_id)}</TableCell>
                      <TableCell className="text-xs">
                        cooldown {Math.round(t.cooldown_seconds / 60)}m · {t.concurrency_policy ?? 'parallel'}
                        {(t.concurrency_policy ?? 'parallel') === 'parallel' ? ` · ${t.max_concurrent} at once` : ''} · {t.max_per_day}/day
                      </TableCell>
                      <TableCell className="text-xs">{t.last_fired_at ? new Date(t.last_fired_at + 'Z').toLocaleString() : '—'}</TableCell>
                      <TableCell><Switch checked={t.enabled} onCheckedChange={(v) => toggleTrigger(t, v)} /></TableCell>
                      <TableCell className="text-right">
                        <Button variant="ghost" size="sm" onClick={() => showFires(t)}>History</Button>
                        <Button variant="ghost" size="icon" onClick={async () => {
                          if (!window.confirm(`Delete trigger ${t.name}?`)) return;
                          try { await api.deleteRunTrigger(t.id); load(); } catch (err) { fail('Trigger', err); }
                        }}><Trash2 className="h-4 w-4" /></Button>
                      </TableCell>
                    </TableRow>
                  ))}
                </TableBody>
              </Table>
            )}
          </CardContent>
        </Card>

        <div className="grid gap-6 lg:grid-cols-2">
          <Card>
            <CardHeader>
              <CardTitle className="flex items-center gap-2"><Tags className="h-5 w-5" /> Categories</CardTitle>
              <CardDescription>Group runs in the agent history. Add new ones from the history sidebar.</CardDescription>
            </CardHeader>
            <CardContent className="space-y-1">
              {categories.length === 0 && <p className="text-sm text-muted-foreground">No categories.</p>}
              {categories.map((c) => (
                <div key={c.id} className="flex items-center gap-2 text-sm">
                  <span className="flex-1">{c.name}</span>
                  <Button variant="ghost" size="icon" onClick={() => renameCategory(c)}><Pencil className="h-4 w-4" /></Button>
                  <Button variant="ghost" size="icon" onClick={async () => {
                    if (!window.confirm(`Delete category ${c.name}? Runs keep working; they become uncategorized.`)) return;
                    try { await api.deleteRunCategory(c.id); load(); } catch (err) { fail('Category', err); }
                  }}><Trash2 className="h-4 w-4" /></Button>
                </div>
              ))}
            </CardContent>
          </Card>

          <Card>
            <CardHeader>
              <CardTitle className="flex items-center gap-2"><Archive className="h-5 w-5" /> Archives</CardTitle>
              <CardDescription>
                Finished runs packaged with a signed SHA-256 manifest. Verify offline with
                <code className="mx-1 text-xs">backend/scripts/verify_run_archive.py --public-key prowl-archive.pub</code>.
              </CardDescription>
            </CardHeader>
            <CardContent className="space-y-3">
              <div className="flex flex-wrap items-center gap-2">
                <Button size="sm" variant="outline" onClick={downloadPublicKey}>
                  <KeyRound className="h-4 w-4 mr-1" /> Download public key
                </Button>
              </div>
              {schedule && (
                <div className="rounded-md border p-3 space-y-2">
                  <div className="flex items-center gap-2">
                    <Switch id="sched-on" checked={schedule.enabled} onCheckedChange={(v) => saveSchedule({ enabled: v })} />
                    <Label htmlFor="sched-on" className="text-sm">Scheduled archiving (admin)</Label>
                    {!schedule.worker_enabled && <Badge variant="outline">worker off (AGENT_RUN_ARCHIVE_SCHEDULER)</Badge>}
                    {schedule.running && <Badge variant="secondary">running</Badge>}
                  </div>
                  <div className="flex flex-wrap items-end gap-2">
                    <div className="space-y-1">
                      <Label className="text-xs">Idle for (days)</Label>
                      <Input className="h-8 w-20" type="number" min={1} defaultValue={schedule.older_than_days}
                        onBlur={(e) => Number(e.target.value) !== schedule.older_than_days && saveSchedule({ older_than_days: Number(e.target.value) })} />
                    </div>
                    <div className="space-y-1">
                      <Label className="text-xs">Every (hours)</Label>
                      <Input className="h-8 w-20" type="number" min={1} defaultValue={schedule.interval_hours}
                        onBlur={(e) => Number(e.target.value) !== schedule.interval_hours && saveSchedule({ interval_hours: Number(e.target.value) })} />
                    </div>
                    <div className="flex items-center gap-2 pb-1">
                      <Switch id="sched-trim" checked={schedule.trim} onCheckedChange={(v) => saveSchedule({ trim: v })} />
                      <Label htmlFor="sched-trim" className="text-xs font-normal">Trim after verify</Label>
                    </div>
                  </div>
                  <p className="text-xs text-muted-foreground">
                    {schedule.last_run_at
                      ? `Last pass ${new Date(schedule.last_run_at).toLocaleString()}: ${schedule.last_result?.archived ?? 0} archived, ${schedule.last_result?.failed ?? 0} failed.`
                      : 'No scheduled pass yet.'}
                    {schedule.enabled && schedule.next_run_at ? ` Next: ${new Date(schedule.next_run_at).toLocaleString()}.` : ''}
                  </p>
                </div>
              )}
              <div className="flex flex-wrap items-end gap-2">
                <div className="space-y-1">
                  <Label htmlFor="batch-days" className="text-xs">Archive runs idle for (days)</Label>
                  <Input id="batch-days" className="h-8 w-24" value={batchDays} onChange={(e) => setBatchDays(e.target.value)} />
                </div>
                <div className="flex items-center gap-2 pb-1">
                  <Switch id="batch-trim" checked={batchTrim} onCheckedChange={setBatchTrim} />
                  <Label htmlFor="batch-trim" className="text-xs font-normal">Trim transcripts after verify</Label>
                </div>
                <Button size="sm" disabled={busy || !(Number(batchDays) >= 1)} onClick={batchArchive}>Archive now (admin)</Button>
              </div>
              <div className="max-h-64 space-y-1 overflow-y-auto">
                {archives.length === 0 && <p className="text-sm text-muted-foreground">No archives.</p>}
                {archives.map((a) => (
                  <div key={a.id} className="flex items-center gap-2 text-xs">
                    <Badge variant={a.status === 'verified' ? 'secondary' : 'destructive'}>{a.status}</Badge>
                    {a.signed && <Badge variant="outline">signed</Badge>}
                    <span className="truncate flex-1">{a.session_id.slice(0, 8)} · {a.files} files · {(a.size_bytes / 1024).toFixed(0)} KB{a.trimmed ? ' · trimmed' : ''}</span>
                    <span className="font-mono text-muted-foreground">{a.sha256.slice(0, 12)}</span>
                  </div>
                ))}
              </div>
            </CardContent>
          </Card>
        </div>
      </div>

      <Dialog open={editing !== null} onOpenChange={(o) => { if (!o) setEditing(null); }}>
        <DialogContent className="max-w-2xl max-h-[90vh] overflow-y-auto">
          <DialogHeader>
            <DialogTitle>{editing?.id ? 'Edit template' : 'New template'}</DialogTitle>
            <DialogDescription>Use {'{target}'} in the objective; it becomes the run&apos;s target.</DialogDescription>
          </DialogHeader>
          {editing && (
            <div className="space-y-3">
              <div className="grid grid-cols-2 gap-3">
                <div className="space-y-1"><Label>Name</Label>
                  <Input value={editing.name} onChange={(e) => setEditing({ ...editing, name: e.target.value })} /></div>
                <div className="space-y-1"><Label>Category</Label>
                  <Select value={editing.category_id} onValueChange={(v) => setEditing({ ...editing, category_id: v })}>
                    <SelectTrigger><SelectValue /></SelectTrigger>
                    <SelectContent>
                      <SelectItem value="none">None</SelectItem>
                      {categories.map((c) => <SelectItem key={c.id} value={String(c.id)}>{c.name}</SelectItem>)}
                    </SelectContent>
                  </Select></div>
              </div>
              <div className="space-y-1"><Label>Description</Label>
                <Input value={editing.description} onChange={(e) => setEditing({ ...editing, description: e.target.value })} /></div>
              <div className="space-y-1"><Label>Objective</Label>
                <Textarea rows={3} value={editing.objective_template}
                  onChange={(e) => setEditing({ ...editing, objective_template: e.target.value })} /></div>
              <div className="space-y-1"><Label>Default targets (one per line)</Label>
                <Textarea rows={2} value={editing.targets} onChange={(e) => setEditing({ ...editing, targets: e.target.value })} /></div>
              <div className="grid grid-cols-3 gap-3">
                <div className="space-y-1"><Label>Mode</Label>
                  <Select value={editing.mode} onValueChange={(v) => setEditing({ ...editing, mode: v as 'agent' | 'assist' })}>
                    <SelectTrigger><SelectValue /></SelectTrigger>
                    <SelectContent><SelectItem value="agent">Autonomous</SelectItem><SelectItem value="assist">Step-by-step</SelectItem></SelectContent>
                  </Select></div>
                <div className="space-y-1"><Label>Depth</Label>
                  <Select value={editing.assessment_mode} onValueChange={(v) => setEditing({ ...editing, assessment_mode: v as 'standard' | 'deep' })}>
                    <SelectTrigger><SelectValue /></SelectTrigger>
                    <SelectContent><SelectItem value="standard">Standard</SelectItem><SelectItem value="deep">Deep</SelectItem></SelectContent>
                  </Select></div>
                <div className="space-y-1"><Label>Spend limit (USD)</Label>
                  <Input value={editing.price_limit_usd} onChange={(e) => setEditing({ ...editing, price_limit_usd: e.target.value })} /></div>
              </div>
              <div className="space-y-1"><Label>Playbook id (optional)</Label>
                <Input value={editing.playbook_id} onChange={(e) => setEditing({ ...editing, playbook_id: e.target.value })} /></div>
              <div className="flex items-center gap-2">
                <Switch checked={editing.targetless} onCheckedChange={(v) => setEditing({ ...editing, targetless: v })} />
                <Label className="font-normal">Targetless (analysis-only runs)</Label>
              </div>
              <div className="space-y-1"><Label>RoE profile (assessment policy JSON, optional)</Label>
                <Textarea rows={3} className="font-mono text-xs" placeholder='{"oob_callbacks_allowed": false, "max_target_requests": 5000}'
                  value={editing.assessment_policy} onChange={(e) => setEditing({ ...editing, assessment_policy: e.target.value })} /></div>
              <div className="space-y-1"><Label>Interception rules (JSON list, optional)</Label>
                <Textarea rows={3} className="font-mono text-xs" placeholder='[{"tool": "execute_nuclei", "action": "deny"}]'
                  value={editing.interception_rules} onChange={(e) => setEditing({ ...editing, interception_rules: e.target.value })} /></div>
            </div>
          )}
          <DialogFooter>
            <Button variant="outline" onClick={() => setEditing(null)}>Cancel</Button>
            <Button disabled={busy || !editing?.name.trim()} onClick={saveTemplate}>Save</Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      <Dialog open={newTrigger !== null} onOpenChange={(o) => { if (!o) setNewTrigger(null); }}>
        <DialogContent>
          <DialogHeader>
            <DialogTitle>New trigger</DialogTitle>
            <DialogDescription>Created disabled. Enable it from the list once you are happy with it.</DialogDescription>
          </DialogHeader>
          {newTrigger && (
            <div className="space-y-3">
              <div className="space-y-1"><Label>Name</Label>
                <Input value={newTrigger.name} onChange={(e) => setNewTrigger({ ...newTrigger, name: e.target.value })} /></div>
              <div className="grid grid-cols-2 gap-3">
                <div className="space-y-1"><Label>Event</Label>
                  <Select value={newTrigger.event_kind} onValueChange={(v) => setNewTrigger({ ...newTrigger, event_kind: v })}>
                    <SelectTrigger><SelectValue /></SelectTrigger>
                    <SelectContent>
                      {Object.entries(EVENT_LABEL).map(([k, v]) => <SelectItem key={k} value={k}>{v}</SelectItem>)}
                    </SelectContent>
                  </Select></div>
                <div className="space-y-1"><Label>Minimum severity</Label>
                  <Select value={newTrigger.min_severity} disabled={!SEVERITY_EVENTS.has(newTrigger.event_kind)}
                          onValueChange={(v) => setNewTrigger({ ...newTrigger, min_severity: v })}>
                    <SelectTrigger><SelectValue /></SelectTrigger>
                    <SelectContent>
                      {['any', 'info', 'low', 'medium', 'high', 'critical'].map((s) => <SelectItem key={s} value={s}>{s}</SelectItem>)}
                    </SelectContent>
                  </Select></div>
              </div>
              {newTrigger.event_kind === 'interval' && (
                <div className="grid grid-cols-3 gap-3">
                  <div className="space-y-1"><Label>Every (minutes)</Label>
                    <Input value={newTrigger.interval_minutes} onChange={(e) => setNewTrigger({ ...newTrigger, interval_minutes: e.target.value })} /></div>
                  <div className="space-y-1"><Label>Jitter (s)</Label>
                    <Input value={newTrigger.jitter_seconds} onChange={(e) => setNewTrigger({ ...newTrigger, jitter_seconds: e.target.value })} /></div>
                  <div className="space-y-1"><Label>Target</Label>
                    <Input value={newTrigger.target} placeholder="template's first target"
                           onChange={(e) => setNewTrigger({ ...newTrigger, target: e.target.value })} /></div>
                </div>
              )}
              {newTrigger.event_kind === 'tool.call' && (
                <div className="space-y-1"><Label>Tool names</Label>
                  <Input value={newTrigger.tool_names} placeholder="execute_sqlmap, http_*"
                         onChange={(e) => setNewTrigger({ ...newTrigger, tool_names: e.target.value })} />
                  <p className="text-xs text-muted-foreground">Fires when a run calls a matching tool; the new run targets that run&apos;s target.</p>
                </div>
              )}
              <div className="space-y-1"><Label>When a run from this trigger is still running</Label>
                <Select value={newTrigger.concurrency_policy} onValueChange={(v) => setNewTrigger({ ...newTrigger, concurrency_policy: v })}>
                  <SelectTrigger><SelectValue /></SelectTrigger>
                  <SelectContent>
                    {Object.entries(POLICY_LABEL).map(([k, v]) => <SelectItem key={k} value={k}>{v}</SelectItem>)}
                  </SelectContent>
                </Select></div>
              <div className="space-y-1"><Label>Template</Label>
                <Select value={newTrigger.template_id} onValueChange={(v) => setNewTrigger({ ...newTrigger, template_id: v })}>
                  <SelectTrigger><SelectValue /></SelectTrigger>
                  <SelectContent>{templates.map((t) => <SelectItem key={t.id} value={String(t.id)}>{t.name}</SelectItem>)}</SelectContent>
                </Select></div>
              <div className="grid grid-cols-3 gap-3">
                <div className="space-y-1"><Label>Cooldown (s)</Label>
                  <Input value={newTrigger.cooldown_seconds} onChange={(e) => setNewTrigger({ ...newTrigger, cooldown_seconds: e.target.value })} /></div>
                <div className="space-y-1"><Label>Max at once</Label>
                  <Input value={newTrigger.max_concurrent} onChange={(e) => setNewTrigger({ ...newTrigger, max_concurrent: e.target.value })} /></div>
                <div className="space-y-1"><Label>Max per day</Label>
                  <Input value={newTrigger.max_per_day} onChange={(e) => setNewTrigger({ ...newTrigger, max_per_day: e.target.value })} /></div>
              </div>
            </div>
          )}
          <DialogFooter>
            <Button variant="outline" onClick={() => setNewTrigger(null)}>Cancel</Button>
            <Button disabled={busy || !newTrigger?.name.trim() || !newTrigger?.template_id} onClick={createTrigger}>Create</Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      <Dialog open={fires !== null} onOpenChange={(o) => { if (!o) setFires(null); }}>
        <DialogContent className="max-w-2xl">
          <DialogHeader>
            <DialogTitle>Trigger history: {fires?.trigger.name}</DialogTitle>
            <DialogDescription>Every matching event, including skipped and refused ones.</DialogDescription>
          </DialogHeader>
          <div className="max-h-96 space-y-1 overflow-y-auto text-xs">
            {fires?.rows.length === 0 && <p className="text-muted-foreground">No events yet.</p>}
            {fires?.rows.map((f) => (
              <div key={f.id} className="flex items-center gap-2 border-b py-1">
                <Badge variant={f.status === 'started' || f.status === 'merged' ? 'secondary' : 'outline'}>{f.status}</Badge>
                <span className="w-32 shrink-0 text-muted-foreground">{f.created_at ? new Date(f.created_at + 'Z').toLocaleString() : ''}</span>
                <span className="truncate flex-1">{f.target || '—'}{f.reason ? ` · ${f.reason}` : ''}</span>
                {f.session_id && <span className="font-mono">{f.session_id.slice(0, 8)}</span>}
              </div>
            ))}
          </div>
        </DialogContent>
      </Dialog>
    </MainLayout>
  );
}
