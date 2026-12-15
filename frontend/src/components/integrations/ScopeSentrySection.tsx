'use client';

import { useCallback, useEffect, useState } from 'react';
import { CheckCircle2, Loader2, Pencil, Plus, RefreshCw, ScanSearch, Trash2, XCircle } from 'lucide-react';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card';
import { Button } from '@/components/ui/button';
import { Badge } from '@/components/ui/badge';
import { Input } from '@/components/ui/input';
import { Label } from '@/components/ui/label';
import { Checkbox } from '@/components/ui/checkbox';
import {
  Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle,
} from '@/components/ui/dialog';
import {
  Select, SelectContent, SelectItem, SelectTrigger, SelectValue,
} from '@/components/ui/select';
import {
  api, getApiErrorMessage,
  type ScopeSentryAssetType, type ScopeSentryConnection, type ScopeSentrySyncReport,
} from '@/lib/api';
import { useToast } from '@/hooks/use-toast';
import { useI18n, tr } from '@/i18n';

interface FormState {
  name: string;
  base_url: string;
  api_key: string;
  auth_header: string;
  dimension: 'project' | 'task';
  targets: string[];
  asset_types: ScopeSentryAssetType[];
  sync_interval_minutes: string;
}

const EMPTY: FormState = {
  name: '', base_url: '', api_key: '', auth_header: 'Authorization', dimension: 'project',
  targets: [], asset_types: ['subdomain', 'asset'], sync_interval_minutes: '',
};

const ASSET_TYPES: { value: ScopeSentryAssetType; label: string }[] = [
  { value: 'subdomain', get label() { return tr('common.subdomains'); } },
  { value: 'asset', get label() { return tr('scopeSentrySection.servicesPortsHttp'); } },
  { value: 'url', get label() { return tr('common.urls'); } },
];

type Choice = { id: string; name: string; hint?: string };

export function ScopeSentrySection() {
  const { t: tl } = useI18n();
  const { toast } = useToast();
  const [rows, setRows] = useState<ScopeSentryConnection[]>([]);
  const [loading, setLoading] = useState(true);
  const [open, setOpen] = useState(false);
  const [editing, setEditing] = useState<ScopeSentryConnection | null>(null);
  const [form, setForm] = useState<FormState>(EMPTY);
  const [manualTargets, setManualTargets] = useState('');
  const [choices, setChoices] = useState<Choice[]>([]);
  const [loadingChoices, setLoadingChoices] = useState(false);
  const [saving, setSaving] = useState(false);
  const [busyId, setBusyId] = useState<number | null>(null);
  const [report, setReport] = useState<ScopeSentrySyncReport | null>(null);

  const load = useCallback(async () => {
    setLoading(true);
    try {
      setRows(await api.listScopeSentryConnections());
    } catch {
      setRows([]);
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => { load(); }, [load]);

  const openCreate = () => {
    setEditing(null);
    setForm(EMPTY);
    setManualTargets('');
    setChoices([]);
    setOpen(true);
  };

  const openEdit = (row: ScopeSentryConnection) => {
    setEditing(row);
    setForm({
      name: row.name, base_url: row.base_url, api_key: '', auth_header: row.auth_header,
      dimension: row.dimension, targets: row.targets, asset_types: row.asset_types,
      sync_interval_minutes: row.sync_interval_minutes ? String(row.sync_interval_minutes) : '',
    });
    setManualTargets(row.targets.join('\n'));
    setChoices([]);
    setOpen(true);
  };

  const fetchChoices = async () => {
    if (!editing) return;
    setLoadingChoices(true);
    try {
      if (form.dimension === 'project') {
        const data = await api.listScopeSentryProjects(editing.id);
        setChoices(data.projects.map((p) => ({ id: p.id, name: p.name, hint: `${p.asset_count} assets` })));
      } else {
        const data = await api.listScopeSentryTasks(editing.id);
        setChoices(data.tasks.map((t) => ({ id: t.name, name: t.name, hint: t.status })));
      }
    } catch (err) {
      toast({ title: tl('scopeSentrySection.couldNotListFromScopesentry'), description: getApiErrorMessage(err), variant: 'destructive' });
    } finally {
      setLoadingChoices(false);
    }
  };

  const toggleTarget = (id: string) => {
    setForm((f) => ({ ...f, targets: f.targets.includes(id) ? f.targets.filter((t) => t !== id) : [...f.targets, id] }));
  };

  const save = async () => {
    const manual = manualTargets.split(/[\n,]/).map((t) => t.trim()).filter(Boolean);
    const targets = Array.from(new Set([...form.targets, ...manual]));
    if (!form.name.trim() || !form.base_url.trim()) {
      toast({ title: tl('scopeSentrySection.nameAndBaseUrlAre'), variant: 'destructive' });
      return;
    }
    setSaving(true);
    try {
      const payload = {
        name: form.name.trim(), base_url: form.base_url.trim(), auth_header: form.auth_header.trim() || 'Authorization',
        dimension: form.dimension, targets, asset_types: form.asset_types,
        sync_interval_minutes: parseInt(form.sync_interval_minutes) || 0,
        ...(form.api_key ? { api_key: form.api_key } : {}),
      };
      if (editing) {
        await api.updateScopeSentryConnection(editing.id, payload);
        toast({ title: tl('scopeSentrySection.scopesentryConnectionUpdated') });
      } else {
        const created = await api.createScopeSentryConnection(payload);
        toast({
          title: created.last_test_ok ? tl('common.scopesentryConnected') : tl('scopeSentrySection.savedButTheConnectionTest'),
          description: created.test_message,
          variant: created.last_test_ok ? undefined : 'destructive',
        });
      }
      setOpen(false);
      await load();
    } catch (err) {
      toast({ title: tl('integrations.failedToSave'), description: getApiErrorMessage(err), variant: 'destructive' });
    } finally {
      setSaving(false);
    }
  };

  const test = async (row: ScopeSentryConnection) => {
    setBusyId(row.id);
    try {
      const result = await api.testScopeSentryConnection(row.id);
      toast({ title: result.ok ? tl('common.connectionOk') : tl('settings.apiKeys.testFailed'), description: result.message, variant: result.ok ? undefined : 'destructive' });
      await load();
    } catch (err) {
      toast({ title: tl('common.testFailed'), description: getApiErrorMessage(err), variant: 'destructive' });
    } finally {
      setBusyId(null);
    }
  };

  const sync = async (row: ScopeSentryConnection) => {
    setBusyId(row.id);
    try {
      const result = await api.syncScopeSentryConnection(row.id);
      setReport(result);
      await load();
    } catch (err) {
      toast({ title: tl('common.syncFailed2'), description: getApiErrorMessage(err), variant: 'destructive' });
    } finally {
      setBusyId(null);
    }
  };

  const remove = async (row: ScopeSentryConnection) => {
    if (!window.confirm(tl('scopeSentrySection.removeTheScopesentryConnectionImported', { name: row.name }))) return;
    setBusyId(row.id);
    try {
      await api.deleteScopeSentryConnection(row.id);
      await load();
    } catch (err) {
      toast({ title: tl('integrations.failedToRemove'), description: getApiErrorMessage(err), variant: 'destructive' });
    } finally {
      setBusyId(null);
    }
  };

  return (
    <Card className="border border-border">
      <CardHeader className="flex flex-row items-center gap-4 space-y-0 pb-3">
        <div className="w-10 h-10 rounded-lg bg-muted flex items-center justify-center shrink-0">
          <ScanSearch className="w-5 h-5 text-primary" />
        </div>
        <div className="flex-1 min-w-0">
          <CardTitle className="text-base">{tl('common.scopesentry')}</CardTitle>
          <CardDescription className="text-sm">
            {tl('scopeSentrySection.pullSubdomainsServicesAndUrls')}
          </CardDescription>
        </div>
        <Button size="sm" onClick={openCreate}><Plus className="h-4 w-4 mr-1" /> {tl('common.add')}</Button>
      </CardHeader>
      <CardContent className="space-y-2">
        {loading ? (
          <Loader2 className="h-4 w-4 animate-spin text-muted-foreground" />
        ) : rows.length === 0 ? (
          <p className="text-sm text-muted-foreground">{tl('scopeSentrySection.noScopesentryConnectionYet')}</p>
        ) : rows.map((row) => (
          <div key={row.id} className="flex flex-wrap items-center gap-3 rounded border border-border p-3 text-sm">
            <div className="min-w-0 flex-1">
              <div className="flex items-center gap-2 font-medium">
                {row.name}
                {row.last_test_ok === true && <CheckCircle2 className="h-4 w-4 text-green-400" />}
                {row.last_test_ok === false && <XCircle className="h-4 w-4 text-red-400" />}
                {!row.is_active && <Badge variant="outline">{tl('common.disabled2')}</Badge>}
              </div>
              <div className="text-xs text-muted-foreground truncate">
                {tl('scopeSentrySection.key', { base_url: row.base_url })} {row.api_key_masked || tl('findingEvidencePanel.poeNone')} · {row.dimension}s: {row.targets.length ? row.targets.join(', ') : tl('common.noneSelected')}
              </div>
              {row.sync_interval_minutes && (
                <div className="text-xs text-muted-foreground">
                  {tl('scopeSentrySection.everyMin', { sync_interval_minutes: row.sync_interval_minutes })}
                  {row.scheduled_sync_available
                    ? row.next_sync_at ? ' ' + tl('scopeSentrySection.next', { value: new Date(row.next_sync_at + (row.next_sync_at.endsWith('Z') ? '' : 'Z')).toLocaleString() }) : ''
                    : ' ' + tl('scopeSentrySection.schedulerOffOnThisServer')}
                </div>
              )}
              {row.last_sync_at && (
                <div className="text-xs text-muted-foreground">
                  {tl('scopeSentrySection.lastSync', { value: new Date(row.last_sync_at + (row.last_sync_at.endsWith('Z') ? '' : 'Z')).toLocaleString() })}
                  {row.last_sync_ok === false && row.last_error ? ' ' + tl('scopeSentrySection.failed', { last_error: row.last_error }) : ''}
                  {row.last_sync_ok ? ' ' + tl('scopeSentrySection.importedOutOfScope', { value: String(row.last_sync_stats.imported ?? 0), value2: String(row.last_sync_stats.out_of_scope_count ?? 0) }) : ''}
                </div>
              )}
            </div>
            <Button size="sm" variant="outline" disabled={busyId === row.id} onClick={() => test(row)}>{tl('common.test')}</Button>
            <Button size="sm" variant="outline" disabled={busyId === row.id || !row.targets.length} onClick={() => sync(row)}>
              {busyId === row.id ? <Loader2 className="h-4 w-4 animate-spin" /> : <RefreshCw className="h-4 w-4 mr-1" />} {tl('common.sync')}
            </Button>
            <Button size="icon" variant="ghost" onClick={() => openEdit(row)}><Pencil className="h-4 w-4" /></Button>
            <Button size="icon" variant="ghost" disabled={busyId === row.id} onClick={() => remove(row)}><Trash2 className="h-4 w-4" /></Button>
          </div>
        ))}
      </CardContent>

      <Dialog open={open} onOpenChange={setOpen}>
        <DialogContent className="max-w-lg">
          <DialogHeader>
            <DialogTitle>{editing ? tl('scopeSentrySection.editScopesentryConnection') : tl('scopeSentrySection.addScopesentryConnection')}</DialogTitle>
            <DialogDescription>
              {tl('scopeSentrySection.theApiKeyIsStored')}
            </DialogDescription>
          </DialogHeader>
          <div className="space-y-3">
            <div className="grid grid-cols-2 gap-3">
              <div className="space-y-1"><Label>{tl('common.name')}</Label><Input value={form.name} onChange={(e) => setForm({ ...form, name: e.target.value })} /></div>
              <div className="space-y-1"><Label>{tl('common.authHeader')}</Label><Input value={form.auth_header} onChange={(e) => setForm({ ...form, auth_header: e.target.value })} /></div>
            </div>
            <div className="space-y-1"><Label>{tl('common.baseUrl')}</Label><Input placeholder="https://scopesentry.example.com" value={form.base_url} onChange={(e) => setForm({ ...form, base_url: e.target.value })} /></div>
            <div className="space-y-1">
              <Label>{tl('scopeSentrySection.scheduledSyncMinutesEmptyOn')}</Label>
              <Input type="number" min={15} max={10080} placeholder="e.g. 360" value={form.sync_interval_minutes}
                onChange={(e) => setForm({ ...form, sync_interval_minutes: e.target.value })} />
              {editing && !editing.scheduled_sync_available && (
                <p className="text-xs text-muted-foreground">
                  {tl('scopeSentrySection.theSchedulerIsOffOn')}
                </p>
              )}
            </div>
            <div className="space-y-1">
              <Label>{tl('scopeSentrySection.apiKeyToken')}</Label>
              <Input type="password" autoComplete="off" placeholder={editing ? tl('common.unchangedMasked', { masked: editing.api_key_masked || tl('common.none') }) : ''} value={form.api_key} onChange={(e) => setForm({ ...form, api_key: e.target.value })} />
            </div>
            <div className="grid grid-cols-2 gap-3">
              <div className="space-y-1">
                <Label>{tl('common.pullBy')}</Label>
                <Select value={form.dimension} onValueChange={(v) => { setForm({ ...form, dimension: v as 'project' | 'task', targets: [] }); setChoices([]); }}>
                  <SelectTrigger><SelectValue /></SelectTrigger>
                  <SelectContent>
                    <SelectItem value="project">{tl('common.project')}</SelectItem>
                    <SelectItem value="task">{tl('common.task')}</SelectItem>
                  </SelectContent>
                </Select>
              </div>
              <div className="space-y-1">
                <Label>{tl('common.assetTypes')}</Label>
                <div className="space-y-1 pt-1">
                  {ASSET_TYPES.map((t) => (
                    <label key={t.value} className="flex items-center gap-2 text-sm">
                      <Checkbox
                        checked={form.asset_types.includes(t.value)}
                        onCheckedChange={(checked) => setForm((f) => ({
                          ...f,
                          asset_types: checked ? [...f.asset_types, t.value] : f.asset_types.filter((x) => x !== t.value),
                        }))}
                      />
                      {t.label}
                    </label>
                  ))}
                </div>
              </div>
            </div>
            <div className="space-y-1">
              <div className="flex items-center justify-between">
                <Label>{form.dimension === 'project' ? tl('common.projects') : tl('common.tasks')}</Label>
                {editing && (
                  <Button size="sm" variant="ghost" onClick={fetchChoices} disabled={loadingChoices}>
                    {loadingChoices && <Loader2 className="h-3 w-3 mr-1 animate-spin" />} {tl('scopeSentrySection.loadFromScopesentry')}
                  </Button>
                )}
              </div>
              {choices.length > 0 && (
                <div className="max-h-40 overflow-auto rounded border border-border p-2 space-y-1">
                  {choices.map((c) => (
                    <label key={c.id} className="flex items-center gap-2 text-sm">
                      <Checkbox checked={form.targets.includes(c.id)} onCheckedChange={() => toggleTarget(c.id)} />
                      <span className="truncate">{c.name}</span>
                      {c.hint && <span className="ml-auto text-xs text-muted-foreground">{c.hint}</span>}
                    </label>
                  ))}
                </div>
              )}
              <Input
                placeholder={form.dimension === 'project' ? tl('scopeSentrySection.projectIdsCommaSeparated') : tl('scopeSentrySection.taskNamesCommaSeparated')}
                value={manualTargets}
                onChange={(e) => setManualTargets(e.target.value)}
              />
              {!editing && <p className="text-xs text-muted-foreground">{tl('scopeSentrySection.saveFirstToBrowseProjects')}</p>}
            </div>
          </div>
          <DialogFooter>
            <Button variant="outline" onClick={() => setOpen(false)}>{tl('common.cancel')}</Button>
            <Button onClick={save} disabled={saving}>{saving && <Loader2 className="h-4 w-4 mr-1 animate-spin" />} {tl('common.save')}</Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      <Dialog open={!!report} onOpenChange={(o) => { if (!o) setReport(null); }}>
        <DialogContent className="max-w-xl">
          <DialogHeader>
            <DialogTitle>{report?.ok ? tl('scopeSentrySection.scopesentrySyncComplete') : tl('scopeSentrySection.scopesentrySyncFailed')}</DialogTitle>
            <DialogDescription>{report?.error || tl('scopeSentrySection.itemsMergedIntoTheAsset', { value: report?.imported ?? 0 })}</DialogDescription>
          </DialogHeader>
          {report?.ok && (
            <div className="space-y-2 text-sm">
              <div className="flex flex-wrap gap-2">
                {Object.entries(report.fetched).map(([k, v]) => <Badge key={k} variant="secondary">{tl('scopeSentrySection.fetched', { k, v })}</Badge>)}
                <Badge variant="secondary">{tl('scopeSentrySection.hostsCreated', { assets_created: report.assets_created })}</Badge>
                <Badge variant="secondary">{tl('scopeSentrySection.ports', { ports_created: report.ports_created })}</Badge>
                <Badge variant="secondary">{tl('scopeSentrySection.urls', { urls_created: report.urls_created })}</Badge>
                <Badge variant={report.out_of_scope_count ? 'destructive' : 'outline'}>{tl('bbotImportButton.outOfScope', { out_of_scope_count: report.out_of_scope_count })}</Badge>
                {report.truncated.length > 0 && <Badge variant="destructive">capped: {report.truncated.join(', ')}</Badge>}
              </div>
              {report.out_of_scope.length > 0 && (
                <div className="max-h-48 overflow-auto rounded border border-border p-2 font-mono text-xs">
                  {report.out_of_scope.map((row, i) => (
                    <div key={i} className="flex gap-2"><span className="w-20 shrink-0 text-muted-foreground">{row.type}</span><span className="truncate">{row.host}</span><span className="ml-auto shrink-0 text-muted-foreground">{row.reason}</span></div>
                  ))}
                </div>
              )}
            </div>
          )}
        </DialogContent>
      </Dialog>
    </Card>
  );
}
