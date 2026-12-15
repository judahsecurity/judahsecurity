'use client';

import { useEffect, useState } from 'react';
import { MainLayout } from '@/components/layout/MainLayout';
import { Header } from '@/components/layout/Header';
import { Card, CardContent, CardHeader, CardTitle, CardDescription } from '@/components/ui/card';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { Badge } from '@/components/ui/badge';
import { Checkbox } from '@/components/ui/checkbox';
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogHeader,
  DialogTitle,
  DialogFooter,
} from '@/components/ui/dialog';
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select';
import {
  Loader2,
  CheckCircle2,
  XCircle,
  Plug,
  Trash2,
  RefreshCw,
  ExternalLink,
  AlertCircle,
  Settings2,
  Plus,
  X,
  ArrowRight,
  Zap,
  ArrowLeftRight,
  Radar,
  Download,
  RotateCw,
  Shield,
  Bug,
} from 'lucide-react';
import {
  api,
  getApiErrorMessage,
  type JiraIntegration,
  type CensysIntegration,
  type HackerOneIntegration,
  type AkamaiIntegration,
  type PanoramaIntegration,
  type F5Integration,
  type CloudflareIntegration,
} from '@/lib/api';
import { useToast } from '@/hooks/use-toast';
import { cn } from '@/lib/utils';
import { JiraProjectPicker } from '@/components/integrations/JiraProjectPicker';
import { ServiceNowSection } from '@/components/integrations/ServiceNowSection';
import { WizSection } from '@/components/integrations/WizSection';
import { TenableSection } from '@/components/integrations/TenableSection';
import { CrowdStrikeSection } from '@/components/integrations/CrowdStrikeSection';
import { NetBrainSection } from '@/components/integrations/NetBrainSection';
import { ScopeSentrySection } from '@/components/integrations/ScopeSentrySection';
import { useI18n, tr } from '@/i18n';

const SEVERITIES = ['critical', 'high', 'medium', 'low', 'info'] as const;

interface JiraFormState {
  hostname: string;
  email: string;
  api_token: string;
  default_project_key: string;
  default_issue_type: string;
  auto_create_enabled: boolean;
  auto_create_min_severity: string;
  open_to_close_transitions: string[];
  close_to_open_transitions: string[];
}

const defaultForm: JiraFormState = {
  hostname: '',
  email: '',
  api_token: '',
  default_project_key: '',
  default_issue_type: 'Bug',
  auto_create_enabled: false,
  auto_create_min_severity: 'high',
  open_to_close_transitions: [],
  close_to_open_transitions: [],
};

function TransitionListEditor({
  label,
  hint,
  value,
  onChange,
}: {
  label: string;
  hint: string;
  value: string[];
  onChange: (v: string[]) => void;
}) {
  const { t: tl } = useI18n();
  const [input, setInput] = useState('');
  const add = () => {
    const trimmed = input.trim();
    if (trimmed && !value.includes(trimmed)) {
      onChange([...value, trimmed]);
    }
    setInput('');
  };
  const remove = (i: number) => onChange(value.filter((_, idx) => idx !== i));

  return (
    <div className="space-y-2">
      <label className="text-sm font-medium">{label}</label>
      <p className="text-xs text-muted-foreground">{hint}</p>
      <div className="space-y-1">
        {value.map((t, i) => (
          <div key={i} className="flex items-center gap-2 text-sm">
            {i > 0 && <ArrowRight className="h-3 w-3 text-muted-foreground shrink-0" />}
            {i === 0 && <span className="w-3 h-3 shrink-0" />}
            <span className="flex-1 bg-muted/50 rounded px-2 py-0.5 font-mono text-xs">{t}</span>
            <button onClick={() => remove(i)} className="text-muted-foreground hover:text-foreground">
              <X className="h-3 w-3" />
            </button>
          </div>
        ))}
      </div>
      <div className="flex gap-2">
        <Input
          placeholder={tl('integrations.transitionNameEGIn')}
          value={input}
          onChange={(e) => setInput(e.target.value)}
          onKeyDown={(e) => e.key === 'Enter' && add()}
          className="text-sm h-8"
        />
        <Button size="sm" variant="outline" onClick={add} className="h-8 shrink-0">
          <Plus className="h-3.5 w-3.5" />
        </Button>
      </div>
    </div>
  );
}

interface CensysFormState {
  workspace_name: string;
  api_key: string;
  import_vulnerabilities: boolean;
  import_assets: boolean;
  continuous_sync_enabled: boolean;
  sync_interval_minutes: number;
}

const defaultCensysForm: CensysFormState = {
  workspace_name: '',
  api_key: '',
  import_vulnerabilities: true,
  import_assets: true,
  continuous_sync_enabled: false,
  sync_interval_minutes: 360,
};

const CENSYS_SYNC_INTERVALS: { value: number; label: string }[] = [
  { value: 60, get label() { return tr('common.everyHour'); } },
  { value: 360, get label() { return tr('integrations.every6Hours'); } },
  { value: 720, get label() { return tr('integrations.every12Hours'); } },
  { value: 1440, get label() { return tr('integrations.every24Hours'); } },
];

function formatCensysInterval(minutes: number): string {
  const match = CENSYS_SYNC_INTERVALS.find(i => i.value === minutes);
  if (match) return match.label;
  if (minutes % 1440 === 0) return `Every ${minutes / 1440} day(s)`;
  if (minutes % 60 === 0) return `Every ${minutes / 60} hour(s)`;
  return `Every ${minutes} min`;
}

function CensysSection() {
  const { t } = useI18n();
  const { toast } = useToast();
  const [integrations, setIntegrations] = useState<CensysIntegration[]>([]);
  const [loading, setLoading] = useState(true);
  const [setupOpen, setSetupOpen] = useState(false);
  const [editing, setEditing] = useState<CensysIntegration | null>(null);
  const [form, setForm] = useState<CensysFormState>(defaultCensysForm);
  const [saving, setSaving] = useState(false);
  const [busyId, setBusyId] = useState<number | null>(null);
  const [deleteTarget, setDeleteTarget] = useState<CensysIntegration | null>(null);

  useEffect(() => { load(); }, []);

  async function load() {
    setLoading(true);
    try {
      setIntegrations(await api.getCensysIntegrations());
    } catch {
      setIntegrations([]);
    } finally {
      setLoading(false);
    }
  }

  function openCreate() {
    setEditing(null);
    setForm(defaultCensysForm);
    setSetupOpen(true);
  }

  function openEdit(integration: CensysIntegration) {
    setEditing(integration);
    setForm({
      workspace_name: integration.workspace_name,
      api_key: '',
      import_vulnerabilities: integration.import_vulnerabilities,
      import_assets: integration.import_assets,
      continuous_sync_enabled: integration.continuous_sync_enabled,
      sync_interval_minutes: integration.sync_interval_minutes,
    });
    setSetupOpen(true);
  }

  async function handleSave() {
    if (!form.workspace_name.trim()) {
      toast({ title: t('integrations.workspaceNameIsRequired'), variant: 'destructive' });
      return;
    }
    if (!editing && !form.api_key.trim()) {
      toast({ title: t('integrations.apiKeyIsRequiredWhen'), variant: 'destructive' });
      return;
    }
    setSaving(true);
    try {
      if (editing) {
        await api.updateCensysIntegration(editing.id, {
          workspace_name: form.workspace_name,
          ...(form.api_key ? { api_key: form.api_key } : {}),
          import_vulnerabilities: form.import_vulnerabilities,
          import_assets: form.import_assets,
          continuous_sync_enabled: form.continuous_sync_enabled,
          sync_interval_minutes: form.sync_interval_minutes,
        });
        toast({ title: t('integrations.censysAsmConnectionUpdated') });
      } else {
        await api.createCensysIntegration({
          workspace_name: form.workspace_name,
          api_key: form.api_key,
          import_vulnerabilities: form.import_vulnerabilities,
          import_assets: form.import_assets,
          continuous_sync_enabled: form.continuous_sync_enabled,
          sync_interval_minutes: form.sync_interval_minutes,
        });
        toast({ title: t('integrations.censysAsmConnectionAdded') });
      }
      setSetupOpen(false);
      await load();
    } catch (err) {
      toast({ title: t('integrations.failedToSave'), description: getApiErrorMessage(err), variant: 'destructive' });
    } finally {
      setSaving(false);
    }
  }

  async function handleTest(integration: CensysIntegration) {
    setBusyId(integration.id);
    try {
      const result = await api.testCensysConnection(integration.id);
      toast({
        title: result.ok ? t('common.connectionOk') : t('settings.apiKeys.testFailed'),
        description: result.message,
        variant: result.ok ? undefined : 'destructive',
      });
      await load();
    } catch (err) {
      toast({ title: t('common.testFailed'), description: getApiErrorMessage(err), variant: 'destructive' });
    } finally {
      setBusyId(null);
    }
  }

  async function handleSync(integration: CensysIntegration) {
    setBusyId(integration.id);
    try {
      const result = await api.syncCensysIntegration(integration.id);
      toast({
        title: result.ok ? t('common.syncComplete') : t('common.syncFailed2'),
        description: result.message,
        variant: result.ok ? undefined : 'destructive',
      });
      await load();
    } catch (err) {
      toast({ title: t('common.syncFailed2'), description: getApiErrorMessage(err), variant: 'destructive' });
    } finally {
      setBusyId(null);
    }
  }

  async function handleDelete() {
    if (!deleteTarget) return;
    setBusyId(deleteTarget.id);
    try {
      await api.deleteCensysIntegration(deleteTarget.id);
      setDeleteTarget(null);
      toast({ title: t('integrations.censysAsmConnectionRemoved') });
      await load();
    } catch (err) {
      toast({ title: t('integrations.failedToRemove'), description: getApiErrorMessage(err), variant: 'destructive' });
    } finally {
      setBusyId(null);
    }
  }

  return (
    <Card className="border border-border">
      <CardHeader className="flex flex-row items-center gap-4 space-y-0 pb-3">
        <div className="w-10 h-10 rounded-lg bg-[#0A1F44] flex items-center justify-center shrink-0">
          <Radar className="w-5 h-5 text-[#4A90E2]" />
        </div>
        <div className="flex-1 min-w-0">
          <CardTitle className="text-base">{t('common.censysAsm')}</CardTitle>
          <CardDescription className="text-sm">
            {t('integrations.importRisksAndAssetsThat')}
          </CardDescription>
        </div>
        <div className="flex items-center gap-2 shrink-0">
          {loading ? (
            <Loader2 className="h-4 w-4 animate-spin text-muted-foreground" />
          ) : integrations.length > 0 ? (
            <Badge variant="outline" className="bg-green-500/10 text-green-400 border-green-500/30">
              <CheckCircle2 className="h-3 w-3 mr-1" />
              {t('integrations.workspace', { integrationsCount: integrations.length })}
            </Badge>
          ) : (
            <Badge variant="outline" className="text-muted-foreground">{t('common.notConfigured')}</Badge>
          )}
        </div>
      </CardHeader>

      <CardContent className="space-y-4">
        {integrations.length > 0 ? (
          <div className="space-y-3">
            {integrations.map((c) => (
              <div key={c.id} className="rounded-lg border border-border p-3 space-y-3">
                <div className="flex items-start justify-between gap-3">
                  <div className="min-w-0">
                    <div className="flex items-center gap-2">
                      <p className="font-medium text-sm truncate">{c.workspace_name}</p>
                      {!c.is_active && <Badge variant="outline" className="text-muted-foreground text-xs">{t('common.disabled')}</Badge>}
                      {c.last_test_ok === false && (
                        <Badge variant="outline" className="bg-red-500/10 text-red-400 border-red-500/30 text-xs">
                          <AlertCircle className="h-3 w-3 mr-1" />{t('common.authIssue')}
                        </Badge>
                      )}
                    </div>
                    <div className="flex flex-wrap gap-x-3 gap-y-0.5 mt-1 text-xs text-muted-foreground">
                      <span>Import: {[c.import_assets && 'Assets', c.import_vulnerabilities && 'Vulnerabilities'].filter(Boolean).join(' + ') || t('common.nothing')}</span>
                      {c.continuous_sync_enabled ? (
                        <span className="inline-flex items-center gap-1 text-green-400">
                          <RotateCw className="h-3 w-3" />
                          {t('integrations.autoSync', { value: formatCensysInterval(c.sync_interval_minutes).toLowerCase() })}
                        </span>
                      ) : (
                        <span>{t('common.autoSyncOff')}</span>
                      )}
                      {c.last_sync_at && (
                        <span>
                          {t('integrations.lastSync', { value: new Date(c.last_sync_at).toLocaleString() })}
                          {c.last_sync_ok === true && <span className="text-green-400"> {t('common.ok2')}</span>}
                          {c.last_sync_ok === false && <span className="text-red-400"> {t('common.failed3')}</span>}
                        </span>
                      )}
                      {c.continuous_sync_enabled && c.next_sync_at && (
                        <span>Next: {new Date(c.next_sync_at).toLocaleString()}</span>
                      )}
                    </div>
                    {c.last_sync_ok && c.last_sync_stats && (
                      <p className="text-xs text-muted-foreground mt-1">
                        {t('integrations.newAssetsNewRisksImported', { value: c.last_sync_stats.assets_created ?? 0, value2: c.last_sync_stats.vulns_created ?? 0 })}
                      </p>
                    )}
                    {c.last_sync_ok === false && c.last_error && (
                      <p className="text-xs text-red-400 mt-1 truncate">{c.last_error}</p>
                    )}
                  </div>
                </div>
                <div className="flex flex-wrap gap-2">
                  <Button size="sm" variant="outline" onClick={() => handleSync(c)} disabled={busyId === c.id || !c.is_active}>
                    {busyId === c.id ? <Loader2 className="h-4 w-4 animate-spin mr-2" /> : <Download className="h-4 w-4 mr-2" />}
                    {t('common.syncNow')}
                  </Button>
                  <Button size="sm" variant="outline" onClick={() => handleTest(c)} disabled={busyId === c.id}>
                    <RefreshCw className="h-4 w-4 mr-2" />{t('common.test')}
                  </Button>
                  <Button size="sm" variant="outline" onClick={() => openEdit(c)}>
                    <Settings2 className="h-4 w-4 mr-2" />{t('common.edit')}
                  </Button>
                  <Button size="sm" variant="outline" className="border-red-600/30 hover:bg-red-600/20 text-red-400" onClick={() => setDeleteTarget(c)}>
                    <Trash2 className="h-4 w-4 mr-2" />{t('common.remove')}
                  </Button>
                </div>
              </div>
            ))}
            <Button size="sm" variant="outline" onClick={openCreate}>
              <Plus className="h-4 w-4 mr-2" />{t('integrations.addAnotherWorkspace')}
            </Button>
          </div>
        ) : (
          <div className="flex flex-col sm:flex-row items-start sm:items-center gap-4">
            <p className="text-sm text-muted-foreground flex-1">
              {t('integrations.connectACensysAsmWorkspace')}
            </p>
            <Button onClick={openCreate}>
              <Plug className="h-4 w-4 mr-2" />{t('integrations.connectCensysAsm')}
            </Button>
          </div>
        )}
      </CardContent>

      {/* Setup / Edit Dialog */}
      <Dialog open={setupOpen} onOpenChange={(v) => { if (!saving) setSetupOpen(v); }}>
        <DialogContent className="max-w-lg">
          <DialogHeader>
            <DialogTitle className="flex items-center gap-2">
              <Radar className="h-5 w-5 text-[#4A90E2]" />
              {editing ? t('integrations.editCensysAsmConnection') : t('integrations.connectCensysAsm')}
            </DialogTitle>
            <DialogDescription>
              {t('integrations.eachConnectionMapsToOne')}
            </DialogDescription>
          </DialogHeader>

          <div className="space-y-4 py-2">
            <div className="space-y-1.5">
              <label className="text-sm font-medium">{t('common.workspaceName')}</label>
              <Input
                placeholder={t('common.eGProduction')}
                value={form.workspace_name}
                onChange={(e) => setForm(f => ({ ...f, workspace_name: e.target.value }))}
              />
              <p className="text-xs text-muted-foreground">{t('integrations.aLabelToIdentifyThis')}</p>
            </div>
            <div className="space-y-1.5">
              <label className="text-sm font-medium">
                {t('integrations.asmApiKey')}{editing && <span className="text-muted-foreground font-normal"> {t('integrations.leaveBlankToKeepExisting')}</span>}
              </label>
              <Input
                type="password"
                placeholder={editing ? '••••••••••••' : t('integrations.pasteYourWorkspaceApiKey')}
                value={form.api_key}
                onChange={(e) => setForm(f => ({ ...f, api_key: e.target.value }))}
              />
              <a href="https://app.censys.io/integrations" target="_blank" rel="noopener noreferrer" className="text-xs text-primary hover:underline inline-flex items-center gap-1">
                {t('integrations.getYourAsmApiKey')} <ExternalLink className="h-3 w-3" />
              </a>
            </div>
            <div className="space-y-2">
              <label className="text-sm font-medium">{t('integrations.whatToImport')}</label>
              <div className="flex items-start gap-3 rounded-lg border border-border p-3">
                <Checkbox
                  id="censys-assets"
                  checked={form.import_assets}
                  onCheckedChange={(v) => setForm(f => ({ ...f, import_assets: !!v }))}
                  className="mt-0.5 shrink-0"
                />
                <label htmlFor="censys-assets" className="text-sm cursor-pointer">
                  <span className="font-medium">{t('common.importAssets')}</span>
                  <p className="text-xs text-muted-foreground mt-0.5">{t('integrations.hostsDomainsSubdomainsAndCertificates')}</p>
                </label>
              </div>
              <div className="flex items-start gap-3 rounded-lg border border-border p-3">
                <Checkbox
                  id="censys-vulns"
                  checked={form.import_vulnerabilities}
                  onCheckedChange={(v) => setForm(f => ({ ...f, import_vulnerabilities: !!v }))}
                  className="mt-0.5 shrink-0"
                />
                <label htmlFor="censys-vulns" className="text-sm cursor-pointer">
                  <span className="font-medium">{t('common.importVulnerabilities')}</span>
                  <p className="text-xs text-muted-foreground mt-0.5">{t('integrations.risksIdentifiedByCensysAsm')}</p>
                </label>
              </div>
            </div>

            <div className="space-y-2">
              <label className="text-sm font-medium">{t('common.continuousSync')}</label>
              <div className="flex items-start gap-3 rounded-lg border border-border p-3">
                <Checkbox
                  id="censys-continuous"
                  checked={form.continuous_sync_enabled}
                  onCheckedChange={(v) => setForm(f => ({ ...f, continuous_sync_enabled: !!v }))}
                  className="mt-0.5 shrink-0"
                />
                <label htmlFor="censys-continuous" className="text-sm cursor-pointer">
                  <span className="font-medium flex items-center gap-2">
                    <RotateCw className="h-4 w-4 text-green-400" />
                    {t('integrations.automaticallyReSyncOnA')}
                  </span>
                  <p className="text-xs text-muted-foreground mt-0.5">
                    {t('integrations.keepsYourInventoryCurrentBy')}
                  </p>
                </label>
              </div>
              {form.continuous_sync_enabled && (
                <div className="space-y-1.5 pl-1">
                  <label className="text-sm font-medium">{t('common.syncFrequency')}</label>
                  <Select
                    value={String(form.sync_interval_minutes)}
                    onValueChange={(v) => setForm(f => ({ ...f, sync_interval_minutes: Number(v) }))}
                  >
                    <SelectTrigger className="w-56"><SelectValue /></SelectTrigger>
                    <SelectContent>
                      {CENSYS_SYNC_INTERVALS.map(i => (
                        <SelectItem key={i.value} value={String(i.value)}>{i.label}</SelectItem>
                      ))}
                    </SelectContent>
                  </Select>
                </div>
              )}
            </div>
          </div>

          <DialogFooter className="gap-2 pt-2 border-t border-border">
            <Button variant="outline" onClick={() => setSetupOpen(false)} disabled={saving}>{t('common.cancel')}</Button>
            <Button onClick={handleSave} disabled={saving}>
              {saving ? <Loader2 className="h-4 w-4 animate-spin mr-2" /> : null}
              {editing ? t('common.saveChanges2') : t('common.connect')}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      {/* Delete Confirmation */}
      <Dialog open={!!deleteTarget} onOpenChange={(v) => { if (!v) setDeleteTarget(null); }}>
        <DialogContent className="max-w-sm">
          <DialogHeader>
            <DialogTitle className="flex items-center gap-2 text-red-400">
              <Trash2 className="h-5 w-5" />{t('common.removeConnection')}
            </DialogTitle>
            <DialogDescription>
              {t('integrations.thisRemovesTheStoredApi')} <strong>{deleteTarget?.workspace_name}</strong>{t('integrations.assetsAndFindingsAlreadyImported')}
            </DialogDescription>
          </DialogHeader>
          <DialogFooter className="gap-2">
            <Button variant="outline" onClick={() => setDeleteTarget(null)}>{t('common.cancel')}</Button>
            <Button variant="destructive" onClick={handleDelete} disabled={busyId === deleteTarget?.id}>
              {busyId === deleteTarget?.id ? <Loader2 className="h-4 w-4 animate-spin mr-2" /> : null}
              {t('common.remove')}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </Card>
  );
}

interface HackerOneFormState {
  connection_name: string;
  api_identifier: string;
  api_token: string;
  import_vulnerabilities: boolean;
  import_scopes: boolean;
  continuous_sync_enabled: boolean;
  sync_interval_minutes: number;
}

const defaultHackerOneForm: HackerOneFormState = {
  connection_name: '',
  api_identifier: '',
  api_token: '',
  import_vulnerabilities: true,
  import_scopes: true,
  continuous_sync_enabled: false,
  sync_interval_minutes: 360,
};

const HACKERONE_SYNC_INTERVALS: { value: number; label: string }[] = [
  { value: 60, get label() { return tr('common.everyHour'); } },
  { value: 360, get label() { return tr('integrations.every6Hours'); } },
  { value: 720, get label() { return tr('integrations.every12Hours'); } },
  { value: 1440, get label() { return tr('integrations.every24Hours'); } },
];

function formatHackerOneInterval(minutes: number): string {
  const match = HACKERONE_SYNC_INTERVALS.find(i => i.value === minutes);
  if (match) return match.label;
  if (minutes % 1440 === 0) return `Every ${minutes / 1440} day(s)`;
  if (minutes % 60 === 0) return `Every ${minutes / 60} hour(s)`;
  return `Every ${minutes} min`;
}

function HackerOneSection() {
  const { t } = useI18n();
  const { toast } = useToast();
  const [integrations, setIntegrations] = useState<HackerOneIntegration[]>([]);
  const [loading, setLoading] = useState(true);
  const [setupOpen, setSetupOpen] = useState(false);
  const [editing, setEditing] = useState<HackerOneIntegration | null>(null);
  const [form, setForm] = useState<HackerOneFormState>(defaultHackerOneForm);
  const [saving, setSaving] = useState(false);
  const [busyId, setBusyId] = useState<number | null>(null);
  const [deleteTarget, setDeleteTarget] = useState<HackerOneIntegration | null>(null);

  useEffect(() => { load(); }, []);

  async function load() {
    setLoading(true);
    try {
      setIntegrations(await api.getHackerOneIntegrations());
    } catch {
      setIntegrations([]);
    } finally {
      setLoading(false);
    }
  }

  function openCreate() {
    setEditing(null);
    setForm(defaultHackerOneForm);
    setSetupOpen(true);
  }

  function openEdit(integration: HackerOneIntegration) {
    setEditing(integration);
    setForm({
      connection_name: integration.connection_name,
      api_identifier: integration.api_identifier,
      api_token: '',
      import_vulnerabilities: integration.import_vulnerabilities,
      import_scopes: integration.import_scopes,
      continuous_sync_enabled: integration.continuous_sync_enabled,
      sync_interval_minutes: integration.sync_interval_minutes,
    });
    setSetupOpen(true);
  }

  async function handleSave() {
    if (!form.connection_name.trim()) {
      toast({ title: t('integrations.connectionNameIsRequired'), variant: 'destructive' });
      return;
    }
    if (!form.api_identifier.trim()) {
      toast({ title: t('integrations.apiIdentifierIsRequired'), variant: 'destructive' });
      return;
    }
    if (!editing && !form.api_token.trim()) {
      toast({ title: t('integrations.apiTokenIsRequiredWhen'), variant: 'destructive' });
      return;
    }
    setSaving(true);
    try {
      if (editing) {
        await api.updateHackerOneIntegration(editing.id, {
          connection_name: form.connection_name,
          api_identifier: form.api_identifier,
          ...(form.api_token ? { api_token: form.api_token } : {}),
          import_vulnerabilities: form.import_vulnerabilities,
          import_scopes: form.import_scopes,
          continuous_sync_enabled: form.continuous_sync_enabled,
          sync_interval_minutes: form.sync_interval_minutes,
        });
        toast({ title: t('integrations.hackeroneConnectionUpdated') });
      } else {
        await api.createHackerOneIntegration({
          connection_name: form.connection_name,
          api_identifier: form.api_identifier,
          api_token: form.api_token,
          import_vulnerabilities: form.import_vulnerabilities,
          import_scopes: form.import_scopes,
          continuous_sync_enabled: form.continuous_sync_enabled,
          sync_interval_minutes: form.sync_interval_minutes,
        });
        toast({ title: t('integrations.hackeroneConnectionAdded') });
      }
      setSetupOpen(false);
      await load();
    } catch (err) {
      toast({ title: t('integrations.failedToSave'), description: getApiErrorMessage(err), variant: 'destructive' });
    } finally {
      setSaving(false);
    }
  }

  async function handleTest(integration: HackerOneIntegration) {
    setBusyId(integration.id);
    try {
      const result = await api.testHackerOneConnection(integration.id);
      toast({
        title: result.ok ? t('common.connectionOk') : t('settings.apiKeys.testFailed'),
        description: result.message,
        variant: result.ok ? undefined : 'destructive',
      });
      await load();
    } catch (err) {
      toast({ title: t('common.testFailed'), description: getApiErrorMessage(err), variant: 'destructive' });
    } finally {
      setBusyId(null);
    }
  }

  async function handleSync(integration: HackerOneIntegration) {
    setBusyId(integration.id);
    try {
      const result = await api.syncHackerOneIntegration(integration.id);
      toast({
        title: result.ok ? t('common.syncComplete') : t('common.syncFailed2'),
        description: result.message,
        variant: result.ok ? undefined : 'destructive',
      });
      await load();
    } catch (err) {
      toast({ title: t('common.syncFailed2'), description: getApiErrorMessage(err), variant: 'destructive' });
    } finally {
      setBusyId(null);
    }
  }

  async function handleDelete() {
    if (!deleteTarget) return;
    setBusyId(deleteTarget.id);
    try {
      await api.deleteHackerOneIntegration(deleteTarget.id);
      setDeleteTarget(null);
      toast({ title: t('integrations.hackeroneConnectionRemoved') });
      await load();
    } catch (err) {
      toast({ title: t('integrations.failedToRemove'), description: getApiErrorMessage(err), variant: 'destructive' });
    } finally {
      setBusyId(null);
    }
  }

  return (
    <Card className="border border-border">
      <CardHeader className="flex flex-row items-center gap-4 space-y-0 pb-3">
        <div className="w-10 h-10 rounded-lg bg-[#494649] flex items-center justify-center shrink-0">
          <Bug className="w-5 h-5 text-white" />
        </div>
        <div className="flex-1 min-w-0">
          <CardTitle className="text-base">{t('common.hackerone')}</CardTitle>
          <CardDescription className="text-sm">
            {t('integrations.importBugBountyReportsAs')}
          </CardDescription>
        </div>
        <div className="flex items-center gap-2 shrink-0">
          {loading ? (
            <Loader2 className="h-4 w-4 animate-spin text-muted-foreground" />
          ) : integrations.length > 0 ? (
            <Badge variant="outline" className="bg-green-500/10 text-green-400 border-green-500/30">
              <CheckCircle2 className="h-3 w-3 mr-1" />
              {t('integrations.connection', { integrationsCount: integrations.length })}
            </Badge>
          ) : (
            <Badge variant="outline" className="text-muted-foreground">{t('common.notConfigured')}</Badge>
          )}
        </div>
      </CardHeader>

      <CardContent className="space-y-4">
        {integrations.length > 0 ? (
          <div className="space-y-3">
            {integrations.map((c) => (
              <div key={c.id} className="rounded-lg border border-border p-3 space-y-3">
                <div className="flex items-start justify-between gap-3">
                  <div className="min-w-0">
                    <div className="flex items-center gap-2">
                      <p className="font-medium text-sm truncate">{c.connection_name}</p>
                      {!c.is_active && <Badge variant="outline" className="text-muted-foreground text-xs">{t('common.disabled')}</Badge>}
                      {c.last_test_ok === false && (
                        <Badge variant="outline" className="bg-red-500/10 text-red-400 border-red-500/30 text-xs">
                          <AlertCircle className="h-3 w-3 mr-1" />{t('common.authIssue')}
                        </Badge>
                      )}
                    </div>
                    <div className="flex flex-wrap gap-x-3 gap-y-0.5 mt-1 text-xs text-muted-foreground">
                      <span>{t('integrations.apiId', { api_identifier: c.api_identifier })}</span>
                      <span>Import: {[c.import_scopes && 'Scopes', c.import_vulnerabilities && 'Reports'].filter(Boolean).join(' + ') || t('common.nothing')}</span>
                      {c.continuous_sync_enabled ? (
                        <span className="inline-flex items-center gap-1 text-green-400">
                          <RotateCw className="h-3 w-3" />
                          {t('integrations.autoSync', { value: formatHackerOneInterval(c.sync_interval_minutes).toLowerCase() })}
                        </span>
                      ) : (
                        <span>{t('common.autoSyncOff')}</span>
                      )}
                      {c.last_sync_at && (
                        <span>
                          {t('integrations.lastSync', { value: new Date(c.last_sync_at).toLocaleString() })}
                          {c.last_sync_ok === true && <span className="text-green-400"> {t('common.ok2')}</span>}
                          {c.last_sync_ok === false && <span className="text-red-400"> {t('common.failed3')}</span>}
                        </span>
                      )}
                      {c.continuous_sync_enabled && c.next_sync_at && (
                        <span>Next: {new Date(c.next_sync_at).toLocaleString()}</span>
                      )}
                    </div>
                    {c.last_sync_ok && c.last_sync_stats && (
                      <p className="text-xs text-muted-foreground mt-1">
                        {t('integrations.newAssetsNewReports', { value: c.last_sync_stats.assets_created ?? 0, value2: c.last_sync_stats.vulns_created ?? 0 })}
                        {typeof c.last_sync_stats.programs_seen === 'number' && (
                          <> {t('integrations.acrossProgramS', { programs_seen: c.last_sync_stats.programs_seen })}</>
                        )}.
                      </p>
                    )}
                    {c.last_sync_ok === false && c.last_error && (
                      <p className="text-xs text-red-400 mt-1 truncate">{c.last_error}</p>
                    )}
                  </div>
                </div>
                <div className="flex flex-wrap gap-2">
                  <Button size="sm" variant="outline" onClick={() => handleSync(c)} disabled={busyId === c.id || !c.is_active}>
                    {busyId === c.id ? <Loader2 className="h-4 w-4 animate-spin mr-2" /> : <Download className="h-4 w-4 mr-2" />}
                    {t('common.syncNow')}
                  </Button>
                  <Button size="sm" variant="outline" onClick={() => handleTest(c)} disabled={busyId === c.id}>
                    <RefreshCw className="h-4 w-4 mr-2" />{t('common.test')}
                  </Button>
                  <Button size="sm" variant="outline" onClick={() => openEdit(c)}>
                    <Settings2 className="h-4 w-4 mr-2" />{t('common.edit')}
                  </Button>
                  <Button size="sm" variant="outline" className="border-red-600/30 hover:bg-red-600/20 text-red-400" onClick={() => setDeleteTarget(c)}>
                    <Trash2 className="h-4 w-4 mr-2" />{t('common.remove')}
                  </Button>
                </div>
              </div>
            ))}
            <Button size="sm" variant="outline" onClick={openCreate}>
              <Plus className="h-4 w-4 mr-2" />{t('integrations.addAnotherConnection')}
            </Button>
          </div>
        ) : (
          <div className="flex flex-col sm:flex-row items-start sm:items-center gap-4">
            <p className="text-sm text-muted-foreground flex-1">
              {t('integrations.connectHackeroneToIngestResearcher')}
            </p>
            <Button onClick={openCreate}>
              <Plug className="h-4 w-4 mr-2" />{t('common.connectHackerone')}
            </Button>
          </div>
        )}
      </CardContent>

      <Dialog open={setupOpen} onOpenChange={(v) => { if (!saving) setSetupOpen(v); }}>
        <DialogContent className="max-w-lg">
          <DialogHeader>
            <DialogTitle className="flex items-center gap-2">
              <Bug className="h-5 w-5" />
              {editing ? t('integrations.editHackeroneConnection') : t('common.connectHackerone')}
            </DialogTitle>
            <DialogDescription>
              {t('integrations.createAnApiTokenIn')}
            </DialogDescription>
          </DialogHeader>

          <div className="space-y-4 py-2">
            <div className="space-y-1.5">
              <label className="text-sm font-medium">{t('common.connectionName')}</label>
              <Input
                placeholder={t('common.eGProduction')}
                value={form.connection_name}
                onChange={(e) => setForm(f => ({ ...f, connection_name: e.target.value }))}
              />
              <p className="text-xs text-muted-foreground">{t('integrations.aLabelToIdentifyThis')}</p>
            </div>
            <div className="space-y-1.5">
              <label className="text-sm font-medium">{t('common.apiIdentifier')}</label>
              <Input
                placeholder={t('integrations.yourHackeroneApiIdentifier')}
                value={form.api_identifier}
                onChange={(e) => setForm(f => ({ ...f, api_identifier: e.target.value }))}
                autoComplete="username"
              />
            </div>
            <div className="space-y-1.5">
              <label className="text-sm font-medium">
                {t('common.apiToken')}{editing && <span className="text-muted-foreground font-normal"> {t('integrations.leaveBlankToKeepExisting')}</span>}
              </label>
              <Input
                type="password"
                placeholder={editing ? '••••••••••••' : t('integrations.pasteYourApiToken')}
                value={form.api_token}
                onChange={(e) => setForm(f => ({ ...f, api_token: e.target.value }))}
                autoComplete="current-password"
              />
              <a href="https://hackerone.com/settings/api_token/edit" target="_blank" rel="noopener noreferrer" className="text-xs text-primary hover:underline inline-flex items-center gap-1">
                {t('integrations.getYourApiToken')} <ExternalLink className="h-3 w-3" />
              </a>
            </div>
            <div className="space-y-2">
              <label className="text-sm font-medium">{t('integrations.whatToImport')}</label>
              <div className="flex items-start gap-3 rounded-lg border border-border p-3">
                <Checkbox
                  id="h1-scopes"
                  checked={form.import_scopes}
                  onCheckedChange={(v) => setForm(f => ({ ...f, import_scopes: !!v }))}
                  className="mt-0.5 shrink-0"
                />
                <label htmlFor="h1-scopes" className="text-sm cursor-pointer">
                  <span className="font-medium">{t('integrations.importProgramScopes')}</span>
                  <p className="text-xs text-muted-foreground mt-0.5">{t('integrations.eligibleUrlsDomainsIpsAnd')}</p>
                </label>
              </div>
              <div className="flex items-start gap-3 rounded-lg border border-border p-3">
                <Checkbox
                  id="h1-vulns"
                  checked={form.import_vulnerabilities}
                  onCheckedChange={(v) => setForm(f => ({ ...f, import_vulnerabilities: !!v }))}
                  className="mt-0.5 shrink-0"
                />
                <label htmlFor="h1-vulns" className="text-sm cursor-pointer">
                  <span className="font-medium">{t('integrations.importVulnerabilityReports')}</span>
                  <p className="text-xs text-muted-foreground mt-0.5">{t('integrations.bugBountyFindingsWithSeverity')}</p>
                </label>
              </div>
            </div>

            <div className="space-y-2">
              <label className="text-sm font-medium">{t('common.continuousSync')}</label>
              <div className="flex items-start gap-3 rounded-lg border border-border p-3">
                <Checkbox
                  id="h1-continuous"
                  checked={form.continuous_sync_enabled}
                  onCheckedChange={(v) => setForm(f => ({ ...f, continuous_sync_enabled: !!v }))}
                  className="mt-0.5 shrink-0"
                />
                <label htmlFor="h1-continuous" className="text-sm cursor-pointer">
                  <span className="font-medium flex items-center gap-2">
                    <RotateCw className="h-4 w-4 text-green-400" />
                    {t('integrations.automaticallyReSyncOnA')}
                  </span>
                  <p className="text-xs text-muted-foreground mt-0.5">
                    {t('integrations.keepsFindingsCurrentByPulling')}
                  </p>
                </label>
              </div>
              {form.continuous_sync_enabled && (
                <div className="space-y-1.5 pl-1">
                  <label className="text-sm font-medium">{t('common.syncFrequency')}</label>
                  <Select
                    value={String(form.sync_interval_minutes)}
                    onValueChange={(v) => setForm(f => ({ ...f, sync_interval_minutes: Number(v) }))}
                  >
                    <SelectTrigger className="w-56"><SelectValue /></SelectTrigger>
                    <SelectContent>
                      {HACKERONE_SYNC_INTERVALS.map(i => (
                        <SelectItem key={i.value} value={String(i.value)}>{i.label}</SelectItem>
                      ))}
                    </SelectContent>
                  </Select>
                </div>
              )}
            </div>
          </div>

          <DialogFooter className="gap-2 pt-2 border-t border-border">
            <Button variant="outline" onClick={() => setSetupOpen(false)} disabled={saving}>{t('common.cancel')}</Button>
            <Button onClick={handleSave} disabled={saving}>
              {saving ? <Loader2 className="h-4 w-4 animate-spin mr-2" /> : null}
              {editing ? t('common.saveChanges2') : t('common.connect')}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      <Dialog open={!!deleteTarget} onOpenChange={(v) => { if (!v) setDeleteTarget(null); }}>
        <DialogContent className="max-w-sm">
          <DialogHeader>
            <DialogTitle className="flex items-center gap-2 text-red-400">
              <Trash2 className="h-5 w-5" />{t('common.removeConnection')}
            </DialogTitle>
            <DialogDescription>
              {t('integrations.thisRemovesTheStoredHackerone')} <strong>{deleteTarget?.connection_name}</strong>{t('integrations.assetsAndFindingsAlreadyImported')}
            </DialogDescription>
          </DialogHeader>
          <DialogFooter className="gap-2">
            <Button variant="outline" onClick={() => setDeleteTarget(null)}>{t('common.cancel')}</Button>
            <Button variant="destructive" onClick={handleDelete} disabled={busyId === deleteTarget?.id}>
              {busyId === deleteTarget?.id ? <Loader2 className="h-4 w-4 animate-spin mr-2" /> : null}
              {t('common.remove')}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </Card>
  );
}

interface AkamaiFormState {
  connection_name: string;
  api_host: string;
  client_token: string;
  client_secret: string;
  access_token: string;
  import_configurations: boolean;
  import_hostnames: boolean;
  continuous_sync_enabled: boolean;
  sync_interval_minutes: number;
}

const defaultAkamaiForm: AkamaiFormState = {
  connection_name: '',
  api_host: '',
  client_token: '',
  client_secret: '',
  access_token: '',
  import_configurations: true,
  import_hostnames: true,
  continuous_sync_enabled: false,
  sync_interval_minutes: 360,
};

const AKAMAI_SYNC_INTERVALS: { value: number; label: string }[] = [
  { value: 60, get label() { return tr('common.everyHour'); } },
  { value: 360, get label() { return tr('integrations.every6Hours'); } },
  { value: 720, get label() { return tr('integrations.every12Hours'); } },
  { value: 1440, get label() { return tr('integrations.every24Hours'); } },
];

function formatAkamaiInterval(minutes: number): string {
  const match = AKAMAI_SYNC_INTERVALS.find(i => i.value === minutes);
  if (match) return match.label;
  if (minutes % 1440 === 0) return `Every ${minutes / 1440} day(s)`;
  if (minutes % 60 === 0) return `Every ${minutes / 60} hour(s)`;
  return `Every ${minutes} min`;
}

function AkamaiSection() {
  const { t } = useI18n();
  const { toast } = useToast();
  const [integrations, setIntegrations] = useState<AkamaiIntegration[]>([]);
  const [loading, setLoading] = useState(true);
  const [setupOpen, setSetupOpen] = useState(false);
  const [editing, setEditing] = useState<AkamaiIntegration | null>(null);
  const [form, setForm] = useState<AkamaiFormState>(defaultAkamaiForm);
  const [saving, setSaving] = useState(false);
  const [busyId, setBusyId] = useState<number | null>(null);
  const [deleteTarget, setDeleteTarget] = useState<AkamaiIntegration | null>(null);

  useEffect(() => { load(); }, []);

  async function load() {
    setLoading(true);
    try {
      setIntegrations(await api.getAkamaiIntegrations());
    } catch {
      setIntegrations([]);
    } finally {
      setLoading(false);
    }
  }

  function openCreate() {
    setEditing(null);
    setForm(defaultAkamaiForm);
    setSetupOpen(true);
  }

  function openEdit(integration: AkamaiIntegration) {
    setEditing(integration);
    setForm({
      connection_name: integration.connection_name,
      api_host: integration.api_host,
      client_token: '',
      client_secret: '',
      access_token: '',
      import_configurations: integration.import_configurations,
      import_hostnames: integration.import_hostnames,
      continuous_sync_enabled: integration.continuous_sync_enabled,
      sync_interval_minutes: integration.sync_interval_minutes,
    });
    setSetupOpen(true);
  }

  async function handleSave() {
    if (!form.connection_name.trim()) {
      toast({ title: t('integrations.connectionNameIsRequired'), variant: 'destructive' });
      return;
    }
    if (!form.api_host.trim()) {
      toast({ title: t('integrations.apiHostIsRequired'), variant: 'destructive' });
      return;
    }
    if (!editing && (!form.client_token.trim() || !form.client_secret.trim() || !form.access_token.trim())) {
      toast({ title: t('integrations.allEdgegridCredentialFieldsAre'), variant: 'destructive' });
      return;
    }
    setSaving(true);
    try {
      if (editing) {
        await api.updateAkamaiIntegration(editing.id, {
          connection_name: form.connection_name,
          api_host: form.api_host,
          ...(form.client_token ? { client_token: form.client_token } : {}),
          ...(form.client_secret ? { client_secret: form.client_secret } : {}),
          ...(form.access_token ? { access_token: form.access_token } : {}),
          import_configurations: form.import_configurations,
          import_hostnames: form.import_hostnames,
          continuous_sync_enabled: form.continuous_sync_enabled,
          sync_interval_minutes: form.sync_interval_minutes,
        });
        toast({ title: t('integrations.akamaiWafConnectionUpdated') });
      } else {
        await api.createAkamaiIntegration({
          connection_name: form.connection_name,
          api_host: form.api_host,
          client_token: form.client_token,
          client_secret: form.client_secret,
          access_token: form.access_token,
          import_configurations: form.import_configurations,
          import_hostnames: form.import_hostnames,
          continuous_sync_enabled: form.continuous_sync_enabled,
          sync_interval_minutes: form.sync_interval_minutes,
        });
        toast({ title: t('integrations.akamaiWafConnectionAdded') });
      }
      setSetupOpen(false);
      await load();
    } catch (err) {
      toast({ title: t('integrations.failedToSave'), description: getApiErrorMessage(err), variant: 'destructive' });
    } finally {
      setSaving(false);
    }
  }

  async function handleTest(integration: AkamaiIntegration) {
    setBusyId(integration.id);
    try {
      const result = await api.testAkamaiConnection(integration.id);
      toast({
        title: result.ok ? t('common.connectionOk') : t('settings.apiKeys.testFailed'),
        description: result.message,
        variant: result.ok ? undefined : 'destructive',
      });
      await load();
    } catch (err) {
      toast({ title: t('common.testFailed'), description: getApiErrorMessage(err), variant: 'destructive' });
    } finally {
      setBusyId(null);
    }
  }

  async function handleSync(integration: AkamaiIntegration) {
    setBusyId(integration.id);
    try {
      const result = await api.syncAkamaiIntegration(integration.id);
      toast({
        title: result.ok ? t('common.syncComplete') : t('common.syncFailed2'),
        description: result.message,
        variant: result.ok ? undefined : 'destructive',
      });
      await load();
    } catch (err) {
      toast({ title: t('common.syncFailed2'), description: getApiErrorMessage(err), variant: 'destructive' });
    } finally {
      setBusyId(null);
    }
  }

  async function handleDelete() {
    if (!deleteTarget) return;
    setBusyId(deleteTarget.id);
    try {
      await api.deleteAkamaiIntegration(deleteTarget.id);
      setDeleteTarget(null);
      toast({ title: t('integrations.akamaiWafConnectionRemoved') });
      await load();
    } catch (err) {
      toast({ title: t('integrations.failedToRemove'), description: getApiErrorMessage(err), variant: 'destructive' });
    } finally {
      setBusyId(null);
    }
  }

  return (
    <Card className="border border-border">
      <CardHeader className="flex flex-row items-center gap-4 space-y-0 pb-3">
        <div className="w-10 h-10 rounded-lg bg-[#0096D6]/15 flex items-center justify-center shrink-0">
          <Shield className="w-5 h-5 text-[#0096D6]" />
        </div>
        <div className="flex-1 min-w-0">
          <CardTitle className="text-base">{t('common.akamaiWaf')}</CardTitle>
          <CardDescription className="text-sm">
            {t('integrations.importApplicationSecurityConfigurationsPolicies')}
          </CardDescription>
        </div>
        <div className="flex items-center gap-2 shrink-0">
          {loading ? (
            <Loader2 className="h-4 w-4 animate-spin text-muted-foreground" />
          ) : integrations.length > 0 ? (
            <Badge variant="outline" className="bg-green-500/10 text-green-400 border-green-500/30">
              <CheckCircle2 className="h-3 w-3 mr-1" />
              {t('integrations.connection', { integrationsCount: integrations.length })}
            </Badge>
          ) : (
            <Badge variant="outline" className="text-muted-foreground">{t('common.notConfigured')}</Badge>
          )}
        </div>
      </CardHeader>

      <CardContent className="space-y-4">
        {integrations.length > 0 ? (
          <div className="space-y-3">
            {integrations.map((c) => (
              <div key={c.id} className="rounded-lg border border-border p-3 space-y-3">
                <div className="flex items-start justify-between gap-3">
                  <div className="min-w-0">
                    <div className="flex items-center gap-2">
                      <p className="font-medium text-sm truncate">{c.connection_name}</p>
                      {!c.is_active && <Badge variant="outline" className="text-muted-foreground text-xs">{t('common.disabled')}</Badge>}
                      {c.last_test_ok === false && (
                        <Badge variant="outline" className="bg-red-500/10 text-red-400 border-red-500/30 text-xs">
                          <AlertCircle className="h-3 w-3 mr-1" />{t('common.authIssue')}
                        </Badge>
                      )}
                    </div>
                    <div className="flex flex-wrap gap-x-3 gap-y-0.5 mt-1 text-xs text-muted-foreground">
                      <span className="font-mono">{c.api_host}</span>
                      <span>Import: {[c.import_configurations && 'Configs', c.import_hostnames && 'Hostnames'].filter(Boolean).join(' + ') || t('common.nothing')}</span>
                      {c.continuous_sync_enabled ? (
                        <span className="inline-flex items-center gap-1 text-green-400">
                          <RotateCw className="h-3 w-3" />
                          {t('integrations.autoSync', { value: formatAkamaiInterval(c.sync_interval_minutes).toLowerCase() })}
                        </span>
                      ) : (
                        <span>{t('common.autoSyncOff')}</span>
                      )}
                      {c.last_sync_at && (
                        <span>
                          {t('integrations.lastSync', { value: new Date(c.last_sync_at).toLocaleString() })}
                          {c.last_sync_ok === true && <span className="text-green-400"> {t('common.ok2')}</span>}
                          {c.last_sync_ok === false && <span className="text-red-400"> {t('common.failed3')}</span>}
                        </span>
                      )}
                      {c.continuous_sync_enabled && c.next_sync_at && (
                        <span>Next: {new Date(c.next_sync_at).toLocaleString()}</span>
                      )}
                    </div>
                    {c.last_sync_ok && c.last_sync_stats && (
                      <p className="text-xs text-muted-foreground mt-1">
                        {t('integrations.newAssetsConfigsPoliciesHostnames', { value: c.last_sync_stats.assets_created ?? 0, value2: c.last_sync_stats.configs_seen ?? 0, value3: c.last_sync_stats.policies_seen ?? 0, value4: c.last_sync_stats.hostnames_seen ?? 0 })}
                      </p>
                    )}
                    {c.last_sync_ok === false && c.last_error && (
                      <p className="text-xs text-red-400 mt-1 truncate">{c.last_error}</p>
                    )}
                  </div>
                </div>
                <div className="flex flex-wrap gap-2">
                  <Button size="sm" variant="outline" onClick={() => handleSync(c)} disabled={busyId === c.id || !c.is_active}>
                    {busyId === c.id ? <Loader2 className="h-4 w-4 animate-spin mr-2" /> : <Download className="h-4 w-4 mr-2" />}
                    {t('common.syncNow')}
                  </Button>
                  <Button size="sm" variant="outline" onClick={() => handleTest(c)} disabled={busyId === c.id}>
                    <RefreshCw className="h-4 w-4 mr-2" />{t('common.test')}
                  </Button>
                  <Button size="sm" variant="outline" onClick={() => openEdit(c)}>
                    <Settings2 className="h-4 w-4 mr-2" />{t('common.edit')}
                  </Button>
                  <Button size="sm" variant="outline" className="border-red-600/30 hover:bg-red-600/20 text-red-400" onClick={() => setDeleteTarget(c)}>
                    <Trash2 className="h-4 w-4 mr-2" />{t('common.remove')}
                  </Button>
                </div>
              </div>
            ))}
            <Button size="sm" variant="outline" onClick={openCreate}>
              <Plus className="h-4 w-4 mr-2" />{t('integrations.addAnotherConnection')}
            </Button>
          </div>
        ) : (
          <div className="flex flex-col sm:flex-row items-start sm:items-center gap-4">
            <p className="text-sm text-muted-foreground flex-1">
              {t('integrations.connectAkamaiApplicationSecurityKona')}
            </p>
            <Button onClick={openCreate}>
              <Plug className="h-4 w-4 mr-2" />{t('integrations.connectAkamaiWaf')}
            </Button>
          </div>
        )}
      </CardContent>

      <Dialog open={setupOpen} onOpenChange={(v) => { if (!saving) setSetupOpen(v); }}>
        <DialogContent className="max-w-lg max-h-[90vh] overflow-y-auto">
          <DialogHeader>
            <DialogTitle className="flex items-center gap-2">
              <Shield className="h-5 w-5 text-[#0096D6]" />
              {editing ? t('integrations.editAkamaiWafConnection') : t('integrations.connectAkamaiWaf')}
            </DialogTitle>
            <DialogDescription>
              {t('integrations.enterEdgegridCredentialsWithRead')}
            </DialogDescription>
          </DialogHeader>

          <div className="space-y-4 py-2">
            <div className="space-y-1.5">
              <label className="text-sm font-medium">{t('common.connectionName')}</label>
              <Input
                placeholder={t('common.eGProduction')}
                value={form.connection_name}
                onChange={(e) => setForm(f => ({ ...f, connection_name: e.target.value }))}
              />
            </div>
            <div className="space-y-1.5">
              <label className="text-sm font-medium">{t('common.apiHost')}</label>
              <Input
                placeholder="akab-xxxxx.luna.akamaiapis.net"
                value={form.api_host}
                onChange={(e) => setForm(f => ({ ...f, api_host: e.target.value }))}
              />
              <p className="text-xs text-muted-foreground">{t('integrations.hostnameOnlyDoNotInclude')}</p>
            </div>
            <div className="space-y-1.5">
              <label className="text-sm font-medium">
                {t('common.clientToken')}{editing && <span className="text-muted-foreground font-normal"> {t('integrations.leaveBlankToKeep')}</span>}
              </label>
              <Input
                type="password"
                placeholder={editing ? '••••••••••••' : t('integrations.edgegridClientToken')}
                value={form.client_token}
                onChange={(e) => setForm(f => ({ ...f, client_token: e.target.value }))}
              />
            </div>
            <div className="space-y-1.5">
              <label className="text-sm font-medium">
                {t('common.clientSecret')}{editing && <span className="text-muted-foreground font-normal"> {t('integrations.leaveBlankToKeep')}</span>}
              </label>
              <Input
                type="password"
                placeholder={editing ? '••••••••••••' : t('integrations.edgegridClientSecret')}
                value={form.client_secret}
                onChange={(e) => setForm(f => ({ ...f, client_secret: e.target.value }))}
              />
            </div>
            <div className="space-y-1.5">
              <label className="text-sm font-medium">
                {t('common.accessToken')}{editing && <span className="text-muted-foreground font-normal"> {t('integrations.leaveBlankToKeep')}</span>}
              </label>
              <Input
                type="password"
                placeholder={editing ? '••••••••••••' : t('integrations.edgegridAccessToken')}
                value={form.access_token}
                onChange={(e) => setForm(f => ({ ...f, access_token: e.target.value }))}
              />
              <a
                href="https://techdocs.akamai.com/developer/docs/set-up-authentication-credentials"
                target="_blank"
                rel="noopener noreferrer"
                className="text-xs text-primary hover:underline inline-flex items-center gap-1"
              >
                {t('integrations.createEdgegridCredentials')} <ExternalLink className="h-3 w-3" />
              </a>
            </div>

            <div className="space-y-2">
              <label className="text-sm font-medium">{t('integrations.whatToImport')}</label>
              <div className="flex items-start gap-3 rounded-lg border border-border p-3">
                <Checkbox
                  id="akamai-configs"
                  checked={form.import_configurations}
                  onCheckedChange={(v) => setForm(f => ({ ...f, import_configurations: !!v }))}
                  className="mt-0.5 shrink-0"
                />
                <label htmlFor="akamai-configs" className="text-sm cursor-pointer">
                  <span className="font-medium">{t('integrations.importSecurityConfigurations')}</span>
                  <p className="text-xs text-muted-foreground mt-0.5">
                    {t('integrations.eachAppsecConfigWithPolicies')}
                  </p>
                </label>
              </div>
              <div className="flex items-start gap-3 rounded-lg border border-border p-3">
                <Checkbox
                  id="akamai-hostnames"
                  checked={form.import_hostnames}
                  onCheckedChange={(v) => setForm(f => ({ ...f, import_hostnames: !!v }))}
                  className="mt-0.5 shrink-0"
                />
                <label htmlFor="akamai-hostnames" className="text-sm cursor-pointer">
                  <span className="font-medium">{t('integrations.importProtectedHostnames')}</span>
                  <p className="text-xs text-muted-foreground mt-0.5">
                    {t('integrations.hostnamesCoveredByYourWaf')}
                  </p>
                </label>
              </div>
            </div>

            <div className="space-y-2">
              <label className="text-sm font-medium">{t('common.continuousSync')}</label>
              <div className="flex items-start gap-3 rounded-lg border border-border p-3">
                <Checkbox
                  id="akamai-continuous"
                  checked={form.continuous_sync_enabled}
                  onCheckedChange={(v) => setForm(f => ({ ...f, continuous_sync_enabled: !!v }))}
                  className="mt-0.5 shrink-0"
                />
                <label htmlFor="akamai-continuous" className="text-sm cursor-pointer">
                  <span className="font-medium flex items-center gap-2">
                    <RotateCw className="h-4 w-4 text-green-400" />
                    {t('integrations.automaticallyReSyncOnA')}
                  </span>
                  <p className="text-xs text-muted-foreground mt-0.5">
                    {t('integrations.keepsWafCoverageAndProtected')}
                  </p>
                </label>
              </div>
              {form.continuous_sync_enabled && (
                <div className="space-y-1.5 pl-1">
                  <label className="text-sm font-medium">{t('common.syncFrequency')}</label>
                  <Select
                    value={String(form.sync_interval_minutes)}
                    onValueChange={(v) => setForm(f => ({ ...f, sync_interval_minutes: Number(v) }))}
                  >
                    <SelectTrigger className="w-56"><SelectValue /></SelectTrigger>
                    <SelectContent>
                      {AKAMAI_SYNC_INTERVALS.map(i => (
                        <SelectItem key={i.value} value={String(i.value)}>{i.label}</SelectItem>
                      ))}
                    </SelectContent>
                  </Select>
                </div>
              )}
            </div>
          </div>

          <DialogFooter className="gap-2 pt-2 border-t border-border">
            <Button variant="outline" onClick={() => setSetupOpen(false)} disabled={saving}>{t('common.cancel')}</Button>
            <Button onClick={handleSave} disabled={saving}>
              {saving ? <Loader2 className="h-4 w-4 animate-spin mr-2" /> : null}
              {editing ? t('common.saveChanges2') : t('common.connect')}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      <Dialog open={!!deleteTarget} onOpenChange={(v) => { if (!v) setDeleteTarget(null); }}>
        <DialogContent className="max-w-sm">
          <DialogHeader>
            <DialogTitle className="flex items-center gap-2 text-red-400">
              <Trash2 className="h-5 w-5" />{t('common.removeConnection')}
            </DialogTitle>
            <DialogDescription>
              {t('integrations.thisRemovesTheStoredEdgegrid')} <strong>{deleteTarget?.connection_name}</strong>{t('integrations.assetsAlreadyImportedAreKept')}
            </DialogDescription>
          </DialogHeader>
          <DialogFooter className="gap-2">
            <Button variant="outline" onClick={() => setDeleteTarget(null)}>{t('common.cancel')}</Button>
            <Button variant="destructive" onClick={handleDelete} disabled={busyId === deleteTarget?.id}>
              {busyId === deleteTarget?.id ? <Loader2 className="h-4 w-4 animate-spin mr-2" /> : null}
              {t('common.remove')}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </Card>
  );
}

interface PanoramaFormState {
  name: string;
  connection_mode: 'api' | 'config_export';
  panorama_host: string;
  api_key: string;
  device_group: string;
  api_version: string;
  verify_ssl: boolean;
  continuous_sync_enabled: boolean;
  sync_interval_minutes: number;
}

const defaultPanoramaForm: PanoramaFormState = {
  name: '',
  connection_mode: 'api',
  panorama_host: '',
  api_key: '',
  device_group: '',
  api_version: 'v11.1',
  verify_ssl: true,
  continuous_sync_enabled: false,
  sync_interval_minutes: 360,
};

const PANORAMA_SYNC_INTERVALS: { value: number; label: string }[] = [
  { value: 60, get label() { return tr('common.everyHour'); } },
  { value: 360, get label() { return tr('integrations.every6Hours'); } },
  { value: 720, get label() { return tr('integrations.every12Hours'); } },
  { value: 1440, get label() { return tr('integrations.every24Hours'); } },
];

function formatPanoramaInterval(minutes: number): string {
  const match = PANORAMA_SYNC_INTERVALS.find(i => i.value === minutes);
  if (match) return match.label;
  if (minutes % 1440 === 0) return `Every ${minutes / 1440} day(s)`;
  if (minutes % 60 === 0) return `Every ${minutes / 60} hour(s)`;
  return `Every ${minutes} min`;
}

function formatBytes(bytes?: number | null): string {
  if (!bytes || bytes <= 0) return '0 B';
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
}

function PanoramaSection() {
  const { t } = useI18n();
  const { toast } = useToast();
  const [integrations, setIntegrations] = useState<PanoramaIntegration[]>([]);
  const [loading, setLoading] = useState(true);
  const [setupOpen, setSetupOpen] = useState(false);
  const [editing, setEditing] = useState<PanoramaIntegration | null>(null);
  const [form, setForm] = useState<PanoramaFormState>(defaultPanoramaForm);
  const [saving, setSaving] = useState(false);
  const [busyId, setBusyId] = useState<number | null>(null);
  const [deleteTarget, setDeleteTarget] = useState<PanoramaIntegration | null>(null);
  const [uploadTarget, setUploadTarget] = useState<PanoramaIntegration | null>(null);
  const [uploading, setUploading] = useState(false);

  useEffect(() => { load(); }, []);

  async function load() {
    setLoading(true);
    try {
      setIntegrations(await api.getPanoramaIntegrations());
    } catch {
      setIntegrations([]);
    } finally {
      setLoading(false);
    }
  }

  function openCreate() {
    setEditing(null);
    setForm(defaultPanoramaForm);
    setSetupOpen(true);
  }

  function openEdit(integration: PanoramaIntegration) {
    setEditing(integration);
    setForm({
      name: integration.name,
      connection_mode: integration.connection_mode || 'api',
      panorama_host: integration.panorama_host || '',
      api_key: '',
      device_group: integration.device_group || '',
      api_version: integration.api_version || 'v11.1',
      verify_ssl: integration.verify_ssl !== false,
      continuous_sync_enabled: integration.continuous_sync_enabled,
      sync_interval_minutes: integration.sync_interval_minutes,
    });
    setSetupOpen(true);
  }

  async function handleSave() {
    if (!form.name.trim()) {
      toast({ title: t('integrations.connectionNameIsRequired'), variant: 'destructive' });
      return;
    }
    if (form.connection_mode === 'api') {
      if (!form.panorama_host.trim()) {
        toast({ title: t('integrations.panoramaHostIsRequiredFor'), variant: 'destructive' });
        return;
      }
      if (!editing && !form.api_key.trim()) {
        toast({ title: t('integrations.apiKeyIsRequiredFor'), variant: 'destructive' });
        return;
      }
    }
    setSaving(true);
    try {
      if (editing) {
        await api.updatePanoramaIntegration(editing.id, {
          name: form.name.trim(),
          connection_mode: form.connection_mode,
          panorama_host: form.connection_mode === 'api' ? form.panorama_host.trim() : (form.panorama_host.trim() || null),
          ...(form.api_key ? { api_key: form.api_key } : {}),
          device_group: form.device_group.trim() || null,
          api_version: form.api_version.trim() || 'v11.1',
          verify_ssl: form.verify_ssl,
          continuous_sync_enabled: form.continuous_sync_enabled,
          sync_interval_minutes: form.sync_interval_minutes,
        });
        toast({ title: t('integrations.panoramaConnectionUpdated') });
      } else {
        const created = await api.createPanoramaIntegration({
          name: form.name.trim(),
          connection_mode: form.connection_mode,
          panorama_host: form.connection_mode === 'api' ? form.panorama_host.trim() : null,
          api_key: form.connection_mode === 'api' ? form.api_key : null,
          device_group: form.device_group.trim() || null,
          api_version: form.api_version.trim() || 'v11.1',
          verify_ssl: form.verify_ssl,
          continuous_sync_enabled: form.continuous_sync_enabled,
          sync_interval_minutes: form.sync_interval_minutes,
        });
        toast({
          title: t('integrations.panoramaConnectionAdded'),
          description: form.connection_mode === 'config_export'
            ? t('integrations.uploadAConfigurationExportNext')
            : undefined,
        });
        setSetupOpen(false);
        await load();
        if (form.connection_mode === 'config_export') {
          setUploadTarget(created);
        }
        return;
      }
      setSetupOpen(false);
      await load();
    } catch (err) {
      toast({ title: t('integrations.failedToSave'), description: getApiErrorMessage(err), variant: 'destructive' });
    } finally {
      setSaving(false);
    }
  }

  async function handleTest(integration: PanoramaIntegration) {
    setBusyId(integration.id);
    try {
      const result = await api.testPanoramaConnection(integration.id);
      toast({
        title: result.ok ? t('common.connectionOk') : t('settings.apiKeys.testFailed'),
        description: result.ok && result.address_count != null
          ? t('integrations.addressObjectSInScope', { message: result.message, address_count: result.address_count })
          : result.message,
        variant: result.ok ? 'default' : 'destructive',
      });
      await load();
    } catch (err) {
      toast({ title: t('common.testFailed'), description: getApiErrorMessage(err), variant: 'destructive' });
    } finally {
      setBusyId(null);
    }
  }

  async function handleSync(integration: PanoramaIntegration) {
    setBusyId(integration.id);
    try {
      const result = await api.syncPanoramaIntegration(integration.id);
      toast({
        title: result.ok ? t('common.syncComplete') : t('common.syncFailed2'),
        description: result.message,
        variant: result.ok ? 'default' : 'destructive',
      });
      await load();
    } catch (err) {
      toast({ title: t('common.syncFailed2'), description: getApiErrorMessage(err), variant: 'destructive' });
    } finally {
      setBusyId(null);
    }
  }

  async function handleUploadFile(file: File | null) {
    if (!uploadTarget || !file) return;
    setUploading(true);
    try {
      const result = await api.uploadPanoramaConfigExport(uploadTarget.id, file, true);
      toast({
        title: result.ok ? t('common.exportUploaded') : t('common.uploadFailed'),
        description: result.sync?.message || result.message,
        variant: result.ok ? 'default' : 'destructive',
      });
      setUploadTarget(null);
      await load();
    } catch (err) {
      toast({ title: t('common.uploadFailed'), description: getApiErrorMessage(err), variant: 'destructive' });
    } finally {
      setUploading(false);
    }
  }

  async function handleDelete() {
    if (!deleteTarget) return;
    setBusyId(deleteTarget.id);
    try {
      await api.deletePanoramaIntegration(deleteTarget.id);
      setDeleteTarget(null);
      toast({ title: t('integrations.panoramaConnectionRemoved') });
      await load();
    } catch (err) {
      toast({ title: t('integrations.failedToRemove'), description: getApiErrorMessage(err), variant: 'destructive' });
    } finally {
      setBusyId(null);
    }
  }

  return (
    <Card className="border border-border">
      <CardHeader className="flex flex-row items-center gap-4 space-y-0 pb-3">
        <div className="w-10 h-10 rounded-lg bg-[#FA582D] flex items-center justify-center shrink-0">
          <svg viewBox="0 0 24 24" fill="white" className="w-5 h-5" aria-hidden="true">
            <path d="M12 2 3 6.5v5.2c0 5.4 3.7 10.4 9 11.8 5.3-1.4 9-6.4 9-11.8V6.5L12 2zm0 2.2 7 3.5v4.8c0 4.4-2.9 8.5-7 9.7-4.1-1.2-7-5.3-7-9.7V7.7l7-3.5z" />
            <path d="M11 8h2v5h-2V8zm0 7h2v2h-2v-2z" />
          </svg>
        </div>
        <div className="flex-1 min-w-0">
          <CardTitle className="text-base">{t('integrations.paloAltoNetworksPanorama')}</CardTitle>
          <CardDescription className="text-sm">
            {t('integrations.importFirewallAddressObjectsVia')}
          </CardDescription>
        </div>
        <div className="flex items-center gap-2 shrink-0">
          {loading ? (
            <Loader2 className="h-4 w-4 animate-spin text-muted-foreground" />
          ) : integrations.length > 0 ? (
            <Badge variant="outline" className="bg-green-500/10 text-green-400 border-green-500/30">
              <CheckCircle2 className="h-3 w-3 mr-1" />
              {t('integrations.connection', { integrationsCount: integrations.length })}
            </Badge>
          ) : (
            <Badge variant="outline" className="text-muted-foreground">{t('common.notConfigured')}</Badge>
          )}
        </div>
      </CardHeader>

      <CardContent className="space-y-4">
        {integrations.length > 0 ? (
          <div className="space-y-3">
            {integrations.map((c) => {
              const isExport = c.connection_mode === 'config_export';
              return (
                <div key={c.id} className="rounded-lg border border-border p-3 space-y-3">
                  <div className="flex items-start justify-between gap-3">
                    <div className="min-w-0">
                      <div className="flex items-center gap-2 flex-wrap">
                        <p className="font-medium text-sm truncate">{c.name}</p>
                        <Badge variant="outline" className="text-xs">
                          {isExport ? t('common.configExport') : t('common.liveApi')}
                        </Badge>
                        {!c.is_active && <Badge variant="outline" className="text-muted-foreground text-xs">{t('common.disabled')}</Badge>}
                        {c.last_test_ok === false && (
                          <Badge variant="outline" className="bg-red-500/10 text-red-400 border-red-500/30 text-xs">
                            <AlertCircle className="h-3 w-3 mr-1" />{isExport ? t('common.exportIssue') : t('common.authIssue')}
                          </Badge>
                        )}
                      </div>
                      <div className="flex flex-wrap gap-x-3 gap-y-0.5 mt-1 text-xs text-muted-foreground">
                        {isExport ? (
                          <>
                            <span>
                              File: {c.export_filename
                                ? `${c.export_filename} (${formatBytes(c.export_file_size)})`
                                : t('integrations.noExportUploadedYet')}
                            </span>
                            {c.export_uploaded_at && (
                              <span>Uploaded: {new Date(c.export_uploaded_at).toLocaleString()}</span>
                            )}
                          </>
                        ) : (
                          <>
                            <span className="font-mono truncate max-w-[240px]">{c.panorama_host}</span>
                            <span>API {c.api_version}</span>
                          </>
                        )}
                        <span>Scope: {c.device_group || (isExport ? t('integrations.allInFile') : t('common.shared2'))}</span>
                        {c.continuous_sync_enabled ? (
                          <span className="inline-flex items-center gap-1 text-green-400">
                            <RotateCw className="h-3 w-3" />
                            {t('integrations.autoSync', { value: formatPanoramaInterval(c.sync_interval_minutes).toLowerCase() })}
                          </span>
                        ) : (
                          <span>{t('common.autoSyncOff')}</span>
                        )}
                        {c.last_sync_at && (
                          <span>
                            {t('integrations.lastSync', { value: new Date(c.last_sync_at).toLocaleString() })}
                            {c.last_sync_ok === true && <span className="text-green-400"> {t('common.ok2')}</span>}
                            {c.last_sync_ok === false && <span className="text-red-400"> {t('common.failed3')}</span>}
                          </span>
                        )}
                      </div>
                      {c.last_sync_ok && c.last_sync_stats && (
                        <p className="text-xs text-muted-foreground mt-1">
                          {t('integrations.newAssetsFromAddressObject', { value: c.last_sync_stats.assets_created ?? 0, value2: c.last_sync_stats.addresses_seen ?? 0 })}
                        </p>
                      )}
                      {c.last_sync_ok === false && c.last_error && (
                        <p className="text-xs text-red-400 mt-1 truncate">{c.last_error}</p>
                      )}
                    </div>
                  </div>
                  <div className="flex flex-wrap gap-2">
                    {isExport && (
                      <Button size="sm" variant="outline" onClick={() => setUploadTarget(c)} disabled={busyId === c.id}>
                        <Download className="h-4 w-4 mr-2" />{t('common.uploadExport')}
                      </Button>
                    )}
                    <Button
                      size="sm"
                      variant="outline"
                      onClick={() => handleSync(c)}
                      disabled={busyId === c.id || !c.is_active || (isExport && !c.export_filename)}
                    >
                      {busyId === c.id ? <Loader2 className="h-4 w-4 animate-spin mr-2" /> : <Download className="h-4 w-4 mr-2" />}
                      {t('common.syncNow')}
                    </Button>
                    <Button size="sm" variant="outline" onClick={() => handleTest(c)} disabled={busyId === c.id}>
                      <RefreshCw className="h-4 w-4 mr-2" />{t('common.test')}
                    </Button>
                    <Button size="sm" variant="outline" onClick={() => openEdit(c)}>
                      <Settings2 className="h-4 w-4 mr-2" />{t('common.edit')}
                    </Button>
                    <Button size="sm" variant="outline" className="border-red-600/30 hover:bg-red-600/20 text-red-400" onClick={() => setDeleteTarget(c)}>
                      <Trash2 className="h-4 w-4 mr-2" />{t('common.remove')}
                    </Button>
                  </div>
                </div>
              );
            })}
            <Button size="sm" variant="outline" onClick={openCreate}>
              <Plus className="h-4 w-4 mr-2" />{t('integrations.addAnotherConnection')}
            </Button>
          </div>
        ) : (
          <div className="flex flex-col sm:flex-row items-start sm:items-center gap-4">
            <p className="text-sm text-muted-foreground flex-1">
              {t('integrations.connectPanoramaOverTheNetwork')}
            </p>
            <Button onClick={openCreate}>
              <Plug className="h-4 w-4 mr-2" />{t('common.connectPanorama')}
            </Button>
          </div>
        )}
      </CardContent>

      <Dialog open={setupOpen} onOpenChange={(v) => { if (!saving) setSetupOpen(v); }}>
        <DialogContent className="max-w-lg">
          <DialogHeader>
            <DialogTitle className="flex items-center gap-2">
              {editing ? t('integrations.editPanoramaConnection') : t('integrations.connectPaloAltoPanorama')}
            </DialogTitle>
            <DialogDescription>
              {t('integrations.chooseLiveRestApiAccess')}
            </DialogDescription>
          </DialogHeader>

          <div className="space-y-4 py-2">
            <div className="space-y-1.5">
              <label className="text-sm font-medium">{t('common.connectionName')}</label>
              <Input
                placeholder={t('integrations.eGHqPanorama')}
                value={form.name}
                onChange={(e) => setForm(f => ({ ...f, name: e.target.value }))}
              />
            </div>

            <div className="space-y-1.5">
              <label className="text-sm font-medium">{t('common.connectionMode')}</label>
              <Select
                value={form.connection_mode}
                onValueChange={(v: 'api' | 'config_export') => setForm(f => ({ ...f, connection_mode: v }))}
                disabled={!!editing}
              >
                <SelectTrigger><SelectValue /></SelectTrigger>
                <SelectContent>
                  <SelectItem value="api">{t('integrations.liveApiXPanKey')}</SelectItem>
                  <SelectItem value="config_export">{t('integrations.configExportAirGapped')}</SelectItem>
                </SelectContent>
              </Select>
              <p className="text-xs text-muted-foreground">
                {form.connection_mode === 'api'
                  ? t('integrations.asmQueriesPanoramaObjectsAddresses')
                  : t('integrations.uploadScheduledPanoramaGzTgz')}
              </p>
            </div>

            {form.connection_mode === 'api' ? (
              <>
                <div className="space-y-1.5">
                  <label className="text-sm font-medium">{t('common.panoramaHost')}</label>
                  <Input
                    placeholder="https://panorama.example.com"
                    value={form.panorama_host}
                    onChange={(e) => setForm(f => ({ ...f, panorama_host: e.target.value }))}
                  />
                </div>
                <div className="space-y-1.5">
                  <label className="text-sm font-medium">
                    {t('common.apiKey')}{editing && <span className="text-muted-foreground font-normal"> {t('integrations.leaveBlankToKeepExisting')}</span>}
                  </label>
                  <Input
                    type="password"
                    placeholder={editing ? '••••••••••••' : t('integrations.pastePanoramaApiKey')}
                    value={form.api_key}
                    onChange={(e) => setForm(f => ({ ...f, api_key: e.target.value }))}
                  />
                </div>
                <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                  <div className="space-y-1.5">
                    <label className="text-sm font-medium">{t('common.deviceGroup')}</label>
                    <Input
                      placeholder={t('common.sharedBlank')}
                      value={form.device_group}
                      onChange={(e) => setForm(f => ({ ...f, device_group: e.target.value }))}
                    />
                  </div>
                  <div className="space-y-1.5">
                    <label className="text-sm font-medium">{t('common.apiVersion')}</label>
                    <Input
                      placeholder="v11.1"
                      value={form.api_version}
                      onChange={(e) => setForm(f => ({ ...f, api_version: e.target.value }))}
                    />
                  </div>
                </div>
                <div className="flex items-start gap-3 rounded-lg border border-border p-3">
                  <Checkbox
                    id="panorama-verify-ssl"
                    checked={form.verify_ssl}
                    onCheckedChange={(v) => setForm(f => ({ ...f, verify_ssl: !!v }))}
                    className="mt-0.5 shrink-0"
                  />
                  <label htmlFor="panorama-verify-ssl" className="text-sm cursor-pointer">
                    <span className="font-medium">{t('integrations.verifyTlsCertificate')}</span>
                    <p className="text-xs text-muted-foreground mt-0.5">
                      {t('integrations.turnOffOnlyForLab')}
                    </p>
                  </label>
                </div>
              </>
            ) : (
              <div className="space-y-1.5">
                <label className="text-sm font-medium">{t('integrations.deviceGroupFilter')}</label>
                <Input
                  placeholder={t('integrations.allScopesInFileBlank')}
                  value={form.device_group}
                  onChange={(e) => setForm(f => ({ ...f, device_group: e.target.value }))}
                />
                <p className="text-xs text-muted-foreground">
                  {t('integrations.optionalWhenSetImportsThat')}
                </p>
              </div>
            )}

            <div className="space-y-2">
              <label className="text-sm font-medium">{t('common.continuousSync')}</label>
              <div className="flex items-start gap-3 rounded-lg border border-border p-3">
                <Checkbox
                  id="panorama-continuous"
                  checked={form.continuous_sync_enabled}
                  onCheckedChange={(v) => setForm(f => ({ ...f, continuous_sync_enabled: !!v }))}
                  className="mt-0.5 shrink-0"
                />
                <label htmlFor="panorama-continuous" className="text-sm cursor-pointer">
                  <span className="font-medium flex items-center gap-2">
                    <RotateCw className="h-4 w-4 text-green-400" />
                    {t('integrations.automaticallyReSyncOnA')}
                  </span>
                  <p className="text-xs text-muted-foreground mt-0.5">
                    {form.connection_mode === 'config_export'
                      ? t('integrations.reParsesTheLastUploaded')
                      : t('integrations.keepsFirewallManagedInventoryCurrent')}
                  </p>
                </label>
              </div>
              {form.continuous_sync_enabled && (
                <div className="space-y-1.5 pl-1">
                  <label className="text-sm font-medium">{t('common.syncFrequency')}</label>
                  <Select
                    value={String(form.sync_interval_minutes)}
                    onValueChange={(v) => setForm(f => ({ ...f, sync_interval_minutes: Number(v) }))}
                  >
                    <SelectTrigger className="w-56"><SelectValue /></SelectTrigger>
                    <SelectContent>
                      {PANORAMA_SYNC_INTERVALS.map(i => (
                        <SelectItem key={i.value} value={String(i.value)}>{i.label}</SelectItem>
                      ))}
                    </SelectContent>
                  </Select>
                </div>
              )}
            </div>
          </div>

          <DialogFooter className="gap-2 pt-2 border-t border-border">
            <Button variant="outline" onClick={() => setSetupOpen(false)} disabled={saving}>{t('common.cancel')}</Button>
            <Button onClick={handleSave} disabled={saving}>
              {saving ? <Loader2 className="h-4 w-4 animate-spin mr-2" /> : null}
              {editing ? t('common.saveChanges2') : t('common.connect')}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      <Dialog open={!!uploadTarget} onOpenChange={(v) => { if (!v && !uploading) setUploadTarget(null); }}>
        <DialogContent className="max-w-md">
          <DialogHeader>
            <DialogTitle>{t('integrations.uploadPanoramaConfigExport')}</DialogTitle>
            <DialogDescription>
              {t('common.accepts')} <code className="text-xs">.gz</code>, <code className="text-xs">.tgz</code>, <code className="text-xs">.tar.gz</code>{t('common.or')} <code className="text-xs">.xml</code>{t('integrations.addressObjectsAreImportedImmediately')}
            </DialogDescription>
          </DialogHeader>
          <div className="space-y-3 py-2">
            {uploadTarget?.export_filename && (
              <p className="text-xs text-muted-foreground">
                {t('common.currentFile')} <span className="font-mono">{uploadTarget.export_filename}</span> ({formatBytes(uploadTarget.export_file_size)})
              </p>
            )}
            <Input
              type="file"
              accept=".gz,.tgz,.tar.gz,.xml,application/gzip,application/x-gzip,application/xml,text/xml"
              disabled={uploading}
              onChange={(e) => handleUploadFile(e.target.files?.[0] || null)}
            />
            {uploading && (
              <p className="text-xs text-muted-foreground inline-flex items-center gap-2">
                <Loader2 className="h-3.5 w-3.5 animate-spin" /> {t('integrations.uploadingAndImporting')}
              </p>
            )}
          </div>
          <DialogFooter>
            <Button variant="outline" onClick={() => setUploadTarget(null)} disabled={uploading}>{t('common.close')}</Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      <Dialog open={!!deleteTarget} onOpenChange={(v) => { if (!v) setDeleteTarget(null); }}>
        <DialogContent className="max-w-sm">
          <DialogHeader>
            <DialogTitle className="flex items-center gap-2 text-red-400">
              <Trash2 className="h-5 w-5" />{t('common.removeConnection')}
            </DialogTitle>
            <DialogDescription>
              {t('integrations.thisRemovesCredentialsExportFiles')} <strong>{deleteTarget?.name}</strong>{t('integrations.assetsAlreadyImportedAreKept')}
            </DialogDescription>
          </DialogHeader>
          <DialogFooter className="gap-2">
            <Button variant="outline" onClick={() => setDeleteTarget(null)}>{t('common.cancel')}</Button>
            <Button variant="destructive" onClick={handleDelete} disabled={busyId === deleteTarget?.id}>
              {busyId === deleteTarget?.id ? <Loader2 className="h-4 w-4 animate-spin mr-2" /> : null}
              {t('common.remove')}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </Card>
  );
}

interface F5FormState {
  name: string;
  bigip_host: string;
  username: string;
  password: string;
  partition: string;
  verify_ssl: boolean;
  continuous_sync_enabled: boolean;
  sync_interval_minutes: number;
}

const defaultF5Form: F5FormState = {
  name: '',
  bigip_host: '',
  username: '',
  password: '',
  partition: '',
  verify_ssl: true,
  continuous_sync_enabled: false,
  sync_interval_minutes: 360,
};

const F5_SYNC_INTERVALS: { value: number; label: string }[] = [
  { value: 60, get label() { return tr('common.everyHour'); } },
  { value: 360, get label() { return tr('integrations.every6Hours'); } },
  { value: 720, get label() { return tr('integrations.every12Hours'); } },
  { value: 1440, get label() { return tr('integrations.every24Hours'); } },
];

function formatF5Interval(minutes: number): string {
  const match = F5_SYNC_INTERVALS.find(i => i.value === minutes);
  if (match) return match.label;
  if (minutes % 1440 === 0) return `Every ${minutes / 1440} day(s)`;
  if (minutes % 60 === 0) return `Every ${minutes / 60} hour(s)`;
  return `Every ${minutes} min`;
}

function F5Section() {
  const { toast } = useToast();
  const [integrations, setIntegrations] = useState<F5Integration[]>([]);
  const [loading, setLoading] = useState(true);
  const [setupOpen, setSetupOpen] = useState(false);
  const [editing, setEditing] = useState<F5Integration | null>(null);
  const [form, setForm] = useState<F5FormState>(defaultF5Form);
  const [saving, setSaving] = useState(false);
  const [busyId, setBusyId] = useState<number | null>(null);
  const [deleteTarget, setDeleteTarget] = useState<F5Integration | null>(null);

  useEffect(() => { load(); }, []);

  async function load() {
    setLoading(true);
    try {
      setIntegrations(await api.getF5Integrations());
    } catch {
      setIntegrations([]);
    } finally {
      setLoading(false);
    }
  }

  function openCreate() {
    setEditing(null);
    setForm(defaultF5Form);
    setSetupOpen(true);
  }

  function openEdit(integration: F5Integration) {
    setEditing(integration);
    setForm({
      name: integration.name,
      bigip_host: integration.bigip_host || '',
      username: '',
      password: '',
      partition: integration.partition || '',
      verify_ssl: integration.verify_ssl !== false,
      continuous_sync_enabled: integration.continuous_sync_enabled,
      sync_interval_minutes: integration.sync_interval_minutes,
    });
    setSetupOpen(true);
  }

  async function handleSave() {
    if (!form.name.trim()) {
      toast({ title: tr('integrations.connectionNameIsRequired'), variant: 'destructive' });
      return;
    }
    if (!form.bigip_host.trim()) {
      toast({ title: tr('integrations.bigIpHostIsRequired'), variant: 'destructive' });
      return;
    }
    if (!editing && (!form.username.trim() || !form.password.trim())) {
      toast({ title: tr('integrations.usernameAndPasswordAreRequired'), variant: 'destructive' });
      return;
    }
    setSaving(true);
    try {
      if (editing) {
        await api.updateF5Integration(editing.id, {
          name: form.name.trim(),
          bigip_host: form.bigip_host.trim(),
          ...(form.username ? { username: form.username } : {}),
          ...(form.password ? { password: form.password } : {}),
          partition: form.partition.trim() || null,
          verify_ssl: form.verify_ssl,
          continuous_sync_enabled: form.continuous_sync_enabled,
          sync_interval_minutes: form.sync_interval_minutes,
        });
        toast({ title: tr('integrations.f5ConnectionUpdated') });
      } else {
        await api.createF5Integration({
          name: form.name.trim(),
          bigip_host: form.bigip_host.trim(),
          username: form.username.trim(),
          password: form.password,
          partition: form.partition.trim() || null,
          verify_ssl: form.verify_ssl,
          continuous_sync_enabled: form.continuous_sync_enabled,
          sync_interval_minutes: form.sync_interval_minutes,
        });
        toast({ title: tr('integrations.f5ConnectionAdded') });
      }
      setSetupOpen(false);
      await load();
    } catch (err) {
      toast({ title: tr('integrations.failedToSave'), description: getApiErrorMessage(err), variant: 'destructive' });
    } finally {
      setSaving(false);
    }
  }

  async function handleTest(integration: F5Integration) {
    setBusyId(integration.id);
    try {
      const result = await api.testF5Connection(integration.id);
      toast({
        title: result.ok ? tr('common.connectionOk') : tr('settings.apiKeys.testFailed'),
        description: result.ok && result.virtual_count != null
          ? tr('integrations.virtualServerSInScope', { message: result.message, virtual_count: result.virtual_count })
          : result.message,
        variant: result.ok ? 'default' : 'destructive',
      });
      await load();
    } catch (err) {
      toast({ title: tr('common.testFailed'), description: getApiErrorMessage(err), variant: 'destructive' });
    } finally {
      setBusyId(null);
    }
  }

  async function handleSync(integration: F5Integration) {
    setBusyId(integration.id);
    try {
      const result = await api.syncF5Integration(integration.id);
      toast({
        title: result.ok ? tr('common.syncComplete') : tr('common.syncFailed2'),
        description: result.message,
        variant: result.ok ? 'default' : 'destructive',
      });
      await load();
    } catch (err) {
      toast({ title: tr('common.syncFailed2'), description: getApiErrorMessage(err), variant: 'destructive' });
    } finally {
      setBusyId(null);
    }
  }

  async function handleDelete() {
    if (!deleteTarget) return;
    setBusyId(deleteTarget.id);
    try {
      await api.deleteF5Integration(deleteTarget.id);
      setDeleteTarget(null);
      toast({ title: tr('integrations.f5ConnectionRemoved') });
      await load();
    } catch (err) {
      toast({ title: tr('integrations.failedToRemove'), description: getApiErrorMessage(err), variant: 'destructive' });
    } finally {
      setBusyId(null);
    }
  }

  return (
    <Card className="border border-border">
      <CardHeader className="flex flex-row items-center gap-4 space-y-0 pb-3">
        <div className="w-10 h-10 rounded-lg bg-[#E4002B] flex items-center justify-center shrink-0">
          <svg viewBox="0 0 24 24" fill="white" className="w-5 h-5" aria-hidden="true">
            <path d="M4 6h16v2H4V6zm0 5h10v2H4v-2zm0 5h16v2H4v-2z" />
            <path d="M16 10h4v4h-4v-4z" />
          </svg>
        </div>
        <div className="flex-1 min-w-0">
          <CardTitle className="text-base">{tr('common.f5BigIp')}</CardTitle>
          <CardDescription className="text-sm">
            {tr('integrations.mapInternetFacingVipsTo')}
          </CardDescription>
        </div>
        <div className="flex items-center gap-2 shrink-0">
          {loading ? (
            <Loader2 className="h-4 w-4 animate-spin text-muted-foreground" />
          ) : integrations.length > 0 ? (
            <Badge variant="outline" className="bg-green-500/10 text-green-400 border-green-500/30">
              <CheckCircle2 className="h-3 w-3 mr-1" />
              {tr('integrations.connection', { integrationsCount: integrations.length })}
            </Badge>
          ) : (
            <Badge variant="outline" className="text-muted-foreground">{tr('common.notConfigured')}</Badge>
          )}
        </div>
      </CardHeader>

      <CardContent className="space-y-4">
        {integrations.length > 0 ? (
          <div className="space-y-3">
            {integrations.map((c) => (
              <div key={c.id} className="rounded-lg border border-border p-3 space-y-3">
                <div className="flex items-start justify-between gap-3">
                  <div className="min-w-0">
                    <div className="flex items-center gap-2 flex-wrap">
                      <p className="font-medium text-sm truncate">{c.name}</p>
                      {!c.is_active && <Badge variant="outline" className="text-muted-foreground text-xs">{tr('common.disabled')}</Badge>}
                      {c.last_test_ok === false && (
                        <Badge variant="outline" className="bg-red-500/10 text-red-400 border-red-500/30 text-xs">
                          <AlertCircle className="h-3 w-3 mr-1" />{tr('common.authIssue')}
                        </Badge>
                      )}
                    </div>
                    <div className="flex flex-wrap gap-x-3 gap-y-0.5 mt-1 text-xs text-muted-foreground">
                      <span className="font-mono truncate max-w-[260px]">{c.bigip_host}</span>
                      <span>Partition: {c.partition || tr('common.all3')}</span>
                      {c.continuous_sync_enabled ? (
                        <span className="inline-flex items-center gap-1 text-green-400">
                          <RotateCw className="h-3 w-3" />
                          {tr('integrations.autoSync', { value: formatF5Interval(c.sync_interval_minutes).toLowerCase() })}
                        </span>
                      ) : (
                        <span>{tr('common.autoSyncOff')}</span>
                      )}
                      {c.last_sync_at && (
                        <span>
                          {tr('integrations.lastSync', { value: new Date(c.last_sync_at).toLocaleString() })}
                          {c.last_sync_ok === true && <span className="text-green-400"> {tr('common.ok2')}</span>}
                          {c.last_sync_ok === false && <span className="text-red-400"> {tr('common.failed3')}</span>}
                        </span>
                      )}
                    </div>
                    {c.last_sync_ok && c.last_sync_stats && (
                      <p className="text-xs text-muted-foreground mt-1">
                        {tr('integrations.vipSPoolMemberS', { value: c.last_sync_stats.vips_imported ?? 0, value2: c.last_sync_stats.members_imported ?? 0, value3: c.last_sync_stats.virtuals_seen ?? 0 })}
                      </p>
                    )}
                    {c.last_sync_ok === false && c.last_error && (
                      <p className="text-xs text-red-400 mt-1 truncate">{c.last_error}</p>
                    )}
                  </div>
                </div>
                <div className="flex flex-wrap gap-2">
                  <Button
                    size="sm"
                    variant="outline"
                    onClick={() => handleSync(c)}
                    disabled={busyId === c.id || !c.is_active}
                  >
                    {busyId === c.id ? <Loader2 className="h-4 w-4 animate-spin mr-2" /> : <Download className="h-4 w-4 mr-2" />}
                    {tr('common.syncNow')}
                  </Button>
                  <Button size="sm" variant="outline" onClick={() => handleTest(c)} disabled={busyId === c.id}>
                    <RefreshCw className="h-4 w-4 mr-2" />{tr('common.test')}
                  </Button>
                  <Button size="sm" variant="outline" onClick={() => openEdit(c)}>
                    <Settings2 className="h-4 w-4 mr-2" />{tr('common.edit')}
                  </Button>
                  <Button size="sm" variant="outline" className="border-red-600/30 hover:bg-red-600/20 text-red-400" onClick={() => setDeleteTarget(c)}>
                    <Trash2 className="h-4 w-4 mr-2" />{tr('common.remove')}
                  </Button>
                </div>
              </div>
            ))}
            <Button size="sm" variant="outline" onClick={openCreate}>
              <Plus className="h-4 w-4 mr-2" />{tr('integrations.addAnotherConnection')}
            </Button>
          </div>
        ) : (
          <div className="flex flex-col sm:flex-row items-start sm:items-center gap-4">
            <p className="text-sm text-muted-foreground flex-1">
              {tr('integrations.connectBigIpToImport')}
            </p>
            <Button onClick={openCreate}>
              <Plug className="h-4 w-4 mr-2" />{tr('common.connectF5')}
            </Button>
          </div>
        )}
      </CardContent>

      <Dialog open={setupOpen} onOpenChange={(v) => { if (!saving) setSetupOpen(v); }}>
        <DialogContent className="max-w-lg">
          <DialogHeader>
            <DialogTitle className="flex items-center gap-2">
              {editing ? tr('integrations.editF5Connection') : tr('integrations.connectF5BigIp')}
            </DialogTitle>
            <DialogDescription>
              {tr('integrations.usesIcontrolRestToPull')}
            </DialogDescription>
          </DialogHeader>

          <div className="space-y-4 py-2">
            <div className="space-y-1.5">
              <label className="text-sm font-medium">{tr('common.connectionName')}</label>
              <Input
                placeholder={tr('integrations.eGDc1BigIp')}
                value={form.name}
                onChange={(e) => setForm(f => ({ ...f, name: e.target.value }))}
              />
            </div>
            <div className="space-y-1.5">
              <label className="text-sm font-medium">{tr('common.bigIpHost')}</label>
              <Input
                placeholder="https://bigip.example.com"
                value={form.bigip_host}
                onChange={(e) => setForm(f => ({ ...f, bigip_host: e.target.value }))}
              />
            </div>
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
              <div className="space-y-1.5">
                <label className="text-sm font-medium">
                  {tr('login.username')}{editing && <span className="text-muted-foreground font-normal"> (optional)</span>}
                </label>
                <Input
                  placeholder={editing ? '••••••••' : 'admin'}
                  value={form.username}
                  onChange={(e) => setForm(f => ({ ...f, username: e.target.value }))}
                  autoComplete="username"
                />
              </div>
              <div className="space-y-1.5">
                <label className="text-sm font-medium">
                  {tr('login.password')}{editing && <span className="text-muted-foreground font-normal"> (optional)</span>}
                </label>
                <Input
                  type="password"
                  placeholder={editing ? '••••••••••••' : tr('common.managementPassword')}
                  value={form.password}
                  onChange={(e) => setForm(f => ({ ...f, password: e.target.value }))}
                  autoComplete="current-password"
                />
              </div>
            </div>
            <div className="space-y-1.5">
              <label className="text-sm font-medium">{tr('common.partition')}</label>
              <Input
                placeholder={tr('integrations.allPartitionsBlankOrCommon')}
                value={form.partition}
                onChange={(e) => setForm(f => ({ ...f, partition: e.target.value }))}
              />
              <p className="text-xs text-muted-foreground">
                {tr('integrations.optionalLeaveBlankToImport')}
              </p>
            </div>
            <div className="flex items-start gap-3 rounded-lg border border-border p-3">
              <Checkbox
                id="f5-verify-ssl"
                checked={form.verify_ssl}
                onCheckedChange={(v) => setForm(f => ({ ...f, verify_ssl: !!v }))}
                className="mt-0.5 shrink-0"
              />
              <label htmlFor="f5-verify-ssl" className="text-sm cursor-pointer">
                <span className="font-medium">{tr('integrations.verifyTlsCertificate')}</span>
                <p className="text-xs text-muted-foreground mt-0.5">
                  {tr('integrations.turnOffOnlyForLab2')}
                </p>
              </label>
            </div>
            <div className="space-y-2">
              <label className="text-sm font-medium">{tr('common.continuousSync')}</label>
              <div className="flex items-start gap-3 rounded-lg border border-border p-3">
                <Checkbox
                  id="f5-continuous"
                  checked={form.continuous_sync_enabled}
                  onCheckedChange={(v) => setForm(f => ({ ...f, continuous_sync_enabled: !!v }))}
                  className="mt-0.5 shrink-0"
                />
                <label htmlFor="f5-continuous" className="text-sm cursor-pointer">
                  <span className="font-medium flex items-center gap-2">
                    <RotateCw className="h-4 w-4 text-green-400" />
                    {tr('integrations.automaticallyReSyncOnA')}
                  </span>
                  <p className="text-xs text-muted-foreground mt-0.5">
                    {tr('integrations.keepsVipInternalReachabilityMappings')}
                  </p>
                </label>
              </div>
              {form.continuous_sync_enabled && (
                <div className="space-y-1.5 pl-1">
                  <label className="text-sm font-medium">{tr('common.syncFrequency')}</label>
                  <Select
                    value={String(form.sync_interval_minutes)}
                    onValueChange={(v) => setForm(f => ({ ...f, sync_interval_minutes: Number(v) }))}
                  >
                    <SelectTrigger className="w-56"><SelectValue /></SelectTrigger>
                    <SelectContent>
                      {F5_SYNC_INTERVALS.map(i => (
                        <SelectItem key={i.value} value={String(i.value)}>{i.label}</SelectItem>
                      ))}
                    </SelectContent>
                  </Select>
                </div>
              )}
            </div>
          </div>

          <DialogFooter className="gap-2 pt-2 border-t border-border">
            <Button variant="outline" onClick={() => setSetupOpen(false)} disabled={saving}>{tr('common.cancel')}</Button>
            <Button onClick={handleSave} disabled={saving}>
              {saving ? <Loader2 className="h-4 w-4 animate-spin mr-2" /> : null}
              {editing ? tr('common.saveChanges2') : tr('common.connect')}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      <Dialog open={!!deleteTarget} onOpenChange={(v) => { if (!v) setDeleteTarget(null); }}>
        <DialogContent className="max-w-sm">
          <DialogHeader>
            <DialogTitle className="flex items-center gap-2 text-red-400">
              <Trash2 className="h-5 w-5" />{tr('common.removeConnection')}
            </DialogTitle>
            <DialogDescription>
              {tr('integrations.thisRemovesCredentialsFor')} <strong>{deleteTarget?.name}</strong>{tr('integrations.assetsAlreadyImportedAreKept')}
            </DialogDescription>
          </DialogHeader>
          <DialogFooter className="gap-2">
            <Button variant="outline" onClick={() => setDeleteTarget(null)}>{tr('common.cancel')}</Button>
            <Button variant="destructive" onClick={handleDelete} disabled={busyId === deleteTarget?.id}>
              {busyId === deleteTarget?.id ? <Loader2 className="h-4 w-4 animate-spin mr-2" /> : null}
              {tr('common.remove')}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </Card>
  );
}

interface CloudflareFormState {
  connection_name: string;
  api_token: string;
  zones_text: string;
  scanner_ips_text: string;
  continuous_sync_enabled: boolean;
  sync_interval_minutes: number;
}

const defaultCloudflareForm: CloudflareFormState = {
  connection_name: '',
  api_token: '',
  zones_text: '',
  scanner_ips_text: '',
  continuous_sync_enabled: true,
  sync_interval_minutes: 1440,
};

const CLOUDFLARE_SYNC_INTERVALS: { value: number; label: string }[] = [
  { value: 60, get label() { return tr('common.everyHour'); } },
  { value: 360, get label() { return tr('integrations.every6Hours'); } },
  { value: 720, get label() { return tr('integrations.every12Hours'); } },
  { value: 1440, get label() { return tr('integrations.every24Hours'); } },
];

function formatCloudflareInterval(minutes: number): string {
  const match = CLOUDFLARE_SYNC_INTERVALS.find(i => i.value === minutes);
  if (match) return match.label;
  if (minutes % 1440 === 0) return `Every ${minutes / 1440} day(s)`;
  if (minutes % 60 === 0) return `Every ${minutes / 60} hour(s)`;
  return `Every ${minutes} min`;
}

function linesToList(text: string): string[] {
  return text
    .split(/[\n,]+/)
    .map((s) => s.trim())
    .filter(Boolean);
}

function CloudflareSection() {
  const { t } = useI18n();
  const { toast } = useToast();
  const [integrations, setIntegrations] = useState<CloudflareIntegration[]>([]);
  const [loading, setLoading] = useState(true);
  const [setupOpen, setSetupOpen] = useState(false);
  const [editing, setEditing] = useState<CloudflareIntegration | null>(null);
  const [form, setForm] = useState<CloudflareFormState>(defaultCloudflareForm);
  const [saving, setSaving] = useState(false);
  const [busyId, setBusyId] = useState<number | null>(null);
  const [deleteTarget, setDeleteTarget] = useState<CloudflareIntegration | null>(null);

  useEffect(() => { load(); }, []);

  async function load() {
    setLoading(true);
    try {
      setIntegrations(await api.getCloudflareIntegrations());
    } catch {
      setIntegrations([]);
    } finally {
      setLoading(false);
    }
  }

  function openCreate() {
    setEditing(null);
    setForm(defaultCloudflareForm);
    setSetupOpen(true);
  }

  function openEdit(integration: CloudflareIntegration) {
    setEditing(integration);
    setForm({
      connection_name: integration.connection_name,
      api_token: '',
      zones_text: (integration.zones || []).join('\n'),
      scanner_ips_text: (integration.scanner_ips || []).join('\n'),
      continuous_sync_enabled: integration.continuous_sync_enabled,
      sync_interval_minutes: integration.sync_interval_minutes,
    });
    setSetupOpen(true);
  }

  async function handleSave() {
    if (!form.connection_name.trim()) {
      toast({ title: t('integrations.connectionNameIsRequired'), variant: 'destructive' });
      return;
    }
    if (!editing && !form.api_token.trim()) {
      toast({ title: t('integrations.apiTokenIsRequired'), variant: 'destructive' });
      return;
    }

    setSaving(true);
    try {
      const zones = linesToList(form.zones_text);
      const scanner_ips = linesToList(form.scanner_ips_text);
      if (editing) {
        await api.updateCloudflareIntegration(editing.id, {
          connection_name: form.connection_name.trim(),
          ...(form.api_token.trim() ? { api_token: form.api_token.trim() } : {}),
          zones,
          scanner_ips,
          continuous_sync_enabled: form.continuous_sync_enabled,
          sync_interval_minutes: form.sync_interval_minutes,
        });
        toast({ title: t('integrations.cloudflareWafConnectionUpdated') });
      } else {
        await api.createCloudflareIntegration({
          connection_name: form.connection_name.trim(),
          api_token: form.api_token.trim(),
          zones,
          scanner_ips,
          continuous_sync_enabled: form.continuous_sync_enabled,
          sync_interval_minutes: form.sync_interval_minutes,
        });
        toast({ title: t('integrations.cloudflareWafConnectedWhitelistSync') });
      }
      setSetupOpen(false);
      await load();
    } catch (err) {
      toast({ title: t('common.saveFailed'), description: getApiErrorMessage(err), variant: 'destructive' });
    } finally {
      setSaving(false);
    }
  }

  async function handleTest(integration: CloudflareIntegration) {
    setBusyId(integration.id);
    try {
      const result = await api.testCloudflareConnection(integration.id);
      toast({
        title: result.ok ? t('common.connectionOk') : t('settings.apiKeys.testFailed'),
        description: result.message,
        variant: result.ok ? 'default' : 'destructive',
      });
      await load();
    } catch (err) {
      toast({ title: t('common.testFailed'), description: getApiErrorMessage(err), variant: 'destructive' });
    } finally {
      setBusyId(null);
    }
  }

  async function handleSync(integration: CloudflareIntegration) {
    setBusyId(integration.id);
    try {
      const result = await api.syncCloudflareIntegration(integration.id);
      toast({
        title: result.ok ? t('common.whitelistSynced') : t('common.syncFailed2'),
        description: result.message,
        variant: result.ok ? 'default' : 'destructive',
      });
      await load();
    } catch (err) {
      toast({ title: t('common.syncFailed2'), description: getApiErrorMessage(err), variant: 'destructive' });
    } finally {
      setBusyId(null);
    }
  }

  async function handleDelete() {
    if (!deleteTarget) return;
    setBusyId(deleteTarget.id);
    try {
      await api.deleteCloudflareIntegration(deleteTarget.id);
      setDeleteTarget(null);
      toast({
        title: t('integrations.cloudflareWafConnectionRemoved'),
        description: t('integrations.managedWafRulesWereLeft'),
      });
      await load();
    } catch (err) {
      toast({ title: t('integrations.failedToRemove'), description: getApiErrorMessage(err), variant: 'destructive' });
    } finally {
      setBusyId(null);
    }
  }

  return (
    <Card className="border border-border">
      <CardHeader className="flex flex-row items-center gap-4 space-y-0 pb-3">
        <div className="w-10 h-10 rounded-lg bg-[#F6821F]/15 flex items-center justify-center shrink-0">
          <Shield className="w-5 h-5 text-[#F6821F]" />
        </div>
        <div className="flex-1 min-w-0">
          <CardTitle className="text-base">{t('common.cloudflareWaf')}</CardTitle>
          <CardDescription className="text-sm">
            {t('integrations.createATargetedWafSkip')}
          </CardDescription>
        </div>
        <div className="flex items-center gap-2 shrink-0">
          {loading ? (
            <Loader2 className="h-4 w-4 animate-spin text-muted-foreground" />
          ) : integrations.length > 0 ? (
            <Badge variant="outline" className="bg-green-500/10 text-green-400 border-green-500/30">
              <CheckCircle2 className="h-3 w-3 mr-1" />
              {t('integrations.connection', { integrationsCount: integrations.length })}
            </Badge>
          ) : (
            <Badge variant="outline" className="text-muted-foreground">{t('common.notConfigured')}</Badge>
          )}
        </div>
      </CardHeader>

      <CardContent className="space-y-4">
        {integrations.length > 0 ? (
          <div className="space-y-3">
            {integrations.map((c) => (
              <div key={c.id} className="rounded-lg border border-border p-3 space-y-3">
                <div className="flex items-start justify-between gap-3">
                  <div className="min-w-0">
                    <div className="flex items-center gap-2">
                      <p className="font-medium text-sm truncate">{c.connection_name}</p>
                      {!c.is_active && <Badge variant="outline" className="text-muted-foreground text-xs">{t('common.disabled')}</Badge>}
                      {c.last_test_ok === false && (
                        <Badge variant="outline" className="bg-red-500/10 text-red-400 border-red-500/30 text-xs">
                          <AlertCircle className="h-3 w-3 mr-1" />{t('common.authIssue')}
                        </Badge>
                      )}
                    </div>
                    <div className="flex flex-wrap gap-x-3 gap-y-0.5 mt-1 text-xs text-muted-foreground">
                      <span>
                        Zones: {(c.zones || []).length > 0 ? (c.zones || []).join(', ') : t('integrations.allAccountZones')}
                      </span>
                      <span className="font-mono">{c.scan_header_name}</span>
                      <span className="font-mono truncate max-w-[220px]" title={c.scanner_user_agent}>
                        UA: {c.scanner_user_agent}
                      </span>
                      {c.continuous_sync_enabled ? (
                        <span className="inline-flex items-center gap-1 text-green-400">
                          <RotateCw className="h-3 w-3" />
                          {t('integrations.autoSync', { value: formatCloudflareInterval(c.sync_interval_minutes).toLowerCase() })}
                        </span>
                      ) : (
                        <span>{t('common.autoSyncOff')}</span>
                      )}
                      {c.last_sync_at && (
                        <span>
                          {t('integrations.lastSync', { value: new Date(c.last_sync_at).toLocaleString() })}
                          {c.last_sync_ok === true && <span className="text-green-400"> {t('common.ok2')}</span>}
                          {c.last_sync_ok === false && <span className="text-red-400"> {t('common.failed3')}</span>}
                        </span>
                      )}
                    </div>
                    <p className="text-xs text-muted-foreground mt-1">
                      {t('common.scannerIps')} {(c.effective_scanner_ips || []).length > 0
                        ? (c.effective_scanner_ips || []).join(', ')
                        : t('integrations.noneConfiguredSetAsmScanner')}
                    </p>
                    {c.last_sync_ok && c.last_sync_stats && (
                      <p className="text-xs text-muted-foreground mt-1">
                        {t('integrations.zonesCreatedUpdatedUnchanged', { value: c.last_sync_stats.zones_seen ?? 0, value2: c.last_sync_stats.rules_created ?? 0, value3: c.last_sync_stats.rules_updated ?? 0, value4: c.last_sync_stats.rules_skipped ?? 0 })}
                        {(c.last_sync_stats.rules_failed ?? 0) > 0 && (
                          <span className="text-red-400"> {t('integrations.failed', { rules_failed: c.last_sync_stats.rules_failed })}</span>
                        )}
                      </p>
                    )}
                    {c.last_sync_ok === false && c.last_error && (
                      <p className="text-xs text-red-400 mt-1 truncate">{c.last_error}</p>
                    )}
                  </div>
                </div>
                <div className="flex flex-wrap gap-2">
                  <Button size="sm" variant="outline" onClick={() => handleSync(c)} disabled={busyId === c.id || !c.is_active}>
                    {busyId === c.id ? <Loader2 className="h-4 w-4 animate-spin mr-2" /> : <Download className="h-4 w-4 mr-2" />}
                    {t('common.syncWhitelist')}
                  </Button>
                  <Button size="sm" variant="outline" onClick={() => handleTest(c)} disabled={busyId === c.id}>
                    <RefreshCw className="h-4 w-4 mr-2" />{t('common.test')}
                  </Button>
                  <Button size="sm" variant="outline" onClick={() => openEdit(c)}>
                    <Settings2 className="h-4 w-4 mr-2" />{t('common.edit')}
                  </Button>
                  <Button size="sm" variant="outline" className="border-red-600/30 hover:bg-red-600/20 text-red-400" onClick={() => setDeleteTarget(c)}>
                    <Trash2 className="h-4 w-4 mr-2" />{t('common.remove')}
                  </Button>
                </div>
              </div>
            ))}
            <Button size="sm" variant="outline" onClick={openCreate}>
              <Plus className="h-4 w-4 mr-2" />{t('integrations.addAnotherConnection')}
            </Button>
          </div>
        ) : (
          <div className="flex flex-col sm:flex-row items-start sm:items-center gap-4">
            <p className="text-sm text-muted-foreground flex-1">
              {t('integrations.connectCloudflareSoScansCan')}
            </p>
            <Button onClick={openCreate}>
              <Plug className="h-4 w-4 mr-2" />{t('integrations.connectCloudflareWaf')}
            </Button>
          </div>
        )}
      </CardContent>

      <Dialog open={setupOpen} onOpenChange={(v) => { if (!saving) setSetupOpen(v); }}>
        <DialogContent className="max-w-lg max-h-[90vh] overflow-y-auto">
          <DialogHeader>
            <DialogTitle className="flex items-center gap-2">
              <Shield className="h-5 w-5 text-[#F6821F]" />
              {editing ? t('integrations.editCloudflareWafConnection') : t('integrations.connectCloudflareWaf')}
            </DialogTitle>
            <DialogDescription>
              {t('integrations.tokenNeedsAccountRulesetsRead')}
            </DialogDescription>
          </DialogHeader>

          <div className="space-y-4 py-2">
            <div className="space-y-1.5">
              <label className="text-sm font-medium">{t('common.connectionName')}</label>
              <Input
                placeholder={t('common.eGProduction')}
                value={form.connection_name}
                onChange={(e) => setForm(f => ({ ...f, connection_name: e.target.value }))}
              />
            </div>
            <div className="space-y-1.5">
              <label className="text-sm font-medium">
                {t('common.apiToken')}{editing && <span className="text-muted-foreground font-normal"> {t('integrations.leaveBlankToKeep')}</span>}
              </label>
              <Input
                type="password"
                placeholder={editing ? '••••••••••••' : t('integrations.cloudflareApiToken')}
                value={form.api_token}
                onChange={(e) => setForm(f => ({ ...f, api_token: e.target.value }))}
              />
              <a
                href="https://dash.cloudflare.com/profile/api-tokens"
                target="_blank"
                rel="noopener noreferrer"
                className="text-xs text-primary hover:underline inline-flex items-center gap-1"
              >
                {t('integrations.createApiToken')} <ExternalLink className="h-3 w-3" />
              </a>
            </div>
            <div className="space-y-1.5">
              <label className="text-sm font-medium">{t('common.zones')} <span className="text-muted-foreground font-normal">(optional)</span></label>
              <textarea
                className="flex min-h-[88px] w-full rounded-md border border-input bg-background px-3 py-2 text-sm font-mono"
                placeholder={t('integrations.exampleComAppExampleCom')}
                value={form.zones_text}
                onChange={(e) => setForm(f => ({ ...f, zones_text: e.target.value }))}
              />
              <p className="text-xs text-muted-foreground">{t('integrations.oneZonePerLineLeave')}</p>
            </div>
            <div className="space-y-1.5">
              <label className="text-sm font-medium">{t('common.scannerIps2')} <span className="text-muted-foreground font-normal">{t('common.optionalOverride')}</span></label>
              <textarea
                className="flex min-h-[72px] w-full rounded-md border border-input bg-background px-3 py-2 text-sm font-mono"
                placeholder={"203.0.113.10\n198.51.100.0/24"}
                value={form.scanner_ips_text}
                onChange={(e) => setForm(f => ({ ...f, scanner_ips_text: e.target.value }))}
              />
              <p className="text-xs text-muted-foreground">
                {t('integrations.defaultsToPlatform')} <code className="text-[11px]">ASM_SCANNER_EGRESS_IPS</code> {t('common.whenEmpty')}
              </p>
            </div>
            <div className="flex items-start gap-3 rounded-lg border border-border p-3">
              <Checkbox
                id="cf-continuous"
                checked={form.continuous_sync_enabled}
                onCheckedChange={(v) => setForm(f => ({ ...f, continuous_sync_enabled: !!v }))}
                className="mt-0.5 shrink-0"
              />
              <div className="flex-1 space-y-2">
                <label htmlFor="cf-continuous" className="text-sm cursor-pointer">
                  {t('integrations.keepWhitelistRulesSynchronized')}
                </label>
                {form.continuous_sync_enabled && (
                  <Select
                    value={String(form.sync_interval_minutes)}
                    onValueChange={(v) => setForm(f => ({ ...f, sync_interval_minutes: Number(v) }))}
                  >
                    <SelectTrigger className="w-48 h-8"><SelectValue /></SelectTrigger>
                    <SelectContent>
                      {CLOUDFLARE_SYNC_INTERVALS.map(i => (
                        <SelectItem key={i.value} value={String(i.value)}>{i.label}</SelectItem>
                      ))}
                    </SelectContent>
                  </Select>
                )}
              </div>
            </div>
          </div>

          <DialogFooter className="gap-2 pt-2 border-t border-border">
            <Button variant="outline" onClick={() => setSetupOpen(false)} disabled={saving}>{t('common.cancel')}</Button>
            <Button onClick={handleSave} disabled={saving}>
              {saving ? <Loader2 className="h-4 w-4 animate-spin mr-2" /> : null}
              {editing ? t('common.saveChanges2') : t('common.connect')}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      <Dialog open={!!deleteTarget} onOpenChange={(v) => { if (!v) setDeleteTarget(null); }}>
        <DialogContent className="max-w-sm">
          <DialogHeader>
            <DialogTitle className="flex items-center gap-2 text-red-400">
              <Trash2 className="h-5 w-5" />{t('common.removeConnection')}
            </DialogTitle>
            <DialogDescription>
              {t('integrations.thisRemovesStoredCredentialsFor')} <strong>{deleteTarget?.connection_name}</strong>{t('integrations.cloudflareWafRulesAreNot')}
            </DialogDescription>
          </DialogHeader>
          <DialogFooter className="gap-2">
            <Button variant="outline" onClick={() => setDeleteTarget(null)}>{t('common.cancel')}</Button>
            <Button variant="destructive" onClick={handleDelete} disabled={busyId === deleteTarget?.id}>
              {busyId === deleteTarget?.id ? <Loader2 className="h-4 w-4 animate-spin mr-2" /> : null}
              {t('common.remove')}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </Card>
  );
}

export default function IntegrationsPage() {
  const { t: tl } = useI18n();
  const { toast } = useToast();
  const [integration, setIntegration] = useState<JiraIntegration | null>(null);
  const [loadingIntegration, setLoadingIntegration] = useState(true);
  const [setupOpen, setSetupOpen] = useState(false);
  const [deleteOpen, setDeleteOpen] = useState(false);
  const [form, setForm] = useState<JiraFormState>(defaultForm);
  const [saving, setSaving] = useState(false);
  const [testing, setTesting] = useState(false);
  const [testResult, setTestResult] = useState<{ ok: boolean; message: string; display_name?: string } | null>(null);
  const [deleting, setDeleting] = useState(false);
  const [activeTab, setActiveTab] = useState<'auth' | 'auto' | 'transitions'>('auth');

  // Admin org-selector state
  const [currentUser, setCurrentUser] = useState<{ is_superuser?: boolean; organization_id?: number } | null>(null);
  const [organizations, setOrganizations] = useState<{ id: number; name: string }[]>([]);
  const [selectedOrgId, setSelectedOrgId] = useState<number | undefined>(undefined);

  useEffect(() => {
    async function bootstrap() {
      try {
        const user = await api.getCurrentUser();
        setCurrentUser(user);
        if (user.is_superuser) {
          const orgs = await api.getOrganizations();
          const list = Array.isArray(orgs) ? orgs : orgs.items || [];
          setOrganizations(list);
        }
      } catch { /* ignore */ }
      loadIntegration();
    }
    bootstrap();
  // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  // Reload integration whenever the selected org changes
  useEffect(() => {
    loadIntegration();
  // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [selectedOrgId]);

  async function loadIntegration() {
    setLoadingIntegration(true);
    try {
      const data = await api.getJiraIntegration(selectedOrgId);
      setIntegration(data);
    } catch {
      setIntegration(null);
    } finally {
      setLoadingIntegration(false);
    }
  }

  function openSetup() {
    if (integration) {
      setForm({
        hostname: integration.hostname,
        email: integration.email,
        api_token: '',
        default_project_key: integration.default_project_key || '',
        default_issue_type: integration.default_issue_type || 'Bug',
        auto_create_enabled: integration.auto_create_enabled,
        auto_create_min_severity: integration.auto_create_min_severity || 'high',
        open_to_close_transitions: integration.open_to_close_transitions || [],
        close_to_open_transitions: integration.close_to_open_transitions || [],
      });
    } else {
      setForm(defaultForm);
    }
    setTestResult(null);
    setActiveTab('auth');
    setSetupOpen(true);
  }

  async function handleTest() {
    if (!integration) { toast({ title: tl('integrations.saveTheIntegrationFirstTo'), variant: 'destructive' }); return; }
    setTesting(true);
    setTestResult(null);
    try {
      const result = await api.testJiraConnection(selectedOrgId);
      setTestResult(result);
      await loadIntegration();
    } catch (err) {
      setTestResult({ ok: false, message: getApiErrorMessage(err, tl('errors.testFailed')) });
    } finally {
      setTesting(false);
    }
  }

  async function handleSave() {
    if (!form.hostname || !form.email) { toast({ title: tl('integrations.hostnameAndEmailAreRequired'), variant: 'destructive' }); return; }
    if (!integration && !form.api_token) { toast({ title: tl('integrations.apiTokenIsRequiredWhen2'), variant: 'destructive' }); return; }
    setSaving(true);
    try {
      const payload = {
        hostname: form.hostname,
        email: form.email,
        ...(form.api_token ? { api_token: form.api_token } : {}),
        default_project_key: form.default_project_key || undefined,
        default_issue_type: form.default_issue_type || 'Bug',
        auto_create_enabled: form.auto_create_enabled,
        auto_create_min_severity: form.auto_create_min_severity,
        open_to_close_transitions: form.open_to_close_transitions,
        close_to_open_transitions: form.close_to_open_transitions,
      };
      if (integration) {
        await api.updateJiraIntegration(payload, selectedOrgId);
        toast({ title: tl('integrations.jiraIntegrationUpdated') });
      } else {
        await api.createJiraIntegration({ ...payload, api_token: form.api_token }, selectedOrgId);
        toast({ title: tl('integrations.jiraIntegrationConfigured') });
      }
      setSetupOpen(false);
      await loadIntegration();
    } catch (err) {
      toast({ title: tl('integrations.failedToSave'), description: getApiErrorMessage(err), variant: 'destructive' });
    } finally {
      setSaving(false);
    }
  }

  async function handleDelete() {
    setDeleting(true);
    try {
      await api.deleteJiraIntegration(selectedOrgId);
      setIntegration(null);
      setDeleteOpen(false);
      toast({ title: tl('integrations.jiraIntegrationRemoved') });
    } catch (err) {
      toast({ title: tl('integrations.failedToRemove'), description: getApiErrorMessage(err), variant: 'destructive' });
    } finally {
      setDeleting(false);
    }
  }

  const tabBtn = (id: typeof activeTab, label: string) => (
    <button
      onClick={() => setActiveTab(id)}
      className={cn(
        'px-3 py-1.5 text-sm rounded-md transition-colors',
        activeTab === id
          ? 'bg-primary/15 text-primary border border-primary/25'
          : 'text-muted-foreground hover:text-foreground hover:bg-muted/50',
      )}
    >
      {label}
    </button>
  );

  return (
    <MainLayout>
      <Header title={tl('nav.integrations')} subtitle={tl('integrations.connectAsmToThirdParty')} />
      <div className="p-6 space-y-6">

        {/* Admin org selector — only visible to superusers */}
        {currentUser?.is_superuser && organizations.length > 0 && (
          <Card className="border border-primary/20 bg-primary/5">
            <CardContent className="py-3 px-4 flex items-center gap-3">
              <Settings2 className="h-4 w-4 text-primary shrink-0" />
              <span className="text-sm font-medium text-primary">{tl('integrations.adminViewConfigureFor')}</span>
              <Select
                value={selectedOrgId ? String(selectedOrgId) : '__own__'}
                onValueChange={(v) => {
                  setSelectedOrgId(v === '__own__' ? undefined : Number(v));
                  setIntegration(null);
                }}
              >
                <SelectTrigger className="h-8 w-56 text-sm border-primary/30">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="__own__">{tl('common.myOrganization')}</SelectItem>
                  {organizations.map((org) => (
                    <SelectItem key={org.id} value={String(org.id)}>
                      {org.name}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
              {selectedOrgId && (
                <Badge variant="outline" className="text-primary border-primary/40 text-xs">
                  {tl('integrations.org', { selectedOrgId })}
                </Badge>
              )}
            </CardContent>
          </Card>
        )}
        <Card className="border border-border">
          <CardHeader className="flex flex-row items-center gap-4 space-y-0 pb-3">
            <div className="w-10 h-10 rounded-lg bg-[#0052CC] flex items-center justify-center shrink-0">
              <svg viewBox="0 0 24 24" fill="white" className="w-6 h-6">
                <path d="M11.571 11.429 6.286 6.143A.857.857 0 0 0 5.07 7.357l4.071 4.072-4.07 4.071a.857.857 0 0 0 1.213 1.214l5.285-5.286a.857.857 0 0 0 0-1.214zm4.286 0-5.286-5.286a.857.857 0 0 0-1.214 1.214l4.072 4.072-4.072 4.071a.857.857 0 0 0 1.214 1.214l5.286-5.286a.857.857 0 0 0 0-1.214z" />
              </svg>
            </div>
            <div className="flex-1 min-w-0">
              <CardTitle className="text-base">{tl('common.atlassianJira')}</CardTitle>
              <CardDescription className="text-sm">
                {tl('integrations.pushVulnerabilityFindingsToJira')}
              </CardDescription>
            </div>
            <div className="flex items-center gap-2 shrink-0">
              {loadingIntegration ? (
                <Loader2 className="h-4 w-4 animate-spin text-muted-foreground" />
              ) : integration ? (
                <Badge variant="outline" className={cn(
                  integration.is_active && integration.last_test_ok !== false
                    ? 'bg-green-500/10 text-green-400 border-green-500/30'
                    : 'bg-yellow-500/10 text-yellow-400 border-yellow-500/30',
                )}>
                  {integration.is_active && integration.last_test_ok !== false
                    ? <><CheckCircle2 className="h-3 w-3 mr-1" />{tl('common.connected')}</>
                    : <><AlertCircle className="h-3 w-3 mr-1" />{tl('common.checkConfig')}</>}
                </Badge>
              ) : (
                <Badge variant="outline" className="text-muted-foreground">{tl('common.notConfigured')}</Badge>
              )}
            </div>
          </CardHeader>

          <CardContent className="space-y-4">
            {integration ? (
              <>
                {/* Summary grid */}
                <div className="grid grid-cols-2 sm:grid-cols-3 gap-3 text-sm">
                  <div>
                    <p className="text-xs text-muted-foreground uppercase tracking-wider mb-1">{tl('common.hostname')}</p>
                    <p className="font-mono text-xs">{integration.hostname}</p>
                  </div>
                  <div>
                    <p className="text-xs text-muted-foreground uppercase tracking-wider mb-1">{tl('common.authEmail')}</p>
                    <p className="text-xs">{integration.email}</p>
                  </div>
                  {integration.default_project_key && (
                    <div>
                      <p className="text-xs text-muted-foreground uppercase tracking-wider mb-1">{tl('common.defaultProject')}</p>
                      <p className="font-mono text-xs">{integration.default_project_key}</p>
                    </div>
                  )}
                  <div>
                    <p className="text-xs text-muted-foreground uppercase tracking-wider mb-1">{tl('common.autoCreate')}</p>
                    <p className="text-xs">
                      {integration.auto_create_enabled
                        ? <span className="text-green-400">{tl('integrations.enabled', { value: integration.auto_create_min_severity?.toUpperCase() })}</span>
                        : <span className="text-muted-foreground">{tl('common.disabled')}</span>}
                    </p>
                  </div>
                  <div>
                    <p className="text-xs text-muted-foreground uppercase tracking-wider mb-1">{tl('common.statusSync')}</p>
                    <p className="text-xs">
                      {(integration.open_to_close_transitions?.length || 0) > 0
                        ? <span className="text-green-400">
                            {tl('integrations.closeReopenTransitions', { open_to_close_transitionsCount: integration.open_to_close_transitions.length, close_to_open_transitionsCount: integration.close_to_open_transitions.length })}
                          </span>
                        : <span className="text-muted-foreground">{tl('common.notConfigured')}</span>}
                    </p>
                  </div>
                </div>

                {integration.last_tested_at && (
                  <p className="text-xs text-muted-foreground">
                    {tl('integrations.lastTested', { value: new Date(integration.last_tested_at).toLocaleString() })}
                    {integration.last_test_ok === true && <span className="text-green-400">{tl('common.ok2')}</span>}
                    {integration.last_test_ok === false && <span className="text-red-400">{tl('common.failed3')}</span>}
                  </p>
                )}

                {testResult && (
                  <div className={cn(
                    'flex items-start gap-2 rounded-lg border p-3 text-sm',
                    testResult.ok ? 'border-green-500/30 bg-green-500/10 text-green-300' : 'border-red-500/30 bg-red-500/10 text-red-300',
                  )}>
                    {testResult.ok ? <CheckCircle2 className="h-4 w-4 mt-0.5 shrink-0" /> : <XCircle className="h-4 w-4 mt-0.5 shrink-0" />}
                    <span>{testResult.message}{testResult.display_name && ` (${testResult.display_name})`}</span>
                  </div>
                )}

                <div className="flex flex-wrap gap-2 pt-1">
                  <Button size="sm" variant="outline" onClick={handleTest} disabled={testing}>
                    {testing ? <Loader2 className="h-4 w-4 animate-spin mr-2" /> : <RefreshCw className="h-4 w-4 mr-2" />}
                    {tl('common.testConnection')}
                  </Button>
                  <Button size="sm" variant="outline" onClick={openSetup}>
                    <Settings2 className="h-4 w-4 mr-2" />{tl('common.edit')}
                  </Button>
                  <a href={`https://${integration.hostname.replace(/^https?:\/\//, '')}`} target="_blank" rel="noopener noreferrer">
                    <Button size="sm" variant="outline">
                      <ExternalLink className="h-4 w-4 mr-2" />{tl('common.openJira')}
                    </Button>
                  </a>
                  <Button size="sm" variant="outline" className="border-red-600/30 hover:bg-red-600/20 text-red-400" onClick={() => setDeleteOpen(true)}>
                    <Trash2 className="h-4 w-4 mr-2" />{tl('common.remove')}
                  </Button>
                </div>
              </>
            ) : (
              <div className="flex flex-col sm:flex-row items-start sm:items-center gap-4">
                <p className="text-sm text-muted-foreground flex-1">
                  {tl('integrations.connectYourJiraWorkspaceTo')}
                </p>
                <Button onClick={openSetup}>
                  <Plug className="h-4 w-4 mr-2" />{tl('integrations.setUpJira')}
                </Button>
              </div>
            )}
          </CardContent>
        </Card>

        {/* Censys ASM Integration Card */}
        <CensysSection />

        {/* ScopeSentry asset sync (projects / tasks, scope-filtered) */}
        <ScopeSentrySection />

        {/* Wiz cloud exposure integration */}
        <WizSection />

        {/* Tenable Vulnerability Management integration */}
        <TenableSection />

        {/* Falcon external assets, hosts, and Spotlight findings */}
        <CrowdStrikeSection />

        {/* HackerOne Bug Bounty Integration Card */}
        <HackerOneSection />

        {/* Akamai WAF Integration Card */}
        <AkamaiSection />

        {/* Palo Alto Panorama Integration Card */}
        <PanoramaSection />

        {/* F5 BIG-IP Reachability Integration Card */}
        <F5Section />

        {/* NetBrain configuration-evidence integration */}
        <NetBrainSection />

        {/* Cloudflare WAF Integration Card */}
        <CloudflareSection />

        {/* ServiceNow ITSM Integration Card */}
        <ServiceNowSection selectedOrgId={selectedOrgId} />

        {/* Placeholder integrations */}
        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-4">
          {[
            { name: 'Slack', desc: tl('integrations.sendAlertsToSlackChannels') },
            { name: 'PagerDuty', desc: tl('integrations.pageOnCallWhenP0') },
          ].map((item) => (
            <Card key={item.name} className="border border-border opacity-50">
              <CardHeader className="pb-2">
                <CardTitle className="text-sm">{item.name}</CardTitle>
                <CardDescription className="text-xs">{item.desc}</CardDescription>
              </CardHeader>
              <CardContent>
                <Badge variant="outline" className="text-xs text-muted-foreground">{tl('common.comingSoon')}</Badge>
              </CardContent>
            </Card>
          ))}
        </div>
      </div>

      {/* Setup / Edit Dialog */}
      <Dialog open={setupOpen} onOpenChange={(v) => { if (!saving) setSetupOpen(v); }}>
        <DialogContent className="max-w-xl max-h-[90vh] overflow-y-auto">
          <DialogHeader>
            <DialogTitle className="flex items-center gap-2">
              <div className="w-6 h-6 rounded bg-[#0052CC] flex items-center justify-center">
                <svg viewBox="0 0 24 24" fill="white" className="w-4 h-4">
                  <path d="M11.571 11.429 6.286 6.143A.857.857 0 0 0 5.07 7.357l4.071 4.072-4.07 4.071a.857.857 0 0 0 1.213 1.214l5.285-5.286a.857.857 0 0 0 0-1.214zm4.286 0-5.286-5.286a.857.857 0 0 0-1.214 1.214l4.072 4.072-4.072 4.071a.857.857 0 0 0 1.214 1.214l5.286-5.286a.857.857 0 0 0 0-1.214z" />
                </svg>
              </div>
              {integration ? tl('integrations.editJiraIntegration') : tl('common.connectJira')}
            </DialogTitle>
            <DialogDescription>
              {tl('integrations.configureAuthenticationAutoCreateBehavior')}
            </DialogDescription>
          </DialogHeader>

          {/* Tab navigation */}
          <div className="flex gap-1 border-b border-border pb-2">
            {tabBtn('auth', '1. Authentication')}
            {tabBtn('auto', '2. Auto-create')}
            {tabBtn('transitions', '3. Status Sync')}
          </div>

          <div className="space-y-4 py-2 min-h-[280px]">

            {/* ── Auth tab ── */}
            {activeTab === 'auth' && (
              <div className="space-y-4">
                <div className="space-y-1.5">
                  <label className="text-sm font-medium">{tl('common.hostname')}</label>
                  <Input placeholder="myorg.atlassian.net" value={form.hostname} onChange={(e) => setForm(f => ({ ...f, hostname: e.target.value }))} />
                  <p className="text-xs text-muted-foreground">{tl('integrations.yourJiraCloudInstanceUrl')}</p>
                </div>
                <div className="space-y-1.5">
                  <label className="text-sm font-medium">{tl('common.email')}</label>
                  <Input type="email" placeholder="admin@yourcompany.com" value={form.email} onChange={(e) => setForm(f => ({ ...f, email: e.target.value }))} />
                </div>
                <div className="space-y-1.5">
                  <label className="text-sm font-medium">
                    {tl('common.apiToken')}{integration && <span className="text-muted-foreground font-normal"> {tl('integrations.leaveBlankToKeepExisting')}</span>}
                  </label>
                  <Input type="password" placeholder={integration ? '••••••••••••' : tl('integrations.pasteYourApiToken')} value={form.api_token} onChange={(e) => setForm(f => ({ ...f, api_token: e.target.value }))} />
                  <a href="https://id.atlassian.com/manage-profile/security/api-tokens" target="_blank" rel="noopener noreferrer" className="text-xs text-primary hover:underline inline-flex items-center gap-1">
                    {tl('integrations.createApiToken')} <ExternalLink className="h-3 w-3" />
                  </a>
                </div>
                <div className="space-y-1.5">
                  <label className="text-sm font-medium">{tl('common.defaultProject')}</label>
                  <JiraProjectPicker
                    orgId={selectedOrgId}
                    value={form.default_project_key}
                    enabled={!!integration}
                    onChange={(key) => setForm((f) => ({ ...f, default_project_key: key }))}
                    placeholder={integration ? tl('findings.searchEGItvmOr') : tl('integrations.saveCredentialsFirstToSearch')}
                  />
                  {!integration && (
                    <p className="text-xs text-muted-foreground">
                      {tl('integrations.saveHostnameEmailApiToken')}
                    </p>
                  )}
                </div>
                <div className="space-y-1.5">
                  <label className="text-sm font-medium">{tl('integrations.defaultIssueType')}</label>
                  <Select value={form.default_issue_type} onValueChange={(v) => setForm(f => ({ ...f, default_issue_type: v }))}>
                    <SelectTrigger><SelectValue /></SelectTrigger>
                    <SelectContent>
                      {['Bug', 'Task', 'Story', 'Epic', 'Vulnerability', 'Security'].map(t => (
                        <SelectItem key={t} value={t}>{t}</SelectItem>
                      ))}
                    </SelectContent>
                  </Select>
                </div>
              </div>
            )}

            {/* ── Auto-create tab ── */}
            {activeTab === 'auto' && (
              <div className="space-y-5">
                <div className="flex items-start gap-3 rounded-lg border border-border p-3">
                  <Checkbox
                    id="auto-create"
                    checked={form.auto_create_enabled}
                    onCheckedChange={(v) => setForm(f => ({ ...f, auto_create_enabled: !!v }))}
                    className="mt-0.5 shrink-0"
                  />
                  <div>
                    <label htmlFor="auto-create" className="text-sm font-medium cursor-pointer flex items-center gap-2">
                      <Zap className="h-4 w-4 text-yellow-400" />
                      {tl('integrations.autoCreateJiraTicketsOn')}
                    </label>
                    <p className="text-xs text-muted-foreground mt-1">
                      {tl('integrations.whenANewVulnerabilityIs')}
                    </p>
                  </div>
                </div>

                {form.auto_create_enabled && (
                  <div className="space-y-1.5">
                    <label className="text-sm font-medium">{tl('integrations.minimumSeverityThreshold')}</label>
                    <Select value={form.auto_create_min_severity} onValueChange={(v) => setForm(f => ({ ...f, auto_create_min_severity: v }))}>
                      <SelectTrigger className="w-48">
                        <SelectValue />
                      </SelectTrigger>
                      <SelectContent>
                        {SEVERITIES.map(s => (
                          <SelectItem key={s} value={s}>
                            <span className={cn(
                              'capitalize font-medium',
                              s === 'critical' ? 'text-red-400' :
                              s === 'high' ? 'text-orange-400' :
                              s === 'medium' ? 'text-yellow-400' :
                              s === 'low' ? 'text-blue-400' : 'text-muted-foreground'
                            )}>{tl('integrations.andAbove', { value: s.toUpperCase() })}</span>
                          </SelectItem>
                        ))}
                      </SelectContent>
                    </Select>
                    <p className="text-xs text-muted-foreground">
                      {tl('integrations.requiresADefaultProjectKey')}
                    </p>
                  </div>
                )}

                {!form.auto_create_enabled && (
                  <p className="text-sm text-muted-foreground">
                    {tl('integrations.whenDisabledTicketsMustBe')}
                  </p>
                )}
              </div>
            )}

            {/* ── Transitions tab ── */}
            {activeTab === 'transitions' && (
              <div className="space-y-6">
                <div className="rounded-lg border border-border bg-muted/20 p-3 text-xs text-muted-foreground space-y-1">
                  <p className="flex items-center gap-2 text-foreground font-medium text-sm">
                    <ArrowLeftRight className="h-4 w-4" />
                    {tl('integrations.bidirectionalStatusSync')}
                  </p>
                  <p>{tl('integrations.whenAVulnerabilityStatusChanges')} <strong>{tl('integrations.exactTransitionNames')}</strong> {tl('integrations.asTheyAppearInYour')}</p>
                </div>

                <TransitionListEditor
                  label={tl('integrations.openCloseTransitions')}
                  hint={tl('integrations.executedWhenAFindingIs')}
                  value={form.open_to_close_transitions}
                  onChange={(v) => setForm(f => ({ ...f, open_to_close_transitions: v }))}
                />

                <TransitionListEditor
                  label={tl('integrations.closeOpenTransitions')}
                  hint={tl('integrations.executedWhenAResolvedFinding')}
                  value={form.close_to_open_transitions}
                  onChange={(v) => setForm(f => ({ ...f, close_to_open_transitions: v }))}
                />

                <div className="rounded-lg border border-border p-3 text-xs text-muted-foreground space-y-1">
                  <p className="font-medium text-foreground">{tl('integrations.tipFindingYourTransitionNames')}</p>
                  <p>{tl('integrations.inJiraGoTo')} <strong>{tl('integrations.projectSettingsWorkflows')}</strong> {tl('integrations.andClickOnYourWorkflow')}</p>
                  <p>{tl('integrations.afterYouConnectAnIntegration')}</p>
                </div>
              </div>
            )}
          </div>

          <DialogFooter className="gap-2 pt-2 border-t border-border">
            <Button variant="outline" onClick={() => setSetupOpen(false)} disabled={saving}>{tl('common.cancel')}</Button>
            <Button onClick={handleSave} disabled={saving}>
              {saving ? <Loader2 className="h-4 w-4 animate-spin mr-2" /> : null}
              {integration ? tl('common.saveChanges2') : tl('common.connect')}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      {/* Delete Confirmation */}
      <Dialog open={deleteOpen} onOpenChange={(v) => { if (!deleting) setDeleteOpen(v); }}>
        <DialogContent className="max-w-sm">
          <DialogHeader>
            <DialogTitle className="flex items-center gap-2 text-red-400">
              <Trash2 className="h-5 w-5" />{tl('integrations.removeJiraIntegration')}
            </DialogTitle>
            <DialogDescription>
              {tl('integrations.thisRemovesTheStoredCredentials')}
            </DialogDescription>
          </DialogHeader>
          <DialogFooter className="gap-2">
            <Button variant="outline" onClick={() => setDeleteOpen(false)} disabled={deleting}>{tl('common.cancel')}</Button>
            <Button variant="destructive" onClick={handleDelete} disabled={deleting}>
              {deleting ? <Loader2 className="h-4 w-4 animate-spin mr-2" /> : null}
              {tl('common.remove')}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </MainLayout>
  );
}
