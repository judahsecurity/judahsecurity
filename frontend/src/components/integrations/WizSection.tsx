'use client';

import { useEffect, useState } from 'react';
import {
  AlertCircle,
  CheckCircle2,
  Cloud,
  Download,
  ExternalLink,
  Loader2,
  Plus,
  RefreshCw,
  RotateCw,
  Settings2,
  Trash2,
} from 'lucide-react';

import { Badge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card';
import { Checkbox } from '@/components/ui/checkbox';
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from '@/components/ui/dialog';
import { Input } from '@/components/ui/input';
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from '@/components/ui/select';
import { useToast } from '@/hooks/use-toast';
import { api, getApiErrorMessage, type WizApplicationEndpointPage, type WizIntegration } from '@/lib/api';
import { useI18n, tr } from '@/i18n';

type WizForm = {
  connection_name: string;
  api_endpoint: string;
  auth_url: string;
  audience: string;
  client_id: string;
  client_secret: string;
  import_assets: boolean;
  import_vulnerabilities: boolean;
  internet_exposed_only: boolean;
  continuous_sync_enabled: boolean;
  sync_interval_minutes: number;
};

const DEFAULT_FORM: WizForm = {
  connection_name: '',
  api_endpoint: '',
  auth_url: 'https://auth.app.wiz.io/oauth/token',
  audience: 'wiz-api',
  client_id: '',
  client_secret: '',
  import_assets: true,
  import_vulnerabilities: true,
  internet_exposed_only: true,
  continuous_sync_enabled: true,
  sync_interval_minutes: 1440,
};

const INTERVALS = [
  { value: 60, get label() { return tr('common.everyHour'); } },
  { value: 360, get label() { return tr('integrations.every6Hours'); } },
  { value: 720, get label() { return tr('integrations.every12Hours'); } },
  { value: 1440, get label() { return tr('integrations.every24Hours'); } },
];

function intervalLabel(minutes: number) {
  return INTERVALS.find((item) => item.value === minutes)?.label || `Every ${minutes} minutes`;
}

export function WizSection() {
  const { t } = useI18n();
  const { toast } = useToast();
  const [integrations, setIntegrations] = useState<WizIntegration[]>([]);
  const [loading, setLoading] = useState(true);
  const [setupOpen, setSetupOpen] = useState(false);
  const [editing, setEditing] = useState<WizIntegration | null>(null);
  const [form, setForm] = useState<WizForm>(DEFAULT_FORM);
  const [saving, setSaving] = useState(false);
  const [busyId, setBusyId] = useState<number | null>(null);
  const [deleteTarget, setDeleteTarget] = useState<WizIntegration | null>(null);
  const [endpointTarget, setEndpointTarget] = useState<WizIntegration | null>(null);
  const [endpointPage, setEndpointPage] = useState<WizApplicationEndpointPage | null>(null);
  const [endpointLoading, setEndpointLoading] = useState(false);
  const [aiOnly, setAiOnly] = useState(false);
  const [exposureLevel, setExposureLevel] = useState('ALL');

  useEffect(() => { void load(); }, []);

  useEffect(() => {
    if (!integrations.some((item) => item.last_sync_stats?.sync_in_progress === true)) return;
    const timer = window.setInterval(() => { void load(false); }, 15000);
    return () => window.clearInterval(timer);
  }, [integrations]);

  async function load(showSpinner = true) {
    if (showSpinner) setLoading(true);
    try {
      setIntegrations(await api.getWizIntegrations());
    } catch {
      setIntegrations([]);
    } finally {
      if (showSpinner) setLoading(false);
    }
  }

  function openCreate() {
    setEditing(null);
    setForm(DEFAULT_FORM);
    setSetupOpen(true);
  }

  function openEdit(item: WizIntegration) {
    setEditing(item);
    setForm({
      connection_name: item.connection_name,
      api_endpoint: item.api_endpoint,
      auth_url: item.auth_url,
      audience: item.audience,
      client_id: '',
      client_secret: '',
      import_assets: item.import_assets,
      import_vulnerabilities: item.import_vulnerabilities,
      internet_exposed_only: item.internet_exposed_only,
      continuous_sync_enabled: item.continuous_sync_enabled,
      sync_interval_minutes: item.sync_interval_minutes,
    });
    setSetupOpen(true);
  }

  async function save() {
    if (!form.connection_name.trim() || !form.api_endpoint.trim()) {
      toast({ title: t('wizSection.connectionNameAndApiEndpoint'), variant: 'destructive' });
      return;
    }
    if (!editing && (!form.client_id.trim() || !form.client_secret.trim())) {
      toast({ title: t('wizSection.clientIdAndClientSecret'), variant: 'destructive' });
      return;
    }
    setSaving(true);
    try {
      if (editing) {
        await api.updateWizIntegration(editing.id, {
          connection_name: form.connection_name,
          api_endpoint: form.api_endpoint,
          auth_url: form.auth_url,
          audience: form.audience,
          ...(form.client_id ? { client_id: form.client_id } : {}),
          ...(form.client_secret ? { client_secret: form.client_secret } : {}),
          import_assets: form.import_assets,
          import_vulnerabilities: form.import_vulnerabilities,
          internet_exposed_only: form.internet_exposed_only,
          continuous_sync_enabled: form.continuous_sync_enabled,
          sync_interval_minutes: form.sync_interval_minutes,
        });
      } else {
        await api.createWizIntegration(form);
      }
      toast({ title: editing ? t('wizSection.wizConnectionUpdated') : t('wizSection.wizConnectionAdded') });
      setSetupOpen(false);
      await load();
    } catch (error) {
      toast({ title: t('wizSection.couldNotSaveWizConnection'), description: getApiErrorMessage(error), variant: 'destructive' });
    } finally {
      setSaving(false);
    }
  }

  async function test(item: WizIntegration) {
    setBusyId(item.id);
    try {
      const result = await api.testWizConnection(item.id);
      toast({
        title: result.ok ? t('common.connectionOk') : t('settings.apiKeys.testFailed'),
        description: result.message,
        variant: result.ok ? undefined : 'destructive',
      });
      await load();
    } catch (error) {
      toast({ title: t('netBrainSection.connectionTestFailed'), description: getApiErrorMessage(error), variant: 'destructive' });
    } finally {
      setBusyId(null);
    }
  }

  async function sync(item: WizIntegration) {
    setBusyId(item.id);
    try {
      const result = await api.syncWizIntegration(item.id);
      toast({
        title: result.ok ? t('wizSection.wizSyncStarted') : t('wizSection.wizSyncFailed'),
        description: result.message,
        variant: result.ok ? undefined : 'destructive',
      });
      await load();
    } catch (error) {
      toast({ title: t('wizSection.wizSyncFailed'), description: getApiErrorMessage(error), variant: 'destructive' });
    } finally {
      setBusyId(null);
    }
  }

  async function remove() {
    if (!deleteTarget) return;
    setBusyId(deleteTarget.id);
    try {
      await api.deleteWizIntegration(deleteTarget.id);
      setDeleteTarget(null);
      toast({ title: t('wizSection.wizConnectionRemoved') });
      await load();
    } catch (error) {
      toast({ title: t('wizSection.couldNotRemoveWizConnection'), description: getApiErrorMessage(error), variant: 'destructive' });
    } finally {
      setBusyId(null);
    }
  }

  async function loadEndpoints(item: WizIntegration, offset = 0, ai = aiOnly, exposure = exposureLevel) {
    setEndpointLoading(true);
    try {
      setEndpointPage(await api.getWizApplicationEndpoints(item.id, {
        limit: 20,
        offset,
        ai_only: ai,
        ...(exposure === 'ALL' ? {} : { exposure_level: exposure }),
      }));
    } catch (error) {
      toast({ title: t('wizSection.couldNotLoadWizEndpoints'), description: getApiErrorMessage(error), variant: 'destructive' });
    } finally {
      setEndpointLoading(false);
    }
  }

  function openEndpoints(item: WizIntegration) {
    setEndpointTarget(item);
    setEndpointPage(null);
    setAiOnly(false);
    setExposureLevel('ALL');
    void loadEndpoints(item, 0, false, 'ALL');
  }

  return (
    <Card className="border border-border">
      <CardHeader className="flex flex-row items-center gap-4 space-y-0 pb-3">
        <div className="w-10 h-10 rounded-lg bg-violet-600/20 flex items-center justify-center shrink-0">
          <Cloud className="w-5 h-5 text-violet-400" />
        </div>
        <div className="flex-1 min-w-0">
          <CardTitle className="text-base">{t('common.wiz')}</CardTitle>
          <CardDescription>
            {t('wizSection.importWizApplicationEndpointsLinked')}
          </CardDescription>
        </div>
        {loading ? (
          <Loader2 className="h-4 w-4 animate-spin text-muted-foreground" />
        ) : integrations.length ? (
          <Badge variant="outline" className="bg-green-500/10 text-green-400 border-green-500/30">
            <CheckCircle2 className="h-3 w-3 mr-1" />{t('tenableSection.connected', { integrationsCount: integrations.length })}
          </Badge>
        ) : (
          <Badge variant="outline" className="text-muted-foreground">{t('common.notConfigured')}</Badge>
        )}
      </CardHeader>

      <CardContent className="space-y-4">
        {integrations.length ? (
          <div className="space-y-3">
            {integrations.map((item) => (
              <div key={item.id} className="rounded-lg border border-border p-3 space-y-3">
                <div>
                  <div className="flex items-center gap-2">
                    <p className="font-medium text-sm">{item.connection_name}</p>
                    {item.last_test_ok === false && (
                      <Badge variant="outline" className="bg-red-500/10 text-red-400 border-red-500/30 text-xs">
                        <AlertCircle className="h-3 w-3 mr-1" />{t('common.authIssue')}
                      </Badge>
                    )}
                  </div>
                  <p className="text-xs text-muted-foreground truncate">{item.api_endpoint}</p>
                  <div className="flex flex-wrap gap-x-3 mt-1 text-xs text-muted-foreground">
                    <span>{t('wizSection.allApplicationEndpoints')}</span>
                    <span>{item.internet_exposed_only ? t('wizSection.internetExposedVmsOnly') : t('common.allVms')}</span>
                    <span>{item.continuous_sync_enabled ? t('integrations.autoSync', { value: intervalLabel(item.sync_interval_minutes).toLowerCase() }) : t('common.autoSyncOff')}</span>
                    {item.last_sync_at && <span>{t('integrations.lastSync', { value: new Date(item.last_sync_at).toLocaleString() })}</span>}
                  </div>
                  {item.last_sync_stats && item.last_sync_ok && (
                    <p className="text-xs text-muted-foreground mt-1">
                      {t('wizSection.endpointsAiVmsNewAssets', { value: item.last_sync_stats.endpoints_seen || 0, value2: item.last_sync_stats.ai_endpoints_seen || 0, value3: item.last_sync_stats.virtual_machines_seen || 0, value4: item.last_sync_stats.assets_created || 0, value5: item.last_sync_stats.assets_retired || 0, value6: item.last_sync_stats.vulns_created || 0 })}
                    </p>
                  )}
                  {item.last_sync_stats?.findings_scope?.startsWith('related_issues_') && (
                    <p className="text-xs text-muted-foreground mt-1">{(item.internet_exposed_only ? t('wizSection.findingImportCoversWizFindingsExposed') : t('wizSection.findingImportCoversWizFindings'))}</p>
                  )}
                  {item.last_sync_stats?.assets_complete && item.last_sync_ok === false && (
                    <p className="text-xs text-amber-400 mt-1">{t('wizSection.assetSnapshotCompletedTheFindings')}</p>
                  )}
                  {item.last_sync_stats?.graph_projection && (
                    <p className={`text-xs mt-1 ${item.last_sync_stats.graph_projection.ok ? 'text-green-400' : 'text-red-400'}`}>
                      {item.last_sync_stats.graph_projection.ok
                        ? t('wizSection.graphAssetsFindingsEndpointsDirect', { assets: item.last_sync_stats.graph_projection.assets, vulnerabilities: item.last_sync_stats.graph_projection.vulnerabilities, endpoints: item.last_sync_stats.graph_projection.endpoints, direct_issue_links: item.last_sync_stats.graph_projection.direct_issue_links })
                        : t('common.graphSyncFailed', { error: item.last_sync_stats.graph_projection.error || t('common.unknownError') })}
                    </p>
                  )}
                  {item.last_sync_stats?.sync_in_progress === true && (
                    <p className="text-xs text-violet-400 mt-1 flex items-center gap-1"><Loader2 className="h-3 w-3 animate-spin" />{t('wizSection.syncingWizEndpointsAndFindings')}</p>
                  )}
                  {item.last_error && item.last_sync_ok === false && (
                    <p className="text-xs text-red-400 mt-1">{item.last_error}</p>
                  )}
                </div>
                <div className="flex flex-wrap gap-2">
                  <Button size="sm" variant="outline" onClick={() => openEndpoints(item)}>
                    <ExternalLink className="h-4 w-4 mr-2" />{t('common.viewEndpoints')}
                  </Button>
                  <Button size="sm" variant="outline" onClick={() => sync(item)} disabled={busyId === item.id || !item.is_active || item.last_sync_stats?.sync_in_progress === true}>
                    {busyId === item.id ? <Loader2 className="h-4 w-4 animate-spin mr-2" /> : <Download className="h-4 w-4 mr-2" />}{t('common.syncNow')}
                  </Button>
                  <Button size="sm" variant="outline" onClick={() => test(item)} disabled={busyId === item.id}>
                    <RefreshCw className="h-4 w-4 mr-2" />{t('common.test')}
                  </Button>
                  <Button size="sm" variant="outline" onClick={() => openEdit(item)}>
                    <Settings2 className="h-4 w-4 mr-2" />{t('common.edit')}
                  </Button>
                  <Button size="sm" variant="outline" className="border-red-600/30 text-red-400" onClick={() => setDeleteTarget(item)}>
                    <Trash2 className="h-4 w-4 mr-2" />{t('common.remove')}
                  </Button>
                </div>
              </div>
            ))}
            <Button size="sm" variant="outline" onClick={openCreate}><Plus className="h-4 w-4 mr-2" />{t('common.addTenant')}</Button>
          </div>
        ) : (
          <div className="flex flex-col sm:flex-row items-start sm:items-center gap-4">
            <p className="text-sm text-muted-foreground flex-1">
              {t('wizSection.useAReadOnlyCustom')}
            </p>
            <Button onClick={openCreate}><Cloud className="h-4 w-4 mr-2" />{t('common.connectWiz')}</Button>
          </div>
        )}
      </CardContent>

      <Dialog open={Boolean(endpointTarget)} onOpenChange={(open) => { if (!open) setEndpointTarget(null); }}>
        <DialogContent className="max-w-5xl max-h-[90vh] overflow-y-auto">
          <DialogHeader>
            <DialogTitle>{t('wizSection.applicationEndpoints', { connection_name: endpointTarget?.connection_name })}</DialogTitle>
            <DialogDescription>
              {t('wizSection.wizEndpointRecordsWithHttp')}
            </DialogDescription>
          </DialogHeader>
          <div className="flex flex-wrap items-center gap-3">
            <label className="flex items-center gap-2 text-sm">
              <Checkbox checked={aiOnly} onCheckedChange={(checked) => {
                const next = Boolean(checked);
                setAiOnly(next);
                if (endpointTarget) void loadEndpoints(endpointTarget, 0, next, exposureLevel);
              }} />
              {t('wizSection.aiTechnologiesOnly')}
            </label>
            <Select value={exposureLevel} onValueChange={(value) => {
              setExposureLevel(value);
              if (endpointTarget) void loadEndpoints(endpointTarget, 0, aiOnly, value);
            }}>
              <SelectTrigger className="w-44"><SelectValue /></SelectTrigger>
              <SelectContent>
                <SelectItem value="ALL">{t('wizSection.allExposureLevels')}</SelectItem>
                <SelectItem value="HIGH">{t('common.highExposure')}</SelectItem>
                <SelectItem value="MEDIUM">{t('common.mediumExposure')}</SelectItem>
                <SelectItem value="LOW">{t('common.lowExposure')}</SelectItem>
              </SelectContent>
            </Select>
            <span className="text-xs text-muted-foreground">
              {endpointLoading ? t('common.loading') : t('wizSection.endpointCount', { count: endpointPage?.total ?? 0 })}
            </span>
          </div>
          <div className="space-y-3">
            {endpointPage?.items.map((item) => {
              const endpoint = item.endpoint;
              const http = endpoint.httpResults || {};
              const technologies = (endpoint.hostedTechnologies || []).map((entry) => entry.technology?.name).filter(Boolean);
              return (
                <div key={item.id} className="rounded-lg border border-border p-3 space-y-2 text-sm">
                  <div className="flex flex-wrap items-center gap-2">
                    {endpoint.name && /^https?:\/\//i.test(endpoint.name) ? (
                      <a href={endpoint.name} target="_blank" rel="noopener noreferrer" className="font-medium text-primary break-all hover:underline">{endpoint.name}</a>
                    ) : (
                      <span className="font-medium break-all">{endpoint.name || endpoint.host || item.id}</span>
                    )}
                    {item.is_ai && <Badge variant="outline">AI</Badge>}
                    <Badge variant="outline">{endpoint.exposureLevel || t('common.unknown')} {t('common.exposure')}</Badge>
                    <span className="text-muted-foreground">{t('wizSection.portHttp', { value: endpoint.port ?? '—', value2: http.statusCode ?? '—' })}</span>
                  </div>
                  {http.pageTitle && <p>{t('wizSection.pageTitle', { pageTitle: http.pageTitle })}</p>}
                  <p className="text-xs text-muted-foreground">
                    {t('wizSection.technologiesLabel')} {technologies.length ? technologies.join(', ') : t('common.noneReported')} {t('wizSection.linkedResources', { value: endpoint.resources?.length || 0 })}
                  </p>
                  {item.ai_components.length > 0 && (
                    <p className="text-xs text-muted-foreground">
                      {t('wizSection.aiGraphComponents', { value: item.ai_components.map((component) => `${component.type}: ${component.name || component.id}`).join(', ') })}
                    </p>
                  )}
                  {(endpoint.resources?.length || 0) > 0 && (
                    <details className="text-xs">
                      <summary className="cursor-pointer text-primary">{t('wizSection.viewLinkedResourceIds')}</summary>
                      <p className="mt-1 break-all">{endpoint.resources?.map((resource) => `${resource.type || 'RESOURCE'}: ${resource.id || 'unknown'}`).join(', ')}</p>
                    </details>
                  )}
                  <div className="flex flex-wrap items-center gap-3 text-xs">
                    <span>{t('wizSection.directWizIssueLinks', { value: item.relatedIssueCount ?? item.relatedIssues.length })}</span>
                    {item.asset_id && <a href={`/assets/${item.asset_id}`} target="_blank" rel="noopener noreferrer" className="text-primary hover:underline">{t('wizSection.openAegisAsset')}</a>}
                  </div>
                  {item.relatedIssues.length > 0 && (
                    <details className="text-xs">
                      <summary className="cursor-pointer text-primary">{t('wizSection.viewIssueIdsAndSeverity')}</summary>
                      <div className="mt-2 max-h-40 overflow-y-auto flex flex-wrap gap-2">
                        {item.relatedIssues.map((issue) => issue.url && /^https?:\/\//i.test(issue.url) ? (
                          <a key={issue.id} href={issue.url} target="_blank" rel="noopener noreferrer" className="rounded border border-border px-2 py-1 text-primary hover:underline">
                            {issue.id} · {issue.severity || t('common.unknown2')} · {issue.status || t('common.unknown2')}
                          </a>
                        ) : (
                          <span key={issue.id} className="rounded border border-border px-2 py-1">{issue.id} · {issue.severity || t('common.unknown2')}</span>
                        ))}
                      </div>
                    </details>
                  )}
                </div>
              );
            })}
            {!endpointLoading && endpointPage?.items.length === 0 && (
              <p className="text-sm text-muted-foreground">{t('wizSection.noEndpointsFoundForThis')}</p>
            )}
          </div>
          <DialogFooter className="flex items-center gap-2">
            <span className="text-xs text-muted-foreground mr-auto">
              {endpointPage?.total ? `${endpointPage.offset + 1}–${Math.min(endpointPage.offset + endpointPage.items.length, endpointPage.total)} of ${endpointPage.total}` : ''}
            </span>
            <Button variant="outline" disabled={endpointLoading || !endpointPage || endpointPage.offset === 0} onClick={() => {
              if (endpointTarget && endpointPage) void loadEndpoints(endpointTarget, Math.max(0, endpointPage.offset - endpointPage.limit));
            }}>{t('common.previous')}</Button>
            <Button variant="outline" disabled={endpointLoading || !endpointPage || endpointPage.offset + endpointPage.limit >= endpointPage.total} onClick={() => {
              if (endpointTarget && endpointPage) void loadEndpoints(endpointTarget, endpointPage.offset + endpointPage.limit);
            }}>{t('common.next')}</Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      <Dialog open={setupOpen} onOpenChange={(open) => { if (!saving) setSetupOpen(open); }}>
        <DialogContent className="max-w-xl max-h-[90vh] overflow-y-auto">
          <DialogHeader>
            <DialogTitle>{editing ? t('wizSection.editWizConnection') : t('common.connectWiz')}</DialogTitle>
            <DialogDescription>
              {t('wizSection.credentialsAreValidatedBeforeSaving')}
            </DialogDescription>
          </DialogHeader>
          <div className="space-y-4 py-2">
            <div className="space-y-1.5">
              <label className="text-sm font-medium">{t('common.connectionName')}</label>
              <Input value={form.connection_name} placeholder={t('common.eGProduction')} onChange={(event) => setForm({ ...form, connection_name: event.target.value })} />
            </div>
            <div className="space-y-1.5">
              <label className="text-sm font-medium">{t('wizSection.wizApiEndpoint')}</label>
              <Input value={form.api_endpoint} placeholder="https://api.us17.app.wiz.io/graphql" onChange={(event) => setForm({ ...form, api_endpoint: event.target.value })} />
              <a href="https://app.wiz.io/user/tenant" target="_blank" rel="noopener noreferrer" className="text-xs text-primary hover:underline inline-flex items-center gap-1">
                {t('wizSection.findItInWizTenant')} <ExternalLink className="h-3 w-3" />
              </a>
            </div>
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
              <div className="space-y-1.5">
                <label className="text-sm font-medium">{editing ? t('wizSection.clientIdOptional') : t('wizSection.clientId')}</label>
                <Input type="password" value={form.client_id} placeholder={editing ? t('tenableSection.leaveBlankToKeepExisting') : t('wizSection.serviceAccountClientId')} onChange={(event) => setForm({ ...form, client_id: event.target.value })} />
              </div>
              <div className="space-y-1.5">
                <label className="text-sm font-medium">{editing ? t('wizSection.clientSecretOptional') : t('wizSection.clientSecret')}</label>
                <Input type="password" value={form.client_secret} placeholder={editing ? t('tenableSection.leaveBlankToKeepExisting') : t('wizSection.serviceAccountClientSecret')} onChange={(event) => setForm({ ...form, client_secret: event.target.value })} />
              </div>
            </div>
            <details className="rounded-lg border border-border p-3">
              <summary className="text-sm font-medium cursor-pointer">{t('common.advancedAuthentication')}</summary>
              <div className="grid grid-cols-1 gap-3 mt-3">
                <Input value={form.auth_url} aria-label={t('common.authenticationUrl')} onChange={(event) => setForm({ ...form, auth_url: event.target.value })} />
                <Input value={form.audience} aria-label={t('common.oauthAudience')} onChange={(event) => setForm({ ...form, audience: event.target.value })} />
              </div>
            </details>
            <div className="space-y-2">
              {[
                ['wiz-assets', 'Import assets', 'Creates or enriches VM and application endpoint assets; endpoint records are always retained in the Wiz inventory.', 'import_assets'],
                ['wiz-vulns', 'Import vulnerability findings', 'Imports Wiz findings linked to issues on the selected VMs, including CVEs, scores, severity, versions, and remediation.', 'import_vulnerabilities'],
                ['wiz-exposed', 'Internet-exposed VMs only', 'Imports VMs Wiz marks internet accessible and keeps matching findings.', 'internet_exposed_only'],
                ['wiz-sync', 'Automatically re-sync', 'Keeps Wiz endpoints and findings current in the background.', 'continuous_sync_enabled'],
              ].map(([id, title, description, key]) => (
                <div key={id} className="flex items-start gap-3 rounded-lg border border-border p-3">
                  <Checkbox id={id} checked={Boolean(form[key as keyof WizForm])} onCheckedChange={(checked) => setForm({ ...form, [key]: Boolean(checked) })} className="mt-0.5" />
                  <label htmlFor={id} className="text-sm cursor-pointer">
                    <span className="font-medium">{title}</span>
                    <p className="text-xs text-muted-foreground mt-0.5">{description}</p>
                  </label>
                </div>
              ))}
              {form.continuous_sync_enabled && (
                <Select value={String(form.sync_interval_minutes)} onValueChange={(value) => setForm({ ...form, sync_interval_minutes: Number(value) })}>
                  <SelectTrigger><SelectValue /></SelectTrigger>
                  <SelectContent>{INTERVALS.map((item) => <SelectItem key={item.value} value={String(item.value)}>{item.label}</SelectItem>)}</SelectContent>
                </Select>
              )}
            </div>
          </div>
          <DialogFooter>
            <Button variant="outline" onClick={() => setSetupOpen(false)} disabled={saving}>{t('common.cancel')}</Button>
            <Button onClick={save} disabled={saving}>
              {saving ? <Loader2 className="h-4 w-4 animate-spin mr-2" /> : <RotateCw className="h-4 w-4 mr-2" />}{editing ? t('common.saveChanges2') : t('crowdStrikeSection.connectAndValidate')}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      <Dialog open={Boolean(deleteTarget)} onOpenChange={(open) => { if (!open) setDeleteTarget(null); }}>
        <DialogContent className="max-w-sm">
          <DialogHeader>
            <DialogTitle>{t('wizSection.removeWizConnection')}</DialogTitle>
            <DialogDescription>{t('wizSection.storedCredentialsWillBeDeleted')}</DialogDescription>
          </DialogHeader>
          <DialogFooter>
            <Button variant="outline" onClick={() => setDeleteTarget(null)}>{t('common.cancel')}</Button>
            <Button variant="destructive" onClick={remove} disabled={busyId === deleteTarget?.id}>{t('common.remove')}</Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </Card>
  );
}
