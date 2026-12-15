'use client';

import { useCallback, useEffect, useState } from 'react';
import Link from 'next/link';
import {
  ArrowLeft, BadgeCheck, Download, Eraser, Fingerprint, Gauge, Globe, Loader2, Network, Plus, RefreshCw, Search, Trash2,
} from 'lucide-react';
import { MainLayout } from '@/components/layout/MainLayout';
import { Header } from '@/components/layout/Header';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { Label } from '@/components/ui/label';
import { Badge } from '@/components/ui/badge';
import { Switch } from '@/components/ui/switch';
import {
  Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle,
} from '@/components/ui/dialog';
import {
  Table, TableBody, TableCell, TableHead, TableHeader, TableRow,
} from '@/components/ui/table';
import {
  api, getApiErrorMessage, type AgentTrafficSettings, type UpstreamProxy, type UpstreamProxyInput,
} from '@/lib/api';
import { useToast } from '@/hooks/use-toast';
import { RewriteRulesCard, SigningHooksCard } from '@/components/settings/TrafficRulesCards';
import { TargetGateCard } from '@/components/settings/TargetGateCard';
import { useI18n, tr } from '@/i18n';
import { AssetScopeRulesCard } from '@/components/settings/AssetScopeRulesCard';
import { OobIntegrationCard } from '@/components/settings/OobIntegrationCard';

const SELECT = 'h-9 rounded-md border bg-background px-2 text-sm';
const HOUR = 3600;

function IdentificationCard({ settings, onSave }: {
  settings: AgentTrafficSettings; onSave: (patch: Partial<AgentTrafficSettings>) => Promise<void>;
}) {
  const { t } = useI18n();
  const [ua, setUa] = useState(settings.identification_user_agent);
  const [headerName, setHeaderName] = useState(settings.identification_header_name);
  const [headerValue, setHeaderValue] = useState(settings.identification_header_value);
  const [cli, setCli] = useState(settings.identify_cli_tools);
  const [hours, setHours] = useState(settings.retention_seconds ? String(settings.retention_seconds / HOUR) : '');
  const [saving, setSaving] = useState(false);

  const save = async () => {
    setSaving(true);
    try {
      await onSave({
        identification_user_agent: ua, identification_header_name: headerName,
        identification_header_value: headerValue, identify_cli_tools: cli,
        retention_seconds: hours.trim() ? Math.round(Number(hours) * HOUR) : null,
      });
    } finally {
      setSaving(false);
    }
  };

  return (
    <Card>
      <CardHeader>
        <CardTitle className="flex items-center gap-2"><Fingerprint className="h-5 w-5" /> {t('settingsTraffic.identificationAndEvidenceRetention')}</CardTitle>
        <CardDescription>
          {t('settingsTraffic.theUserAgentAndOptional')}
        </CardDescription>
      </CardHeader>
      <CardContent className="space-y-4">
        <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
          <div className="space-y-1 md:col-span-3"><Label>{t('common.userAgent')}</Label>
            <Input value={ua} onChange={(e) => setUa(e.target.value)} placeholder={t('settingsTraffic.mozilla50CompatibleAcme')} /></div>
          <div className="space-y-1"><Label>{t('common.headerName')}</Label>
            <Input value={headerName} onChange={(e) => setHeaderName(e.target.value)} placeholder={t('common.xPentestId')} /></div>
          <div className="space-y-1 md:col-span-2"><Label>{t('common.headerValue')}</Label>
            <Input value={headerValue} onChange={(e) => setHeaderValue(e.target.value)} placeholder="ENG-1234" /></div>
        </div>
        <div className="flex items-center gap-2">
          <Switch checked={cli} onCheckedChange={setCli} />
          <Label>{t('settingsTraffic.passTheIdentificationToCli')}</Label>
        </div>
        <div className="grid grid-cols-1 md:grid-cols-3 gap-3 items-end">
          <div className="space-y-1"><Label>{t('settingsTraffic.evidenceRetentionHours')}</Label>
            <Input type="number" min={settings.retention_min_seconds / HOUR} max={settings.retention_max_seconds / HOUR}
              value={hours} onChange={(e) => setHours(e.target.value)}
              placeholder={`default ${Math.round(settings.effective_retention_seconds / HOUR)}`} /></div>
          <p className="text-xs text-muted-foreground md:col-span-2">
            {t('settingsTraffic.betweenHourAndDaysCurrently', { value: settings.retention_min_seconds / HOUR, value2: settings.retention_max_seconds / 86400, value3: Math.round(settings.effective_retention_seconds / HOUR) })}
            <span className="inline-flex items-center gap-1"><BadgeCheck className="h-3 w-3" />{t('settingsTraffic.evidenceBoundToAFinding')}</span>
          </p>
        </div>
        <Button onClick={save} disabled={saving}>{saving && <Loader2 className="h-4 w-4 mr-2 animate-spin" />}{t('common.save')}</Button>
      </CardContent>
    </Card>
  );
}

const MIB = 1024 * 1024;

function EgressAndEvidenceCard({ settings, onSave }: {
  settings: AgentTrafficSettings; onSave: (patch: Partial<AgentTrafficSettings>) => Promise<void>;
}) {
  const { t } = useI18n();
  const { toast } = useToast();
  const [profile, setProfile] = useState(settings.egress_profile || '');
  const [tcpKb, setTcpKb] = useState(
    settings.tcp_capture_bytes ? String(Math.round(settings.tcp_capture_bytes / 1024)) : '');
  const tcpMaxKb = Math.round((settings.tcp_capture_max || 0) / 1024);
  const [udpBytes, setUdpBytes] = useState(
    settings.udp_capture_bytes ? String(settings.udp_capture_bytes) : '');
  const udpMax = settings.udp_capture_max || 0;
  const [bodyMib, setBodyMib] = useState(
    settings.full_body_max_bytes != null ? String(settings.full_body_max_bytes / MIB) : '');
  const [purgeHost, setPurgeHost] = useState('');
  const [busy, setBusy] = useState<'' | 'save' | 'retention' | 'purge'>('');
  const profiles = settings.egress_profiles || [];
  const limitMib = Math.round((settings.full_body_max_limit || 64 * MIB) / MIB);

  const save = async () => {
    setBusy('save');
    try {
      await onSave({
        egress_profile: profile || null,
        full_body_max_bytes: bodyMib.trim() ? Math.round(Number(bodyMib) * MIB) : null,
        tcp_capture_bytes: tcpKb.trim() ? Math.round(Number(tcpKb) * 1024) : null,
        udp_capture_bytes: udpBytes.trim() ? Math.round(Number(udpBytes)) : null,
      });
    } finally {
      setBusy('');
    }
  };

  const runRetention = async () => {
    setBusy('retention');
    try {
      const result = await api.runTrafficRetention();
      toast({ title: t('common.retentionApplied'), description: t('settingsTraffic.expiredExchangeSRemoved', { removed: result.removed }) });
    } catch (error) {
      toast({ title: t('settingsTraffic.retentionRunFailed'), description: getApiErrorMessage(error, t('errors.adminAccessIsRequired')), variant: 'destructive' });
    } finally {
      setBusy('');
    }
  };

  const purge = async () => {
    const host = purgeHost.trim().toLowerCase();
    if (!host) return;
    if (!window.confirm(t('settingsTraffic.deleteEveryRecordedExchangeWith', { host }))) return;
    setBusy('purge');
    try {
      const result = await api.purgeOrgTrafficHost(host);
      toast({
        title: t('settingsTraffic.purged', { host }),
        description: result.kept_count
          ? t('settingsTraffic.purgedDeletedKept', { deleted: result.deleted, sessions: result.sessions, kept: result.kept_count })
          : t('settingsTraffic.purgedDeleted', { deleted: result.deleted, sessions: result.sessions }),
      });
      setPurgeHost('');
    } catch (error) {
      toast({ title: t('common.purgeFailed'), description: getApiErrorMessage(error, t('errors.adminAccessIsRequired')), variant: 'destructive' });
    } finally {
      setBusy('');
    }
  };

  return (
    <Card>
      <CardHeader>
        <CardTitle className="flex items-center gap-2"><Gauge className="h-5 w-5" /> {t('settingsTraffic.egressPacingAndStoredTraffic')}</CardTitle>
        <CardDescription>
          {t('settingsTraffic.thePacingProfileAppliesPer')}
        </CardDescription>
      </CardHeader>
      <CardContent className="space-y-4">
        <div className="grid grid-cols-1 md:grid-cols-3 gap-3 items-end">
          <div className="space-y-1"><Label>{t('common.egressProfile')}</Label>
            <select className={`${SELECT} w-full`} value={profile} onChange={(e) => setProfile(e.target.value)}>
              <option value="">{t('settingsTraffic.platformDefault')}{settings.egress_profile_default || t('common.passthrough')})</option>
              {profiles.map((p) => (
                <option key={p.name} value={p.name}>
                  {p.name}{p.rate_per_second ? ' ' + t('settingsTraffic.sPerHostConcurrent', { rate_per_second: p.rate_per_second, max_concurrent: p.max_concurrent }) : ' ' + t('common.noPacing')}
                </option>
              ))}
            </select></div>
          <div className="space-y-1"><Label>{t('settingsTraffic.fullResponseBodyStoredMib')}</Label>
            <Input type="number" min={0} max={limitMib} value={bodyMib} onChange={(e) => setBodyMib(e.target.value)}
              placeholder={`default ${Math.round((settings.effective_full_body_max_bytes || 0) / MIB)}`} /></div>
          <p className="text-xs text-muted-foreground">
            {t('common.inEffect')} <Badge variant="secondary">{settings.effective_egress_profile || t('common.passthrough')}</Badge>{t('settingsTraffic.bodiesLargerThanTheInline', { limitMib })}
          </p>
        </div>
        <div className="grid grid-cols-1 md:grid-cols-3 gap-3 items-end">
          <div className="space-y-1"><Label>{t('trafficSettings.tcpCaptureLabel')}</Label>
            <Input type="number" min={0} max={tcpMaxKb} value={tcpKb} onChange={(e) => setTcpKb(e.target.value)}
              placeholder="0" /></div>
          <p className="text-xs text-muted-foreground md:col-span-2">
            {t('trafficSettings.tcpCaptureHelp', { max: tcpMaxKb })}
          </p>
        </div>
        <div className="grid grid-cols-1 md:grid-cols-3 gap-3 items-end">
          <div className="space-y-1"><Label>{t('trafficSettings.udpCaptureLabel')}</Label>
            <Input type="number" min={0} max={udpMax} value={udpBytes} onChange={(e) => setUdpBytes(e.target.value)}
              placeholder="0" /></div>
          <p className="text-xs text-muted-foreground md:col-span-2">
            {t('trafficSettings.udpCaptureHelp', { max: udpMax })}
          </p>
        </div>
        <Button onClick={save} disabled={busy !== ''}>{busy === 'save' && <Loader2 className="h-4 w-4 mr-2 animate-spin" />}{t('common.save')}</Button>
        <div className="border-t pt-4 grid grid-cols-1 md:grid-cols-2 gap-4">
          <div className="space-y-2">
            <Label>{t('common.retention')}</Label>
            <p className="text-xs text-muted-foreground">{t('settingsTraffic.removeExpiredExchangesNowInstead')}</p>
            <Button variant="outline" onClick={runRetention} disabled={busy !== ''}>
              {busy === 'retention' ? <Loader2 className="h-4 w-4 mr-2 animate-spin" /> : <RefreshCw className="h-4 w-4 mr-2" />}{t('settingsTraffic.runRetentionNow')}
            </Button>
          </div>
          <div className="space-y-2">
            <Label>{t('settingsTraffic.purgeAHost')}</Label>
            <p className="text-xs text-muted-foreground">{t('settingsTraffic.deleteOneHostSRecorded')}</p>
            <div className="flex gap-2">
              <Input value={purgeHost} onChange={(e) => setPurgeHost(e.target.value)} placeholder="app.example.com" />
              <Button variant="destructive" onClick={purge} disabled={busy !== '' || !purgeHost.trim()}>
                {busy === 'purge' ? <Loader2 className="h-4 w-4 mr-2 animate-spin" /> : <Eraser className="h-4 w-4 mr-2" />}{t('common.purge')}
              </Button>
            </div>
          </div>
        </div>
      </CardContent>
    </Card>
  );
}

const emptyProxy = (): UpstreamProxyInput & { id?: number } => ({
  name: '', scheme: 'http', host: '', port: 8080, username: '', password: '', enabled: true,
});

function ProxyPoolCard({ settings, onSave }: {
  settings: AgentTrafficSettings; onSave: (patch: Partial<AgentTrafficSettings>) => Promise<void>;
}) {
  const { t } = useI18n();
  const { toast } = useToast();
  const [proxies, setProxies] = useState<UpstreamProxy[]>([]);
  const [editing, setEditing] = useState<(UpstreamProxyInput & { id?: number }) | null>(null);
  const [busy, setBusy] = useState<number | null>(null);

  const load = useCallback(async () => {
    try {
      setProxies(await api.listUpstreamProxies());
    } catch (error) {
      toast({ title: t('settingsTraffic.couldNotLoadProxies'), description: getApiErrorMessage(error, t('errors.tryAgain')), variant: 'destructive' });
    }
  }, [toast, t]);

  useEffect(() => { load(); }, [load]);

  const save = async () => {
    if (!editing) return;
    try {
      const { id, ...body } = editing;
      if (id) await api.updateUpstreamProxy(id, body);
      else await api.createUpstreamProxy(body);
      setEditing(null);
      load();
    } catch (error) {
      toast({ title: t('settingsTraffic.couldNotSaveTheProxy'), description: getApiErrorMessage(error, t('errors.checkTheFields')), variant: 'destructive' });
    }
  };

  const check = async (proxy: UpstreamProxy) => {
    setBusy(proxy.id);
    try {
      const result = await api.checkUpstreamProxy(proxy.id);
      const health = result.last_health;
      toast({
        title: health?.ok ? t('settingsTraffic.proxyHealthyMs', { latency_ms: health.latency_ms }) : t('settingsTraffic.proxyCheckFailed'),
        description: health?.ok ? undefined : health?.error || `HTTP ${health?.status ?? '?'}`,
        variant: health?.ok ? undefined : 'destructive',
      });
      load();
    } catch (error) {
      toast({ title: t('common.checkFailed'), description: getApiErrorMessage(error, t('errors.tryAgain')), variant: 'destructive' });
    } finally {
      setBusy(null);
    }
  };

  const remove = async (proxy: UpstreamProxy) => {
    if (!window.confirm(t('settingsTraffic.deleteProxy', { name: proxy.name }))) return;
    try {
      await api.deleteUpstreamProxy(proxy.id);
      load();
    } catch (error) {
      toast({ title: t('workspacePanel.couldNotDelete'), description: getApiErrorMessage(error, t('errors.itMayBeInUse')), variant: 'destructive' });
    }
  };

  const pick = (key: 'assessment_proxy_id' | 'llm_proxy_id' | 'llm_egress_proxy_id') => (e: React.ChangeEvent<HTMLSelectElement>) =>
    onSave({ [key]: e.target.value ? Number(e.target.value) : null });

  return (
    <Card>
      <CardHeader className="flex flex-row items-start justify-between space-y-0">
        <div>
          <CardTitle className="flex items-center gap-2"><Network className="h-5 w-5" /> {t('common.upstreamProxies')}</CardTitle>
          <CardDescription>
            {t('settingsTraffic.routeAssessmentTrafficThroughA')}
          </CardDescription>
        </div>
        <Button onClick={() => setEditing(emptyProxy())}><Plus className="h-4 w-4 mr-2" />{t('common.addProxy')}</Button>
      </CardHeader>
      <CardContent className="space-y-4">
        <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
          <div className="space-y-1"><Label>{t('common.assessmentEgress')}</Label>
            <select className={`${SELECT} w-full`} value={settings.assessment_proxy_id ?? ''} onChange={pick('assessment_proxy_id')}>
              <option value="">{t('settingsTraffic.directNoProxy')}</option>
              {proxies.map((p) => <option key={p.id} value={p.id}>{p.name}</option>)}
            </select></div>
          <div className="space-y-1"><Label>{t('settingsTraffic.webSearchEgress')}</Label>
            <select className={`${SELECT} w-full`} value={settings.llm_proxy_id ?? ''} onChange={pick('llm_proxy_id')}>
              <option value="">{t('settingsTraffic.directNoProxy')}</option>
              {proxies.map((p) => <option key={p.id} value={p.id}>{p.name}</option>)}
            </select></div>
          <div className="space-y-1"><Label>{t('settingsTraffic.llmProviderEgress')}</Label>
            <select className={`${SELECT} w-full`} value={settings.llm_egress_proxy_id ?? ''} onChange={pick('llm_egress_proxy_id')}>
              <option value="">{t('settingsTraffic.directNoProxy')}</option>
              {proxies.map((p) => <option key={p.id} value={p.id}>{p.name}</option>)}
            </select>
            <p className="text-xs text-muted-foreground">{t('settingsTraffic.modelApiCallsOpenaiAnthropic')}</p></div>
        </div>
        {proxies.length > 0 && (
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>{t('common.name')}</TableHead><TableHead>{t('common.address')}</TableHead><TableHead>{t('common.auth')}</TableHead>
                <TableHead>{t('common.health')}</TableHead><TableHead className="text-right" />
              </TableRow>
            </TableHeader>
            <TableBody>
              {proxies.map((p) => (
                <TableRow key={p.id}>
                  <TableCell className="font-medium">{p.name}{!p.enabled && <Badge variant="outline" className="ml-2">{t('common.disabled2')}</Badge>}</TableCell>
                  <TableCell className="font-mono text-xs">{p.scheme}://{p.host}:{p.port}</TableCell>
                  <TableCell className="text-xs">{p.username ? `${p.username}${p.has_password ? ' / ••••' : ''}` : t('findingEvidencePanel.poeNone')}</TableCell>
                  <TableCell className="text-xs">
                    {p.last_health
                      ? <Badge variant={p.last_health.ok ? 'secondary' : 'destructive'}>
                          {p.last_health.ok ? `ok ${p.last_health.latency_ms} ms` : t('common.failed2')}
                        </Badge>
                      : <span className="text-muted-foreground">{t('common.notChecked2')}</span>}
                  </TableCell>
                  <TableCell className="text-right whitespace-nowrap">
                    <Button size="sm" variant="ghost" title={t('common.check')} disabled={busy === p.id} onClick={() => check(p)}>
                      {busy === p.id ? <Loader2 className="h-4 w-4 animate-spin" /> : <RefreshCw className="h-4 w-4" />}
                    </Button>
                    <Button size="sm" variant="ghost" title={t('common.edit')} onClick={() => setEditing({
                      id: p.id, name: p.name, scheme: p.scheme, host: p.host, port: p.port, username: p.username,
                      password: p.has_password ? '********' : '', enabled: p.enabled,
                    })}>{t('common.edit')}</Button>
                    <Button size="sm" variant="ghost" title={t('common.delete')} onClick={() => remove(p)}><Trash2 className="h-4 w-4" /></Button>
                  </TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        )}
      </CardContent>

      {editing && (
        <Dialog open onOpenChange={(o) => { if (!o) setEditing(null); }}>
          <DialogContent>
            <DialogHeader>
              <DialogTitle>{editing.id ? t('common.editProxy') : t('common.newProxy')}</DialogTitle>
              <DialogDescription>{t('settingsTraffic.leaveTheMaskedPasswordAs')}</DialogDescription>
            </DialogHeader>
            <div className="grid grid-cols-3 gap-3">
              <div className="space-y-1 col-span-3"><Label>{t('common.name')}</Label>
                <Input value={editing.name} onChange={(e) => setEditing({ ...editing, name: e.target.value })} /></div>
              <div className="space-y-1"><Label>{t('common.scheme')}</Label>
                <select className={`${SELECT} w-full`} value={editing.scheme} onChange={(e) => setEditing({ ...editing, scheme: e.target.value })}>
                  <option value="http">{t('common.http2')}</option><option value="https">{t('common.https')}</option>
                </select></div>
              <div className="space-y-1"><Label>{t('common.host')}</Label>
                <Input value={editing.host} onChange={(e) => setEditing({ ...editing, host: e.target.value })} /></div>
              <div className="space-y-1"><Label>{t('common.port')}</Label>
                <Input type="number" value={editing.port} onChange={(e) => setEditing({ ...editing, port: Number(e.target.value) })} /></div>
              <div className="space-y-1 col-span-3 md:col-span-1"><Label>{t('login.username')}</Label>
                <Input value={editing.username || ''} onChange={(e) => setEditing({ ...editing, username: e.target.value })} /></div>
              <div className="space-y-1 col-span-3 md:col-span-2"><Label>{t('login.password')}</Label>
                <Input type="password" value={editing.password || ''} onChange={(e) => setEditing({ ...editing, password: e.target.value })} /></div>
              <div className="flex items-center gap-2 col-span-3"><Switch checked={editing.enabled ?? true}
                onCheckedChange={(v) => setEditing({ ...editing, enabled: v })} /><Label>{t('common.enabled')}</Label></div>
            </div>
            <DialogFooter>
              <Button variant="outline" onClick={() => setEditing(null)}>{t('common.cancel')}</Button>
              <Button onClick={save} disabled={!editing.name || !editing.host}>{t('common.save')}</Button>
            </DialogFooter>
          </DialogContent>
        </Dialog>
      )}
    </Card>
  );
}

const SEARCH_LABELS: Record<string, string> = {
  get tavily() { return tr('common.tavily'); },
  get brave() { return tr('common.braveSearch'); },
  get duckduckgo() { return tr('settingsTraffic.duckduckgoNoKey'); },
};
// f6 (P43): keyless backends are only used when selected; they have no key field.
const KEYLESS_SEARCH = new Set(['duckduckgo']);

function WebSearchCard({ settings, onSave }: {
  settings: AgentTrafficSettings; onSave: (patch: Partial<AgentTrafficSettings>) => Promise<void>;
}) {
  const { t } = useI18n();
  const { toast } = useToast();
  const [backend, setBackend] = useState(settings.search_backend);
  const [keys, setKeys] = useState<Record<string, string>>(settings.search_keys);
  const [testing, setTesting] = useState(false);

  const save = () => onSave({ search_backend: backend, search_keys: keys });

  const test = async () => {
    setTesting(true);
    try {
      const result = await api.testWebSearch(backend || undefined);
      toast({
        title: result.ok ? `${SEARCH_LABELS[result.backend || ''] || result.backend} works` : t('settingsTraffic.searchTestFailed'),
        description: result.ok ? t('settingsTraffic.resultsInMs', { value: result.results ?? 0, value2: result.latency_ms ?? 0 }) : result.error,
        variant: result.ok ? undefined : 'destructive',
      });
    } catch (error) {
      toast({ title: t('settingsTraffic.searchTestFailed'), description: getApiErrorMessage(error, t('errors.tryAgain')), variant: 'destructive' });
    } finally {
      setTesting(false);
    }
  };

  return (
    <Card>
      <CardHeader>
        <CardTitle className="flex items-center gap-2"><Search className="h-5 w-5" /> {t('common.webSearch')}</CardTitle>
        <CardDescription>
          {t('settingsTraffic.theSearchBackendTheAgent')}
        </CardDescription>
      </CardHeader>
      <CardContent className="space-y-3">
        <div className="space-y-1"><Label>{t('common.backend')}</Label>
          <select className={SELECT} value={backend} onChange={(e) => setBackend(e.target.value)}>
            <option value="">{t('settingsTraffic.automaticFirstConfigured')}</option>
            {Object.keys(SEARCH_LABELS).map((name) => <option key={name} value={name}>{SEARCH_LABELS[name]}</option>)}
          </select></div>
        <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
          {Object.keys(SEARCH_LABELS).filter((name) => !KEYLESS_SEARCH.has(name)).map((name) => (
            <div key={name} className="space-y-1"><Label>{t('settingsTraffic.apiKey', { value: SEARCH_LABELS[name] })}</Label>
              <Input type="password" value={keys[name] || ''} onChange={(e) => setKeys({ ...keys, [name]: e.target.value })} /></div>
          ))}
        </div>
        <div className="flex gap-2">
          <Button onClick={save}>{t('common.save')}</Button>
          <Button variant="outline" onClick={test} disabled={testing}>
            {testing ? <Loader2 className="h-4 w-4 mr-2 animate-spin" /> : <Globe className="h-4 w-4 mr-2" />}{t('common.test')}
          </Button>
        </div>
      </CardContent>
    </Card>
  );
}

function CaCertificatesCard() {
  const { t } = useI18n();
  const { toast } = useToast();
  const [sources, setSources] = useState<{ id: string; label: string; available: boolean }[]>([]);

  useEffect(() => {
    api.listCaSources().then(setSources).catch(() => setSources([]));
  }, []);

  const download = async (source: string) => {
    try {
      const blob = await api.downloadCaCertificate(source);
      const url = URL.createObjectURL(blob);
      const link = document.createElement('a');
      link.href = url;
      link.download = `prowl-${source}-ca.pem`;
      link.click();
      URL.revokeObjectURL(url);
    } catch (error) {
      toast({ title: t('settingsTraffic.certificateNotAvailable'), description: getApiErrorMessage(error, t('errors.tryAgain')), variant: 'destructive' });
    }
  };

  return (
    <Card>
      <CardHeader>
        <CardTitle className="flex items-center gap-2"><Download className="h-5 w-5" /> {t('settingsTraffic.proxyCaCertificates')}</CardTitle>
        <CardDescription>
          {t('settingsTraffic.thePublicCertificateOfThe')}
        </CardDescription>
      </CardHeader>
      <CardContent className="flex flex-wrap gap-2">
        {sources.length === 0 && <p className="text-sm text-muted-foreground">{t('settingsTraffic.noCaSourcesAreConfigured')}</p>}
        {sources.map((source) => (
          <Button key={source.id} variant="outline" disabled={!source.available} onClick={() => download(source.id)}>
            <Download className="h-4 w-4 mr-2" />{source.label}{!source.available && ' ' + t('common.notAvailable2')}
          </Button>
        ))}
      </CardContent>
    </Card>
  );
}

export default function TrafficSettingsPage() {
  const { t } = useI18n();
  const { toast } = useToast();
  const [settings, setSettings] = useState<AgentTrafficSettings | null>(null);

  const load = useCallback(async () => {
    try {
      setSettings(await api.getAgentTrafficSettings());
    } catch (error) {
      toast({ title: t('settingsTraffic.couldNotLoadTrafficSettings'), description: getApiErrorMessage(error, t('errors.adminAccessIsRequired')), variant: 'destructive' });
    }
  }, [toast, t]);

  useEffect(() => { load(); }, [load]);

  const save = useCallback(async (patch: Partial<AgentTrafficSettings>) => {
    try {
      setSettings(await api.updateAgentTrafficSettings(patch));
      toast({ title: t('common.saved') });
    } catch (error) {
      toast({ title: t('settingsMcpServers.couldNotSave'), description: getApiErrorMessage(error, t('errors.checkTheValues')), variant: 'destructive' });
    }
  }, [toast, t]);

  return (
    <MainLayout>
      <Header title={t('settings.llm.traffic')} subtitle={t('settingsTraffic.rewriteRulesRequestSigningIdentification')} />
      <div className="p-6 space-y-6">
        <Link href="/settings" className="text-sm text-muted-foreground inline-flex items-center gap-1 hover:underline">
          <ArrowLeft className="h-4 w-4" /> {t('nav.settings')}
        </Link>
        {settings ? (
          <>
            <IdentificationCard key={`id-${settings.identification_user_agent}-${settings.retention_seconds}`} settings={settings} onSave={save} />
            <EgressAndEvidenceCard key={`eg-${settings.egress_profile}-${settings.full_body_max_bytes}-${settings.tcp_capture_bytes}`} settings={settings} onSave={save} />
            <TargetGateCard />
            <AssetScopeRulesCard />
            <OobIntegrationCard />
            <RewriteRulesCard />
            <SigningHooksCard />
            <ProxyPoolCard settings={settings} onSave={save} />
            <WebSearchCard key={`ws-${settings.search_backend}-${JSON.stringify(settings.search_keys)}`} settings={settings} onSave={save} />
            <CaCertificatesCard />
          </>
        ) : (
          <div className="flex items-center gap-2 text-muted-foreground"><Loader2 className="h-4 w-4 animate-spin" /> {t('common.loading')}</div>
        )}
      </div>
    </MainLayout>
  );
}
