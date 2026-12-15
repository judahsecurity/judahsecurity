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
import { useT } from '@/i18n';
import { useToast } from '@/hooks/use-toast';
import { RewriteRulesCard, SigningHooksCard } from '@/components/settings/TrafficRulesCards';
import { TargetGateCard } from '@/components/settings/TargetGateCard';
import { AssetScopeRulesCard } from '@/components/settings/AssetScopeRulesCard';
import { OobIntegrationCard } from '@/components/settings/OobIntegrationCard';

const SELECT = 'h-9 rounded-md border bg-background px-2 text-sm';
const HOUR = 3600;

function IdentificationCard({ settings, onSave }: {
  settings: AgentTrafficSettings; onSave: (patch: Partial<AgentTrafficSettings>) => Promise<void>;
}) {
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
        <CardTitle className="flex items-center gap-2"><Fingerprint className="h-5 w-5" /> Identification and evidence retention</CardTitle>
        <CardDescription>
          The User-Agent and optional header (for example X-Pentest-ID) are sent on agent HTTP, the browser and CLI
          tools, only to approved in-scope origins, so the target&apos;s team can recognise the assessment. A probe
          that deliberately sets its own User-Agent keeps it. Leave the User-Agent empty to use the platform default.
        </CardDescription>
      </CardHeader>
      <CardContent className="space-y-4">
        <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
          <div className="space-y-1 md:col-span-3"><Label>User-Agent</Label>
            <Input value={ua} onChange={(e) => setUa(e.target.value)} placeholder="Mozilla/5.0 (compatible; Acme-Pentest/2026-Q4)" /></div>
          <div className="space-y-1"><Label>Header name</Label>
            <Input value={headerName} onChange={(e) => setHeaderName(e.target.value)} placeholder="X-Pentest-ID" /></div>
          <div className="space-y-1 md:col-span-2"><Label>Header value</Label>
            <Input value={headerValue} onChange={(e) => setHeaderValue(e.target.value)} placeholder="ENG-1234" /></div>
        </div>
        <div className="flex items-center gap-2">
          <Switch checked={cli} onCheckedChange={setCli} />
          <Label>Pass the identification to CLI tools (nuclei, ffuf, sqlmap, ...) through their User-Agent flags</Label>
        </div>
        <div className="grid grid-cols-1 md:grid-cols-3 gap-3 items-end">
          <div className="space-y-1"><Label>Evidence retention (hours)</Label>
            <Input type="number" min={settings.retention_min_seconds / HOUR} max={settings.retention_max_seconds / HOUR}
              value={hours} onChange={(e) => setHours(e.target.value)}
              placeholder={`default ${Math.round(settings.effective_retention_seconds / HOUR)}`} /></div>
          <p className="text-xs text-muted-foreground md:col-span-2">
            Between {settings.retention_min_seconds / HOUR} hour and {settings.retention_max_seconds / 86400} days.
            Currently {Math.round(settings.effective_retention_seconds / HOUR)} hours.{' '}
            <span className="inline-flex items-center gap-1"><BadgeCheck className="h-3 w-3" />Evidence bound to a finding is always kept.</span>
          </p>
        </div>
        <Button onClick={save} disabled={saving}>{saving && <Loader2 className="h-4 w-4 mr-2 animate-spin" />}Save</Button>
      </CardContent>
    </Card>
  );
}

const MIB = 1024 * 1024;

function EgressAndEvidenceCard({ settings, onSave }: {
  settings: AgentTrafficSettings; onSave: (patch: Partial<AgentTrafficSettings>) => Promise<void>;
}) {
  const { toast } = useToast();
  const t = useT();
  const [profile, setProfile] = useState(settings.egress_profile || '');
  const [tcpKb, setTcpKb] = useState(
    settings.tcp_capture_bytes ? String(Math.round(settings.tcp_capture_bytes / 1024)) : '');
  const tcpMaxKb = Math.round((settings.tcp_capture_max || 0) / 1024);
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
      });
    } finally {
      setBusy('');
    }
  };

  const runRetention = async () => {
    setBusy('retention');
    try {
      const result = await api.runTrafficRetention();
      toast({ title: 'Retention applied', description: `${result.removed} expired exchange(s) removed` });
    } catch (error) {
      toast({ title: 'Retention run failed', description: getApiErrorMessage(error, 'Admin access is required'), variant: 'destructive' });
    } finally {
      setBusy('');
    }
  };

  const purge = async () => {
    const host = purgeHost.trim().toLowerCase();
    if (!host) return;
    if (!window.confirm(`Delete every recorded exchange with ${host} across all sessions? Evidence bound to findings is kept.`)) return;
    setBusy('purge');
    try {
      const result = await api.purgeOrgTrafficHost(host);
      toast({
        title: `Purged ${host}`,
        description: `${result.deleted} exchange(s) deleted in ${result.sessions} session(s)`
          + (result.kept_count ? `; ${result.kept_count} bound to findings kept` : ''),
      });
      setPurgeHost('');
    } catch (error) {
      toast({ title: 'Purge failed', description: getApiErrorMessage(error, 'Admin access is required'), variant: 'destructive' });
    } finally {
      setBusy('');
    }
  };

  return (
    <Card>
      <CardHeader>
        <CardTitle className="flex items-center gap-2"><Gauge className="h-5 w-5" /> Egress pacing and stored traffic</CardTitle>
        <CardDescription>
          The pacing profile applies per destination host across every run of the organization, including sandbox
          probes. Changes take effect within seconds and are audited. When a target answers with a bot checkpoint
          (Cloudflare, Akamai, PerimeterX, DataDome) the host is slowed down and the agent is told not to retry.
        </CardDescription>
      </CardHeader>
      <CardContent className="space-y-4">
        <div className="grid grid-cols-1 md:grid-cols-3 gap-3 items-end">
          <div className="space-y-1"><Label>Egress profile</Label>
            <select className={`${SELECT} w-full`} value={profile} onChange={(e) => setProfile(e.target.value)}>
              <option value="">Platform default ({settings.egress_profile_default || 'passthrough'})</option>
              {profiles.map((p) => (
                <option key={p.name} value={p.name}>
                  {p.name}{p.rate_per_second ? ` (${p.rate_per_second}/s per host, ${p.max_concurrent} concurrent)` : ' (no pacing)'}
                </option>
              ))}
            </select></div>
          <div className="space-y-1"><Label>Full response body stored (MiB)</Label>
            <Input type="number" min={0} max={limitMib} value={bodyMib} onChange={(e) => setBodyMib(e.target.value)}
              placeholder={`default ${Math.round((settings.effective_full_body_max_bytes || 0) / MIB)}`} /></div>
          <p className="text-xs text-muted-foreground">
            In effect: <Badge variant="secondary">{settings.effective_egress_profile || 'passthrough'}</Badge>{' '}
            Bodies larger than the inline preview are stored in full up to this size (max {limitMib} MiB; 0 turns it off)
            and can be downloaded from the exchange.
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
        <Button onClick={save} disabled={busy !== ''}>{busy === 'save' && <Loader2 className="h-4 w-4 mr-2 animate-spin" />}Save</Button>
        <div className="border-t pt-4 grid grid-cols-1 md:grid-cols-2 gap-4">
          <div className="space-y-2">
            <Label>Retention</Label>
            <p className="text-xs text-muted-foreground">Remove expired exchanges now instead of waiting for the hourly sweep.</p>
            <Button variant="outline" onClick={runRetention} disabled={busy !== ''}>
              {busy === 'retention' ? <Loader2 className="h-4 w-4 mr-2 animate-spin" /> : <RefreshCw className="h-4 w-4 mr-2" />}Run retention now
            </Button>
          </div>
          <div className="space-y-2">
            <Label>Purge a host</Label>
            <p className="text-xs text-muted-foreground">Delete one host&apos;s recorded traffic from every session. Evidence bound to findings is kept.</p>
            <div className="flex gap-2">
              <Input value={purgeHost} onChange={(e) => setPurgeHost(e.target.value)} placeholder="app.example.com" />
              <Button variant="destructive" onClick={purge} disabled={busy !== '' || !purgeHost.trim()}>
                {busy === 'purge' ? <Loader2 className="h-4 w-4 mr-2 animate-spin" /> : <Eraser className="h-4 w-4 mr-2" />}Purge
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
  const { toast } = useToast();
  const [proxies, setProxies] = useState<UpstreamProxy[]>([]);
  const [editing, setEditing] = useState<(UpstreamProxyInput & { id?: number }) | null>(null);
  const [busy, setBusy] = useState<number | null>(null);

  const load = useCallback(async () => {
    try {
      setProxies(await api.listUpstreamProxies());
    } catch (error) {
      toast({ title: 'Could not load proxies', description: getApiErrorMessage(error, 'Try again'), variant: 'destructive' });
    }
  }, [toast]);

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
      toast({ title: 'Could not save the proxy', description: getApiErrorMessage(error, 'Check the fields'), variant: 'destructive' });
    }
  };

  const check = async (proxy: UpstreamProxy) => {
    setBusy(proxy.id);
    try {
      const result = await api.checkUpstreamProxy(proxy.id);
      const health = result.last_health;
      toast({
        title: health?.ok ? `Proxy healthy (${health.latency_ms} ms)` : 'Proxy check failed',
        description: health?.ok ? undefined : health?.error || `HTTP ${health?.status ?? '?'}`,
        variant: health?.ok ? undefined : 'destructive',
      });
      load();
    } catch (error) {
      toast({ title: 'Check failed', description: getApiErrorMessage(error, 'Try again'), variant: 'destructive' });
    } finally {
      setBusy(null);
    }
  };

  const remove = async (proxy: UpstreamProxy) => {
    if (!window.confirm(`Delete proxy "${proxy.name}"?`)) return;
    try {
      await api.deleteUpstreamProxy(proxy.id);
      load();
    } catch (error) {
      toast({ title: 'Could not delete', description: getApiErrorMessage(error, 'It may be in use'), variant: 'destructive' });
    }
  };

  const pick = (key: 'assessment_proxy_id' | 'llm_proxy_id' | 'llm_egress_proxy_id') => (e: React.ChangeEvent<HTMLSelectElement>) =>
    onSave({ [key]: e.target.value ? Number(e.target.value) : null });

  return (
    <Card>
      <CardHeader className="flex flex-row items-start justify-between space-y-0">
        <div>
          <CardTitle className="flex items-center gap-2"><Network className="h-5 w-5" /> Upstream proxies</CardTitle>
          <CardDescription>
            Route assessment traffic through a stored HTTP(S) proxy, for example a fixed egress address the client
            allow-lists. Passwords are encrypted and never shown again. A proxy set in the deployment environment
            takes precedence over the assessment choice here.
          </CardDescription>
        </div>
        <Button onClick={() => setEditing(emptyProxy())}><Plus className="h-4 w-4 mr-2" />Add proxy</Button>
      </CardHeader>
      <CardContent className="space-y-4">
        <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
          <div className="space-y-1"><Label>Assessment egress</Label>
            <select className={`${SELECT} w-full`} value={settings.assessment_proxy_id ?? ''} onChange={pick('assessment_proxy_id')}>
              <option value="">Direct (no proxy)</option>
              {proxies.map((p) => <option key={p.id} value={p.id}>{p.name}</option>)}
            </select></div>
          <div className="space-y-1"><Label>Web search egress</Label>
            <select className={`${SELECT} w-full`} value={settings.llm_proxy_id ?? ''} onChange={pick('llm_proxy_id')}>
              <option value="">Direct (no proxy)</option>
              {proxies.map((p) => <option key={p.id} value={p.id}>{p.name}</option>)}
            </select></div>
          <div className="space-y-1"><Label>LLM provider egress</Label>
            <select className={`${SELECT} w-full`} value={settings.llm_egress_proxy_id ?? ''} onChange={pick('llm_egress_proxy_id')}>
              <option value="">Direct (no proxy)</option>
              {proxies.map((p) => <option key={p.id} value={p.id}>{p.name}</option>)}
            </select>
            <p className="text-xs text-muted-foreground">Model API calls (OpenAI, Anthropic, Bedrock, compatible endpoints). Not used for Ollama.</p></div>
        </div>
        {proxies.length > 0 && (
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>Name</TableHead><TableHead>Address</TableHead><TableHead>Auth</TableHead>
                <TableHead>Health</TableHead><TableHead className="text-right" />
              </TableRow>
            </TableHeader>
            <TableBody>
              {proxies.map((p) => (
                <TableRow key={p.id}>
                  <TableCell className="font-medium">{p.name}{!p.enabled && <Badge variant="outline" className="ml-2">disabled</Badge>}</TableCell>
                  <TableCell className="font-mono text-xs">{p.scheme}://{p.host}:{p.port}</TableCell>
                  <TableCell className="text-xs">{p.username ? `${p.username}${p.has_password ? ' / ••••' : ''}` : 'none'}</TableCell>
                  <TableCell className="text-xs">
                    {p.last_health
                      ? <Badge variant={p.last_health.ok ? 'secondary' : 'destructive'}>
                          {p.last_health.ok ? `ok ${p.last_health.latency_ms} ms` : 'failed'}
                        </Badge>
                      : <span className="text-muted-foreground">not checked</span>}
                  </TableCell>
                  <TableCell className="text-right whitespace-nowrap">
                    <Button size="sm" variant="ghost" title="Check" disabled={busy === p.id} onClick={() => check(p)}>
                      {busy === p.id ? <Loader2 className="h-4 w-4 animate-spin" /> : <RefreshCw className="h-4 w-4" />}
                    </Button>
                    <Button size="sm" variant="ghost" title="Edit" onClick={() => setEditing({
                      id: p.id, name: p.name, scheme: p.scheme, host: p.host, port: p.port, username: p.username,
                      password: p.has_password ? '********' : '', enabled: p.enabled,
                    })}>Edit</Button>
                    <Button size="sm" variant="ghost" title="Delete" onClick={() => remove(p)}><Trash2 className="h-4 w-4" /></Button>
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
              <DialogTitle>{editing.id ? 'Edit proxy' : 'New proxy'}</DialogTitle>
              <DialogDescription>Leave the masked password as it is to keep the stored one; clear it to remove it.</DialogDescription>
            </DialogHeader>
            <div className="grid grid-cols-3 gap-3">
              <div className="space-y-1 col-span-3"><Label>Name</Label>
                <Input value={editing.name} onChange={(e) => setEditing({ ...editing, name: e.target.value })} /></div>
              <div className="space-y-1"><Label>Scheme</Label>
                <select className={`${SELECT} w-full`} value={editing.scheme} onChange={(e) => setEditing({ ...editing, scheme: e.target.value })}>
                  <option value="http">http</option><option value="https">https</option>
                </select></div>
              <div className="space-y-1"><Label>Host</Label>
                <Input value={editing.host} onChange={(e) => setEditing({ ...editing, host: e.target.value })} /></div>
              <div className="space-y-1"><Label>Port</Label>
                <Input type="number" value={editing.port} onChange={(e) => setEditing({ ...editing, port: Number(e.target.value) })} /></div>
              <div className="space-y-1 col-span-3 md:col-span-1"><Label>Username</Label>
                <Input value={editing.username || ''} onChange={(e) => setEditing({ ...editing, username: e.target.value })} /></div>
              <div className="space-y-1 col-span-3 md:col-span-2"><Label>Password</Label>
                <Input type="password" value={editing.password || ''} onChange={(e) => setEditing({ ...editing, password: e.target.value })} /></div>
              <div className="flex items-center gap-2 col-span-3"><Switch checked={editing.enabled ?? true}
                onCheckedChange={(v) => setEditing({ ...editing, enabled: v })} /><Label>Enabled</Label></div>
            </div>
            <DialogFooter>
              <Button variant="outline" onClick={() => setEditing(null)}>Cancel</Button>
              <Button onClick={save} disabled={!editing.name || !editing.host}>Save</Button>
            </DialogFooter>
          </DialogContent>
        </Dialog>
      )}
    </Card>
  );
}

const SEARCH_LABELS: Record<string, string> = { tavily: 'Tavily', brave: 'Brave Search', duckduckgo: 'DuckDuckGo (no key)' };
// f6 (P43): keyless backends are only used when selected; they have no key field.
const KEYLESS_SEARCH = new Set(['duckduckgo']);

function WebSearchCard({ settings, onSave }: {
  settings: AgentTrafficSettings; onSave: (patch: Partial<AgentTrafficSettings>) => Promise<void>;
}) {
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
        title: result.ok ? `${SEARCH_LABELS[result.backend || ''] || result.backend} works` : 'Search test failed',
        description: result.ok ? `${result.results ?? 0} results in ${result.latency_ms ?? 0} ms` : result.error,
        variant: result.ok ? undefined : 'destructive',
      });
    } catch (error) {
      toast({ title: 'Search test failed', description: getApiErrorMessage(error, 'Try again'), variant: 'destructive' });
    } finally {
      setTesting(false);
    }
  };

  return (
    <Card>
      <CardHeader>
        <CardTitle className="flex items-center gap-2"><Search className="h-5 w-5" /> Web search</CardTitle>
        <CardDescription>
          The search backend the agent&apos;s web_search tool uses for this organization. Keys are encrypted and shown
          masked. Without an organization key the deployment&apos;s environment key, if any, is used. Test after saving.
        </CardDescription>
      </CardHeader>
      <CardContent className="space-y-3">
        <div className="space-y-1"><Label>Backend</Label>
          <select className={SELECT} value={backend} onChange={(e) => setBackend(e.target.value)}>
            <option value="">Automatic (first configured)</option>
            {Object.keys(SEARCH_LABELS).map((name) => <option key={name} value={name}>{SEARCH_LABELS[name]}</option>)}
          </select></div>
        <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
          {Object.keys(SEARCH_LABELS).filter((name) => !KEYLESS_SEARCH.has(name)).map((name) => (
            <div key={name} className="space-y-1"><Label>{SEARCH_LABELS[name]} API key</Label>
              <Input type="password" value={keys[name] || ''} onChange={(e) => setKeys({ ...keys, [name]: e.target.value })} /></div>
          ))}
        </div>
        <div className="flex gap-2">
          <Button onClick={save}>Save</Button>
          <Button variant="outline" onClick={test} disabled={testing}>
            {testing ? <Loader2 className="h-4 w-4 mr-2 animate-spin" /> : <Globe className="h-4 w-4 mr-2" />}Test
          </Button>
        </div>
      </CardContent>
    </Card>
  );
}

function CaCertificatesCard() {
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
      toast({ title: 'Certificate not available', description: getApiErrorMessage(error, 'Try again'), variant: 'destructive' });
    }
  };

  return (
    <Card>
      <CardHeader>
        <CardTitle className="flex items-center gap-2"><Download className="h-5 w-5" /> Proxy CA certificates</CardTitle>
        <CardDescription>
          The public certificate of the assessment proxy or sandbox egress CA, to trust in a browser or tool you
          point at it. Only the certificate is served, never its key. The sandbox CA changes when its relay restarts.
        </CardDescription>
      </CardHeader>
      <CardContent className="flex flex-wrap gap-2">
        {sources.length === 0 && <p className="text-sm text-muted-foreground">No CA sources are configured.</p>}
        {sources.map((source) => (
          <Button key={source.id} variant="outline" disabled={!source.available} onClick={() => download(source.id)}>
            <Download className="h-4 w-4 mr-2" />{source.label}{!source.available && ' (not available)'}
          </Button>
        ))}
      </CardContent>
    </Card>
  );
}

export default function TrafficSettingsPage() {
  const { toast } = useToast();
  const [settings, setSettings] = useState<AgentTrafficSettings | null>(null);

  const load = useCallback(async () => {
    try {
      setSettings(await api.getAgentTrafficSettings());
    } catch (error) {
      toast({ title: 'Could not load traffic settings', description: getApiErrorMessage(error, 'Admin access is required'), variant: 'destructive' });
    }
  }, [toast]);

  useEffect(() => { load(); }, [load]);

  const save = useCallback(async (patch: Partial<AgentTrafficSettings>) => {
    try {
      setSettings(await api.updateAgentTrafficSettings(patch));
      toast({ title: 'Saved' });
    } catch (error) {
      toast({ title: 'Could not save', description: getApiErrorMessage(error, 'Check the values'), variant: 'destructive' });
    }
  }, [toast]);

  return (
    <MainLayout>
      <Header title="Traffic and network" subtitle="Rewrite rules, request signing, identification, proxies and search for agent traffic" />
      <div className="p-6 space-y-6">
        <Link href="/settings" className="text-sm text-muted-foreground inline-flex items-center gap-1 hover:underline">
          <ArrowLeft className="h-4 w-4" /> Settings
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
          <div className="flex items-center gap-2 text-muted-foreground"><Loader2 className="h-4 w-4 animate-spin" /> Loading…</div>
        )}
      </div>
    </MainLayout>
  );
}
