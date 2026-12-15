'use client';

import { useCallback, useEffect, useState } from 'react';
import Link from 'next/link';
import {
  ArrowLeft, Boxes, Download, Loader2, XOctagon, Plus, RefreshCw, ShieldCheck, ShieldAlert, Trash2,
} from 'lucide-react';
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
  Select, SelectContent, SelectItem, SelectTrigger, SelectValue,
} from '@/components/ui/select';
import {
  api, getApiErrorMessage, type EmergencyStopState, type McpContainerProfile, type SandboxHealth,
} from '@/lib/api';
import { useToast } from '@/hooks/use-toast';
import { AdbEndpointsCard } from '@/components/settings/AdbEndpointsCard';

const STATUS_STYLE: Record<string, string> = {
  passed: 'bg-emerald-600', failed: 'bg-red-600', unavailable: 'bg-amber-600',
  skipped: 'bg-slate-600', not_run: 'bg-slate-600',
};

function notifyBanner() {
  window.dispatchEvent(new Event('prowl:emergency-stop'));
}

export default function SandboxSafetyPage() {
  const { toast } = useToast();
  const [stop, setStop] = useState<EmergencyStopState | null>(null);
  const [reason, setReason] = useState('');
  const [health, setHealth] = useState<SandboxHealth | null>(null);
  const [busy, setBusy] = useState<string | null>(null);
  const [exportFormat, setExportFormat] = useState<'json' | 'nft' | 'ipset'>('nft');
  const [exportMode, setExportMode] = useState<'log' | 'enforce'>('log');
  const [sourceCidr, setSourceCidr] = useState('172.30.250.0/24');
  const [exportSession, setExportSession] = useState('');
  const [extraHosts, setExtraHosts] = useState('');
  const [exported, setExported] = useState('');
  const [profiles, setProfiles] = useState<McpContainerProfile[]>([]);
  const [draft, setDraft] = useState({ name: '', image: '', command: '', memory_mb: 256, specialists: '' });

  const load = useCallback(async () => {
    try {
      setStop(await api.getEmergencyStop());
    } catch (error) {
      toast({ title: 'Could not load emergency stop', description: getApiErrorMessage(error), variant: 'destructive' });
    }
    try {
      setHealth(await api.getSandboxHealth());
    } catch {
      /* platform superusers only: it reports deployment-wide runner state */
    }
    try {
      setProfiles(await api.listMcpContainerProfiles());
    } catch {
      /* admin only; the emergency-stop card still shows */
    }
  }, [toast]);

  useEffect(() => { load(); }, [load]);

  const engage = async () => {
    if (!window.confirm('Stop every running agent session and sandbox job of this organization, and block new ones until cleared?')) return;
    setBusy('engage');
    try {
      const next = await api.engageEmergencyStop(reason.trim());
      setStop(next);
      notifyBanner();
      const effect = next.effect || {};
      toast({ title: 'Emergency stop engaged',
        description: `${effect.sessions ?? 0} session(s) and ${effect.sandbox_jobs ?? 0} sandbox job(s) stopped` });
    } catch (error) {
      toast({ title: 'Could not engage', description: getApiErrorMessage(error, 'Admin access required'), variant: 'destructive' });
    } finally {
      setBusy(null);
    }
  };

  const clear = async () => {
    setBusy('clear');
    try {
      setStop(await api.clearEmergencyStop());
      notifyBanner();
      toast({ title: 'Emergency stop cleared', description: 'Agent runs may start again' });
    } catch (error) {
      toast({ title: 'Could not clear', description: getApiErrorMessage(error, 'Admin access required'), variant: 'destructive' });
    } finally {
      setBusy(null);
    }
  };

  const rerun = async () => {
    setBusy('selftest');
    try {
      const result = await api.runSandboxSelftest();
      toast({ title: `Self-test ${result.status}`,
        description: result.failures?.length ? result.failures.join('; ') : result.error || 'Every isolation check held',
        variant: result.status === 'failed' ? 'destructive' : undefined });
      setHealth(await api.getSandboxHealth());
    } catch (error) {
      toast({ title: 'Self-test failed to run', description: getApiErrorMessage(error), variant: 'destructive' });
    } finally {
      setBusy(null);
    }
  };

  const runExport = async () => {
    setBusy('export');
    try {
      const text = await api.exportEgressGuard({
        format: exportFormat, mode: exportMode, source_cidr: sourceCidr,
        session_id: exportSession.trim() || undefined, extra_hosts: extraHosts,
      });
      setExported(exportFormat === 'json' ? JSON.stringify(JSON.parse(text), null, 2) : text);
    } catch (error) {
      toast({ title: 'Export failed', description: getApiErrorMessage(error), variant: 'destructive' });
    } finally {
      setBusy(null);
    }
  };

  const download = () => {
    const blob = new Blob([exported], { type: 'text/plain' });
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = exportFormat === 'nft' ? 'prowl-egress.nft' : exportFormat === 'ipset' ? 'prowl-egress.sh' : 'prowl-egress.json';
    link.click();
    URL.revokeObjectURL(url);
  };

  const addProfile = async () => {
    setBusy('profile');
    try {
      await api.createMcpContainerProfile({
        name: draft.name, image: draft.image, memory_mb: Number(draft.memory_mb) || 256, enabled: true,
        command: draft.command.trim() ? draft.command.trim().split(/\s+/) : [],
        allowed_specialists: draft.specialists.split(/[\s,]+/).map((v) => v.trim()).filter(Boolean),
      });
      setDraft({ name: '', image: '', command: '', memory_mb: 256, specialists: '' });
      setProfiles(await api.listMcpContainerProfiles());
    } catch (error) {
      toast({ title: 'Could not save profile', description: getApiErrorMessage(error, 'Check the fields'), variant: 'destructive' });
    } finally {
      setBusy(null);
    }
  };

  const toggleProfile = async (profile: McpContainerProfile, enabled: boolean) => {
    try {
      await api.updateMcpContainerProfile(profile.id, { ...profile, enabled });
      setProfiles(await api.listMcpContainerProfiles());
    } catch (error) {
      toast({ title: 'Could not update', description: getApiErrorMessage(error), variant: 'destructive' });
    }
  };

  const removeProfile = async (profile: McpContainerProfile) => {
    if (!window.confirm(`Remove container profile "${profile.name}"?`)) return;
    try {
      await api.deleteMcpContainerProfile(profile.id);
      setProfiles(await api.listMcpContainerProfiles());
    } catch (error) {
      toast({ title: 'Could not remove', description: getApiErrorMessage(error), variant: 'destructive' });
    }
  };

  const selftest = health?.selftest;
  return (
    <MainLayout>
      <Header title="Sandbox safety" subtitle="Emergency stop, isolation self-test, egress guard and MCP containers" />
      <div className="p-6 space-y-6">
        <Link href="/settings" className="text-sm text-muted-foreground inline-flex items-center gap-1 hover:underline">
          <ArrowLeft className="h-4 w-4" /> Settings
        </Link>

        <Card className={stop?.engaged ? 'border-red-500/60' : undefined}>
          <CardHeader>
            <CardTitle className="flex items-center gap-2"><XOctagon className="h-5 w-5" /> Emergency stop</CardTitle>
            <CardDescription>
              Stops every running agent session of the organization (run, background tools, recon workers and
              sandbox jobs) and refuses new runs and sandbox jobs until an admin clears it. Engaging and clearing
              are audited.
            </CardDescription>
          </CardHeader>
          <CardContent className="space-y-3">
            {stop?.engaged ? (
              <>
                <p className="text-sm">
                  <Badge className="mr-2 bg-red-600">Engaged</Badge>
                  by {stop.engaged_by || 'unknown'}{stop.engaged_at ? ` at ${new Date(stop.engaged_at).toLocaleString()}` : ''}
                  {stop.reason ? `: ${stop.reason}` : ''}
                </p>
                <Button onClick={clear} disabled={busy === 'clear'}>
                  {busy === 'clear' && <Loader2 className="mr-2 h-4 w-4 animate-spin" />} Clear emergency stop
                </Button>
              </>
            ) : (
              <div className="flex flex-col gap-2 md:flex-row">
                <Input placeholder="Reason (shown in the banner and audit log)" value={reason}
                       onChange={(e) => setReason(e.target.value)} maxLength={2000} />
                <Button variant="destructive" onClick={engage} disabled={busy === 'engage'}>
                  {busy === 'engage' && <Loader2 className="mr-2 h-4 w-4 animate-spin" />} Stop everything
                </Button>
              </div>
            )}
            {stop?.cleared_at && !stop.engaged && (
              <p className="text-xs text-muted-foreground">
                Last cleared by {stop.cleared_by} at {new Date(stop.cleared_at).toLocaleString()}.
              </p>
            )}
          </CardContent>
        </Card>

        <Card>
          <CardHeader className="flex flex-row items-start justify-between space-y-0">
            <div>
              <CardTitle className="flex items-center gap-2">
                {selftest?.status === 'failed' ? <ShieldAlert className="h-5 w-5 text-red-500" /> : <ShieldCheck className="h-5 w-5" />}
                Isolation self-test
              </CardTitle>
              <CardDescription>
                A sandbox job tries to reach the database, Redis, the backend API and cloud metadata, and to read a
                canary secret. Every attempt must fail.
              </CardDescription>
            </div>
            <Button variant="outline" onClick={rerun} disabled={busy === 'selftest' || !health}>
              {busy === 'selftest' ? <Loader2 className="mr-2 h-4 w-4 animate-spin" /> : <RefreshCw className="mr-2 h-4 w-4" />}
              Run now
            </Button>
          </CardHeader>
          <CardContent className="space-y-2 text-sm">
            {!health ? (
              <p className="text-muted-foreground">Platform superuser access required.</p>
            ) : (
              <>
                <p>
                  <Badge className={STATUS_STYLE[selftest?.status || 'not_run']}>{selftest?.status || 'not_run'}</Badge>
                  <span className="ml-2 text-muted-foreground">
                    probe mode {health.probe_mode} · runner {health.runner.reachable ? 'reachable' : 'unreachable'}
                    {health.require_selftest ? ' · sandbox tools refused on failure' : ''}
                    {health.sandbox_tools_refused ? ' · sandbox tools are refused now' : ''}
                  </span>
                </p>
                {selftest?.failures?.map((f) => <p key={f} className="text-red-400">{f}</p>)}
                {selftest?.error && <p className="text-amber-400">{selftest.error}</p>}
                {selftest?.checks && selftest.checks.length > 0 && (
                  <div className="flex flex-wrap gap-1">
                    {selftest.checks.map((c) => (
                      <Badge key={`${c.lane}-${c.name}`} variant="outline" className={c.reachable ? 'border-red-500 text-red-400' : ''}>
                        {c.lane} {c.name} {c.reachable ? 'reachable' : 'blocked'}
                      </Badge>
                    ))}
                  </div>
                )}
              </>
            )}
          </CardContent>
        </Card>

        <Card>
          <CardHeader>
            <CardTitle className="flex items-center gap-2"><Download className="h-5 w-5" /> Egress-guard export</CardTitle>
            <CardDescription>
              The approved scope as a host-firewall allowlist (resolved now). Prowl does not apply it: review the
              script and apply it yourself (deploy/egress-guard). Set the source to probe-egress&apos;s address.
            </CardDescription>
          </CardHeader>
          <CardContent className="space-y-3">
            <div className="grid gap-3 md:grid-cols-5">
              <div className="space-y-1">
                <Label>Format</Label>
                <Select value={exportFormat} onValueChange={(v) => setExportFormat(v as 'json' | 'nft' | 'ipset')}>
                  <SelectTrigger><SelectValue /></SelectTrigger>
                  <SelectContent>
                    <SelectItem value="nft">nftables</SelectItem>
                    <SelectItem value="ipset">iptables + ipset</SelectItem>
                    <SelectItem value="json">JSON</SelectItem>
                  </SelectContent>
                </Select>
              </div>
              <div className="space-y-1">
                <Label>Mode</Label>
                <Select value={exportMode} onValueChange={(v) => setExportMode(v as 'log' | 'enforce')}>
                  <SelectTrigger><SelectValue /></SelectTrigger>
                  <SelectContent>
                    <SelectItem value="log">Log only</SelectItem>
                    <SelectItem value="enforce">Enforce</SelectItem>
                  </SelectContent>
                </Select>
              </div>
              <div className="space-y-1">
                <Label>Source CIDR</Label>
                <Input value={sourceCidr} onChange={(e) => setSourceCidr(e.target.value)} />
              </div>
              <div className="space-y-1">
                <Label>Session (optional)</Label>
                <Input value={exportSession} onChange={(e) => setExportSession(e.target.value)} placeholder="all live sessions" />
              </div>
              <div className="space-y-1">
                <Label>Extra hosts</Label>
                <Input value={extraHosts} onChange={(e) => setExtraHosts(e.target.value)} placeholder="a.example.com, b.example.com" />
              </div>
            </div>
            <div className="flex gap-2">
              <Button onClick={runExport} disabled={busy === 'export'}>
                {busy === 'export' && <Loader2 className="mr-2 h-4 w-4 animate-spin" />} Export
              </Button>
              {exported && <Button variant="outline" onClick={download}><Download className="mr-2 h-4 w-4" /> Download</Button>}
            </div>
            {exported && <Textarea readOnly value={exported} className="h-64 font-mono text-xs" />}
          </CardContent>
        </Card>

        <Card>
          <CardHeader>
            <CardTitle className="flex items-center gap-2"><Boxes className="h-5 w-5" /> MCP container profiles</CardTitle>
            <CardDescription>
              Stdio MCP servers started per session in their own container (no network) and offered to the agent as
              registry servers named ctr-&lt;name&gt;. Needs AGENT_MCP_CONTAINERS=true and the docker sandbox backend
              {health && !health.mcp_containers ? ' (currently off on this deployment)' : ''}.
            </CardDescription>
          </CardHeader>
          <CardContent className="space-y-3">
            {profiles.length > 0 && (
              <ul className="space-y-2 text-sm">
                {profiles.map((p) => (
                  <li key={p.id} className="flex items-center gap-3">
                    <Switch checked={p.enabled} onCheckedChange={(v) => toggleProfile(p, v)} />
                    <span className="font-mono">{p.server_name}</span>
                    <span className="text-muted-foreground">{p.image} {p.command.join(' ')} · {p.memory_mb} MB</span>
                    {p.allowed_specialists.length > 0 && (
                      <Badge variant="outline">{p.allowed_specialists.join(', ')}</Badge>
                    )}
                    <Button size="icon" variant="ghost" className="ml-auto h-7 w-7" onClick={() => removeProfile(p)}
                            aria-label={`Remove ${p.name}`}>
                      <Trash2 className="h-4 w-4" />
                    </Button>
                  </li>
                ))}
              </ul>
            )}
            <div className="grid gap-2 md:grid-cols-6">
              <Input placeholder="name" value={draft.name} onChange={(e) => setDraft({ ...draft, name: e.target.value })} />
              <Input className="md:col-span-2" placeholder="image (repo/name:tag)" value={draft.image}
                     onChange={(e) => setDraft({ ...draft, image: e.target.value })} />
              <Input placeholder="command (optional)" value={draft.command}
                     onChange={(e) => setDraft({ ...draft, command: e.target.value })} />
              <Input type="number" min={64} max={4096} value={draft.memory_mb}
                     onChange={(e) => setDraft({ ...draft, memory_mb: Number(e.target.value) })} />
              <Input placeholder="specialists (* = all)" value={draft.specialists}
                     onChange={(e) => setDraft({ ...draft, specialists: e.target.value })} />
            </div>
            <Button variant="outline" onClick={addProfile} disabled={busy === 'profile' || !draft.name || !draft.image}>
              <Plus className="mr-2 h-4 w-4" /> Add profile
            </Button>
          </CardContent>
        </Card>

        <AdbEndpointsCard />
      </div>
    </MainLayout>
  );
}
