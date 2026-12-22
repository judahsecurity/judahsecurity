'use client';

import { useCallback, useEffect, useState } from 'react';
import { MainLayout } from '@/components/layout/MainLayout';
import { Header } from '@/components/layout/Header';
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { Label } from '@/components/ui/label';
import { Textarea } from '@/components/ui/textarea';
import { Badge } from '@/components/ui/badge';
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from '@/components/ui/select';
import { api, getApiErrorMessage } from '@/lib/api';
import { useToast } from '@/hooks/use-toast';
import { useAuth } from '@/store/auth';

type Asset = { id: number; value: string; name: string };
type Observation = { vector: string; host: string; port: number; service_name?: string; http_status: number; server: string };
type CheckRun = { id: number; asset_id: number; cve_id: string; status: string; created_at: string; result: {
  reason: string; observations: Observation[]; ports_checked: { kind: string; port: number }[];
  release: string | null; release_source: string; release_assessment: string; patch_evidence_reported: string | null;
} };

export default function EmergingChecksPage() {
  const { toast } = useToast();
  const user = useAuth(state => state.user);
  const canRun = Boolean(user?.is_superuser || user?.role === 'analyst' || user?.role === 'admin');
  const [orgs, setOrgs] = useState<{ id: number; name: string }[]>([]);
  const [orgId, setOrgId] = useState<number | null>(null);
  const [assets, setAssets] = useState<Asset[]>([]);
  const [assetSearch, setAssetSearch] = useState('');
  const [assetId, setAssetId] = useState<number | null>(null);
  const [release, setRelease] = useState('');
  const [patchEvidence, setPatchEvidence] = useState('');
  const [runs, setRuns] = useState<CheckRun[]>([]);
  const [running, setRunning] = useState(false);

  useEffect(() => {
    api.getOrganizations().then((items: { id: number; name: string }[]) => {
      setOrgs(items); if (items.length) setOrgId(items[0].id);
    }).catch((err: unknown) => toast({ title: 'Could not load organizations', description: getApiErrorMessage(err), variant: 'destructive' }));
  }, [toast]);

  const loadRuns = useCallback(async () => {
    if (!orgId) return;
    try {
      const response = await api.get('/emerging-checks/runs', { organization_id: orgId });
      setRuns(response.data);
    } catch (err) { toast({ title: 'Could not load check history', description: getApiErrorMessage(err), variant: 'destructive' }); }
  }, [orgId, toast]);

  useEffect(() => { loadRuns(); }, [loadRuns]);
  useEffect(() => {
    if (!orgId) return;
    let active = true;
    api.getAssets({ organization_id: orgId, in_scope: true, search: assetSearch || undefined, limit: 100 })
      .then((data: { items?: Asset[] }) => { if (active) setAssets(data.items || []); })
      .catch((err: unknown) => toast({ title: 'Could not load assets', description: getApiErrorMessage(err), variant: 'destructive' }));
    return () => { active = false; };
  }, [orgId, assetSearch, toast]);

  const runCheck = async () => {
    if (!assetId) return;
    setRunning(true);
    try {
      const response = await api.post('/emerging-checks/oracle24shell/run', {
        asset_id: assetId, reported_release: release || null, patch_evidence: patchEvidence || null,
      });
      setRuns(previous => [response.data, ...previous]);
      toast({ title: 'Check completed', description: response.data.status === 'potential_exposure' ? 'XDB is reachable; verify patch status.' : 'No XDB surface confirmed on inventoried ports.' });
    } catch (err) {
      toast({ title: 'Check failed', description: getApiErrorMessage(err), variant: 'destructive' });
    } finally { setRunning(false); }
  };

  return <MainLayout>
    <Header title="Emerging Vulnerability Checks" subtitle="Assess customer assets with safe checks and explicit evidence" />
    <div className="space-y-6 p-6">
      <Card><CardHeader><CardTitle>Oracle24Shell · CVE-2026-127507</CardTitle></CardHeader><CardContent className="space-y-4">
        <p className="text-sm text-muted-foreground">This check sends a benign unauthenticated GET to inventoried Oracle XDB services. A response confirms a reachable XDB surface, not an unpatched database. Verify the active release and applied patches with the database owner.</p>
        <div className="grid gap-4 md:grid-cols-2">
          <div className="space-y-2"><Label>Organization</Label><Select value={orgId?.toString() || ''} onValueChange={v => { setOrgId(Number(v)); setAssetId(null); }}><SelectTrigger><SelectValue placeholder="Choose organization" /></SelectTrigger><SelectContent>{orgs.map(o => <SelectItem key={o.id} value={String(o.id)}>{o.name}</SelectItem>)}</SelectContent></Select></div>
          <div className="space-y-2"><Label>Search scoped assets</Label><Input value={assetSearch} onChange={e => setAssetSearch(e.target.value)} placeholder="Hostname or IP" /></div>
          <div className="space-y-2"><Label>Asset</Label><Select value={assetId?.toString() || ''} onValueChange={v => setAssetId(Number(v))}><SelectTrigger><SelectValue placeholder="Choose asset" /></SelectTrigger><SelectContent>{assets.map(a => <SelectItem key={a.id} value={String(a.id)}>{a.name || a.value} · {a.value}</SelectItem>)}</SelectContent></Select></div>
          <div className="space-y-2"><Label>Reported Oracle release (optional)</Label><Input value={release} onChange={e => setRelease(e.target.value)} placeholder="e.g. 19.32 or 23.26.4" /></div>
        </div>
        <div className="space-y-2"><Label>Owner supplied patch evidence (optional)</Label><Textarea value={patchEvidence} onChange={e => setPatchEvidence(e.target.value)} maxLength={2000} placeholder="Patch ID, SQL patch registry result, or change record" /></div>
        <Button disabled={!canRun || !assetId || running} onClick={runCheck}>{running ? 'Checking…' : 'Run safe check'}</Button>
        {!canRun && <p className="text-xs text-muted-foreground">An analyst role is required to run a check.</p>}
      </CardContent></Card>
      <Card><CardHeader><CardTitle>Recent assessments</CardTitle></CardHeader><CardContent className="space-y-4">
        {runs.length === 0 && <p className="text-sm text-muted-foreground">No checks run for this organization.</p>}
        {runs.map(run => <div key={run.id} className="rounded border border-border p-4 space-y-2 text-sm">
          <div className="flex flex-wrap items-center gap-2"><Badge variant="outline">{run.status === 'potential_exposure' ? 'XDB reachable · patch unverified' : 'Inconclusive'}</Badge><span>Asset #{run.asset_id}</span><span className="text-muted-foreground">{new Date(run.created_at).toLocaleString()}</span></div>
          <p>{run.result.reason}</p>
          <p className="text-muted-foreground">Ports checked: {run.result.ports_checked.map(p => `${p.port}/${p.kind}`).join(', ') || 'none'}. Release: {run.result.release || 'unknown'} ({run.result.release_source || 'unknown'}; {run.result.release_assessment}).</p>
          {run.result.observations.map((o, i) => <p key={i}>XDB response: {o.host}:{o.port} via {o.vector}{o.service_name ? ` (${o.service_name})` : ''}; HTTP {o.http_status}; {o.server}</p>)}
          {run.result.patch_evidence_reported && <p>Owner supplied patch evidence: {run.result.patch_evidence_reported}</p>}
        </div>)}
      </CardContent></Card>
    </div>
  </MainLayout>;
}
