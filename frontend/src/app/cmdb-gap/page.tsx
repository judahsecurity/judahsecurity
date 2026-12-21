'use client';

import { useCallback, useEffect, useState } from 'react';
import Link from 'next/link';
import { Loader2, Unlink } from 'lucide-react';

import { Header } from '@/components/layout/Header';
import { MainLayout } from '@/components/layout/MainLayout';
import { Badge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card';
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from '@/components/ui/select';
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table';
import { useToast } from '@/hooks/use-toast';
import { api, getApiErrorMessage } from '@/lib/api';
import { cn } from '@/lib/utils';

type GapRow = Awaited<ReturnType<typeof api.getCmdbGap>>[number];
type App = { id: number; app_id?: string | null; name: string; criticality_level?: number | null };

const LEVEL_STYLE: Record<string, string> = {
  critical: 'bg-red-500/15 text-red-400 border-red-500/30',
  high: 'bg-orange-500/15 text-orange-400 border-orange-500/30',
  medium: 'bg-yellow-500/15 text-yellow-400 border-yellow-500/30',
  low: 'bg-blue-500/15 text-blue-400 border-blue-500/30',
  info: 'bg-muted text-muted-foreground',
};

// Assets with open findings and no ServiceNow business application. Their
// impact is assumed tier 3 (medium) until someone links them, so the most
// exploitable ones come first: often shadow IT nobody owns yet.
export default function CmdbGapPage() {
  const { toast } = useToast();
  const [rows, setRows] = useState<GapRow[]>([]);
  const [apps, setApps] = useState<App[]>([]);
  const [loading, setLoading] = useState(true);
  const [choice, setChoice] = useState<Record<number, string>>({});
  const [saving, setSaving] = useState<number | null>(null);

  const load = useCallback(async () => {
    setLoading(true);
    try {
      const [gap, appList] = await Promise.all([api.getCmdbGap(200), api.listBusinessApps(undefined, 500)]);
      setRows(gap);
      setApps(appList as App[]);
    } catch (err) {
      toast({ title: 'Could not load the CMDB gap queue', description: getApiErrorMessage(err), variant: 'destructive' });
    } finally {
      setLoading(false);
    }
  }, [toast]);

  useEffect(() => {
    load();
  }, [load]);

  async function link(row: GapRow) {
    const appId = Number(choice[row.asset_id]);
    if (!appId) return;
    setSaving(row.asset_id);
    try {
      const res = await api.linkAssetBusinessApp(row.asset_id, appId);
      toast({
        title: `Linked ${row.asset}`,
        description: `${res.findings_updated ?? 0} findings re-scored with the application's tier.`,
      });
      setRows((prev) => prev.filter((r) => r.asset_id !== row.asset_id));
    } catch (err) {
      toast({ title: 'Link failed', description: getApiErrorMessage(err), variant: 'destructive' });
    } finally {
      setSaving(null);
    }
  }

  return (
    <MainLayout>
      <Header title="CMDB gaps" subtitle="Assets with open findings and no ServiceNow business application" />
      <div className="space-y-4">
        <Card>
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-base">
              <Unlink className="h-4 w-4" /> Link these assets to a business application
            </CardTitle>
            <CardDescription>
              Until an asset is linked, its findings assume tier 3 (medium) business impact. Most urgent first:
              highest final priority, then exploitability, then open findings. Syncing business apps from
              ServiceNow links what the CMDB already knows; linking here is an analyst link and is kept.
            </CardDescription>
          </CardHeader>
          <CardContent>
            {loading ? (
              <p className="text-sm text-muted-foreground flex items-center gap-2">
                <Loader2 className="h-4 w-4 animate-spin" /> Loading…
              </p>
            ) : rows.length === 0 ? (
              <p className="text-sm text-muted-foreground">Every asset with open findings is linked to a business application.</p>
            ) : (
              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead>Asset</TableHead>
                    <TableHead>Top priority</TableHead>
                    <TableHead>Max OPES</TableHead>
                    <TableHead>Open findings</TableHead>
                    <TableHead className="w-[340px]">Business application</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {rows.map((row) => (
                    <TableRow key={row.asset_id}>
                      <TableCell>
                        <Link href={`/assets/${row.asset_id}`} className="hover:underline">{row.asset}</Link>
                        <span className="ml-2 text-xs text-muted-foreground">{row.asset_type}</span>
                        {!row.in_scope && <Badge variant="outline" className="ml-2 text-xs">out of scope</Badge>}
                      </TableCell>
                      <TableCell>
                        {row.top_priority ? (
                          <Badge variant="outline" className={cn('capitalize', LEVEL_STYLE[row.top_priority])}>
                            {row.top_priority}
                          </Badge>
                        ) : <span className="text-xs text-muted-foreground">not scored</span>}
                      </TableCell>
                      <TableCell className="font-mono tabular-nums">
                        {row.max_opes != null ? row.max_opes.toFixed(1) : '—'}
                      </TableCell>
                      <TableCell className="tabular-nums">{row.open_findings}</TableCell>
                      <TableCell>
                        <div className="flex gap-2">
                          <Select
                            value={choice[row.asset_id] ?? ''}
                            onValueChange={(v) => setChoice((c) => ({ ...c, [row.asset_id]: v }))}
                          >
                            <SelectTrigger className="h-8 text-xs"><SelectValue placeholder="Choose an application" /></SelectTrigger>
                            <SelectContent>
                              {apps.map((app) => (
                                <SelectItem key={app.id} value={String(app.id)}>
                                  {app.name}{app.app_id ? ` (${app.app_id})` : ''}
                                  {app.criticality_level ? ` · tier ${app.criticality_level}` : ''}
                                </SelectItem>
                              ))}
                            </SelectContent>
                          </Select>
                          <Button size="sm" className="h-8" disabled={!choice[row.asset_id] || saving === row.asset_id}
                                  onClick={() => link(row)}>
                            {saving === row.asset_id ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : 'Link'}
                          </Button>
                        </div>
                      </TableCell>
                    </TableRow>
                  ))}
                </TableBody>
              </Table>
            )}
            {!loading && apps.length === 0 && rows.length > 0 && (
              <p className="mt-3 text-xs text-amber-400">
                No business applications yet. Sync them from the ServiceNow integration first.
              </p>
            )}
          </CardContent>
        </Card>
      </div>
    </MainLayout>
  );
}
