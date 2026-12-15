'use client';

import { useCallback, useEffect, useState } from 'react';
import Link from 'next/link';
import { Loader2, RefreshCw, Search } from 'lucide-react';
import { MainLayout } from '@/components/layout/MainLayout';
import { Header } from '@/components/layout/Header';
import { Card, CardContent } from '@/components/ui/card';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { Badge } from '@/components/ui/badge';
import {
  Table, TableBody, TableCell, TableHead, TableHeader, TableRow,
} from '@/components/ui/table';
import {
  Dialog, DialogContent, DialogDescription, DialogHeader, DialogTitle,
} from '@/components/ui/dialog';
import {
  api, getApiErrorMessage, type AgentTrafficDetail, type AgentTrafficFilters, type OrgTrafficItem,
} from '@/lib/api';
import { useToast } from '@/hooks/use-toast';
import { useT } from '@/i18n';

const PAGE = 50;
const SELECT = 'h-9 rounded-md border border-input bg-background px-2 text-sm';
const METHODS = ['', 'GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'HEAD', 'OPTIONS', 'TCP', 'UDP'];
const RANGES: { key: string; seconds: number | null }[] = [
  { key: 'orgTraffic.rangeAny', seconds: null },
  { key: 'orgTraffic.rangeHour', seconds: 3600 },
  { key: 'orgTraffic.rangeDay', seconds: 86400 },
  { key: 'orgTraffic.rangeWeek', seconds: 7 * 86400 },
];

type Draft = AgentTrafficFilters & { session_id?: string; range?: string };

function statusVariant(status: number | null): 'default' | 'secondary' | 'destructive' | 'outline' {
  if (status == null) return 'outline';
  if (status >= 500) return 'destructive';
  if (status >= 400) return 'default';
  return 'secondary';
}

/** f7: recorded traffic across every run of the organization (analyst). */
export default function OrgTrafficPage() {
  const t = useT();
  const { toast } = useToast();
  const [draft, setDraft] = useState<Draft>({ range: '0' });
  const [applied, setApplied] = useState<Draft>({ range: '0' });
  const [items, setItems] = useState<OrgTrafficItem[]>([]);
  const [total, setTotal] = useState(0);
  const [offset, setOffset] = useState(0);
  const [loading, setLoading] = useState(false);
  const [truncated, setTruncated] = useState(false);
  const [detail, setDetail] = useState<{ row: OrgTrafficItem; data: AgentTrafficDetail } | null>(null);

  const load = useCallback(async (next: number) => {
    setLoading(true);
    try {
      const { range, ...rest } = applied;
      const seconds = RANGES[Number(range || 0)]?.seconds ?? null;
      const filters: AgentTrafficFilters & { session_id?: string } = {};
      for (const [key, value] of Object.entries(rest)) {
        if (value !== undefined && value !== '') (filters as Record<string, unknown>)[key] = value;
      }
      if (seconds) filters.since = Math.floor(Date.now() / 1000) - seconds;
      const page = await api.listOrgTraffic(filters, PAGE, next);
      setItems(page.items);
      setTotal(page.total);
      setTruncated(page.sessions_truncated);
      setOffset(next);
    } catch (error) {
      toast({ title: t('orgTraffic.loadFailed'), description: getApiErrorMessage(error, t('orgTraffic.analystRequired')), variant: 'destructive' });
    } finally {
      setLoading(false);
    }
  }, [applied, toast, t]);

  useEffect(() => { load(0); }, [load]);

  const set = (key: keyof Draft) => (value: string) => setDraft((d) => ({ ...d, [key]: value }));

  const open = async (row: OrgTrafficItem) => {
    try {
      setDetail({ row, data: await api.getAgentTrafficDetail(row.session_id, row.evidence_id) });
    } catch (error) {
      toast({ title: t('orgTraffic.openFailed'), description: getApiErrorMessage(error, ''), variant: 'destructive' });
    }
  };

  return (
    <MainLayout>
      <Header title={t('orgTraffic.title')} subtitle={t('orgTraffic.subtitle')} />
      <div className="p-6 space-y-4">
        <Card>
          <CardContent className="pt-6">
            <form className="grid grid-cols-2 md:grid-cols-4 lg:grid-cols-8 gap-2"
              onSubmit={(e) => { e.preventDefault(); setApplied(draft); }}>
              <Input placeholder={t('orgTraffic.host')} value={draft.host || ''} onChange={(e) => set('host')(e.target.value)} />
              <select className={SELECT} value={draft.method || ''} onChange={(e) => set('method')(e.target.value)}
                aria-label={t('orgTraffic.method')}>
                {METHODS.map((m) => <option key={m} value={m}>{m || t('orgTraffic.anyMethod')}</option>)}
              </select>
              <Input placeholder={t('orgTraffic.status')} value={draft.status || ''} onChange={(e) => set('status')(e.target.value)} />
              <Input placeholder={t('orgTraffic.path')} value={draft.path || ''} onChange={(e) => set('path')(e.target.value)} />
              <Input placeholder={t('orgTraffic.session')} value={draft.session_id || ''} onChange={(e) => set('session_id')(e.target.value)} />
              <Input placeholder={t('orgTraffic.source')} value={draft.source || ''} onChange={(e) => set('source')(e.target.value)} />
              <select className={SELECT} value={draft.range || '0'} onChange={(e) => set('range')(e.target.value)}
                aria-label={t('orgTraffic.range')}>
                {RANGES.map((r, i) => <option key={r.key} value={String(i)}>{t(r.key as Parameters<typeof t>[0])}</option>)}
              </select>
              <div className="flex gap-2">
                <Button type="submit" size="sm" className="h-9"><Search className="h-4 w-4 mr-1" />{t('orgTraffic.apply')}</Button>
                <Button type="button" size="sm" variant="outline" className="h-9" onClick={() => load(offset)} disabled={loading}
                  aria-label={t('orgTraffic.refresh')}>
                  {loading ? <Loader2 className="h-4 w-4 animate-spin" /> : <RefreshCw className="h-4 w-4" />}
                </Button>
              </div>
            </form>
            {truncated && <p className="mt-2 text-xs text-amber-600">{t('orgTraffic.truncated')}</p>}
          </CardContent>
        </Card>
        <Card>
          <CardContent className="pt-4">
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>{t('orgTraffic.colTime')}</TableHead>
                  <TableHead>{t('orgTraffic.method')}</TableHead>
                  <TableHead>{t('orgTraffic.colUrl')}</TableHead>
                  <TableHead>{t('orgTraffic.status')}</TableHead>
                  <TableHead>{t('orgTraffic.source')}</TableHead>
                  <TableHead>{t('orgTraffic.colRun')}</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {items.length === 0 && (
                  <TableRow><TableCell colSpan={6} className="text-center text-muted-foreground">{t('orgTraffic.empty')}</TableCell></TableRow>
                )}
                {items.map((row) => (
                  <TableRow key={`${row.session_id}:${row.evidence_id}`} className="cursor-pointer" onClick={() => open(row)}>
                    <TableCell className="whitespace-nowrap text-xs">{new Date(row.created_at * 1000).toLocaleString()}</TableCell>
                    <TableCell className="font-mono text-xs">{row.method}</TableCell>
                    <TableCell className="max-w-[28rem] truncate font-mono text-xs" title={row.url}>{row.url}</TableCell>
                    <TableCell><Badge variant={statusVariant(row.status)}>{row.status ?? '-'}</Badge></TableCell>
                    <TableCell className="text-xs">{row.source || row.test_type}</TableCell>
                    <TableCell className="text-xs" onClick={(e) => e.stopPropagation()}>
                      <Link className="underline" href={`/agent?session=${encodeURIComponent(row.session_id)}`}>
                        {row.session_title || row.session_id.slice(0, 12)}
                      </Link>
                    </TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
            <div className="mt-3 flex items-center justify-between text-xs text-muted-foreground">
              <span>{t('orgTraffic.pageInfo', { from: total ? offset + 1 : 0, to: offset + items.length, total })}</span>
              <div className="flex gap-2">
                <Button size="sm" variant="outline" disabled={offset === 0 || loading} onClick={() => load(Math.max(0, offset - PAGE))}>
                  {t('orgTraffic.previous')}
                </Button>
                <Button size="sm" variant="outline" disabled={offset + items.length >= total || loading} onClick={() => load(offset + PAGE)}>
                  {t('orgTraffic.next')}
                </Button>
              </div>
            </div>
          </CardContent>
        </Card>
      </div>
      <Dialog open={detail !== null} onOpenChange={(o) => { if (!o) setDetail(null); }}>
        <DialogContent className="max-w-3xl">
          {detail && (
            <>
              <DialogHeader>
                <DialogTitle className="break-all font-mono text-sm">
                  {detail.data.request.method} {detail.data.request.url}
                </DialogTitle>
                <DialogDescription>
                  {t('orgTraffic.detailRun', { run: detail.row.session_title || detail.row.session_id })}
                </DialogDescription>
              </DialogHeader>
              <div className="space-y-2 text-xs">
                <p className="font-medium">{t('orgTraffic.response', { status: detail.data.response.status ?? '-', length: detail.data.response.length })}</p>
                <pre className="max-h-80 overflow-auto whitespace-pre-wrap break-all rounded border bg-muted/40 p-2 font-mono">
                  {detail.data.response.body || detail.data.request.body}
                </pre>
                <Link className="underline" href={`/agent?session=${encodeURIComponent(detail.row.session_id)}`}>
                  {t('orgTraffic.openRun')}
                </Link>
              </div>
            </>
          )}
        </DialogContent>
      </Dialog>
    </MainLayout>
  );
}
