'use client';

import { useCallback, useEffect, useState } from 'react';
import Link from 'next/link';
import { ArrowLeft, Loader2, RefreshCw } from 'lucide-react';
import { MainLayout } from '@/components/layout/MainLayout';
import { Header } from '@/components/layout/Header';
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { Badge } from '@/components/ui/badge';
import { Switch } from '@/components/ui/switch';
import {
  Select, SelectContent, SelectItem, SelectTrigger, SelectValue,
} from '@/components/ui/select';
import {
  Table, TableBody, TableCell, TableHead, TableHeader, TableRow,
} from '@/components/ui/table';
import {
  api, getApiErrorMessage, type CommandHistoryItem, type ToolStatsResponse,
} from '@/lib/api';
import { LessonUsageCard } from '@/components/agent/LessonUsageCard';
import { useAuth } from '@/store/auth';
import { useToast } from '@/hooks/use-toast';
import { useI18n } from '@/i18n';

const PAGE = 100;
const STATUSES = ['all', 'completed', 'failed', 'running', 'interrupted', 'skipped'];

const ms = (value: number | null) =>
  value == null ? '—' : value >= 1000 ? `${(value / 1000).toFixed(1)}s` : `${Math.round(value)}ms`;

const statusVariant = (status: string) =>
  status === 'completed' ? 'secondary' : status === 'failed' ? 'destructive' : 'outline';

export default function AgentAnalyticsPage() {
  const { t: tl } = useI18n();
  const { user } = useAuth();
  const { toast } = useToast();
  const [days, setDays] = useState('30');
  const [period, setPeriod] = useState<'hour' | 'day' | 'week'>('day');
  const [allOrgs, setAllOrgs] = useState(false);
  const [stats, setStats] = useState<ToolStatsResponse | null>(null);
  const [loading, setLoading] = useState(false);

  const [history, setHistory] = useState<CommandHistoryItem[]>([]);
  const [historyTotal, setHistoryTotal] = useState(0);
  const [historyTools, setHistoryTools] = useState<string[]>([]);
  const [offset, setOffset] = useState(0);
  const [tool, setTool] = useState('all');
  const [status, setStatus] = useState('all');
  const [target, setTarget] = useState('');
  const [sessionId, setSessionId] = useState('');

  const loadStats = useCallback(async () => {
    setLoading(true);
    try {
      setStats(await api.getAgentToolStats({ days: Number(days), period, all_orgs: allOrgs || undefined }));
    } catch (error) {
      toast({ title: tl('agentAnalytics.couldNotLoadToolStats'), description: getApiErrorMessage(error, tl('errors.analystAccessRequired')), variant: 'destructive' });
    } finally {
      setLoading(false);
    }
  }, [days, period, allOrgs, toast, tl]);

  const loadHistory = useCallback(async (nextOffset = 0) => {
    try {
      const data = await api.getAgentCommandHistory({
        days: Number(days), tool: tool === 'all' ? undefined : tool, status: status === 'all' ? undefined : status,
        target: target.trim() || undefined, session_id: sessionId.trim() || undefined,
        limit: PAGE, offset: nextOffset, all_orgs: allOrgs || undefined,
      });
      setHistory(data.items);
      setHistoryTotal(data.total);
      setHistoryTools(data.tools);
      setOffset(nextOffset);
    } catch (error) {
      toast({ title: tl('agentAnalytics.couldNotLoadCommandHistory'), description: getApiErrorMessage(error, tl('errors.failed')), variant: 'destructive' });
    }
  }, [days, tool, status, target, sessionId, allOrgs, toast, tl]);

  useEffect(() => { loadStats(); }, [days, period, allOrgs]); // eslint-disable-line react-hooks/exhaustive-deps
  useEffect(() => { loadHistory(0); }, [days, tool, status, allOrgs]); // eslint-disable-line react-hooks/exhaustive-deps

  const maxCalls = Math.max(1, ...(stats?.timeline || []).map((t) => t.calls));

  return (
    <MainLayout>
      <Header title={tl('agentAnalytics.agentToolAnalytics')} subtitle={tl('agentAnalytics.toolCallsErrorsAndLatency')} />
      <div className="p-6 space-y-4">
        <div className="flex flex-wrap gap-2 items-center">
          <Link href="/agent"><Button variant="ghost" size="sm"><ArrowLeft className="h-4 w-4 mr-1" /> {tl('nav.agents')}</Button></Link>
          <Select value={days} onValueChange={setDays}>
            <SelectTrigger className="w-36"><SelectValue /></SelectTrigger>
            <SelectContent>
              {['1', '7', '30', '90', '365'].map((d) => <SelectItem key={d} value={d}>{tl('agentAnalytics.lastDay', { d })}</SelectItem>)}
            </SelectContent>
          </Select>
          <Select value={period} onValueChange={(v) => setPeriod(v as 'hour' | 'day' | 'week')}>
            <SelectTrigger className="w-32"><SelectValue /></SelectTrigger>
            <SelectContent>
              <SelectItem value="hour">{tl('common.perHour')}</SelectItem>
              <SelectItem value="day">{tl('common.perDay')}</SelectItem>
              <SelectItem value="week">{tl('common.perWeek')}</SelectItem>
            </SelectContent>
          </Select>
          {user?.is_superuser && (
            <label className="flex items-center gap-2 text-sm"><Switch checked={allOrgs} onCheckedChange={setAllOrgs} /> {tl('common.allOrganizations')}</label>
          )}
          <Button variant="outline" size="sm" onClick={() => { loadStats(); loadHistory(offset); }} disabled={loading}>
            {loading ? <Loader2 className="h-4 w-4 animate-spin" /> : <RefreshCw className="h-4 w-4" />}
          </Button>
        </div>

        {stats && (
          <div className="grid gap-4 md:grid-cols-4">
            {[[tl('agentAnalytics.toolCalls'), stats.totals.calls], [tl('agentAnalytics.errors'), stats.totals.errors], [tl('agentAnalytics.distinctTools'), stats.totals.tools], [tl('agentAnalytics.runs'), stats.totals.runs]].map(([label, value]) => (
              <Card key={String(label)} className="p-4"><p className="text-2xl font-bold">{value}</p><p className="text-xs text-muted-foreground">{label}</p></Card>
            ))}
          </div>
        )}

        {stats && stats.timeline.length > 0 && (
          <Card>
            <CardHeader className="pb-2"><CardTitle className="text-sm">{tl('agentAnalytics.callsPer', { period })}</CardTitle></CardHeader>
            <CardContent>
              <div className="flex items-end gap-1 h-32">
                {stats.timeline.map((t) => (
                  <div key={t.period} className="flex-1 flex flex-col justify-end min-w-[4px]" title={tl('agentAnalytics.callsErrors', { period: t.period, calls: t.calls, errors: t.errors })}>
                    <div className="bg-destructive/70" style={{ height: `${(t.errors / maxCalls) * 100}%` }} />
                    <div className="bg-primary/60" style={{ height: `${((t.calls - t.errors) / maxCalls) * 100}%` }} />
                  </div>
                ))}
              </div>
              <div className="flex justify-between text-[10px] text-muted-foreground mt-1">
                <span>{stats.timeline[0].period}</span><span>{stats.timeline[stats.timeline.length - 1].period}</span>
              </div>
            </CardContent>
          </Card>
        )}

        <Card>
          <CardHeader className="pb-2"><CardTitle className="text-sm">{tl('common.perTool')}</CardTitle></CardHeader>
          <CardContent className="p-0">
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>{tl('common.tool')}</TableHead><TableHead className="text-right">{tl('common.calls')}</TableHead>
                  <TableHead className="text-right">{tl('common.errors')}</TableHead><TableHead className="text-right">{tl('common.errorRate')}</TableHead>
                  <TableHead className="text-right">p50</TableHead><TableHead className="text-right">p95</TableHead>
                  <TableHead className="text-right">{tl('common.max')}</TableHead><TableHead className="text-right">{tl('agentAnalytics.interruptedRunning')}</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {(stats?.tools || []).map((row) => (
                  <TableRow key={row.tool} className="cursor-pointer" onClick={() => setTool(row.tool)}>
                    <TableCell className="font-mono text-xs">{row.tool}</TableCell>
                    <TableCell className="text-right">{row.calls}</TableCell>
                    <TableCell className="text-right">{row.errors}</TableCell>
                    <TableCell className="text-right">{(row.error_rate * 100).toFixed(1)}%</TableCell>
                    <TableCell className="text-right">{ms(row.p50_ms)}</TableCell>
                    <TableCell className="text-right">{ms(row.p95_ms)}</TableCell>
                    <TableCell className="text-right">{ms(row.max_ms)}</TableCell>
                    <TableCell className="text-right">{row.interrupted} / {row.running}</TableCell>
                  </TableRow>
                ))}
                {stats && stats.tools.length === 0 && (
                  <TableRow><TableCell colSpan={8} className="text-muted-foreground">{tl('agentAnalytics.noToolCallsInThis')}</TableCell></TableRow>
                )}
              </TableBody>
            </Table>
          </CardContent>
        </Card>

        {stats && stats.organizations.length > 0 && (
          <Card>
            <CardHeader className="pb-2"><CardTitle className="text-sm">{tl('common.perOrganization')}</CardTitle></CardHeader>
            <CardContent className="flex flex-wrap gap-2">
              {stats.organizations.map((o) => (
                <Badge key={o.organization_id} variant="secondary">{tl('agentAnalytics.orgCallsErrors', { organization_id: o.organization_id, calls: o.calls, errors: o.errors })}</Badge>
              ))}
            </CardContent>
          </Card>
        )}

        <LessonUsageCard />

        <Card>
          <CardHeader className="pb-2"><CardTitle className="text-sm">{tl('common.commandHistory')}</CardTitle></CardHeader>
          <CardContent className="space-y-3">
            <div className="flex flex-wrap gap-2">
              <Select value={tool} onValueChange={setTool}>
                <SelectTrigger className="w-56"><SelectValue placeholder={tl('common.tool')} /></SelectTrigger>
                <SelectContent>
                  <SelectItem value="all">{tl('common.allTools')}</SelectItem>
                  {Array.from(new Set([...(tool !== 'all' ? [tool] : []), ...historyTools])).map((t) => <SelectItem key={t} value={t}>{t}</SelectItem>)}
                </SelectContent>
              </Select>
              <Select value={status} onValueChange={setStatus}>
                <SelectTrigger className="w-36"><SelectValue /></SelectTrigger>
                <SelectContent>{STATUSES.map((s) => <SelectItem key={s} value={s}>{s === 'all' ? tl('common.anyOutcome') : s}</SelectItem>)}</SelectContent>
              </Select>
              <Input className="w-56" placeholder={tl('common.targetContains')} value={target}
                onChange={(e) => setTarget(e.target.value)} onKeyDown={(e) => e.key === 'Enter' && loadHistory(0)} />
              <Input className="w-56" placeholder={tl('common.sessionId')} value={sessionId}
                onChange={(e) => setSessionId(e.target.value)} onKeyDown={(e) => e.key === 'Enter' && loadHistory(0)} />
              <span className="ml-auto self-center text-xs text-muted-foreground">{tl('agentAnalytics.actions', { historyTotal })}</span>
            </div>
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>{tl('common.started')}</TableHead><TableHead>{tl('common.tool')}</TableHead><TableHead>{tl('common.target')}</TableHead>
                  <TableHead>{tl('common.phase')}</TableHead><TableHead>{tl('common.outcome')}</TableHead><TableHead className="text-right">{tl('common.duration')}</TableHead>
                  <TableHead>{tl('common.session')}</TableHead><TableHead>{tl('common.detail')}</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {history.map((row) => (
                  <TableRow key={`${row.run_id}-${row.action_id}`}>
                    <TableCell className="whitespace-nowrap text-xs">{row.started_at ? new Date(row.started_at + 'Z').toLocaleString() : '—'}</TableCell>
                    <TableCell className="font-mono text-xs">{row.tool}</TableCell>
                    <TableCell className="max-w-[16rem] truncate text-xs">{row.target || '—'}</TableCell>
                    <TableCell className="text-xs">{row.phase || '—'}</TableCell>
                    <TableCell><Badge variant={statusVariant(row.status)}>{row.status}</Badge></TableCell>
                    <TableCell className="text-right text-xs">{ms(row.duration_ms)}</TableCell>
                    <TableCell className="font-mono text-xs cursor-pointer" title={tl('agentAnalytics.filterBySession', { session_id: row.session_id })}
                      onClick={() => setSessionId(row.session_id)}>{row.session_id.slice(0, 10)}</TableCell>
                    <TableCell className="max-w-[18rem] truncate text-xs text-muted-foreground" title={row.detail}>{row.detail}</TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
            <div className="flex justify-end gap-2">
              <Button variant="outline" size="sm" disabled={offset === 0} onClick={() => loadHistory(Math.max(0, offset - PAGE))}>{tl('common.previous')}</Button>
              <Button variant="outline" size="sm" disabled={offset + PAGE >= historyTotal} onClick={() => loadHistory(offset + PAGE)}>{tl('common.next')}</Button>
            </div>
          </CardContent>
        </Card>
      </div>
    </MainLayout>
  );
}
