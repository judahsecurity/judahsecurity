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

const PAGE = 100;
const STATUSES = ['all', 'completed', 'failed', 'running', 'interrupted', 'skipped'];

const ms = (value: number | null) =>
  value == null ? '—' : value >= 1000 ? `${(value / 1000).toFixed(1)}s` : `${Math.round(value)}ms`;

const statusVariant = (status: string) =>
  status === 'completed' ? 'secondary' : status === 'failed' ? 'destructive' : 'outline';

export default function AgentAnalyticsPage() {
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
      toast({ title: 'Could not load tool stats', description: getApiErrorMessage(error, 'Analyst access required'), variant: 'destructive' });
    } finally {
      setLoading(false);
    }
  }, [days, period, allOrgs, toast]);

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
      toast({ title: 'Could not load command history', description: getApiErrorMessage(error, 'Failed'), variant: 'destructive' });
    }
  }, [days, tool, status, target, sessionId, allOrgs, toast]);

  useEffect(() => { loadStats(); }, [days, period, allOrgs]); // eslint-disable-line react-hooks/exhaustive-deps
  useEffect(() => { loadHistory(0); }, [days, tool, status, allOrgs]); // eslint-disable-line react-hooks/exhaustive-deps

  const maxCalls = Math.max(1, ...(stats?.timeline || []).map((t) => t.calls));

  return (
    <MainLayout>
      <Header title="Agent Tool Analytics" subtitle="Tool calls, errors and latency across runs, from the action ledger" />
      <div className="p-6 space-y-4">
        <div className="flex flex-wrap gap-2 items-center">
          <Link href="/agent"><Button variant="ghost" size="sm"><ArrowLeft className="h-4 w-4 mr-1" /> Agents</Button></Link>
          <Select value={days} onValueChange={setDays}>
            <SelectTrigger className="w-36"><SelectValue /></SelectTrigger>
            <SelectContent>
              {['1', '7', '30', '90', '365'].map((d) => <SelectItem key={d} value={d}>Last {d} day{d === '1' ? '' : 's'}</SelectItem>)}
            </SelectContent>
          </Select>
          <Select value={period} onValueChange={(v) => setPeriod(v as 'hour' | 'day' | 'week')}>
            <SelectTrigger className="w-32"><SelectValue /></SelectTrigger>
            <SelectContent>
              <SelectItem value="hour">Per hour</SelectItem>
              <SelectItem value="day">Per day</SelectItem>
              <SelectItem value="week">Per week</SelectItem>
            </SelectContent>
          </Select>
          {user?.is_superuser && (
            <label className="flex items-center gap-2 text-sm"><Switch checked={allOrgs} onCheckedChange={setAllOrgs} /> All organizations</label>
          )}
          <Button variant="outline" size="sm" onClick={() => { loadStats(); loadHistory(offset); }} disabled={loading}>
            {loading ? <Loader2 className="h-4 w-4 animate-spin" /> : <RefreshCw className="h-4 w-4" />}
          </Button>
        </div>

        {stats && (
          <div className="grid gap-4 md:grid-cols-4">
            {[['Tool calls', stats.totals.calls], ['Errors', stats.totals.errors], ['Distinct tools', stats.totals.tools], ['Runs', stats.totals.runs]].map(([label, value]) => (
              <Card key={String(label)} className="p-4"><p className="text-2xl font-bold">{value}</p><p className="text-xs text-muted-foreground">{label}</p></Card>
            ))}
          </div>
        )}

        {stats && stats.timeline.length > 0 && (
          <Card>
            <CardHeader className="pb-2"><CardTitle className="text-sm">Calls per {period}</CardTitle></CardHeader>
            <CardContent>
              <div className="flex items-end gap-1 h-32">
                {stats.timeline.map((t) => (
                  <div key={t.period} className="flex-1 flex flex-col justify-end min-w-[4px]" title={`${t.period}: ${t.calls} calls, ${t.errors} errors`}>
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
          <CardHeader className="pb-2"><CardTitle className="text-sm">Per tool</CardTitle></CardHeader>
          <CardContent className="p-0">
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>Tool</TableHead><TableHead className="text-right">Calls</TableHead>
                  <TableHead className="text-right">Errors</TableHead><TableHead className="text-right">Error rate</TableHead>
                  <TableHead className="text-right">p50</TableHead><TableHead className="text-right">p95</TableHead>
                  <TableHead className="text-right">Max</TableHead><TableHead className="text-right">Interrupted / running</TableHead>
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
                  <TableRow><TableCell colSpan={8} className="text-muted-foreground">No tool calls in this period.</TableCell></TableRow>
                )}
              </TableBody>
            </Table>
          </CardContent>
        </Card>

        {stats && stats.organizations.length > 0 && (
          <Card>
            <CardHeader className="pb-2"><CardTitle className="text-sm">Per organization</CardTitle></CardHeader>
            <CardContent className="flex flex-wrap gap-2">
              {stats.organizations.map((o) => (
                <Badge key={o.organization_id} variant="secondary">org {o.organization_id}: {o.calls} calls, {o.errors} errors</Badge>
              ))}
            </CardContent>
          </Card>
        )}

        <LessonUsageCard />

        <Card>
          <CardHeader className="pb-2"><CardTitle className="text-sm">Command history</CardTitle></CardHeader>
          <CardContent className="space-y-3">
            <div className="flex flex-wrap gap-2">
              <Select value={tool} onValueChange={setTool}>
                <SelectTrigger className="w-56"><SelectValue placeholder="Tool" /></SelectTrigger>
                <SelectContent>
                  <SelectItem value="all">All tools</SelectItem>
                  {Array.from(new Set([...(tool !== 'all' ? [tool] : []), ...historyTools])).map((t) => <SelectItem key={t} value={t}>{t}</SelectItem>)}
                </SelectContent>
              </Select>
              <Select value={status} onValueChange={setStatus}>
                <SelectTrigger className="w-36"><SelectValue /></SelectTrigger>
                <SelectContent>{STATUSES.map((s) => <SelectItem key={s} value={s}>{s === 'all' ? 'Any outcome' : s}</SelectItem>)}</SelectContent>
              </Select>
              <Input className="w-56" placeholder="Target contains" value={target}
                onChange={(e) => setTarget(e.target.value)} onKeyDown={(e) => e.key === 'Enter' && loadHistory(0)} />
              <Input className="w-56" placeholder="Session id" value={sessionId}
                onChange={(e) => setSessionId(e.target.value)} onKeyDown={(e) => e.key === 'Enter' && loadHistory(0)} />
              <span className="ml-auto self-center text-xs text-muted-foreground">{historyTotal} actions</span>
            </div>
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>Started</TableHead><TableHead>Tool</TableHead><TableHead>Target</TableHead>
                  <TableHead>Phase</TableHead><TableHead>Outcome</TableHead><TableHead className="text-right">Duration</TableHead>
                  <TableHead>Session</TableHead><TableHead>Detail</TableHead>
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
                    <TableCell className="font-mono text-xs cursor-pointer" title={`Filter by session ${row.session_id}`}
                      onClick={() => setSessionId(row.session_id)}>{row.session_id.slice(0, 10)}</TableCell>
                    <TableCell className="max-w-[18rem] truncate text-xs text-muted-foreground" title={row.detail}>{row.detail}</TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
            <div className="flex justify-end gap-2">
              <Button variant="outline" size="sm" disabled={offset === 0} onClick={() => loadHistory(Math.max(0, offset - PAGE))}>Previous</Button>
              <Button variant="outline" size="sm" disabled={offset + PAGE >= historyTotal} onClick={() => loadHistory(offset + PAGE)}>Next</Button>
            </div>
          </CardContent>
        </Card>
      </div>
    </MainLayout>
  );
}
