'use client';

import { useCallback, useEffect, useState } from 'react';
import { BarChart3, FileText, Loader2, RefreshCw, Route, Trash2 } from 'lucide-react';

import { MainLayout } from '@/components/layout/MainLayout';
import { Header } from '@/components/layout/Header';
import { Badge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card';
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from '@/components/ui/dialog';
import { Input } from '@/components/ui/input';
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from '@/components/ui/select';
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table';
import { Tabs, TabsContent, TabsList, TabsTrigger } from '@/components/ui/tabs';
import { useToast } from '@/hooks/use-toast';
import {
  api,
  getApiErrorMessage,
  type LlmContextSummary,
  type LlmRecord,
  type LlmSessionResolution,
  type LlmUsageRow,
  type LlmUsageSummary,
} from '@/lib/api';
import { useI18n, tr } from '@/i18n';

const usd = (v: number) => `$${v.toFixed(v >= 1 ? 2 : 4)}`;
const pct = (v: number) => `${Math.round(v * 100)}%`;
const n = (v: number) => v.toLocaleString();

const SECTION_LABELS: Record<string, string> = {
  get system_static_bytes() { return tr('common.systemCached'); },
  get system_dynamic_bytes() { return tr('settingsLlmUsage.systemPerStep'); },
  get tools_bytes() { return tr('settings.agent.tools'); },
  get messages_user_bytes() { return tr('common.userMessages'); },
  get messages_assistant_bytes() { return tr('common.assistantMessages'); },
  get messages_tool_bytes() { return tr('common.toolResults'); },
  get messages_other_bytes() { return tr('common.other'); },
};

function Tile({ label, value, sub }: { label: string; value: string; sub?: string }) {
  return (
    <div className="rounded-md border border-border/60 p-3">
      <div className="text-xs text-muted-foreground">{label}</div>
      <div className="text-xl font-semibold tabular-nums">{value}</div>
      {sub && <div className="text-xs text-muted-foreground">{sub}</div>}
    </div>
  );
}

function Bar({ value, max }: { value: number; max: number }) {
  const width = max > 0 ? Math.max(2, Math.round((100 * value) / max)) : 0;
  return (
    <div className="h-2 w-full rounded bg-muted">
      <div className="h-2 rounded bg-primary/70" style={{ width: `${width}%` }} />
    </div>
  );
}

export default function LlmUsagePage() {
  const { t: tl } = useI18n();
  const { toast } = useToast();
  const [days, setDays] = useState('30');
  const [sessionFilter, setSessionFilter] = useState('');
  const [summary, setSummary] = useState<LlmUsageSummary | null>(null);
  const [context, setContext] = useState<LlmContextSummary | null>(null);
  const [calls, setCalls] = useState<LlmUsageRow[]>([]);
  const [records, setRecords] = useState<LlmRecord[] | null>(null);
  const [recordsError, setRecordsError] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);
  const [record, setRecord] = useState<LlmRecord | null>(null);
  const [resolution, setResolution] = useState<LlmSessionResolution | null>(null);
  const [purgeOpen, setPurgeOpen] = useState(false);
  const [purgeAge, setPurgeAge] = useState('all');
  const [purging, setPurging] = useState(false);

  const load = useCallback(async () => {
    setLoading(true);
    const params = { days: Number(days), ...(sessionFilter.trim() ? { session_id: sessionFilter.trim() } : {}) };
    try {
      const [s, c, rows] = await Promise.all([
        api.getLlmUsageSummary(params),
        api.getLlmContextSummary({ ...params, days: Math.min(90, Number(days)) }),
        api.getLlmUsageRows({ ...params, limit: 100 }),
      ]);
      setSummary(s);
      setContext(c);
      setCalls(rows.rows);
    } catch (err) {
      toast({ variant: 'destructive', title: tl('settingsLlmUsage.couldNotLoadUsage'), description: getApiErrorMessage(err) });
    } finally {
      setLoading(false);
    }
    api
      .getLlmRecords({ limit: 100, ...(sessionFilter.trim() ? { session_id: sessionFilter.trim() } : {}) })
      .then((r) => {
        setRecords(r.rows);
        setRecordsError(null);
      })
      .catch((err) => {
        setRecords(null);
        setRecordsError(getApiErrorMessage(err));
      });
  }, [days, sessionFilter, toast, tl]);

  useEffect(() => {
    load();
  }, [load]);

  const openRecord = async (id: number) => {
    try {
      setRecord(await api.getLlmRecord(id));
    } catch (err) {
      toast({ variant: 'destructive', title: tl('settingsLlmUsage.couldNotLoadRecord'), description: getApiErrorMessage(err) });
    }
  };

  const purgeRecords = async () => {
    setPurging(true);
    try {
      const res = await api.purgeLlmRecords(purgeAge === 'all' ? undefined : Number(purgeAge));
      toast({ title: tl('llmRecordsPurge.done', { count: res.deleted }) });
      setPurgeOpen(false);
      load();
    } catch (err) {
      toast({ variant: 'destructive', title: tl('llmRecordsPurge.failed'), description: getApiErrorMessage(err) });
    } finally {
      setPurging(false);
    }
  };

  const openResolution = async (sessionId: string) => {
    try {
      setResolution(await api.getSessionLlmResolution(sessionId));
    } catch (err) {
      toast({ variant: 'destructive', title: tl('settingsLlmUsage.couldNotLoadResolution'), description: getApiErrorMessage(err) });
    }
  };

  const t = summary?.totals;
  const maxDailyCost = Math.max(0, ...(summary?.daily.map((d) => d.cost_usd) ?? [0]));

  return (
    <MainLayout>
      <Header title={tl('settings.llm.usage')} subtitle={tl('settingsLlmUsage.perCallTokensCacheHits')} />

      <div className="p-6 space-y-6">
        <div className="flex flex-wrap items-center gap-2">
          <Select value={days} onValueChange={setDays}>
            <SelectTrigger className="w-36">
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              {['1', '7', '30', '90', '365'].map((d) => (
                <SelectItem key={d} value={d}>{tl('settingsLlmUsage.lastDay', { d: Number(d) })}</SelectItem>
              ))}
            </SelectContent>
          </Select>
          <Input className="w-80" placeholder={tl('settingsLlmUsage.filterByRunSessionId')} value={sessionFilter}
            onChange={(e) => setSessionFilter(e.target.value)} />
          <Button variant="outline" onClick={load} disabled={loading}>
            {loading ? <Loader2 className="h-4 w-4 animate-spin" /> : <RefreshCw className="h-4 w-4" />}
          </Button>
          <Button variant="ghost" asChild>
            <a href="/settings/llm">{tl('common.llmProfiles')}</a>
          </Button>
        </div>

        {t && (
          <div className="grid grid-cols-2 gap-3 md:grid-cols-6">
            <Tile label={tl('common.cost')} value={usd(t.cost_usd)} />
            <Tile label={tl('common.calls')} value={n(t.calls)} sub={t.errors ? `${n(t.errors)} errors` : undefined} />
            <Tile label={tl('common.inputTokens')} value={n(t.input_tokens)} />
            <Tile label={tl('common.outputTokens')} value={n(t.output_tokens)} />
            <Tile label={tl('settingsLlmUsage.cacheHitRatio')} value={pct(t.cache_hit_ratio)} sub={`${n(t.cache_read_tokens)} read · ${n(t.cache_write_tokens)} written`} />
            <Tile label={tl('common.avgLatency')} value={`${n(t.avg_latency_ms)} ms`} />
          </div>
        )}

        <Tabs defaultValue="daily">
          <TabsList>
            <TabsTrigger value="daily">{tl('common.daily')}</TabsTrigger>
            <TabsTrigger value="models">{tl('common.models')}</TabsTrigger>
            <TabsTrigger value="runs">{tl('common.runs')}</TabsTrigger>
            <TabsTrigger value="context">{tl('common.context')}</TabsTrigger>
            <TabsTrigger value="calls">{tl('common.calls')}</TabsTrigger>
            <TabsTrigger value="records">{tl('common.records')}</TabsTrigger>
          </TabsList>

          <TabsContent value="daily">
            <Card>
              <CardHeader>
                <CardTitle className="flex items-center gap-2"><BarChart3 className="h-5 w-5" />{tl('common.daily')}</CardTitle>
              </CardHeader>
              <CardContent>
                <Table>
                  <TableHeader>
                    <TableRow>
                      <TableHead>{tl('common.dayUtc')}</TableHead>
                      <TableHead className="w-1/3">{tl('common.cost')}</TableHead>
                      <TableHead>{tl('common.calls')}</TableHead>
                      <TableHead>{tl('common.input2')}</TableHead>
                      <TableHead>{tl('common.output')}</TableHead>
                      <TableHead>{tl('common.cacheHit')}</TableHead>
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {(summary?.daily ?? []).map((d) => (
                      <TableRow key={d.day}>
                        <TableCell className="font-mono text-xs">{d.day}</TableCell>
                        <TableCell>
                          <div className="flex items-center gap-2">
                            <span className="w-20 text-xs tabular-nums">{usd(d.cost_usd)}</span>
                            <Bar value={d.cost_usd} max={maxDailyCost} />
                          </div>
                        </TableCell>
                        <TableCell className="tabular-nums">{n(d.calls)}</TableCell>
                        <TableCell className="tabular-nums">{n(d.input_tokens)}</TableCell>
                        <TableCell className="tabular-nums">{n(d.output_tokens)}</TableCell>
                        <TableCell className="tabular-nums">{pct(d.cache_hit_ratio)}</TableCell>
                      </TableRow>
                    ))}
                  </TableBody>
                </Table>
              </CardContent>
            </Card>
          </TabsContent>

          <TabsContent value="models">
            <Card>
              <CardContent className="pt-6">
                <Table>
                  <TableHeader>
                    <TableRow>
                      <TableHead>{tl('common.model')}</TableHead>
                      <TableHead>{tl('common.profile')}</TableHead>
                      <TableHead>{tl('common.calls')}</TableHead>
                      <TableHead>{tl('common.input2')}</TableHead>
                      <TableHead>{tl('common.output')}</TableHead>
                      <TableHead>{tl('common.cacheHit')}</TableHead>
                      <TableHead>{tl('common.latency')}</TableHead>
                      <TableHead>{tl('common.cost')}</TableHead>
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {(summary?.by_model ?? []).map((m, i) => (
                      <TableRow key={i}>
                        <TableCell className="font-mono text-xs">{m.provider ? `${m.provider}:` : ''}{m.model}</TableCell>
                        <TableCell className="text-xs">{m.profile_id ?? '—'}</TableCell>
                        <TableCell className="tabular-nums">{n(m.calls)}</TableCell>
                        <TableCell className="tabular-nums">{n(m.input_tokens)}</TableCell>
                        <TableCell className="tabular-nums">{n(m.output_tokens)}</TableCell>
                        <TableCell className="tabular-nums">{pct(m.cache_hit_ratio)}</TableCell>
                        <TableCell className="tabular-nums">{tl('settingsLlmUsage.ms', { avg_latency_ms: n(m.avg_latency_ms) })}</TableCell>
                        <TableCell className="tabular-nums">{usd(m.cost_usd)}</TableCell>
                      </TableRow>
                    ))}
                  </TableBody>
                </Table>
                {summary && summary.errors.length > 0 && (
                  <div className="mt-4 flex flex-wrap gap-2">
                    {summary.errors.map((e) => (
                      <Badge key={e.error_class ?? 'none'} variant="destructive">{e.error_class ?? tl('common.unknown2')}: {e.count}</Badge>
                    ))}
                  </div>
                )}
              </CardContent>
            </Card>
          </TabsContent>

          <TabsContent value="runs">
            <Card>
              <CardContent className="pt-6">
                <Table>
                  <TableHeader>
                    <TableRow>
                      <TableHead>{tl('common.run')}</TableHead>
                      <TableHead>{tl('common.started')}</TableHead>
                      <TableHead>{tl('common.calls')}</TableHead>
                      <TableHead>{tl('common.input2')}</TableHead>
                      <TableHead>{tl('common.cacheHit')}</TableHead>
                      <TableHead>{tl('common.cost')}</TableHead>
                      <TableHead />
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {(summary?.by_run ?? []).map((r) => (
                      <TableRow key={r.session_id}>
                        <TableCell className="font-mono text-xs">
                          <button type="button" className="hover:underline" onClick={() => setSessionFilter(r.session_id)}>
                            {r.session_id}
                          </button>
                        </TableCell>
                        <TableCell className="text-xs">{r.first_ts?.slice(0, 16)}</TableCell>
                        <TableCell className="tabular-nums">{n(r.calls)}</TableCell>
                        <TableCell className="tabular-nums">{n(r.input_tokens)}</TableCell>
                        <TableCell className="tabular-nums">{pct(r.cache_hit_ratio)}</TableCell>
                        <TableCell className="tabular-nums">{usd(r.cost_usd)}</TableCell>
                        <TableCell className="text-right">
                          <Button size="sm" variant="ghost" title={tl('common.modelResolution')} onClick={() => openResolution(r.session_id)}>
                            <Route className="h-4 w-4" />
                          </Button>
                        </TableCell>
                      </TableRow>
                    ))}
                  </TableBody>
                </Table>
              </CardContent>
            </Card>
          </TabsContent>

          <TabsContent value="context">
            <Card>
              <CardHeader>
                <CardTitle>{tl('common.promptComposition')}</CardTitle>
                <CardDescription>
                  {tl('settingsLlmUsage.byteSizesPerPromptSection')}
                </CardDescription>
              </CardHeader>
              <CardContent className="space-y-6">
                {(context?.models ?? []).map((m) => (
                  <div key={m.model} className="space-y-2">
                    <div className="flex flex-wrap items-baseline gap-3">
                      <span className="font-mono text-sm">{m.model}</span>
                      <span className="text-xs text-muted-foreground">
                        {tl('settingsLlmUsage.callsInputP50P90Max', { calls: n(m.calls), input_p50: n(m.input_p50), input_p90: n(m.input_p90), input_max: n(m.input_max), cache_read_ratio: pct(m.cache_read_ratio), avg_tool_count: m.avg_tool_count, avg_message_count: m.avg_message_count })}
                      </span>
                    </div>
                    <div className="grid gap-1">
                      {context!.sections.map((s) => (
                        <div key={s} className="grid grid-cols-[10rem_1fr_6rem_6rem] items-center gap-2 text-xs">
                          <span>{SECTION_LABELS[s] ?? s}</span>
                          <Bar value={m.shares[s] ?? 0} max={1} />
                          <span className="tabular-nums">{pct(m.shares[s] ?? 0)}</span>
                          <span className="tabular-nums text-muted-foreground">{n(m.avg_bytes[s] ?? 0)} B</span>
                        </div>
                      ))}
                    </div>
                  </div>
                ))}
                {context && context.models.length === 0 && (
                  <p className="text-sm text-muted-foreground">{tl('settingsLlmUsage.noContextTelemetryInThis')}</p>
                )}
              </CardContent>
            </Card>
          </TabsContent>

          <TabsContent value="calls">
            <Card>
              <CardContent className="pt-6">
                <Table>
                  <TableHeader>
                    <TableRow>
                      <TableHead>{tl('common.time')}</TableHead>
                      <TableHead>{tl('settingsLlmUsage.taskAgent')}</TableHead>
                      <TableHead>{tl('common.model')}</TableHead>
                      <TableHead>{tl('settingsLlmUsage.inCachedOut')}</TableHead>
                      <TableHead>{tl('common.latency')}</TableHead>
                      <TableHead>{tl('common.cost')}</TableHead>
                      <TableHead>{tl('common.status')}</TableHead>
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {calls.map((c) => (
                      <TableRow key={c.id}>
                        <TableCell className="text-xs">{c.ts?.slice(5, 19).replace('T', ' ')}</TableCell>
                        <TableCell className="text-xs">{c.task}{c.agent ? ` · ${c.agent}` : ''}</TableCell>
                        <TableCell className="font-mono text-xs">{c.model}</TableCell>
                        <TableCell className="text-xs tabular-nums">
                          {n(c.input_tokens)} / {n(c.cache_read_tokens)} / {n(c.output_tokens)}
                        </TableCell>
                        <TableCell className="text-xs tabular-nums">{tl('settingsLlm.ms', { latency_ms: n(c.latency_ms) })}</TableCell>
                        <TableCell className="text-xs tabular-nums">{usd(c.cost_usd)}</TableCell>
                        <TableCell>
                          {c.status === 'ok' ? <Badge variant="outline">{tl('common.ok')}</Badge> : <Badge variant="destructive">{c.error_class ?? tl('common.error2')}</Badge>}
                        </TableCell>
                      </TableRow>
                    ))}
                  </TableBody>
                </Table>
              </CardContent>
            </Card>
          </TabsContent>

          <TabsContent value="records">
            <Card>
              <CardHeader>
                <div className="flex items-start justify-between gap-2">
                  <div className="space-y-1.5">
                    <CardTitle className="flex items-center gap-2"><FileText className="h-5 w-5" />{tl('common.callRecords')}</CardTitle>
                    <CardDescription>
                      {tl('settingsLlmUsage.redactedRequestResponseBodiesWritten')}
                    </CardDescription>
                  </div>
                  {!recordsError && (
                    <Button variant="outline" size="sm" onClick={() => { setPurgeAge('all'); setPurgeOpen(true); }}>
                      <Trash2 className="mr-2 h-4 w-4" /> {tl('llmRecordsPurge.button')}
                    </Button>
                  )}
                </div>
              </CardHeader>
              <CardContent>
                {recordsError ? (
                  <p className="text-sm text-muted-foreground">{recordsError}</p>
                ) : !records || records.length === 0 ? (
                  <p className="text-sm text-muted-foreground">{tl('common.noRecords')}</p>
                ) : (
                  <Table>
                    <TableHeader>
                      <TableRow>
                        <TableHead>{tl('common.time')}</TableHead>
                        <TableHead>{tl('common.run')}</TableHead>
                        <TableHead>{tl('common.task')}</TableHead>
                        <TableHead>{tl('common.model')}</TableHead>
                        <TableHead>{tl('common.size')}</TableHead>
                        <TableHead>{tl('common.status')}</TableHead>
                      </TableRow>
                    </TableHeader>
                    <TableBody>
                      {records.map((r) => (
                        <TableRow key={r.id} className="cursor-pointer" onClick={() => openRecord(r.id)}>
                          <TableCell className="text-xs">{r.ts?.slice(5, 19).replace('T', ' ')}</TableCell>
                          <TableCell className="font-mono text-xs">{r.session_id?.slice(0, 12)}</TableCell>
                          <TableCell className="text-xs">{r.task}</TableCell>
                          <TableCell className="font-mono text-xs">{r.model}</TableCell>
                          <TableCell className="text-xs">
                            {n(r.request_bytes)} / {n(r.response_bytes)} B{r.truncated ? ' (truncated)' : ''}
                          </TableCell>
                          <TableCell className="text-xs">{r.status}</TableCell>
                        </TableRow>
                      ))}
                    </TableBody>
                  </Table>
                )}
              </CardContent>
            </Card>
          </TabsContent>
        </Tabs>
      </div>

      <Dialog open={record !== null} onOpenChange={(o) => !o && setRecord(null)}>
        <DialogContent className="max-w-4xl max-h-[90vh] overflow-y-auto">
          <DialogHeader>
            <DialogTitle>{tl('common.callRecord')}</DialogTitle>
            <DialogDescription>
              {record?.model} · {record?.task} · {record?.ts}
              {record?.usage ? ' ' + tl('settingsLlmUsage.inOut', { input_tokens: n(record.usage.input_tokens), output_tokens: n(record.usage.output_tokens), cost_usd: usd(record.usage.cost_usd) }) : ''}
            </DialogDescription>
          </DialogHeader>
          <div className="space-y-3">
            <div>
              <div className="mb-1 text-xs font-medium">{tl('common.request')}</div>
              <pre className="max-h-96 overflow-auto rounded bg-muted p-2 text-xs whitespace-pre-wrap">{record?.request_body}</pre>
            </div>
            <div>
              <div className="mb-1 text-xs font-medium">{tl('common.response')}</div>
              <pre className="max-h-72 overflow-auto rounded bg-muted p-2 text-xs whitespace-pre-wrap">{record?.response_body}</pre>
            </div>
          </div>
        </DialogContent>
      </Dialog>

      <Dialog open={purgeOpen} onOpenChange={(o) => !purging && setPurgeOpen(o)}>
        <DialogContent className="max-w-md">
          <DialogHeader>
            <DialogTitle>{tl('llmRecordsPurge.title')}</DialogTitle>
            <DialogDescription>{tl('llmRecordsPurge.description')}</DialogDescription>
          </DialogHeader>
          <Select value={purgeAge} onValueChange={setPurgeAge}>
            <SelectTrigger aria-label={tl('llmRecordsPurge.which')}><SelectValue /></SelectTrigger>
            <SelectContent>
              <SelectItem value="all">{tl('llmRecordsPurge.all')}</SelectItem>
              {['7', '30', '90'].map((d) => (
                <SelectItem key={d} value={d}>{tl('llmRecordsPurge.olderThan', { days: d })}</SelectItem>
              ))}
            </SelectContent>
          </Select>
          <DialogFooter>
            <Button variant="outline" onClick={() => setPurgeOpen(false)} disabled={purging}>{tl('common.cancel')}</Button>
            <Button variant="destructive" onClick={purgeRecords} disabled={purging}>
              {purging && <Loader2 className="mr-2 h-4 w-4 animate-spin" />}
              {tl('llmRecordsPurge.confirm')}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      <Dialog open={resolution !== null} onOpenChange={(o) => !o && setResolution(null)}>
        <DialogContent className="max-w-3xl">
          <DialogHeader>
            <DialogTitle>{tl('common.modelResolution')}</DialogTitle>
            <DialogDescription>
              {resolution?.chain
                ? (resolution.chain.rotate ? tl('settingsLlmUsage.runChainProfilesRotating', { value: resolution.chain.profile_ids.join(' → ') }) : tl('settingsLlmUsage.runChainProfiles', { value: resolution.chain.profile_ids.join(' → ') }))
                : tl('settingsLlmUsage.noPerRunChainOrganization')}
            </DialogDescription>
          </DialogHeader>
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>{tl('common.task')}</TableHead>
                <TableHead>{tl('common.source')}</TableHead>
                <TableHead>{tl('common.chain')}</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {(resolution?.tasks ?? []).map((task) => (
                <TableRow key={task.task}>
                  <TableCell className="text-xs">{task.task}</TableCell>
                  <TableCell><Badge variant="outline">{task.source}</Badge></TableCell>
                  <TableCell className="font-mono text-xs">
                    {task.chain.map((c, i) => (
                      <span key={c.label} className={c.breaker_open ? 'text-red-500' : ''}>
                        {i > 0 ? ' → ' : ''}{c.name !== c.label ? `${c.name} (${c.model})` : c.label}
                      </span>
                    ))}
                  </TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
          {resolution && resolution.used.length > 0 && (
            <div className="text-xs text-muted-foreground">
              {tl('settingsLlmUsage.calledSoFar')}
              {resolution.used.map((u) => `${u.task ?? '?'}${u.agent ? `/${u.agent}` : ''} → ${u.model} ×${u.calls}${u.errors ? ` (${u.errors} err)` : ''}`).join(' · ')}
            </div>
          )}
        </DialogContent>
      </Dialog>
    </MainLayout>
  );
}
