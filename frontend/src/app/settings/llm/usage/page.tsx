'use client';

import { useCallback, useEffect, useState } from 'react';
import { BarChart3, FileText, Loader2, RefreshCw, Route } from 'lucide-react';

import { MainLayout } from '@/components/layout/MainLayout';
import { Header } from '@/components/layout/Header';
import { Badge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card';
import { Dialog, DialogContent, DialogDescription, DialogHeader, DialogTitle } from '@/components/ui/dialog';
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

const usd = (v: number) => `$${v.toFixed(v >= 1 ? 2 : 4)}`;
const pct = (v: number) => `${Math.round(v * 100)}%`;
const n = (v: number) => v.toLocaleString();

const SECTION_LABELS: Record<string, string> = {
  system_static_bytes: 'System (cached)',
  system_dynamic_bytes: 'System (per step)',
  tools_bytes: 'Tools',
  messages_user_bytes: 'User messages',
  messages_assistant_bytes: 'Assistant messages',
  messages_tool_bytes: 'Tool results',
  messages_other_bytes: 'Other',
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
      toast({ variant: 'destructive', title: 'Could not load usage', description: getApiErrorMessage(err) });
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
  }, [days, sessionFilter, toast]);

  useEffect(() => {
    load();
  }, [load]);

  const openRecord = async (id: number) => {
    try {
      setRecord(await api.getLlmRecord(id));
    } catch (err) {
      toast({ variant: 'destructive', title: 'Could not load record', description: getApiErrorMessage(err) });
    }
  };

  const openResolution = async (sessionId: string) => {
    try {
      setResolution(await api.getSessionLlmResolution(sessionId));
    } catch (err) {
      toast({ variant: 'destructive', title: 'Could not load resolution', description: getApiErrorMessage(err) });
    }
  };

  const t = summary?.totals;
  const maxDailyCost = Math.max(0, ...(summary?.daily.map((d) => d.cost_usd) ?? [0]));

  return (
    <MainLayout>
      <Header title="LLM usage" subtitle="Per-call tokens, cache hits, cost, errors and prompt composition" />

      <div className="p-6 space-y-6">
        <div className="flex flex-wrap items-center gap-2">
          <Select value={days} onValueChange={setDays}>
            <SelectTrigger className="w-36">
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              {['1', '7', '30', '90', '365'].map((d) => (
                <SelectItem key={d} value={d}>Last {d} day{d === '1' ? '' : 's'}</SelectItem>
              ))}
            </SelectContent>
          </Select>
          <Input className="w-80" placeholder="Filter by run (session id)" value={sessionFilter}
            onChange={(e) => setSessionFilter(e.target.value)} />
          <Button variant="outline" onClick={load} disabled={loading}>
            {loading ? <Loader2 className="h-4 w-4 animate-spin" /> : <RefreshCw className="h-4 w-4" />}
          </Button>
          <Button variant="ghost" asChild>
            <a href="/settings/llm">LLM profiles</a>
          </Button>
        </div>

        {t && (
          <div className="grid grid-cols-2 gap-3 md:grid-cols-6">
            <Tile label="Cost" value={usd(t.cost_usd)} />
            <Tile label="Calls" value={n(t.calls)} sub={t.errors ? `${n(t.errors)} errors` : undefined} />
            <Tile label="Input tokens" value={n(t.input_tokens)} />
            <Tile label="Output tokens" value={n(t.output_tokens)} />
            <Tile label="Cache hit ratio" value={pct(t.cache_hit_ratio)} sub={`${n(t.cache_read_tokens)} read · ${n(t.cache_write_tokens)} written`} />
            <Tile label="Avg latency" value={`${n(t.avg_latency_ms)} ms`} />
          </div>
        )}

        <Tabs defaultValue="daily">
          <TabsList>
            <TabsTrigger value="daily">Daily</TabsTrigger>
            <TabsTrigger value="models">Models</TabsTrigger>
            <TabsTrigger value="runs">Runs</TabsTrigger>
            <TabsTrigger value="context">Context</TabsTrigger>
            <TabsTrigger value="calls">Calls</TabsTrigger>
            <TabsTrigger value="records">Records</TabsTrigger>
          </TabsList>

          <TabsContent value="daily">
            <Card>
              <CardHeader>
                <CardTitle className="flex items-center gap-2"><BarChart3 className="h-5 w-5" />Daily</CardTitle>
              </CardHeader>
              <CardContent>
                <Table>
                  <TableHeader>
                    <TableRow>
                      <TableHead>Day (UTC)</TableHead>
                      <TableHead className="w-1/3">Cost</TableHead>
                      <TableHead>Calls</TableHead>
                      <TableHead>Input</TableHead>
                      <TableHead>Output</TableHead>
                      <TableHead>Cache hit</TableHead>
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
                      <TableHead>Model</TableHead>
                      <TableHead>Profile</TableHead>
                      <TableHead>Calls</TableHead>
                      <TableHead>Input</TableHead>
                      <TableHead>Output</TableHead>
                      <TableHead>Cache hit</TableHead>
                      <TableHead>Latency</TableHead>
                      <TableHead>Cost</TableHead>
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
                        <TableCell className="tabular-nums">{n(m.avg_latency_ms)} ms</TableCell>
                        <TableCell className="tabular-nums">{usd(m.cost_usd)}</TableCell>
                      </TableRow>
                    ))}
                  </TableBody>
                </Table>
                {summary && summary.errors.length > 0 && (
                  <div className="mt-4 flex flex-wrap gap-2">
                    {summary.errors.map((e) => (
                      <Badge key={e.error_class ?? 'none'} variant="destructive">{e.error_class ?? 'unknown'}: {e.count}</Badge>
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
                      <TableHead>Run</TableHead>
                      <TableHead>Started</TableHead>
                      <TableHead>Calls</TableHead>
                      <TableHead>Input</TableHead>
                      <TableHead>Cache hit</TableHead>
                      <TableHead>Cost</TableHead>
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
                          <Button size="sm" variant="ghost" title="Model resolution" onClick={() => openResolution(r.session_id)}>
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
                <CardTitle>Prompt composition</CardTitle>
                <CardDescription>
                  Byte sizes per prompt section (no content is stored) and each section&apos;s share of input tokens,
                  attributed per call by byte proportion.
                </CardDescription>
              </CardHeader>
              <CardContent className="space-y-6">
                {(context?.models ?? []).map((m) => (
                  <div key={m.model} className="space-y-2">
                    <div className="flex flex-wrap items-baseline gap-3">
                      <span className="font-mono text-sm">{m.model}</span>
                      <span className="text-xs text-muted-foreground">
                        {n(m.calls)} calls · input p50 {n(m.input_p50)} / p90 {n(m.input_p90)} / max {n(m.input_max)} ·
                        cache read {pct(m.cache_read_ratio)} · {m.avg_tool_count} tools · {m.avg_message_count} messages avg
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
                  <p className="text-sm text-muted-foreground">No context telemetry in this window.</p>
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
                      <TableHead>Time</TableHead>
                      <TableHead>Task / agent</TableHead>
                      <TableHead>Model</TableHead>
                      <TableHead>In / cached / out</TableHead>
                      <TableHead>Latency</TableHead>
                      <TableHead>Cost</TableHead>
                      <TableHead>Status</TableHead>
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
                        <TableCell className="text-xs tabular-nums">{n(c.latency_ms)} ms</TableCell>
                        <TableCell className="text-xs tabular-nums">{usd(c.cost_usd)}</TableCell>
                        <TableCell>
                          {c.status === 'ok' ? <Badge variant="outline">ok</Badge> : <Badge variant="destructive">{c.error_class ?? 'error'}</Badge>}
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
                <CardTitle className="flex items-center gap-2"><FileText className="h-5 w-5" />Call records</CardTitle>
                <CardDescription>
                  Redacted request/response bodies, written only while recording is on in LLM settings (admins only).
                </CardDescription>
              </CardHeader>
              <CardContent>
                {recordsError ? (
                  <p className="text-sm text-muted-foreground">{recordsError}</p>
                ) : !records || records.length === 0 ? (
                  <p className="text-sm text-muted-foreground">No records.</p>
                ) : (
                  <Table>
                    <TableHeader>
                      <TableRow>
                        <TableHead>Time</TableHead>
                        <TableHead>Run</TableHead>
                        <TableHead>Task</TableHead>
                        <TableHead>Model</TableHead>
                        <TableHead>Size</TableHead>
                        <TableHead>Status</TableHead>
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
            <DialogTitle>Call record</DialogTitle>
            <DialogDescription>
              {record?.model} · {record?.task} · {record?.ts}
              {record?.usage ? ` · ${n(record.usage.input_tokens)} in / ${n(record.usage.output_tokens)} out · ${usd(record.usage.cost_usd)}` : ''}
            </DialogDescription>
          </DialogHeader>
          <div className="space-y-3">
            <div>
              <div className="mb-1 text-xs font-medium">Request</div>
              <pre className="max-h-96 overflow-auto rounded bg-muted p-2 text-xs whitespace-pre-wrap">{record?.request_body}</pre>
            </div>
            <div>
              <div className="mb-1 text-xs font-medium">Response</div>
              <pre className="max-h-72 overflow-auto rounded bg-muted p-2 text-xs whitespace-pre-wrap">{record?.response_body}</pre>
            </div>
          </div>
        </DialogContent>
      </Dialog>

      <Dialog open={resolution !== null} onOpenChange={(o) => !o && setResolution(null)}>
        <DialogContent className="max-w-3xl">
          <DialogHeader>
            <DialogTitle>Model resolution</DialogTitle>
            <DialogDescription>
              {resolution?.chain
                ? `Run chain: profiles ${resolution.chain.profile_ids.join(' → ')}${resolution.chain.rotate ? ' (rotating)' : ''}`
                : 'No per-run chain; organization task routing applies.'}
            </DialogDescription>
          </DialogHeader>
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>Task</TableHead>
                <TableHead>Source</TableHead>
                <TableHead>Chain</TableHead>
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
              Called so far:{' '}
              {resolution.used.map((u) => `${u.task ?? '?'}${u.agent ? `/${u.agent}` : ''} → ${u.model} ×${u.calls}${u.errors ? ` (${u.errors} err)` : ''}`).join(' · ')}
            </div>
          )}
        </DialogContent>
      </Dialog>
    </MainLayout>
  );
}
