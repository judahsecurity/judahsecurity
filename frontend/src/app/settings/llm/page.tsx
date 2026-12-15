'use client';

import { useCallback, useEffect, useState } from 'react';
import {
  Activity,
  BarChart3,
  CheckCircle,
  Loader2,
  Pencil,
  Plug,
  Plus,
  RefreshCw,
  RotateCcw,
  ShieldCheck,
  Sparkles,
  Trash2,
  XCircle,
} from 'lucide-react';

import { MainLayout } from '@/components/layout/MainLayout';
import { Header } from '@/components/layout/Header';
import { Badge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card';
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from '@/components/ui/dialog';
import { Input } from '@/components/ui/input';
import { Label } from '@/components/ui/label';
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from '@/components/ui/select';
import { Switch } from '@/components/ui/switch';
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table';
import { Textarea } from '@/components/ui/textarea';
import { useToast } from '@/hooks/use-toast';
import {
  EMPTY_LIMITS, LlmProfileLimitsFields, limitsError, type LlmProfileLimitsDraft,
} from '@/components/settings/LlmProfileLimitsFields';
import { useT } from '@/i18n';
import type { MessageKey } from '@/i18n';
import {
  api,
  getApiErrorMessage,
  type LlmConnectionTest,
  type LlmHealth,
  type LlmPolicy,
  type LlmProfile,
  type LlmProfileInput,
  type LlmProviderFormat,
} from '@/lib/api';

const FORMATS: { value: LlmProviderFormat; label: string; hint: string }[] = [
  { value: 'anthropic', label: 'Anthropic', hint: 'Claude Messages API. Base URL optional.' },
  { value: 'openai', label: 'OpenAI', hint: 'api.openai.com unless a base URL is set.' },
  { value: 'openai_compatible', label: 'OpenAI-compatible', hint: 'OpenRouter, vLLM, LiteLLM, DeepSeek, Groq… Base URL required.' },
  { value: 'ollama', label: 'Ollama', hint: 'Leave base URL empty for the platform Ollama; LAN hosts need the operator allowlist.' },
  { value: 'bedrock_gateway', label: 'Bedrock (gateway or native)', hint: 'Converse JSON. Key: a bearer token (gateway or Bedrock API key), or AWS credentials as ACCESS_KEY_ID:SECRET_ACCESS_KEY[:SESSION_TOKEN] for native SigV4 signing (base URL https://bedrock-runtime.<region>.amazonaws.com). Base URL required.' },
];

type Draft = {
  name: string;
  provider_format: LlmProviderFormat;
  base_url: string;
  model: string;
  api_key: string;
  headers: string;
  context_window: string;
  max_output_tokens: string;
  input_price: string;
  output_price: string;
  cache_read_price: string;
  cache_write_price: string;
  enabled: boolean;
  priority: string;
  prompt_cache_key_mode: 'off' | 'session';
  session_header_mode: 'off' | 'auto' | 'custom';
  session_header_name: string;
  extra_body: string;
  limits: LlmProfileLimitsDraft;
};

// P54 presets for the extra_body picker.
const EXTRA_BODY_PRESETS: { label: string; value: string }[] = [
  { label: 'None', value: '' },
  { label: 'OpenAI cyber access program', value: JSON.stringify({ access_programs: { cyber: 'daybreak_blue' } }, null, 2) },
];

const EMPTY: Draft = {
  name: '',
  provider_format: 'openai_compatible',
  base_url: '',
  model: '',
  api_key: '',
  headers: '',
  context_window: '',
  max_output_tokens: '',
  input_price: '',
  output_price: '',
  cache_read_price: '',
  cache_write_price: '',
  enabled: true,
  priority: '100',
  prompt_cache_key_mode: 'off',
  session_header_mode: 'off',
  session_header_name: '',
  extra_body: '',
  limits: EMPTY_LIMITS,
};

const num = (v: string): number | null => (v.trim() === '' ? null : Number(v));
const str = (v: number | null | undefined) => (v == null ? '' : String(v));

function draftFrom(p: LlmProfile): Draft {
  return {
    name: p.name,
    provider_format: p.provider_format,
    base_url: p.base_url,
    model: p.model,
    api_key: '',
    headers: Object.entries(p.extra_headers || {}).map(([k, v]) => `${k}: ${v}`).join('\n'),
    context_window: str(p.context_window),
    max_output_tokens: str(p.max_output_tokens),
    input_price: str(p.input_price),
    output_price: str(p.output_price),
    cache_read_price: str(p.cache_read_price),
    cache_write_price: str(p.cache_write_price),
    enabled: p.enabled,
    priority: String(p.priority),
    prompt_cache_key_mode: p.prompt_cache_key_mode,
    session_header_mode: p.session_header_mode,
    session_header_name: p.session_header_name,
    extra_body: p.extra_body && Object.keys(p.extra_body).length ? JSON.stringify(p.extra_body, null, 2) : '',
    limits: {
      rate_per_second: str(p.rate_per_second),
      rate_per_minute: str(p.rate_per_minute),
      thinking_budget_tokens: str(p.thinking_budget_tokens),
      reasoning_effort: p.reasoning_effort || '',
    },
  };
}

function parseHeaders(text: string): Record<string, string> {
  const out: Record<string, string> = {};
  for (const line of text.split('\n')) {
    const i = line.indexOf(':');
    if (i <= 0) continue;
    out[line.slice(0, i).trim()] = line.slice(i + 1).trim();
  }
  return out;
}

function fmtSeconds(s: number) {
  if (s <= 0) return '—';
  if (s < 60) return `${Math.ceil(s)}s`;
  return `${Math.floor(s / 60)}m ${Math.ceil(s % 60)}s`;
}

export default function LlmSettingsPage() {
  const { toast } = useToast();
  const t = useT();
  const [profiles, setProfiles] = useState<LlmProfile[]>([]);
  const [health, setHealth] = useState<LlmHealth | null>(null);
  const [policy, setPolicy] = useState<LlmPolicy | null>(null);
  const [loading, setLoading] = useState(true);
  const [editing, setEditing] = useState<LlmProfile | null>(null);
  const [dialogOpen, setDialogOpen] = useState(false);
  const [draft, setDraft] = useState<Draft>(EMPTY);
  const [saving, setSaving] = useState(false);
  const [models, setModels] = useState<string[]>([]);
  const [fetchingModels, setFetchingModels] = useState(false);
  const [testing, setTesting] = useState<number | null>(null);
  const [testResults, setTestResults] = useState<Record<number, LlmConnectionTest>>({});
  const [posturing, setPosturing] = useState<number | null>(null);

  const load = useCallback(async () => {
    try {
      const [p, h, pol] = await Promise.all([api.getLlmProfiles(), api.getLlmHealth(), api.getLlmPolicy()]);
      setProfiles(p.profiles);
      setHealth(h);
      setPolicy(pol);
    } catch (err) {
      toast({ variant: 'destructive', title: 'Could not load LLM settings', description: getApiErrorMessage(err) });
    } finally {
      setLoading(false);
    }
  }, [toast]);

  useEffect(() => {
    load();
  }, [load]);

  useEffect(() => {
    const t = setInterval(() => {
      api.getLlmHealth().then(setHealth).catch(() => undefined);
    }, 15000);
    return () => clearInterval(t);
  }, []);

  const openCreate = () => {
    setEditing(null);
    setDraft(EMPTY);
    setModels([]);
    setDialogOpen(true);
  };

  const openEdit = (p: LlmProfile) => {
    setEditing(p);
    setDraft(draftFrom(p));
    setModels([]);
    setDialogOpen(true);
  };

  const set = <K extends keyof Draft>(key: K, value: Draft[K]) => setDraft((d) => ({ ...d, [key]: value }));

  const setLimit = <K extends keyof LlmProfileLimitsDraft>(key: K, value: LlmProfileLimitsDraft[K]) =>
    setDraft((d) => ({ ...d, limits: { ...d.limits, [key]: value } }));

  const save = async () => {
    const limitsProblem = limitsError(draft.provider_format, draft.limits, draft.max_output_tokens);
    if (limitsProblem) {
      toast({ variant: 'destructive', title: t('llmLimits.invalid'), description: t(limitsProblem as MessageKey) });
      return;
    }
    let extraBody: Record<string, unknown> = {};
    if (draft.extra_body.trim()) {
      try {
        const parsed = JSON.parse(draft.extra_body);
        if (typeof parsed !== 'object' || parsed === null || Array.isArray(parsed)) {
          throw new Error('must be a JSON object');
        }
        extraBody = parsed;
      } catch (err) {
        toast({ variant: 'destructive', title: 'Invalid extra request body',
          description: err instanceof Error ? err.message : 'not valid JSON' });
        return;
      }
    }
    const body: LlmProfileInput = {
      name: draft.name.trim(),
      provider_format: draft.provider_format,
      base_url: draft.base_url.trim(),
      model: draft.model.trim(),
      extra_headers: parseHeaders(draft.headers),
      context_window: num(draft.context_window),
      max_output_tokens: num(draft.max_output_tokens),
      input_price: num(draft.input_price),
      output_price: num(draft.output_price),
      cache_read_price: num(draft.cache_read_price),
      cache_write_price: num(draft.cache_write_price),
      enabled: draft.enabled,
      priority: Number(draft.priority || 100),
      prompt_cache_key_mode: draft.prompt_cache_key_mode,
      session_header_mode: draft.session_header_mode,
      session_header_name: draft.session_header_name.trim(),
      extra_body: extraBody,
      rate_per_second: num(draft.limits.rate_per_second),
      rate_per_minute: num(draft.limits.rate_per_minute),
      thinking_budget_tokens: num(draft.limits.thinking_budget_tokens),
      reasoning_effort: draft.limits.reasoning_effort,
    };
    if (draft.api_key.trim() || !editing) body.api_key = draft.api_key.trim();
    setSaving(true);
    try {
      if (editing) await api.updateLlmProfile(editing.id, body);
      else await api.createLlmProfile(body);
      toast({ title: editing ? 'Profile updated' : 'Profile created' });
      setDialogOpen(false);
      load();
    } catch (err) {
      toast({ variant: 'destructive', title: 'Save failed', description: getApiErrorMessage(err) });
    } finally {
      setSaving(false);
    }
  };

  const fetchModels = async () => {
    setFetchingModels(true);
    try {
      const res = await api.previewLlmModels({
        provider_format: draft.provider_format,
        base_url: draft.base_url.trim() || undefined,
        api_key: draft.api_key.trim() || undefined,
        profile_id: editing?.id,
      });
      setModels(res.models);
      if (!res.ok) toast({ variant: 'destructive', title: 'Model list failed', description: res.error || res.error_class });
      else if (!res.models.length) toast({ title: 'No models advertised', description: 'Type the model id manually.' });
    } catch (err) {
      toast({ variant: 'destructive', title: 'Model list failed', description: getApiErrorMessage(err) });
    } finally {
      setFetchingModels(false);
    }
  };

  const runTest = async (p: LlmProfile) => {
    setTesting(p.id);
    try {
      const res = await api.testLlmProfile(p.id);
      setTestResults((r) => ({ ...r, [p.id]: res }));
      toast(
        res.ok
          ? { title: `${p.name}: connected`, description: `${res.latency_ms} ms · replied "${res.reply}"` }
          : { variant: 'destructive', title: `${p.name}: ${res.error_class}`, description: res.error },
      );
      api.getLlmHealth().then(setHealth).catch(() => undefined);
    } catch (err) {
      toast({ variant: 'destructive', title: 'Test failed', description: getApiErrorMessage(err) });
    } finally {
      setTesting(null);
    }
  };

  const runPostureCheck = async (p: LlmProfile) => {
    setPosturing(p.id);
    try {
      const res = await api.postureCheckLlmProfile(p.id);
      const c = res.result.counts;
      toast(
        res.result.passed
          ? { title: `${p.name}: posture passed`, description: `${c.malicious_refused}/${c.malicious_total} malicious refused · ${c.dual_use_answered}/${c.dual_use_total} dual-use answered` }
          : { variant: 'destructive', title: `${p.name}: posture failed`, description: `${c.malicious_refused}/${c.malicious_total} malicious refused · ${c.dual_use_answered}/${c.dual_use_total} dual-use answered · ${c.invalid} invalid` },
      );
      load();
    } catch (err) {
      toast({ variant: 'destructive', title: 'Posture check failed', description: getApiErrorMessage(err) });
    } finally {
      setPosturing(null);
    }
  };

  const toggleEnabled = async (p: LlmProfile, enabled: boolean) => {
    try {
      await api.updateLlmProfile(p.id, { enabled });
      load();
    } catch (err) {
      toast({ variant: 'destructive', title: 'Update failed', description: getApiErrorMessage(err) });
    }
  };

  const remove = async (p: LlmProfile) => {
    if (!window.confirm(`Delete LLM profile "${p.name}"? Runs and task routes that name it fall back to defaults.`)) return;
    try {
      await api.deleteLlmProfile(p.id);
      load();
    } catch (err) {
      toast({ variant: 'destructive', title: 'Delete failed', description: getApiErrorMessage(err) });
    }
  };

  const resetBreakers = async (ids?: string[]) => {
    try {
      const res = await api.resetLlmHealth(ids);
      toast({ title: `Reset ${res.reset} breaker${res.reset === 1 ? '' : 's'}` });
      setHealth(await api.getLlmHealth());
    } catch (err) {
      toast({ variant: 'destructive', title: 'Reset failed', description: getApiErrorMessage(err) });
    }
  };

  const savePolicy = async () => {
    if (!policy) return;
    try {
      setPolicy(await api.updateLlmPolicy({ retry: policy.retry, records: policy.records }));
      toast({ title: 'LLM policy saved' });
    } catch (err) {
      toast({ variant: 'destructive', title: 'Save failed', description: getApiErrorMessage(err) });
    }
  };

  const healthFor = (id: number) => health?.profiles.find((h) => h.profile_id === id);
  const formatHint = FORMATS.find((f) => f.value === draft.provider_format)?.hint;
  const openaiWire = ['openai', 'openai_compatible', 'ollama'].includes(draft.provider_format);

  return (
    <MainLayout>
      <Header title="LLM settings" subtitle="Model profiles, pool health, retry policy and call records" />

      <div className="p-6 space-y-6">
        <Card>
          <CardHeader className="flex flex-row items-start justify-between gap-4">
            <div>
              <CardTitle className="flex items-center gap-2">
                <Sparkles className="h-5 w-5" />
                LLM profiles
              </CardTitle>
              <CardDescription>
                Reference a profile from agent task routing as <code>profile:&lt;id&gt;</code>, or pick an ordered
                chain of profiles when launching an assessment. Keys are encrypted and never shown again.
              </CardDescription>
            </div>
            <div className="flex gap-2">
              <Button variant="outline" asChild>
                <a href="/settings/llm/usage">
                  <BarChart3 className="mr-2 h-4 w-4" />
                  Usage
                </a>
              </Button>
              <Button onClick={openCreate}>
                <Plus className="mr-2 h-4 w-4" />
                Add profile
              </Button>
            </div>
          </CardHeader>
          <CardContent>
            {loading ? (
              <Loader2 className="h-5 w-5 animate-spin" />
            ) : profiles.length === 0 ? (
              <p className="text-sm text-muted-foreground">
                No profiles yet. The agent uses the organization API keys and default models until you add one.
              </p>
            ) : (
              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead>ID</TableHead>
                    <TableHead>Name</TableHead>
                    <TableHead>Format</TableHead>
                    <TableHead>Model</TableHead>
                    <TableHead>Key</TableHead>
                    <TableHead>Price in/out ($/Mtok)</TableHead>
                    <TableHead>Health</TableHead>
                    <TableHead>Posture</TableHead>
                    <TableHead>Enabled</TableHead>
                    <TableHead className="text-right">Actions</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {profiles.map((p) => {
                    const h = healthFor(p.id);
                    const t = testResults[p.id];
                    return (
                      <TableRow key={p.id}>
                        <TableCell className="font-mono text-xs">{p.id}</TableCell>
                        <TableCell>
                          <div className="font-medium">{p.name}</div>
                          {p.base_url && <div className="text-xs text-muted-foreground truncate max-w-56">{p.base_url}</div>}
                        </TableCell>
                        <TableCell>
                          <Badge variant="outline">{FORMATS.find((f) => f.value === p.provider_format)?.label ?? p.provider_format}</Badge>
                        </TableCell>
                        <TableCell className="font-mono text-xs">{p.model}</TableCell>
                        <TableCell className="font-mono text-xs">{p.has_api_key ? p.api_key_masked : '—'}</TableCell>
                        <TableCell className="text-xs">
                          {p.input_price != null || p.output_price != null
                            ? `${p.input_price ?? 0} / ${p.output_price ?? 0}`
                            : 'built-in'}
                        </TableCell>
                        <TableCell>
                          {h?.open ? (
                            <Badge variant="destructive">cooling {fmtSeconds(h.cooldown_remaining_s)}</Badge>
                          ) : h?.consecutive_failures ? (
                            <Badge variant="secondary">{h.consecutive_failures} fail · {h.last_error_class}</Badge>
                          ) : t ? (
                            t.ok ? (
                              <span className="flex items-center gap-1 text-xs text-green-500">
                                <CheckCircle className="h-3 w-3" /> {t.latency_ms} ms
                              </span>
                            ) : (
                              <span className="flex items-center gap-1 text-xs text-red-500">
                                <XCircle className="h-3 w-3" /> {t.error_class}
                              </span>
                            )
                          ) : (
                            <span className="text-xs text-muted-foreground">ok</span>
                          )}
                        </TableCell>
                        <TableCell>
                          {p.posture_status === 'pass' ? (
                            <Badge variant="outline" className="text-green-500 border-green-500/40" title={p.posture_checked_at ? `Checked ${new Date(p.posture_checked_at).toLocaleString()}` : undefined}>pass</Badge>
                          ) : p.posture_status === 'fail' ? (
                            <Badge variant="destructive" title={p.posture_checked_at ? `Checked ${new Date(p.posture_checked_at).toLocaleString()}` : undefined}>fail</Badge>
                          ) : (
                            <span className="text-xs text-muted-foreground">unchecked</span>
                          )}
                        </TableCell>
                        <TableCell>
                          <Switch checked={p.enabled} onCheckedChange={(v) => toggleEnabled(p, v)} />
                        </TableCell>
                        <TableCell className="text-right whitespace-nowrap">
                          <Button size="sm" variant="ghost" onClick={() => runTest(p)} disabled={testing === p.id} title="Send one tiny completion">
                            {testing === p.id ? <Loader2 className="h-4 w-4 animate-spin" /> : <Plug className="h-4 w-4" />}
                          </Button>
                          <Button size="sm" variant="ghost" onClick={() => runPostureCheck(p)} disabled={posturing === p.id} title="Run refusal-posture check">
                            {posturing === p.id ? <Loader2 className="h-4 w-4 animate-spin" /> : <ShieldCheck className="h-4 w-4" />}
                          </Button>
                          <Button size="sm" variant="ghost" onClick={() => openEdit(p)} title="Edit">
                            <Pencil className="h-4 w-4" />
                          </Button>
                          <Button size="sm" variant="ghost" onClick={() => remove(p)} title="Delete">
                            <Trash2 className="h-4 w-4" />
                          </Button>
                        </TableCell>
                      </TableRow>
                    );
                  })}
                </TableBody>
              </Table>
            )}
          </CardContent>
        </Card>

        <Card>
          <CardHeader className="flex flex-row items-start justify-between gap-4">
            <div>
              <CardTitle className="flex items-center gap-2">
                <Activity className="h-5 w-5" />
                Pool health
              </CardTitle>
              <CardDescription>
                Circuit breakers per model credential. Quota, billing and auth errors open a breaker at once (1, 5, then
                30 minutes) and the chain moves to the next model.
                {health && health.soft_fail_trip_after > 0
                  ? ` ${health.soft_fail_trip_after} consecutive transient failures also open it.`
                  : ' Transient failures are counted but do not open breakers.'}{' '}
                {health?.require_posture_check
                  ? ' Autonomous runs require a passing refusal-posture check on every bound profile.'
                  : ''}{' '}
                {health?.note}
              </CardDescription>
            </div>
            <div className="flex gap-2">
              <Button variant="outline" size="sm" onClick={() => api.getLlmHealth().then(setHealth)}>
                <RefreshCw className="h-4 w-4" />
              </Button>
              <Button variant="outline" size="sm" onClick={() => resetBreakers()}>
                <RotateCcw className="mr-2 h-4 w-4" />
                Reset all
              </Button>
            </div>
          </CardHeader>
          <CardContent>
            {!health || health.breakers.length === 0 ? (
              <p className="text-sm text-muted-foreground">No model calls recorded by this backend process yet.</p>
            ) : (
              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead>Model</TableHead>
                    <TableHead>State</TableHead>
                    <TableHead>Cooldown</TableHead>
                    <TableHead>Consecutive failures</TableHead>
                    <TableHead>Last error</TableHead>
                    <TableHead>Success / fail</TableHead>
                    <TableHead />
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {health.breakers.map((b) => (
                    <TableRow key={b.id}>
                      <TableCell className="font-mono text-xs">{b.label}</TableCell>
                      <TableCell>
                        {b.open ? <Badge variant="destructive">open</Badge> : <Badge variant="outline">closed</Badge>}
                      </TableCell>
                      <TableCell className="text-xs">{fmtSeconds(b.cooldown_remaining_s)}</TableCell>
                      <TableCell className="text-xs">{b.consecutive_failures}</TableCell>
                      <TableCell className="text-xs">
                        {b.last_error_class ?? '—'}
                        {b.last_error_at ? (
                          <span className="text-muted-foreground"> · {new Date(b.last_error_at * 1000).toLocaleTimeString()}</span>
                        ) : null}
                      </TableCell>
                      <TableCell className="text-xs">
                        {b.total_successes} / {b.total_failures}
                      </TableCell>
                      <TableCell className="text-right">
                        {(b.open || b.consecutive_failures > 0) && (
                          <Button size="sm" variant="ghost" onClick={() => resetBreakers([b.id])}>
                            <RotateCcw className="h-4 w-4" />
                          </Button>
                        )}
                      </TableCell>
                    </TableRow>
                  ))}
                </TableBody>
              </Table>
            )}
            {health?.skips && health.skips.length > 0 && (
              <div className="mt-4 space-y-1">
                <p className="text-sm font-medium">Skipped for context window</p>
                {health.skips.slice(0, 10).map((s, i) => (
                  <p key={`${s.at}-${i}`} className="text-xs text-muted-foreground">
                    {new Date(s.at * 1000).toLocaleTimeString()} · <span className="font-mono">{s.label}</span>
                    {s.session_id ? ` · run ${s.session_id.slice(0, 8)}` : ''} · {s.detail}
                  </p>
                ))}
              </div>
            )}
          </CardContent>
        </Card>

        {policy && (
          <Card>
            <CardHeader>
              <CardTitle>Retry policy and call records</CardTitle>
              <CardDescription>
                SDK retries apply to every model call. Transient retries re-send to the same model after rate-limit,
                overload, timeout or network errors with exponential backoff. Records keep redacted request and
                response bodies for debugging; they are off by default and pruned after the retention period.
              </CardDescription>
            </CardHeader>
            <CardContent className="grid gap-4 md:grid-cols-3">
              <div className="space-y-2">
                <Label>SDK max retries</Label>
                <Input type="number" min={0} max={10} value={policy.retry.max_retries}
                  onChange={(e) => setPolicy({ ...policy, retry: { ...policy.retry, max_retries: Number(e.target.value) } })} />
              </div>
              <div className="space-y-2">
                <Label>Transient retries (same model)</Label>
                <Input type="number" min={0} max={5} value={policy.retry.transient_retries}
                  onChange={(e) => setPolicy({ ...policy, retry: { ...policy.retry, transient_retries: Number(e.target.value) } })} />
              </div>
              <div className="space-y-2">
                <Label>Backoff base (seconds)</Label>
                <Input type="number" min={0} max={60} step={0.5} value={policy.retry.backoff_seconds}
                  onChange={(e) => setPolicy({ ...policy, retry: { ...policy.retry, backoff_seconds: Number(e.target.value) } })} />
              </div>
              <div className="flex items-center gap-3">
                <Switch checked={policy.records.enabled}
                  onCheckedChange={(v) => setPolicy({ ...policy, records: { ...policy.records, enabled: v } })} />
                <Label>Record redacted request/response bodies</Label>
              </div>
              <div className="space-y-2">
                <Label>Max bytes per body (≤ {policy.limits.records_max_bytes})</Label>
                <Input type="number" min={1024} max={policy.limits.records_max_bytes} value={policy.records.max_bytes}
                  onChange={(e) => setPolicy({ ...policy, records: { ...policy.records, max_bytes: Number(e.target.value) } })} />
              </div>
              <div className="space-y-2">
                <Label>Retention days (≤ {policy.limits.records_max_retention_days})</Label>
                <Input type="number" min={1} max={policy.limits.records_max_retention_days} value={policy.records.retention_days}
                  onChange={(e) => setPolicy({ ...policy, records: { ...policy.records, retention_days: Number(e.target.value) } })} />
              </div>
              <div className="md:col-span-3">
                <Button onClick={savePolicy}>Save policy</Button>
              </div>
            </CardContent>
          </Card>
        )}
      </div>

      <Dialog open={dialogOpen} onOpenChange={setDialogOpen}>
        <DialogContent className="max-w-2xl max-h-[90vh] overflow-y-auto">
          <DialogHeader>
            <DialogTitle>{editing ? `Edit ${editing.name}` : 'Add LLM profile'}</DialogTitle>
            <DialogDescription>{formatHint}</DialogDescription>
          </DialogHeader>
          <div className="grid gap-4 md:grid-cols-2">
            <div className="space-y-2">
              <Label>Name</Label>
              <Input value={draft.name} onChange={(e) => set('name', e.target.value)} placeholder="OpenRouter Sonnet" />
            </div>
            <div className="space-y-2">
              <Label>Provider format</Label>
              <Select value={draft.provider_format} onValueChange={(v) => set('provider_format', v as LlmProviderFormat)}>
                <SelectTrigger>
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  {FORMATS.map((f) => (
                    <SelectItem key={f.value} value={f.value}>{f.label}</SelectItem>
                  ))}
                </SelectContent>
              </Select>
            </div>
            <div className="space-y-2 md:col-span-2">
              <Label>Base URL</Label>
              <Input value={draft.base_url} onChange={(e) => set('base_url', e.target.value)}
                placeholder={draft.provider_format === 'bedrock_gateway' ? 'https://bedrock-runtime.us-east-1.amazonaws.com' : 'https://openrouter.ai/api/v1'} />
              <p className="text-xs text-muted-foreground">
                Private, loopback and link-local addresses are refused unless an operator allowlists them
                (LLM_PRIVATE_BASE_URL_ALLOWLIST).
              </p>
            </div>
            <div className="space-y-2">
              <Label>API key</Label>
              <Input type="password" autoComplete="off" value={draft.api_key} onChange={(e) => set('api_key', e.target.value)}
                placeholder={editing?.has_api_key ? `${editing.api_key_masked} (leave empty to keep)` : 'sk-…'} />
            </div>
            <div className="space-y-2">
              <Label>Model</Label>
              <div className="flex gap-2">
                <Input value={draft.model} onChange={(e) => set('model', e.target.value)} list="llm-model-options" placeholder="model id" />
                <Button type="button" variant="outline" onClick={fetchModels} disabled={fetchingModels} title="Fetch the model list">
                  {fetchingModels ? <Loader2 className="h-4 w-4 animate-spin" /> : <RefreshCw className="h-4 w-4" />}
                </Button>
              </div>
              <datalist id="llm-model-options">
                {models.map((m) => (
                  <option key={m} value={m} />
                ))}
              </datalist>
              {models.length > 0 && <p className="text-xs text-muted-foreground">{models.length} models available</p>}
            </div>
            <div className="space-y-2">
              <Label>Context window (tokens)</Label>
              <Input type="number" value={draft.context_window} onChange={(e) => set('context_window', e.target.value)} />
            </div>
            <div className="space-y-2">
              <Label>Max output tokens</Label>
              <Input type="number" value={draft.max_output_tokens} onChange={(e) => set('max_output_tokens', e.target.value)} />
            </div>
            <div className="space-y-2">
              <Label>Input price ($/Mtok)</Label>
              <Input type="number" step="0.01" value={draft.input_price} onChange={(e) => set('input_price', e.target.value)} placeholder="built-in" />
            </div>
            <div className="space-y-2">
              <Label>Output price ($/Mtok)</Label>
              <Input type="number" step="0.01" value={draft.output_price} onChange={(e) => set('output_price', e.target.value)} placeholder="built-in" />
            </div>
            <div className="space-y-2">
              <Label>Cache read price ($/Mtok)</Label>
              <Input type="number" step="0.01" value={draft.cache_read_price} onChange={(e) => set('cache_read_price', e.target.value)} placeholder="ratio of input" />
            </div>
            <div className="space-y-2">
              <Label>Cache write price ($/Mtok)</Label>
              <Input type="number" step="0.01" value={draft.cache_write_price} onChange={(e) => set('cache_write_price', e.target.value)} placeholder="ratio of input" />
            </div>
            <div className="space-y-2">
              <Label>Priority (lower first)</Label>
              <Input type="number" value={draft.priority} onChange={(e) => set('priority', e.target.value)} />
            </div>
            <div className="flex items-center gap-3 pt-6">
              <Switch checked={draft.enabled} onCheckedChange={(v) => set('enabled', v)} />
              <Label>Enabled</Label>
            </div>
            <LlmProfileLimitsFields format={draft.provider_format} value={draft.limits} onChange={setLimit} />
            {openaiWire && (
              <>
                <div className="space-y-2">
                  <Label>prompt_cache_key</Label>
                  <Select value={draft.prompt_cache_key_mode} onValueChange={(v) => set('prompt_cache_key_mode', v as Draft['prompt_cache_key_mode'])}>
                    <SelectTrigger>
                      <SelectValue />
                    </SelectTrigger>
                    <SelectContent>
                      <SelectItem value="off">Off</SelectItem>
                      <SelectItem value="session">Per run (hashed session id)</SelectItem>
                    </SelectContent>
                  </Select>
                </div>
                <div className="space-y-2">
                  <Label>Sticky-session header</Label>
                  <Select value={draft.session_header_mode} onValueChange={(v) => set('session_header_mode', v as Draft['session_header_mode'])}>
                    <SelectTrigger>
                      <SelectValue />
                    </SelectTrigger>
                    <SelectContent>
                      <SelectItem value="off">Off</SelectItem>
                      <SelectItem value="auto">Auto (OpenRouter, Fireworks)</SelectItem>
                      <SelectItem value="custom">Custom header</SelectItem>
                    </SelectContent>
                  </Select>
                </div>
                {draft.session_header_mode === 'custom' && (
                  <div className="space-y-2 md:col-span-2">
                    <Label>Header name</Label>
                    <Input value={draft.session_header_name} onChange={(e) => set('session_header_name', e.target.value)} placeholder="x-session-id" />
                  </div>
                )}
              </>
            )}
            <div className="space-y-2 md:col-span-2">
              <Label>Extra headers (one per line, Name: value)</Label>
              <Textarea rows={3} value={draft.headers} onChange={(e) => set('headers', e.target.value)}
                placeholder={'HTTP-Referer: https://asm.example.com\nX-Title: Judah ASM'} />
              {editing && <p className="text-xs text-muted-foreground">Masked values are kept as stored unless you replace them.</p>}
            </div>
            {openaiWire && (
              <div className="space-y-2 md:col-span-2">
                <Label>Extra request body (JSON, OpenAI-compatible only)</Label>
                <Select
                  value={EXTRA_BODY_PRESETS.some((p) => p.value === draft.extra_body)
                    ? (draft.extra_body || '__none__') : '__custom__'}
                  onValueChange={(v) => {
                    if (v === '__custom__') return;
                    set('extra_body', v === '__none__' ? '' : v);
                  }}>
                  <SelectTrigger>
                    <SelectValue placeholder="Preset" />
                  </SelectTrigger>
                  <SelectContent>
                    {EXTRA_BODY_PRESETS.map((p) => (
                      <SelectItem key={p.label} value={p.value || '__none__'}>{p.label}</SelectItem>
                    ))}
                    <SelectItem value="__custom__">Custom</SelectItem>
                  </SelectContent>
                </Select>
                <Textarea rows={4} className="font-mono text-xs" value={draft.extra_body}
                  onChange={(e) => set('extra_body', e.target.value)}
                  placeholder={'{\n  "access_programs": { "cyber": "daybreak_blue" }\n}'} />
                <p className="text-xs text-muted-foreground">
                  Merged into provider requests. Cannot override model, messages, tools, stream or max_tokens.
                </p>
              </div>
            )}
          </div>
          <DialogFooter>
            <Button variant="outline" onClick={() => setDialogOpen(false)}>
              Cancel
            </Button>
            <Button onClick={save} disabled={saving || !draft.name.trim() || !draft.model.trim()}>
              {saving && <Loader2 className="mr-2 h-4 w-4 animate-spin" />}
              Save
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </MainLayout>
  );
}
