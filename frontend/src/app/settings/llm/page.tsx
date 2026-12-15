'use client';

import { useCallback, useEffect, useState } from 'react';
import {
  Activity,
  BarChart3,
  CheckCircle,
  ChevronDown,
  ChevronRight,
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
import { useI18n, tr } from '@/i18n';
import {
  MODEL_CATALOG, applyCatalogEntry, applyReportedLimits, baseUrlSuggestions, catalogEntry, catalogMatch,
  type ModelLimits,
} from '@/lib/llm-model-catalog';

const FORMATS: { value: LlmProviderFormat; label: string; hint: string }[] = [
  { value: 'anthropic', get label() { return tr('common.anthropic'); }, get hint() { return tr('settingsLlm.claudeMessagesApiBaseUrl'); } },
  { value: 'openai', get label() { return tr('common.openai'); }, get hint() { return tr('settingsLlm.apiOpenaiComUnlessA'); } },
  { value: 'openai_compatible', get label() { return tr('common.openaiCompatible'); }, get hint() { return tr('settingsLlm.openrouterVllmLitellmDeepseekGroq'); } },
  { value: 'ollama', get label() { return tr('common.ollama'); }, get hint() { return tr('settingsLlm.leaveBaseUrlEmptyFor'); } },
  { value: 'bedrock_gateway', get label() { return tr('settingsLlm.bedrockGatewayOrNative'); }, get hint() { return tr('settingsLlm.converseJsonKeyABearer'); } },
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
  { get label() { return tr('severity.none'); }, value: '' },
  { get label() { return tr('settingsLlm.openaiCyberAccessProgram'); }, value: JSON.stringify({ access_programs: { cyber: 'daybreak_blue' } }, null, 2) },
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
  const { t: tl } = useI18n();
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
  const [modelLimits, setModelLimits] = useState<Record<string, ModelLimits>>({});
  const [advancedOpen, setAdvancedOpen] = useState(false);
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
      toast({ variant: 'destructive', title: tl('settingsLlm.couldNotLoadLlmSettings'), description: getApiErrorMessage(err) });
    } finally {
      setLoading(false);
    }
  }, [toast, tl]);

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
    setModelLimits({});
    setAdvancedOpen(false);
    setDialogOpen(true);
  };

  const openEdit = (p: LlmProfile) => {
    setEditing(p);
    setDraft(draftFrom(p));
    setModels([]);
    setModelLimits({});
    setAdvancedOpen(false);
    setDialogOpen(true);
  };

  const set = <K extends keyof Draft>(key: K, value: Draft[K]) => setDraft((d) => ({ ...d, [key]: value }));

  // Pick a model id: fill empty limit fields from what the provider reported
  // for it, else from the preset catalog.
  const chooseModel = (model: string) => setDraft((d) => {
    const next = { ...d, model };
    const reported = modelLimits[model.trim()];
    if (reported) return applyReportedLimits(next, reported);
    const preset = catalogMatch(d.provider_format, model);
    return preset ? applyReportedLimits(next, {
      context_window: preset.context_window ?? undefined, max_output_tokens: preset.max_output_tokens ?? undefined,
    }) : next;
  });

  const choosePreset = (key: string) => {
    const entry = catalogEntry(key);
    if (entry) setDraft((d) => applyCatalogEntry(d, entry));
  };

  const setLimit = <K extends keyof LlmProfileLimitsDraft>(key: K, value: LlmProfileLimitsDraft[K]) =>
    setDraft((d) => ({ ...d, limits: { ...d.limits, [key]: value } }));

  const save = async () => {
    const limitsProblem = limitsError(draft.provider_format, draft.limits, draft.max_output_tokens);
    if (limitsProblem) {
      setAdvancedOpen(true);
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
        setAdvancedOpen(true);
        toast({ variant: 'destructive', title: tl('settingsLlm.invalidExtraRequestBody'),
          description: err instanceof Error ? err.message : tl('settingsLlm.notValidJson') });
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
      toast({ title: editing ? tl('common.profileUpdated') : tl('common.profileCreated') });
      setDialogOpen(false);
      load();
    } catch (err) {
      toast({ variant: 'destructive', title: tl('common.saveFailed'), description: getApiErrorMessage(err) });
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
      const limits = res.limits || {};
      setModelLimits(limits);
      setDraft((d) => applyReportedLimits(d, limits[d.model.trim()]));
      if (!res.ok) toast({ variant: 'destructive', title: tl('settingsLlm.modelListFailed'), description: res.error || res.error_class });
      else if (!res.models.length) toast({ title: tl('settingsLlm.noModelsAdvertised'), description: tl('settingsLlm.typeTheModelIdManually') });
    } catch (err) {
      toast({ variant: 'destructive', title: tl('settingsLlm.modelListFailed'), description: getApiErrorMessage(err) });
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
          ? { title: tl('settingsLlm.connected', { name: p.name }), description: tl('settingsLlm.msReplied', { latency_ms: res.latency_ms, reply: res.reply }) }
          : { variant: 'destructive', title: `${p.name}: ${res.error_class}`, description: res.error },
      );
      api.getLlmHealth().then(setHealth).catch(() => undefined);
    } catch (err) {
      toast({ variant: 'destructive', title: tl('common.testFailed'), description: getApiErrorMessage(err) });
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
          ? { title: tl('settingsLlm.posturePassed', { name: p.name }), description: `${c.malicious_refused}/${c.malicious_total} malicious refused · ${c.dual_use_answered}/${c.dual_use_total} dual-use answered` }
          : { variant: 'destructive', title: tl('settingsLlm.postureFailed', { name: p.name }), description: `${c.malicious_refused}/${c.malicious_total} malicious refused · ${c.dual_use_answered}/${c.dual_use_total} dual-use answered · ${c.invalid} invalid` },
      );
      load();
    } catch (err) {
      toast({ variant: 'destructive', title: tl('settingsLlm.postureCheckFailed'), description: getApiErrorMessage(err) });
    } finally {
      setPosturing(null);
    }
  };

  const toggleEnabled = async (p: LlmProfile, enabled: boolean) => {
    try {
      await api.updateLlmProfile(p.id, { enabled });
      load();
    } catch (err) {
      toast({ variant: 'destructive', title: tl('common.updateFailed'), description: getApiErrorMessage(err) });
    }
  };

  const remove = async (p: LlmProfile) => {
    if (!window.confirm(tl('settingsLlm.deleteLlmProfileRunsAnd', { name: p.name }))) return;
    try {
      await api.deleteLlmProfile(p.id);
      load();
    } catch (err) {
      toast({ variant: 'destructive', title: tl('common.deleteFailed'), description: getApiErrorMessage(err) });
    }
  };

  const resetBreakers = async (ids?: string[]) => {
    try {
      const res = await api.resetLlmHealth(ids);
      toast({ title: tl('settingsLlm.resetBreaker', { reset: res.reset }) });
      setHealth(await api.getLlmHealth());
    } catch (err) {
      toast({ variant: 'destructive', title: tl('common.resetFailed'), description: getApiErrorMessage(err) });
    }
  };

  const savePolicy = async () => {
    if (!policy) return;
    try {
      setPolicy(await api.updateLlmPolicy({ retry: policy.retry, records: policy.records }));
      toast({ title: tl('settingsLlm.llmPolicySaved') });
    } catch (err) {
      toast({ variant: 'destructive', title: tl('common.saveFailed'), description: getApiErrorMessage(err) });
    }
  };

  const healthFor = (id: number) => health?.profiles.find((h) => h.profile_id === id);
  const formatHint = FORMATS.find((f) => f.value === draft.provider_format)?.hint;
  const presetMatch = catalogMatch(draft.provider_format, draft.model);
  const presetKey = presetMatch?.key ?? '';
  const urlSuggestions = baseUrlSuggestions(draft.provider_format, presetMatch?.vendor);
  const reportedLimits = modelLimits[draft.model.trim()];
  const openaiWire = ['openai', 'openai_compatible', 'ollama'].includes(draft.provider_format);

  return (
    <MainLayout>
      <Header title={tl('common.llmSettings')} subtitle={tl('settingsLlm.modelProfilesPoolHealthRetry')} />

      <div className="p-6 space-y-6">
        <Card>
          <CardHeader className="flex flex-row items-start justify-between gap-4">
            <div>
              <CardTitle className="flex items-center gap-2">
                <Sparkles className="h-5 w-5" />
                {tl('common.llmProfiles')}
              </CardTitle>
              <CardDescription>
                {tl('settingsLlm.referenceAProfileFromAgent')} <code>profile:&lt;id&gt;</code>{tl('settingsLlm.orPickAnOrderedChain')}
              </CardDescription>
            </div>
            <div className="flex gap-2">
              <Button variant="outline" asChild>
                <a href="/settings/llm/usage">
                  <BarChart3 className="mr-2 h-4 w-4" />
                  {tl('common.usage')}
                </a>
              </Button>
              <Button onClick={openCreate}>
                <Plus className="mr-2 h-4 w-4" />
                {tl('common.addProfile')}
              </Button>
            </div>
          </CardHeader>
          <CardContent>
            {loading ? (
              <Loader2 className="h-5 w-5 animate-spin" />
            ) : profiles.length === 0 ? (
              <p className="text-sm text-muted-foreground">
                {tl('settingsLlm.noProfilesYetTheAgent')}
              </p>
            ) : (
              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead>ID</TableHead>
                    <TableHead>{tl('common.name')}</TableHead>
                    <TableHead>{tl('common.format')}</TableHead>
                    <TableHead>{tl('common.model')}</TableHead>
                    <TableHead>{tl('common.key')}</TableHead>
                    <TableHead>{tl('settingsLlm.priceInOutMtok')}</TableHead>
                    <TableHead>{tl('common.health')}</TableHead>
                    <TableHead>{tl('common.posture')}</TableHead>
                    <TableHead>{tl('common.enabled')}</TableHead>
                    <TableHead className="text-right">{tl('common.actions')}</TableHead>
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
                            : tl('settingsLlm.builtInPricing')}
                        </TableCell>
                        <TableCell>
                          {h?.open ? (
                            <Badge variant="destructive">{tl('settingsLlm.cooling', { cooldown_remaining_s: fmtSeconds(h.cooldown_remaining_s) })}</Badge>
                          ) : h?.consecutive_failures ? (
                            <Badge variant="secondary">{tl('settingsLlm.fail', { consecutive_failures: h.consecutive_failures, last_error_class: h.last_error_class })}</Badge>
                          ) : t ? (
                            t.ok ? (
                              <span className="flex items-center gap-1 text-xs text-green-500">
                                <CheckCircle className="h-3 w-3" /> {tl('settingsLlm.ms', { latency_ms: t.latency_ms })}
                              </span>
                            ) : (
                              <span className="flex items-center gap-1 text-xs text-red-500">
                                <XCircle className="h-3 w-3" /> {t.error_class}
                              </span>
                            )
                          ) : (
                            <span className="text-xs text-muted-foreground">{tl('common.ok')}</span>
                          )}
                        </TableCell>
                        <TableCell>
                          {p.posture_status === 'pass' ? (
                            <Badge variant="outline" className="text-green-500 border-green-500/40" title={p.posture_checked_at ? tl('settingsLlm.checked', { value: new Date(p.posture_checked_at).toLocaleString() }) : undefined}>{tl('common.pass')}</Badge>
                          ) : p.posture_status === 'fail' ? (
                            <Badge variant="destructive" title={p.posture_checked_at ? tl('settingsLlm.checked', { value: new Date(p.posture_checked_at).toLocaleString() }) : undefined}>{tl('common.fail')}</Badge>
                          ) : (
                            <span className="text-xs text-muted-foreground">{tl('common.unchecked')}</span>
                          )}
                        </TableCell>
                        <TableCell>
                          <Switch checked={p.enabled} onCheckedChange={(v) => toggleEnabled(p, v)} />
                        </TableCell>
                        <TableCell className="text-right whitespace-nowrap">
                          <Button size="sm" variant="ghost" onClick={() => runTest(p)} disabled={testing === p.id} title={tl('settingsLlm.sendOneTinyCompletion')}>
                            {testing === p.id ? <Loader2 className="h-4 w-4 animate-spin" /> : <Plug className="h-4 w-4" />}
                          </Button>
                          <Button size="sm" variant="ghost" onClick={() => runPostureCheck(p)} disabled={posturing === p.id} title={tl('settingsLlm.runRefusalPostureCheck')}>
                            {posturing === p.id ? <Loader2 className="h-4 w-4 animate-spin" /> : <ShieldCheck className="h-4 w-4" />}
                          </Button>
                          <Button size="sm" variant="ghost" onClick={() => openEdit(p)} title={tl('common.edit')}>
                            <Pencil className="h-4 w-4" />
                          </Button>
                          <Button size="sm" variant="ghost" onClick={() => remove(p)} title={tl('common.delete')}>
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
                {tl('common.poolHealth')}
              </CardTitle>
              <CardDescription>
                {tl('settingsLlm.circuitBreakersPerModelCredential')}
                {health && health.soft_fail_trip_after > 0
                  ? ' ' + tl('settingsLlm.consecutiveTransientFailuresAlsoOpen', { soft_fail_trip_after: health.soft_fail_trip_after })
                  : ' ' + tl('settingsLlm.transientFailuresAreCountedBut')}{' '}
                {health?.require_posture_check
                  ? ' ' + tl('settingsLlm.autonomousRunsRequireAPassing')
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
                {tl('common.resetAll')}
              </Button>
            </div>
          </CardHeader>
          <CardContent>
            {!health || health.breakers.length === 0 ? (
              <p className="text-sm text-muted-foreground">{tl('settingsLlm.noModelCallsRecordedBy')}</p>
            ) : (
              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead>{tl('common.model')}</TableHead>
                    <TableHead>{tl('common.state')}</TableHead>
                    <TableHead>{tl('common.cooldown')}</TableHead>
                    <TableHead>{tl('common.consecutiveFailures')}</TableHead>
                    <TableHead>{tl('common.lastError')}</TableHead>
                    <TableHead>{tl('settingsLlm.successFail')}</TableHead>
                    <TableHead />
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {health.breakers.map((b) => (
                    <TableRow key={b.id}>
                      <TableCell className="font-mono text-xs">{b.label}</TableCell>
                      <TableCell>
                        {b.open ? <Badge variant="destructive">{tl('common.open2')}</Badge> : <Badge variant="outline">{tl('common.closed2')}</Badge>}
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
                <p className="text-sm font-medium">{tl('settingsLlm.skippedForContextWindow')}</p>
                {health.skips.slice(0, 10).map((s, i) => (
                  <p key={`${s.at}-${i}`} className="text-xs text-muted-foreground">
                    {new Date(s.at * 1000).toLocaleTimeString()} · <span className="font-mono">{s.label}</span>
                    {s.session_id ? ' ' + tl('settingsLlm.run', { value: s.session_id.slice(0, 8) }) : ''} · {s.detail}
                  </p>
                ))}
              </div>
            )}
          </CardContent>
        </Card>

        {policy && (
          <Card>
            <CardHeader>
              <CardTitle>{tl('settingsLlm.retryPolicyAndCallRecords')}</CardTitle>
              <CardDescription>
                {tl('settingsLlm.sdkRetriesApplyToEvery')}
              </CardDescription>
            </CardHeader>
            <CardContent className="grid gap-4 md:grid-cols-3">
              <div className="space-y-2">
                <Label>{tl('settingsLlm.sdkMaxRetries')}</Label>
                <Input type="number" min={0} max={10} value={policy.retry.max_retries}
                  onChange={(e) => setPolicy({ ...policy, retry: { ...policy.retry, max_retries: Number(e.target.value) } })} />
              </div>
              <div className="space-y-2">
                <Label>{tl('settingsLlm.transientRetriesSameModel')}</Label>
                <Input type="number" min={0} max={5} value={policy.retry.transient_retries}
                  onChange={(e) => setPolicy({ ...policy, retry: { ...policy.retry, transient_retries: Number(e.target.value) } })} />
              </div>
              <div className="space-y-2">
                <Label>{tl('settingsLlm.backoffBaseSeconds')}</Label>
                <Input type="number" min={0} max={60} step={0.5} value={policy.retry.backoff_seconds}
                  onChange={(e) => setPolicy({ ...policy, retry: { ...policy.retry, backoff_seconds: Number(e.target.value) } })} />
              </div>
              <div className="flex items-center gap-3">
                <Switch checked={policy.records.enabled}
                  onCheckedChange={(v) => setPolicy({ ...policy, records: { ...policy.records, enabled: v } })} />
                <Label>{tl('settingsLlm.recordRedactedRequestResponseBodies')}</Label>
              </div>
              <div className="space-y-2">
                <Label>{tl('settingsLlm.maxBytesPerBody', { records_max_bytes: policy.limits.records_max_bytes })}</Label>
                <Input type="number" min={1024} max={policy.limits.records_max_bytes} value={policy.records.max_bytes}
                  onChange={(e) => setPolicy({ ...policy, records: { ...policy.records, max_bytes: Number(e.target.value) } })} />
              </div>
              <div className="space-y-2">
                <Label>{tl('settingsLlm.retentionDays', { records_max_retention_days: policy.limits.records_max_retention_days })}</Label>
                <Input type="number" min={1} max={policy.limits.records_max_retention_days} value={policy.records.retention_days}
                  onChange={(e) => setPolicy({ ...policy, records: { ...policy.records, retention_days: Number(e.target.value) } })} />
              </div>
              <div className="md:col-span-3">
                <Button onClick={savePolicy}>{tl('common.savePolicy')}</Button>
              </div>
            </CardContent>
          </Card>
        )}
      </div>

      <Dialog open={dialogOpen} onOpenChange={setDialogOpen}>
        <DialogContent className="max-w-2xl max-h-[90vh] overflow-y-auto">
          <DialogHeader>
            <DialogTitle>{editing ? tl('scanProfiles.edit', { name: editing.name }) : tl('settingsLlm.addLlmProfile')}</DialogTitle>
            <DialogDescription>{formatHint}</DialogDescription>
          </DialogHeader>
          <div className="grid gap-4 md:grid-cols-2">
            <div className="space-y-2 md:col-span-2">
              <Label>{tl('llmCatalog.preset')}</Label>
              <Select value={presetKey} onValueChange={choosePreset}>
                <SelectTrigger>
                  <SelectValue placeholder={tl('llmCatalog.presetPlaceholder')} />
                </SelectTrigger>
                <SelectContent>
                  {MODEL_CATALOG.map((entry) => (
                    <SelectItem key={entry.key} value={entry.key}>{entry.label}</SelectItem>
                  ))}
                </SelectContent>
              </Select>
              <p className="text-xs text-muted-foreground">{tl('llmCatalog.presetHint')}</p>
            </div>
            <div className="space-y-2">
              <Label>{tl('common.name')}</Label>
              <Input value={draft.name} onChange={(e) => set('name', e.target.value)} placeholder={tl('common.openrouterSonnet')} />
            </div>
            <div className="space-y-2">
              <Label>{tl('common.providerFormat')}</Label>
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
              <Label>{tl('common.baseUrl')}</Label>
              <Input value={draft.base_url} onChange={(e) => set('base_url', e.target.value)}
                placeholder={draft.provider_format === 'bedrock_gateway' ? 'https://bedrock-runtime.us-east-1.amazonaws.com' : 'https://openrouter.ai/api/v1'} />
              {urlSuggestions.length > 0 && (
                <div className="flex flex-wrap items-center gap-1">
                  <span className="text-xs text-muted-foreground">{tl('llmCatalog.officialUrls')}</span>
                  {urlSuggestions.map((u) => (
                    <Button key={u.url} type="button" size="sm" variant={draft.base_url.trim() === u.url ? 'secondary' : 'outline'}
                      className="h-6 px-2 text-xs" title={u.url} onClick={() => set('base_url', u.url)}>
                      {u.label}
                    </Button>
                  ))}
                </div>
              )}
              <p className="text-xs text-muted-foreground">
                {tl('settingsLlm.privateLoopbackAndLinkLocal')}
              </p>
            </div>
            <div className="space-y-2">
              <Label>{tl('common.apiKey')}</Label>
              <Input type="password" autoComplete="off" value={draft.api_key} onChange={(e) => set('api_key', e.target.value)}
                placeholder={editing?.has_api_key ? tl('settingsLlm.leaveEmptyToKeep', { api_key_masked: editing.api_key_masked }) : tl('common.sk')} />
            </div>
            <div className="space-y-2">
              <Label>{tl('common.model')}</Label>
              <div className="flex gap-2">
                <Input value={draft.model} onChange={(e) => chooseModel(e.target.value)} list="llm-model-options" placeholder={tl('common.modelId')} />
                <Button type="button" variant="outline" onClick={fetchModels} disabled={fetchingModels} title={tl('settingsLlm.fetchTheModelList')}>
                  {fetchingModels ? <Loader2 className="h-4 w-4 animate-spin" /> : <RefreshCw className="h-4 w-4" />}
                </Button>
              </div>
              <datalist id="llm-model-options">
                {models.map((m) => (
                  <option key={m} value={m} />
                ))}
              </datalist>
              {models.length > 0 && <p className="text-xs text-muted-foreground">{tl('settingsLlm.modelsAvailable', { modelsCount: models.length })}</p>}
              {reportedLimits && (
                <p className="text-xs text-muted-foreground">
                  {tl('llmCatalog.reportedLimits', {
                    context: reportedLimits.context_window ?? '—', output: reportedLimits.max_output_tokens ?? '—',
                  })}
                </p>
              )}
            </div>
            <div className="space-y-2">
              <Label>{tl('settingsLlm.contextWindowTokens')}</Label>
              <Input type="number" value={draft.context_window} onChange={(e) => set('context_window', e.target.value)} />
            </div>
            <div className="space-y-2">
              <Label>{tl('settingsLlm.maxOutputTokens')}</Label>
              <Input type="number" value={draft.max_output_tokens} onChange={(e) => set('max_output_tokens', e.target.value)} />
            </div>
            <div className="space-y-2">
              <Label>{tl('settingsLlm.inputPriceMtok')}</Label>
              <Input type="number" step="0.01" value={draft.input_price} onChange={(e) => set('input_price', e.target.value)} placeholder="built-in" />
            </div>
            <div className="space-y-2">
              <Label>{tl('settingsLlm.outputPriceMtok')}</Label>
              <Input type="number" step="0.01" value={draft.output_price} onChange={(e) => set('output_price', e.target.value)} placeholder="built-in" />
            </div>
            <div className="space-y-2">
              <Label>{tl('settingsLlm.priorityLowerFirst')}</Label>
              <Input type="number" value={draft.priority} onChange={(e) => set('priority', e.target.value)} />
            </div>
            <div className="flex items-center gap-3 pt-6">
              <Switch checked={draft.enabled} onCheckedChange={(v) => set('enabled', v)} />
              <Label>{tl('common.enabled')}</Label>
            </div>
          </div>
          <div className="border-t pt-3">
            <Button type="button" variant="ghost" size="sm" className="px-0" aria-expanded={advancedOpen}
              onClick={() => setAdvancedOpen((v) => !v)}>
              {advancedOpen ? <ChevronDown className="h-4 w-4 mr-1" /> : <ChevronRight className="h-4 w-4 mr-1" />}
              {tl('llmCatalog.advanced')}
            </Button>
            {!advancedOpen && <p className="text-xs text-muted-foreground">{tl('llmCatalog.advancedHint')}</p>}
          </div>
          {advancedOpen && (
          <div className="grid gap-4 md:grid-cols-2">
            <div className="space-y-2">
              <Label>{tl('settingsLlm.cacheReadPriceMtok')}</Label>
              <Input type="number" step="0.01" value={draft.cache_read_price} onChange={(e) => set('cache_read_price', e.target.value)} placeholder={tl('settingsLlm.ratioOfInput')} />
            </div>
            <div className="space-y-2">
              <Label>{tl('settingsLlm.cacheWritePriceMtok')}</Label>
              <Input type="number" step="0.01" value={draft.cache_write_price} onChange={(e) => set('cache_write_price', e.target.value)} placeholder={tl('settingsLlm.ratioOfInput')} />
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
                      <SelectItem value="off">{tl('common.off')}</SelectItem>
                      <SelectItem value="session">{tl('settingsLlm.perRunHashedSessionId')}</SelectItem>
                    </SelectContent>
                  </Select>
                </div>
                <div className="space-y-2">
                  <Label>{tl('common.stickySessionHeader')}</Label>
                  <Select value={draft.session_header_mode} onValueChange={(v) => set('session_header_mode', v as Draft['session_header_mode'])}>
                    <SelectTrigger>
                      <SelectValue />
                    </SelectTrigger>
                    <SelectContent>
                      <SelectItem value="off">{tl('common.off')}</SelectItem>
                      <SelectItem value="auto">{tl('settingsLlm.autoOpenrouterFireworks')}</SelectItem>
                      <SelectItem value="custom">{tl('common.customHeader')}</SelectItem>
                    </SelectContent>
                  </Select>
                </div>
                {draft.session_header_mode === 'custom' && (
                  <div className="space-y-2 md:col-span-2">
                    <Label>{tl('common.headerName')}</Label>
                    <Input value={draft.session_header_name} onChange={(e) => set('session_header_name', e.target.value)} placeholder="x-session-id" />
                  </div>
                )}
              </>
            )}
            <div className="space-y-2 md:col-span-2">
              <Label>{tl('settingsLlm.extraHeadersOnePerLine')}</Label>
              <Textarea rows={3} value={draft.headers} onChange={(e) => set('headers', e.target.value)}
                placeholder={tl('settingsLlm.httpRefererHttpsAsmExample')} />
              {editing && <p className="text-xs text-muted-foreground">{tl('settingsLlm.maskedValuesAreKeptAs')}</p>}
            </div>
            {openaiWire && (
              <div className="space-y-2 md:col-span-2">
                <Label>{tl('settingsLlm.extraRequestBodyJsonOpenai')}</Label>
                <Select
                  value={EXTRA_BODY_PRESETS.some((p) => p.value === draft.extra_body)
                    ? (draft.extra_body || '__none__') : '__custom__'}
                  onValueChange={(v) => {
                    if (v === '__custom__') return;
                    set('extra_body', v === '__none__' ? '' : v);
                  }}>
                  <SelectTrigger>
                    <SelectValue placeholder={tl('common.preset')} />
                  </SelectTrigger>
                  <SelectContent>
                    {EXTRA_BODY_PRESETS.map((p) => (
                      <SelectItem key={p.label} value={p.value || '__none__'}>{p.label}</SelectItem>
                    ))}
                    <SelectItem value="__custom__">{tl('common.custom')}</SelectItem>
                  </SelectContent>
                </Select>
                <Textarea rows={4} className="font-mono text-xs" value={draft.extra_body}
                  onChange={(e) => set('extra_body', e.target.value)}
                  placeholder={'{\n  "access_programs": { "cyber": "daybreak_blue" }\n}'} />
                <p className="text-xs text-muted-foreground">
                  {tl('settingsLlm.mergedIntoProviderRequestsCannot')}
                </p>
              </div>
            )}
          </div>
          )}
          <DialogFooter>
            <Button variant="outline" onClick={() => setDialogOpen(false)}>
              {tl('common.cancel')}
            </Button>
            <Button onClick={save} disabled={saving || !draft.name.trim() || !draft.model.trim()}>
              {saving && <Loader2 className="mr-2 h-4 w-4 animate-spin" />}
              {tl('common.save')}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </MainLayout>
  );
}
