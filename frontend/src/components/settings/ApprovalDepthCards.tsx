'use client';

/**
 * f2 approval depth (docs/parity/f2-approval-depth.md):
 * - BuiltinRulesSection: the built-in destructive deny rules, read-only, with a
 *   per-organization enable/disable (admin, reason required, audited).
 * - ApprovalDepthCards: the model judge, baseline exemptions for the stateful
 *   guard, and the government/education scope-out preset.
 */

import { useCallback, useEffect, useState } from 'react';
import { Gavel, Landmark, Loader2, ShieldAlert, ShieldCheck } from 'lucide-react';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { Switch } from '@/components/ui/switch';
import { Textarea } from '@/components/ui/textarea';
import {
  api,
  getApiErrorMessage,
  type BuiltinInterceptionRule,
  type InterceptJudgeConfig,
  type InterceptJudgeUsageDay,
  type RoeScopePreset,
} from '@/lib/api';
import { useToast } from '@/hooks/use-toast';
import { useT } from '@/i18n';

/** Built-in deny rules, shown inside the Interception Rules card. */
export function BuiltinRulesSection({ orgId }: { orgId: number | null }) {
  const t = useT();
  const { toast } = useToast();
  const [rules, setRules] = useState<BuiltinInterceptionRule[] | null>(null);
  const [pending, setPending] = useState<string | null>(null);
  const [reason, setReason] = useState('');
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    if (!orgId) return;
    api.getBuiltinInterceptionRules()
      .then((data) => setRules(data.rules))
      .catch(() => setRules([]));
  }, [orgId]);

  const change = async (rule: BuiltinInterceptionRule, enabled: boolean, why = '') => {
    setBusy(true);
    try {
      const { rule: saved } = await api.setBuiltinInterceptionRule(rule.id, enabled, why);
      setRules((current) => (current || []).map((r) => (r.id === saved.id ? saved : r)));
      setPending(null);
      setReason('');
      toast({ title: enabled ? t('approvalDepth.builtin.enabledToast') : t('approvalDepth.builtin.disabledToast') });
    } catch (error) {
      toast({ title: t('common.error'), description: getApiErrorMessage(error), variant: 'destructive' });
    } finally {
      setBusy(false);
    }
  };

  if (rules === null) return <Loader2 className="h-4 w-4 animate-spin" />;
  return (
    <div className="rounded-md border border-border p-3 space-y-2">
      <p className="text-sm font-semibold flex items-center gap-2">
        <ShieldAlert className="h-4 w-4" /> {t('approvalDepth.builtin.title')}
      </p>
      <p className="text-xs text-muted-foreground">{t('approvalDepth.builtin.description')}</p>
      {rules.map((rule) => (
        <div key={rule.id} className="rounded border border-border/60 p-2 space-y-1">
          <div className="flex items-center gap-2">
            <Switch
              checked={rule.enabled}
              disabled={busy}
              onCheckedChange={(on) => (on ? change(rule, true) : setPending(rule.id))}
            />
            <span className="text-sm font-medium">{rule.name}</span>
            <span className="text-xs text-muted-foreground font-mono">{rule.id}</span>
          </div>
          <p className="text-xs text-muted-foreground">{rule.description}</p>
          {!rule.enabled && rule.override && (
            <p className="text-xs text-amber-400">
              {t('approvalDepth.builtin.disabledBy', { by: rule.override.by, reason: rule.override.reason })}
            </p>
          )}
          {pending === rule.id && (
            <div className="flex flex-wrap gap-2">
              <Input className="h-8 flex-1" placeholder={t('approvalDepth.builtin.reasonPlaceholder')}
                     value={reason} onChange={(e) => setReason(e.target.value)} />
              <Button size="sm" variant="destructive" disabled={busy || reason.trim().length < 10}
                      onClick={() => change(rule, false, reason)}>
                {t('approvalDepth.builtin.disable')}
              </Button>
              <Button size="sm" variant="ghost" onClick={() => { setPending(null); setReason(''); }}>
                {t('approvalDepth.cancel')}
              </Button>
            </div>
          )}
        </div>
      ))}
    </div>
  );
}

function UsageLine({ totals }: { totals: InterceptJudgeUsageDay | null }) {
  const t = useT();
  if (!totals) return null;
  return (
    <p className="text-xs text-muted-foreground">
      {t('approvalDepth.judge.usage', {
        calls: totals.calls, allowed: totals.allowed, asked: totals.asked, denied: totals.denied,
        failures: totals.failures + totals.over_cap,
      })}
    </p>
  );
}

function JudgeCard() {
  const t = useT();
  const { toast } = useToast();
  const [config, setConfig] = useState<InterceptJudgeConfig | null>(null);
  const [denied, setDenied] = useState(false);
  const [totals, setTotals] = useState<InterceptJudgeUsageDay | null>(null);
  const [saving, setSaving] = useState(false);

  const load = useCallback(() => {
    api.getInterceptJudge().then(setConfig).catch(() => setDenied(true));
    api.getInterceptJudgeUsage().then((u) => setTotals(u.totals)).catch(() => setTotals(null));
  }, []);
  useEffect(load, [load]);

  if (denied) return null;
  if (!config) return null;

  const save = async () => {
    setSaving(true);
    try {
      setConfig(await api.setInterceptJudge({ mode: config.mode, policy_text: config.policy_text,
                                              timeout_s: config.timeout_s }));
      toast({ title: t('common.saved') });
    } catch (error) {
      toast({ title: t('common.error'), description: getApiErrorMessage(error), variant: 'destructive' });
    } finally {
      setSaving(false);
    }
  };

  return (
    <Card>
      <CardHeader>
        <CardTitle className="flex items-center gap-2"><Gavel className="h-5 w-5" /> {t('approvalDepth.judge.title')}</CardTitle>
        <CardDescription>{t('approvalDepth.judge.description')}</CardDescription>
      </CardHeader>
      <CardContent className="space-y-3">
        {!config.flag_enabled && (
          <p className="text-xs text-amber-400">{t('approvalDepth.judge.flagOff')}</p>
        )}
        <div className="flex flex-wrap items-center gap-2">
          <select className="h-8 rounded-md border border-input bg-background px-2 text-sm"
                  value={config.mode}
                  onChange={(e) => setConfig({ ...config, mode: e.target.value as InterceptJudgeConfig['mode'] })}>
            <option value="off">{t('approvalDepth.judge.modeOff')}</option>
            <option value="closed">{t('approvalDepth.judge.modeClosed')}</option>
            <option value="freeform">{t('approvalDepth.judge.modeFreeform')}</option>
          </select>
          <label className="flex items-center gap-1 text-xs text-muted-foreground">
            {t('approvalDepth.judge.timeout')}
            <Input className="h-8 w-20" type="number" min={5} max={60} value={config.timeout_s}
                   onChange={(e) => setConfig({ ...config, timeout_s: parseInt(e.target.value || '20', 10) })} />
          </label>
        </div>
        {config.mode === 'closed' && (
          <ul className="text-xs text-muted-foreground list-disc pl-5 space-y-0.5">
            {config.questions.map((q) => (
              <li key={q.id}>
                <span className="font-mono">{q.id}</span> ({q.on_yes === 'deny'
                  ? t('approvalDepth.judge.yesDenies') : t('approvalDepth.judge.yesAsks')}): {q.text}
              </li>
            ))}
          </ul>
        )}
        <label className="block space-y-1 text-xs text-muted-foreground">
          <span>{t('approvalDepth.judge.policy', { max: config.policy_max_chars })}</span>
          <Textarea className="h-24 text-xs" value={config.policy_text} maxLength={config.policy_max_chars}
                    onChange={(e) => setConfig({ ...config, policy_text: e.target.value })} />
        </label>
        <UsageLine totals={totals} />
        <Button size="sm" onClick={save} disabled={saving}>
          {saving && <Loader2 className="h-4 w-4 mr-1 animate-spin" />} {t('common.save')}
        </Button>
      </CardContent>
    </Card>
  );
}

function StatefulGuardCard() {
  const t = useT();
  const { toast } = useToast();
  const [text, setText] = useState('');
  const [state, setState] = useState<{ gate_enabled: boolean; invalid_stored_list: boolean } | null>(null);
  const [saving, setSaving] = useState(false);

  useEffect(() => {
    api.getBaselineExemptions()
      .then((data) => { setText(data.exemptions.join('\n')); setState(data); })
      .catch(() => setState(null));
  }, []);
  if (!state) return null;

  const save = async () => {
    setSaving(true);
    try {
      const out = await api.setBaselineExemptions(text.split(/\s+/).map((v) => v.trim()).filter(Boolean));
      setText(out.exemptions.join('\n'));
      toast({ title: t('common.saved') });
    } catch (error) {
      toast({ title: t('common.error'), description: getApiErrorMessage(error), variant: 'destructive' });
    } finally {
      setSaving(false);
    }
  };

  return (
    <Card>
      <CardHeader>
        <CardTitle className="flex items-center gap-2"><ShieldCheck className="h-5 w-5" /> {t('approvalDepth.baseline.title')}</CardTitle>
        <CardDescription>{t('approvalDepth.baseline.description')}</CardDescription>
      </CardHeader>
      <CardContent className="space-y-2">
        <p className="text-xs text-muted-foreground">
          {state.gate_enabled ? t('approvalDepth.baseline.gateOn') : t('approvalDepth.baseline.gateOff')}
        </p>
        {state.invalid_stored_list && <p className="text-xs text-amber-400">{t('approvalDepth.baseline.invalid')}</p>}
        <Textarea className="h-24 font-mono text-xs" placeholder={t('approvalDepth.baseline.placeholder')}
                  value={text} onChange={(e) => setText(e.target.value)} />
        <Button size="sm" variant="outline" onClick={save} disabled={saving}>
          {saving && <Loader2 className="h-4 w-4 mr-1 animate-spin" />} {t('common.save')}
        </Button>
      </CardContent>
    </Card>
  );
}

function ScopePresetCard({ orgId }: { orgId: number }) {
  const t = useT();
  const { toast } = useToast();
  const [presets, setPresets] = useState<RoeScopePreset[] | null>(null);
  const [roeEnabled, setRoeEnabled] = useState(false);
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    api.getRoePresets(orgId)
      .then((data) => { setPresets(data.presets); setRoeEnabled(data.roe_enabled); })
      .catch(() => setPresets(null));
  }, [orgId]);
  if (!presets) return null;

  const toggle = async (preset: RoeScopePreset) => {
    setBusy(true);
    try {
      const out = await api.applyRoePreset(orgId, preset.id, !preset.applied);
      setPresets(out.presets);
      setRoeEnabled(out.roe_enabled);
      toast({ title: preset.applied ? t('approvalDepth.preset.removedToast') : t('approvalDepth.preset.appliedToast') });
    } catch (error) {
      toast({ title: t('common.error'), description: getApiErrorMessage(error), variant: 'destructive' });
    } finally {
      setBusy(false);
    }
  };

  return (
    <Card>
      <CardHeader>
        <CardTitle className="flex items-center gap-2"><Landmark className="h-5 w-5" /> {t('approvalDepth.preset.title')}</CardTitle>
        <CardDescription>{t('approvalDepth.preset.description')}</CardDescription>
      </CardHeader>
      <CardContent className="space-y-2">
        {!roeEnabled && <p className="text-xs text-amber-400">{t('approvalDepth.preset.roeOff')}</p>}
        {presets.map((preset) => (
          <div key={preset.id} className="flex flex-wrap items-center gap-2">
            <div className="flex-1 min-w-[16rem]">
              <p className="text-sm font-medium">{preset.name}</p>
              <p className="text-xs text-muted-foreground font-mono">{preset.rules.join('  ')}</p>
            </div>
            <Button size="sm" variant={preset.applied ? 'outline' : 'default'} disabled={busy}
                    onClick={() => toggle(preset)}>
              {preset.applied ? t('approvalDepth.preset.remove') : t('approvalDepth.preset.apply')}
            </Button>
          </div>
        ))}
      </CardContent>
    </Card>
  );
}

/** Model judge, baseline exemptions and the scope-out preset (admin settings). */
export function ApprovalDepthCards({ orgId }: { orgId: number | null }) {
  if (!orgId) return null;
  return (
    <>
      <JudgeCard key={`judge-${orgId}`} />
      <StatefulGuardCard key={`baseline-${orgId}`} />
      <ScopePresetCard orgId={orgId} />
    </>
  );
}
