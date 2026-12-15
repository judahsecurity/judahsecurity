'use client';

import { useEffect, useState } from 'react';
import { Filter, Loader2, Plus, Trash2 } from 'lucide-react';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { Switch } from '@/components/ui/switch';
import { Textarea } from '@/components/ui/textarea';
import { api, getApiErrorMessage, type AgentInterceptionRule, type ApprovalRisk, type UntrustedCodeSummary } from '@/lib/api';
import { useToast } from '@/hooks/use-toast';
import { useI18n, tr } from '@/i18n';
import { BuiltinRulesSection } from '@/components/settings/ApprovalDepthCards';

type Draft = AgentInterceptionRule & { patternText: string };

const MATCH_HELP: Record<string, string> = {
  get tool() { return tr('interceptionRulesCard.toolNameOnlyWildcardsAllowed'); },
  get string() { return tr('interceptionRulesCard.textTheArgumentsContainE'); },
  get regex() { return tr('interceptionRulesCard.regularExpressionSearchedInThe'); },
  get argv() { return tr('interceptionRulesCard.exactCommandPrefixSpaceSeparated'); },
};

function toDraft(rule: AgentInterceptionRule): Draft {
  const pattern = rule.pattern;
  return {
    ...rule,
    patternText: Array.isArray(pattern) ? pattern.join(' ') : (pattern || ''),
  };
}

function fromDraft(draft: Draft): AgentInterceptionRule {
  const { patternText, ...rule } = draft;
  const text = patternText.trim();
  let pattern: string | string[] | null = null;
  if (rule.match_type === 'argv') pattern = text.split(/\s+/).filter(Boolean);
  else if (rule.match_type !== 'tool') pattern = text;
  const timeout = rule.action === 'confirm' && rule.timeout_s ? rule.timeout_s : null;
  return { ...rule, pattern, timeout_s: timeout, timeout_action: timeout ? 'deny' : undefined };
}

/** Organization-wide, argument-aware approval rules for the agent. */
export function InterceptionRulesCard({ orgId }: { orgId: number | null }) {
  const { t } = useI18n();
  const { toast } = useToast();
  const [rules, setRules] = useState<Draft[]>([]);
  const [loaded, setLoaded] = useState(false);
  const [saving, setSaving] = useState(false);
  const [testTool, setTestTool] = useState('sandbox_shell');
  const [testArgs, setTestArgs] = useState('{"command": "git push --force"}');
  const [testResult, setTestResult] = useState<{
    action: string | null;
    rule: AgentInterceptionRule | null;
    risk: ApprovalRisk;
    untrusted?: UntrustedCodeSummary | null;
  } | null>(null);
  const [trusted, setTrusted] = useState<{ remotes: string; registries: string; images: string }>(
    { remotes: '', registries: '', images: '' });
  const [trustedNote, setTrustedNote] = useState('');
  const [savingTrusted, setSavingTrusted] = useState(false);

  useEffect(() => {
    if (!orgId) return;
    setLoaded(false);
    api.getAgentInterceptionRules()
      .then((data) => setRules((data.rules || []).map(toDraft)))
      .catch(() => setRules([]))
      .finally(() => setLoaded(true));
    api.getAgentTrustedSources()
      .then((data) => {
        setTrusted({ remotes: data.remotes.join('\n'), registries: data.registries.join('\n'),
                     images: data.images.join('\n') });
        setTrustedNote(data.invalid_stored_list
          ? 'The stored list is invalid, so nothing is trusted until it is saved again.'
          : '');
      })
      .catch(() => setTrusted({ remotes: '', registries: '', images: '' }));
  }, [orgId]);

  const lines = (text: string) => text.split(/[\s,]+/).map((v) => v.trim()).filter(Boolean);

  const saveTrusted = async () => {
    setSavingTrusted(true);
    try {
      const data = await api.setAgentTrustedSources({
        remotes: lines(trusted.remotes), registries: lines(trusted.registries), images: lines(trusted.images),
      });
      setTrusted({ remotes: data.remotes.join('\n'), registries: data.registries.join('\n'),
                   images: data.images.join('\n') });
      setTrustedNote('');
      toast({ title: t('common.saved'), description: t('interceptionRulesCard.trustedSourcesUpdated') });
    } catch (error) {
      toast({ title: t('common.error'), description: getApiErrorMessage(error, 'Failed to save trusted sources'), variant: 'destructive' });
    } finally {
      setSavingTrusted(false);
    }
  };

  const update = (index: number, patch: Partial<Draft>) =>
    setRules((current) => current.map((rule, i) => (i === index ? { ...rule, ...patch } : rule)));

  const save = async () => {
    setSaving(true);
    try {
      const data = await api.setAgentInterceptionRules(rules.map(fromDraft));
      setRules((data.rules || []).map(toDraft));
      toast({ title: t('common.saved'), description: t('interceptionRulesCard.interceptionRulesUpdated') });
    } catch (error) {
      toast({ title: t('common.error'), description: getApiErrorMessage(error, 'Failed to save rules'), variant: 'destructive' });
    } finally {
      setSaving(false);
    }
  };

  const runTest = async () => {
    try {
      const args = testArgs.trim() ? JSON.parse(testArgs) : {};
      setTestResult(await api.testAgentInterceptionRule(testTool.trim(), args));
    } catch (error) {
      toast({ title: t('common.testFailed'), description: getApiErrorMessage(error, 'Arguments must be JSON'), variant: 'destructive' });
    }
  };

  return (
    <Card>
      <CardHeader>
        <CardTitle className="flex items-center gap-2"><Filter className="h-5 w-5" /> {t('common.interceptionRules')}</CardTitle>
        <CardDescription>
          {t('interceptionRulesCard.decideAgentToolCallsBy')} <b>{t('common.deny')}</b> {t('interceptionRulesCard.refusesTheCall')}
          <b> {t('common.confirm')}</b> {t('interceptionRulesCard.pausesItForAnOperator')} <b>{t('common.allow2')}</b> {t('interceptionRulesCard.letsACallThePolicy')} <code>sudo</code>/<code>env</code>/<code>xargs</code> {t('common.wrappers')}
          <code>bash -c</code>, <code>eval</code>, <code>find -exec</code>{t('interceptionRulesCard.aLineThatCannotBe')}
        </CardDescription>
      </CardHeader>
      <CardContent className="space-y-4">
        {!loaded ? (
          <Loader2 className="h-4 w-4 animate-spin" />
        ) : (
          <>
            {rules.length === 0 && (
              <p className="text-sm text-muted-foreground">{t('interceptionRulesCard.noOrganizationRulesYet')}</p>
            )}
            {rules.map((rule, index) => (
              <div key={rule.id || index} className="rounded-md border border-border p-3 space-y-2">
                <div className="flex flex-wrap items-center gap-2">
                  <Switch checked={rule.enabled !== false} onCheckedChange={(v) => update(index, { enabled: v })} />
                  <Input className="h-8 w-48" placeholder={t('common.name')} value={rule.name || ''}
                         onChange={(e) => update(index, { name: e.target.value })} />
                  <select className="h-8 rounded-md border border-input bg-background px-2 text-sm"
                          value={rule.action}
                          onChange={(e) => update(index, { action: e.target.value as Draft['action'] })}>
                    <option value="deny">{t('common.deny2')}</option>
                    <option value="confirm">{t('common.confirm')}</option>
                    <option value="allow">{t('common.allow2')}</option>
                  </select>
                  <Input className="h-8 w-44 font-mono" placeholder={t('interceptionRulesCard.toolEGExecute')} value={rule.tool}
                         onChange={(e) => update(index, { tool: e.target.value })} />
                  <select className="h-8 rounded-md border border-input bg-background px-2 text-sm"
                          value={rule.match_type}
                          onChange={(e) => update(index, { match_type: e.target.value as Draft['match_type'] })}>
                    <option value="tool">{t('common.toolOnly')}</option>
                    <option value="string">{t('common.contains2')}</option>
                    <option value="regex">{t('common.regex')}</option>
                    <option value="argv">{t('common.commandPrefix')}</option>
                  </select>
                  <Input className="h-8 w-20" type="number" title={t('common.priority')} value={rule.priority ?? 0}
                         onChange={(e) => update(index, { priority: parseInt(e.target.value || '0', 10) })} />
                  {rule.action === 'confirm' && (
                    <Input className="h-8 w-28" type="number" min={10} title={t('interceptionRulesCard.timeoutInSecondsThenDenied')}
                           placeholder={t('common.timeoutS2')} value={rule.timeout_s ?? ''}
                           onChange={(e) => update(index, { timeout_s: e.target.value ? parseInt(e.target.value, 10) : null })} />
                  )}
                  <Button variant="ghost" size="sm" onClick={() => setRules((r) => r.filter((_, i) => i !== index))}>
                    <Trash2 className="h-4 w-4" />
                  </Button>
                </div>
                {rule.match_type !== 'tool' && (
                  <Input className="h-8 font-mono" placeholder={MATCH_HELP[rule.match_type]}
                         value={rule.patternText}
                         onChange={(e) => update(index, { patternText: e.target.value })} />
                )}
                {rule.origin === 'always_allow' && (
                  <p className="text-xs text-muted-foreground">{t('interceptionRulesCard.addedWithAlwaysAllowBy')} {rule.created_by || t('common.anOperator')}.</p>
                )}
              </div>
            ))}
            <div className="flex gap-2">
              <Button variant="outline" size="sm"
                      onClick={() => setRules((r) => [...r, { action: 'confirm', match_type: 'argv', tool: '*',
                                                              priority: 0, enabled: true, patternText: '' }])}>
                <Plus className="h-4 w-4 mr-1" /> {t('common.addRule')}
              </Button>
              <Button size="sm" onClick={save} disabled={saving}>
                {saving && <Loader2 className="h-4 w-4 mr-1 animate-spin" />} {t('common.saveRules')}
              </Button>
            </div>
            <div className="rounded-md border border-dashed border-border p-3 space-y-2">
              <p className="text-xs font-semibold text-muted-foreground">{t('interceptionRulesCard.testSavedRulesAgainstA')}</p>
              <div className="flex flex-wrap gap-2">
                <Input className="h-8 w-44 font-mono" value={testTool} onChange={(e) => setTestTool(e.target.value)} />
                <Input className="h-8 flex-1 font-mono" value={testArgs} onChange={(e) => setTestArgs(e.target.value)} />
                <Button variant="outline" size="sm" onClick={runTest}>{t('common.test')}</Button>
              </div>
              {testResult && (
                <p className="text-xs">
                  {testResult.rule
                    ? <>{t('common.matched2')} <b>{testResult.rule.name || testResult.rule.id}</b> → <b>{testResult.action}</b></>
                    : t('interceptionRulesCard.noRuleMatchesTheTool')}
                  {' '}Risk: {testResult.risk.level} ({testResult.risk.score})
                  {testResult.risk.factors.length > 0 && ` — ${testResult.risk.factors.join(', ')}`}
                  {testResult.untrusted && (
                    <span className="block mt-1 text-red-400">
                      {t('interceptionRulesCard.alwaysAsksAPerson', { label: testResult.untrusted.label, value: testResult.untrusted.origins.map((o) => `${o.label}: ${o.origin}`).join('; ') })}
                    </span>
                  )}
                </p>
              )}
            </div>
            <BuiltinRulesSection orgId={orgId} />
            <div className="rounded-md border border-border p-3 space-y-2">
              <p className="text-sm font-semibold">{t('interceptionRulesCard.targetSuppliedCodeTrustedSources')}</p>
              <p className="text-xs text-muted-foreground">
                {t('interceptionRulesCard.cloningARepositoryInstallingOr')}<code>github.com/my-org/*</code>, <code>pypi.org</code>, <code>docker.io/library/alpine</code>{t('interceptionRulesCard.adminOnlyEveryChangeIs')}
              </p>
              {trustedNote && <p className="text-xs text-amber-400">{trustedNote}</p>}
              <div className="grid gap-2 md:grid-cols-3">
                {(['remotes', 'registries', 'images'] as const).map((kind) => (
                  <label key={kind} className="space-y-1 text-xs text-muted-foreground">
                    <span className="capitalize">{kind}</span>
                    <Textarea
                      className="h-24 font-mono text-xs"
                      value={trusted[kind]}
                      onChange={(e) => setTrusted((current) => ({ ...current, [kind]: e.target.value }))}
                    />
                  </label>
                ))}
              </div>
              <Button size="sm" variant="outline" onClick={saveTrusted} disabled={savingTrusted}>
                {savingTrusted && <Loader2 className="h-4 w-4 mr-1 animate-spin" />} {t('interceptionRulesCard.saveTrustedSources')}
              </Button>
            </div>
          </>
        )}
      </CardContent>
    </Card>
  );
}
