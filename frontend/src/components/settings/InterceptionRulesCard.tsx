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
import { BuiltinRulesSection } from '@/components/settings/ApprovalDepthCards';

type Draft = AgentInterceptionRule & { patternText: string };

const MATCH_HELP: Record<string, string> = {
  tool: 'Tool name only (wildcards allowed, e.g. execute_*)',
  string: 'Text the arguments contain, e.g. admin.example.com',
  regex: 'Regular expression searched in the arguments',
  argv: 'Exact command prefix, space-separated, e.g. sqlmap --os-shell',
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
      toast({ title: 'Saved', description: 'Trusted sources updated' });
    } catch (error) {
      toast({ title: 'Error', description: getApiErrorMessage(error, 'Failed to save trusted sources'), variant: 'destructive' });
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
      toast({ title: 'Saved', description: 'Interception rules updated' });
    } catch (error) {
      toast({ title: 'Error', description: getApiErrorMessage(error, 'Failed to save rules'), variant: 'destructive' });
    } finally {
      setSaving(false);
    }
  };

  const runTest = async () => {
    try {
      const args = testArgs.trim() ? JSON.parse(testArgs) : {};
      setTestResult(await api.testAgentInterceptionRule(testTool.trim(), args));
    } catch (error) {
      toast({ title: 'Test failed', description: getApiErrorMessage(error, 'Arguments must be JSON'), variant: 'destructive' });
    }
  };

  return (
    <Card>
      <CardHeader>
        <CardTitle className="flex items-center gap-2"><Filter className="h-5 w-5" /> Interception Rules</CardTitle>
        <CardDescription>
          Decide agent tool calls by what they do, not only by tool name. <b>Deny</b> refuses the call,
          <b> confirm</b> pauses it for an operator, <b>allow</b> lets a call the policy would pause run.
          Any matching deny wins; otherwise the highest priority wins and confirm beats allow on a tie.
          Deny and confirm command-prefix rules check every command a shell line may run (lists,
          pipes, substitutions, <code>sudo</code>/<code>env</code>/<code>xargs</code> wrappers,
          <code>bash -c</code>, <code>eval</code>, <code>find -exec</code>); a line that cannot be read
          with confidence is held for an operator. An allow prefix rule applies only when every command
          in the line is allowed. A confirm rule may set a timeout: an unanswered request is then denied.
          Allow never lifts Rules-of-Engagement, pilot, login-crawl or DELETE approvals,
          or a deny in the tool policy. Rules added with &ldquo;Always allow&rdquo; in a run apply to that
          run only.
        </CardDescription>
      </CardHeader>
      <CardContent className="space-y-4">
        {!loaded ? (
          <Loader2 className="h-4 w-4 animate-spin" />
        ) : (
          <>
            {rules.length === 0 && (
              <p className="text-sm text-muted-foreground">No organization rules yet.</p>
            )}
            {rules.map((rule, index) => (
              <div key={rule.id || index} className="rounded-md border border-border p-3 space-y-2">
                <div className="flex flex-wrap items-center gap-2">
                  <Switch checked={rule.enabled !== false} onCheckedChange={(v) => update(index, { enabled: v })} />
                  <Input className="h-8 w-48" placeholder="Name" value={rule.name || ''}
                         onChange={(e) => update(index, { name: e.target.value })} />
                  <select className="h-8 rounded-md border border-input bg-background px-2 text-sm"
                          value={rule.action}
                          onChange={(e) => update(index, { action: e.target.value as Draft['action'] })}>
                    <option value="deny">deny</option>
                    <option value="confirm">confirm</option>
                    <option value="allow">allow</option>
                  </select>
                  <Input className="h-8 w-44 font-mono" placeholder="tool (e.g. execute_*)" value={rule.tool}
                         onChange={(e) => update(index, { tool: e.target.value })} />
                  <select className="h-8 rounded-md border border-input bg-background px-2 text-sm"
                          value={rule.match_type}
                          onChange={(e) => update(index, { match_type: e.target.value as Draft['match_type'] })}>
                    <option value="tool">tool only</option>
                    <option value="string">contains</option>
                    <option value="regex">regex</option>
                    <option value="argv">command prefix</option>
                  </select>
                  <Input className="h-8 w-20" type="number" title="Priority" value={rule.priority ?? 0}
                         onChange={(e) => update(index, { priority: parseInt(e.target.value || '0', 10) })} />
                  {rule.action === 'confirm' && (
                    <Input className="h-8 w-28" type="number" min={10} title="Timeout in seconds (then denied)"
                           placeholder="timeout (s)" value={rule.timeout_s ?? ''}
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
                  <p className="text-xs text-muted-foreground">Added with Always allow by {rule.created_by || 'an operator'}.</p>
                )}
              </div>
            ))}
            <div className="flex gap-2">
              <Button variant="outline" size="sm"
                      onClick={() => setRules((r) => [...r, { action: 'confirm', match_type: 'argv', tool: '*',
                                                              priority: 0, enabled: true, patternText: '' }])}>
                <Plus className="h-4 w-4 mr-1" /> Add rule
              </Button>
              <Button size="sm" onClick={save} disabled={saving}>
                {saving && <Loader2 className="h-4 w-4 mr-1 animate-spin" />} Save rules
              </Button>
            </div>
            <div className="rounded-md border border-dashed border-border p-3 space-y-2">
              <p className="text-xs font-semibold text-muted-foreground">Test saved rules against a call</p>
              <div className="flex flex-wrap gap-2">
                <Input className="h-8 w-44 font-mono" value={testTool} onChange={(e) => setTestTool(e.target.value)} />
                <Input className="h-8 flex-1 font-mono" value={testArgs} onChange={(e) => setTestArgs(e.target.value)} />
                <Button variant="outline" size="sm" onClick={runTest}>Test</Button>
              </div>
              {testResult && (
                <p className="text-xs">
                  {testResult.rule
                    ? <>Matched <b>{testResult.rule.name || testResult.rule.id}</b> → <b>{testResult.action}</b></>
                    : 'No rule matches; the tool policy decides.'}
                  {' '}Risk: {testResult.risk.level} ({testResult.risk.score})
                  {testResult.risk.factors.length > 0 && ` — ${testResult.risk.factors.join(', ')}`}
                  {testResult.untrusted && (
                    <span className="block mt-1 text-red-400">
                      Always asks a person: {testResult.untrusted.label} —{' '}
                      {testResult.untrusted.origins.map((o) => `${o.label}: ${o.origin}`).join('; ')}
                    </span>
                  )}
                </p>
              )}
            </div>
            <BuiltinRulesSection orgId={orgId} />
            <div className="rounded-md border border-border p-3 space-y-2">
              <p className="text-sm font-semibold">Target-supplied code: trusted sources</p>
              <p className="text-xs text-muted-foreground">
                Cloning a repository, installing or running packages, piping a download into a shell,
                running a downloaded file, deserializing target data, pulling a container image or
                extracting an archive into a system path always waits for a person. Turbo, allow rules,
                autonomous mode and the AI reviewer cannot approve it. Git remotes, package registries and
                images listed here are exempt; nothing else is. One entry per line, e.g.
                {' '}<code>github.com/my-org/*</code>, <code>pypi.org</code>, <code>docker.io/library/alpine</code>.
                Admin only; every change is audited.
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
                {savingTrusted && <Loader2 className="h-4 w-4 mr-1 animate-spin" />} Save trusted sources
              </Button>
            </div>
          </>
        )}
      </CardContent>
    </Card>
  );
}
