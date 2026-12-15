'use client';

import { useCallback, useEffect, useState } from 'react';
import { History, Loader2, Pencil, Play, Plus, Trash2, Wand2, KeySquare } from 'lucide-react';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { Label } from '@/components/ui/label';
import { Badge } from '@/components/ui/badge';
import { Switch } from '@/components/ui/switch';
import { Textarea } from '@/components/ui/textarea';
import {
  Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle,
} from '@/components/ui/dialog';
import {
  Table, TableBody, TableCell, TableHead, TableHeader, TableRow,
} from '@/components/ui/table';
import {
  api, getApiErrorMessage, type SandboxReach, type SigningHook, type SigningPreview, type TrafficRule, type TrafficRuleMatch,
} from '@/lib/api';
import { useToast } from '@/hooks/use-toast';
import { useT } from '@/i18n';

const SELECT = 'h-9 rounded-md border bg-background px-2 text-sm';

const splitList = (text: string) => text.split(/[\s,]+/).map((v) => v.trim()).filter(Boolean);

function matchSummary(match: TrafficRuleMatch): string {
  const parts = [
    match.host ? `host ${match.host}` : '',
    match.path_regex ? `path /${match.path_regex}/` : '',
    match.methods?.length ? match.methods.join('|') : '',
    match.status?.length ? `status ${match.status.join(',')}` : '',
    ...(match.headers || []).map((h) => `${h.name}${h.regex ? ` ~ /${h.regex}/` : ' present'}`),
    match.body_regex ? `body /${match.body_regex}/` : '',
  ].filter(Boolean);
  return parts.join(' · ') || 'every in-scope request';
}

interface MatchDraft {
  host: string; path_regex: string; methods: string; status: string; headers: string; body_regex: string;
}

const matchDraft = (m: TrafficRuleMatch = {}): MatchDraft => ({
  host: m.host || '', path_regex: m.path_regex || '', methods: (m.methods || []).join(', '),
  status: (m.status || []).join(', '),
  headers: (m.headers || []).map((h) => (h.regex ? `${h.name}: ${h.regex}` : h.name)).join('\n'),
  body_regex: m.body_regex || '',
});

/** "Name: regex" per line; a bare name means "header present". */
const headerMatchers = (text: string) => text.split('\n').map((line) => line.trim()).filter(Boolean).map((line) => {
  const at = line.indexOf(':');
  if (at < 0) return { name: line };
  const regex = line.slice(at + 1).trim();
  return regex ? { name: line.slice(0, at).trim(), regex } : { name: line.slice(0, at).trim() };
});

const matchFrom = (d: MatchDraft, withStatus: boolean): TrafficRuleMatch => {
  const out: TrafficRuleMatch = {};
  if (d.host.trim()) out.host = d.host.trim();
  if (d.path_regex.trim()) out.path_regex = d.path_regex.trim();
  if (splitList(d.methods).length) out.methods = splitList(d.methods).map((m) => m.toUpperCase());
  if (withStatus && splitList(d.status).length) out.status = splitList(d.status);
  if (d.headers.trim()) out.headers = headerMatchers(d.headers);
  if (d.body_regex.trim()) out.body_regex = d.body_regex.trim();
  return out;
};

function MatchFields({ draft, onChange, withStatus }: {
  draft: MatchDraft; onChange: (d: MatchDraft) => void; withStatus: boolean;
}) {
  const set = (key: keyof MatchDraft) => (e: React.ChangeEvent<HTMLInputElement>) => onChange({ ...draft, [key]: e.target.value });
  return (
    <div className="grid grid-cols-2 gap-3">
      <div className="space-y-1"><Label>Host glob</Label><Input value={draft.host} onChange={set('host')} placeholder="*.example.com" /></div>
      <div className="space-y-1"><Label>Path regex</Label><Input value={draft.path_regex} onChange={set('path_regex')} placeholder="^/api/" /></div>
      <div className="space-y-1"><Label>Methods</Label><Input value={draft.methods} onChange={set('methods')} placeholder="GET, POST (empty: all)" /></div>
      {withStatus && (
        <div className="space-y-1"><Label>Status</Label><Input value={draft.status} onChange={set('status')} placeholder="200, 4xx" /></div>
      )}
      <div className="space-y-1"><Label>Header matchers (one per line)</Label>
        <Textarea rows={2} className="font-mono text-xs" value={draft.headers} placeholder="Content-Type: json&#10;X-Debug"
          onChange={(e) => onChange({ ...draft, headers: e.target.value })} /></div>
      <div className="space-y-1"><Label>Body regex</Label><Input value={draft.body_regex} onChange={set('body_regex')} placeholder='"role":\s*"user"' /></div>
    </div>
  );
}

// ---------------------------------------------------------------------------
// Rewrite rules
// ---------------------------------------------------------------------------

interface RuleDraft {
  id?: number; name: string; phase: 'request' | 'response'; priority: number; enabled: boolean;
  match: MatchDraft; actionsText: string; note: string;
}

const RULE_EXAMPLE = '[\n  {"type": "remove_header", "name": "Content-Security-Policy"}\n]';

function actionSummary(a: TrafficRule['actions'][number]): string {
  const target = a.name || a.method || (a.status !== undefined ? String(a.status) : '') || a.pattern || '';
  const secret = a.sensitive ? ` [sensitive ${a.value_fingerprint || ''}]` : '';
  return `${a.type}${target ? ` ${target}` : ''}${secret}`;
}

function shortHash(value: string | null): string {
  if (!value) return 'none';
  return value.startsWith('hmac:') ? value : value.slice(0, 12);
}

function SandboxReachLine({ reach }: { reach?: SandboxReach }) {
  const t = useT();
  if (!reach) return null;
  return (
    <p className="text-xs text-muted-foreground">
      {reach.applies ? t('trafficShaping.sandbox.applies') : t('trafficShaping.sandbox.notApplied')}
      {' '}({reach.reason})
    </p>
  );
}

export function RewriteRulesCard() {
  const { toast } = useToast();
  const [rules, setRules] = useState<TrafficRule[]>([]);
  const [editing, setEditing] = useState<RuleDraft | null>(null);
  const [sampleUrl, setSampleUrl] = useState('https://app.example.com/api/items');
  const [testResult, setTestResult] = useState<string>('');
  const [testReach, setTestReach] = useState<SandboxReach | undefined>(undefined);
  const [saving, setSaving] = useState(false);

  const load = useCallback(async () => {
    try {
      setRules(await api.listTrafficRules());
    } catch (error) {
      toast({ title: 'Could not load rewrite rules', description: getApiErrorMessage(error, 'Try again'), variant: 'destructive' });
    }
  }, [toast]);

  useEffect(() => { load(); }, [load]);

  const toRule = (d: RuleDraft): TrafficRule | null => {
    let actions;
    try {
      actions = JSON.parse(d.actionsText || '[]');
    } catch {
      toast({ title: 'Actions are not valid JSON', variant: 'destructive' });
      return null;
    }
    return {
      name: d.name, phase: d.phase, priority: Number(d.priority) || 0, enabled: d.enabled,
      match: matchFrom(d.match, d.phase === 'response'), actions, note: d.note,
    };
  };

  const save = async () => {
    if (!editing) return;
    const body = toRule(editing);
    if (!body) return;
    setSaving(true);
    try {
      if (editing.id) await api.updateTrafficRule(editing.id, body);
      else await api.createTrafficRule(body);
      setEditing(null);
      load();
    } catch (error) {
      toast({ title: 'Could not save the rule', description: getApiErrorMessage(error, 'Check the fields'), variant: 'destructive' });
    } finally {
      setSaving(false);
    }
  };

  const test = async () => {
    if (!editing) return;
    const body = toRule(editing);
    if (!body) return;
    try {
      const result = await api.testTrafficRule(body, {
        method: (body.match.methods || ['GET'])[0], url: sampleUrl, status: 200,
        headers: { 'User-Agent': 'sample' },
        response_headers: { 'Content-Security-Policy': "default-src 'self'", 'Content-Type': 'text/html' },
        response_body: '<html>sample</html>',
      });
      setTestReach(result.sandbox);
      setTestResult(result.matched
        ? `${result.applied ? 'Applied' : 'Matched, nothing changed'} → ${result.after.method} ${result.after.url}\n`
          + result.after.headers.map(([k, v]) => `${k}: ${v}`).join('\n')
          + (result.trace?.length
            ? '\n\nTrace:\n' + result.trace.map((t) => `${t.phase} ${t.part}: ${shortHash(t.before_sha256)} -> ${shortHash(t.after_sha256)}`).join('\n')
            : '')
        : 'Does not match the sample.');
    } catch (error) {
      setTestReach(undefined);
      setTestResult(getApiErrorMessage(error, 'Invalid rule'));
    }
  };

  const toggle = async (rule: TrafficRule, enabled: boolean) => {
    try {
      await api.updateTrafficRule(rule.id!, { ...rule, enabled });
      load();
    } catch (error) {
      toast({ title: 'Could not update', description: getApiErrorMessage(error, 'Try again'), variant: 'destructive' });
    }
  };

  const remove = async (rule: TrafficRule) => {
    if (!window.confirm(`Delete rewrite rule "${rule.name}"?`)) return;
    await api.deleteTrafficRule(rule.id!).catch(() => undefined);
    load();
  };

  return (
    <Card>
      <CardHeader className="flex flex-row items-start justify-between space-y-0">
        <div>
          <CardTitle className="flex items-center gap-2"><Wand2 className="h-5 w-5" /> Rewrite rules</CardTitle>
          <CardDescription>
            Change in-scope agent traffic: set or remove headers, replace text in bodies, set query parameters, or
            strip a response header such as CSP for analysis. Rules never change the scheme, host or port; a path
            rewrite only applies to read-only requests and must stay in scope. Each exchange records a trace (rule,
            part, before/after hash).
            Every changed exchange records the rule ids and can be filtered as &quot;rewritten&quot; in Traffic.
            New rules start disabled.
          </CardDescription>
        </div>
        <Button onClick={() => { setTestResult(''); setEditing({ name: '', phase: 'request', priority: 0, enabled: false, match: matchDraft(), actionsText: RULE_EXAMPLE, note: '' }); }}>
          <Plus className="h-4 w-4 mr-2" />Add rule
        </Button>
      </CardHeader>
      <CardContent>
        {rules.length === 0 ? (
          <p className="text-sm text-muted-foreground py-2">No rewrite rules.</p>
        ) : (
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>#</TableHead><TableHead>Name</TableHead><TableHead>Phase</TableHead>
                <TableHead>Match</TableHead><TableHead>Actions</TableHead><TableHead>Hits</TableHead><TableHead>Enabled</TableHead>
                <TableHead className="text-right" />
              </TableRow>
            </TableHeader>
            <TableBody>
              {rules.map((rule) => (
                <TableRow key={rule.id}>
                  <TableCell className="text-xs text-muted-foreground">{rule.id} · p{rule.priority}</TableCell>
                  <TableCell className="font-medium">
                    {rule.name}{rule.session_id && <Badge variant="outline" className="ml-2">session</Badge>}
                  </TableCell>
                  <TableCell><Badge variant="secondary">{rule.phase}</Badge></TableCell>
                  <TableCell className="text-xs">{matchSummary(rule.match)}</TableCell>
                  <TableCell className="text-xs">{rule.actions.map(actionSummary).join(', ')}</TableCell>
                  <TableCell className="text-xs">
                    <div>{rule.hit_count ?? 0}{rule.last_hit_at && <span className="text-muted-foreground"> · last {new Date(rule.last_hit_at).toLocaleString()}</span>}</div>
                    {rule.last_error && (
                      <div className="text-destructive" title={rule.last_error_at ? new Date(rule.last_error_at).toLocaleString() : ''}>
                        {rule.last_error}
                      </div>
                    )}
                  </TableCell>
                  <TableCell><Switch checked={rule.enabled} onCheckedChange={(v) => toggle(rule, v)} /></TableCell>
                  <TableCell className="text-right whitespace-nowrap">
                    <Button size="sm" variant="ghost" title="Edit" onClick={() => {
                      setTestResult('');
                      setEditing({ id: rule.id, name: rule.name, phase: rule.phase, priority: rule.priority, enabled: rule.enabled,
                        match: matchDraft(rule.match), actionsText: JSON.stringify(rule.actions, null, 2), note: rule.note || '' });
                    }}><Pencil className="h-4 w-4" /></Button>
                    <Button size="sm" variant="ghost" title="Delete" onClick={() => remove(rule)}><Trash2 className="h-4 w-4" /></Button>
                  </TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        )}
      </CardContent>

      {editing && (
        <Dialog open onOpenChange={(o) => { if (!o) setEditing(null); }}>
          <DialogContent className="max-w-2xl max-h-[90vh] overflow-y-auto">
            <DialogHeader>
              <DialogTitle>{editing.id ? 'Edit rewrite rule' : 'New rewrite rule'}</DialogTitle>
              <DialogDescription>
                Request actions: set_header, remove_header, replace_body (pattern, value), set_query_param,
                remove_query_param, set_method (GET, HEAD or OPTIONS only), rewrite_path (pattern, value; GET/HEAD/OPTIONS,
                result must stay in scope). Response actions: set_header, remove_header, replace_body, set_status. Add
                &quot;sensitive&quot;: true to a value-carrying action to store the value encrypted; it is shown masked with a
                fingerprint, and saving the mask keeps the stored value. Rules run by ascending priority; the highest has the
                last word.
              </DialogDescription>
            </DialogHeader>
            <div className="space-y-3">
              <div className="grid grid-cols-3 gap-3">
                <div className="space-y-1 col-span-2"><Label>Name</Label>
                  <Input value={editing.name} onChange={(e) => setEditing({ ...editing, name: e.target.value })} /></div>
                <div className="space-y-1"><Label>Priority</Label>
                  <Input type="number" value={editing.priority} onChange={(e) => setEditing({ ...editing, priority: Number(e.target.value) })} /></div>
                <div className="space-y-1"><Label>Phase</Label>
                  <select className={SELECT} value={editing.phase}
                    onChange={(e) => setEditing({ ...editing, phase: e.target.value as 'request' | 'response' })}>
                    <option value="request">request</option><option value="response">response</option>
                  </select></div>
                <div className="flex items-end gap-2 pb-2"><Switch checked={editing.enabled}
                  onCheckedChange={(v) => setEditing({ ...editing, enabled: v })} /><Label>Enabled</Label></div>
              </div>
              <MatchFields draft={editing.match} withStatus={editing.phase === 'response'}
                onChange={(match) => setEditing({ ...editing, match })} />
              <div className="space-y-1"><Label>Actions (JSON)</Label>
                <Textarea rows={6} className="font-mono text-xs" value={editing.actionsText}
                  onChange={(e) => setEditing({ ...editing, actionsText: e.target.value })} /></div>
              <div className="space-y-1"><Label>Note</Label>
                <Input value={editing.note} onChange={(e) => setEditing({ ...editing, note: e.target.value })} /></div>
              <div className="rounded border p-2 space-y-2">
                <div className="flex gap-2">
                  <Input value={sampleUrl} onChange={(e) => setSampleUrl(e.target.value)} placeholder="Sample URL" />
                  <Button variant="outline" onClick={test}><Play className="h-4 w-4 mr-1" />Test</Button>
                </div>
                {testResult && <pre className="text-xs whitespace-pre-wrap bg-muted/40 rounded p-2">{testResult}</pre>}
                {testResult && <SandboxReachLine reach={testReach} />}
              </div>
            </div>
            <DialogFooter>
              <Button variant="outline" onClick={() => setEditing(null)}>Cancel</Button>
              <Button onClick={save} disabled={saving || !editing.name}>{saving && <Loader2 className="h-4 w-4 mr-2 animate-spin" />}Save</Button>
            </DialogFooter>
          </DialogContent>
        </Dialog>
      )}
    </Card>
  );
}

// ---------------------------------------------------------------------------
// Signing hooks
// ---------------------------------------------------------------------------

interface HookDraft {
  id?: number; name: string; fail_mode: 'open' | 'closed'; priority: number; enabled: boolean;
  match: MatchDraft; specText: string; secretsText: string; versionNote: string;
  versions?: SigningHook['versions']; currentVersion?: number;
}

const HOOK_EXAMPLE = JSON.stringify({ steps: [
  { type: 'timestamp', var: 'ts', header: 'X-Timestamp' },
  { type: 'hmac', var: 'sig', algorithm: 'sha256', secret: 'api_secret',
    template: '{method}\\n{path}\\n{ts}\\n{body_sha256}', encoding: 'hex', header: 'X-Signature' },
] }, null, 2);

export function SigningHooksCard() {
  const { toast } = useToast();
  const [hooks, setHooks] = useState<SigningHook[]>([]);
  const [editing, setEditing] = useState<HookDraft | null>(null);
  const [sample, setSample] = useState({ method: 'POST', url: 'https://api.example.com/v1/orders', body: '{"qty":1}' });
  const [preview, setPreview] = useState<SigningPreview | null>(null);
  const [saving, setSaving] = useState(false);

  const load = useCallback(async () => {
    try {
      setHooks(await api.listSigningHooks());
    } catch (error) {
      toast({ title: 'Could not load signing hooks', description: getApiErrorMessage(error, 'Try again'), variant: 'destructive' });
    }
  }, [toast]);

  useEffect(() => { load(); }, [load]);

  const parse = (d: HookDraft): SigningHook | null => {
    try {
      return {
        name: d.name, fail_mode: d.fail_mode, priority: Number(d.priority) || 0, enabled: d.enabled,
        match: matchFrom(d.match, false), spec: JSON.parse(d.specText || '{}'),
        secrets: JSON.parse(d.secretsText || '{}'), version_note: d.versionNote,
      };
    } catch {
      toast({ title: 'Spec and secrets must be valid JSON', variant: 'destructive' });
      return null;
    }
  };

  const open = async (hook?: SigningHook) => {
    setPreview(null);
    if (!hook) {
      setEditing({ name: '', fail_mode: 'closed', priority: 0, enabled: false, match: matchDraft(),
        specText: HOOK_EXAMPLE, secretsText: '{\n  "api_secret": ""\n}', versionNote: '' });
      return;
    }
    const full = await api.getSigningHook(hook.id!);
    setEditing({ id: full.id, name: full.name, fail_mode: full.fail_mode, priority: full.priority, enabled: full.enabled,
      match: matchDraft(full.match), specText: JSON.stringify(full.spec, null, 2),
      secretsText: JSON.stringify(full.secrets, null, 2), versionNote: '', versions: full.versions,
      currentVersion: full.current_version });
  };

  const save = async () => {
    if (!editing) return;
    const body = parse(editing);
    if (!body) return;
    setSaving(true);
    try {
      if (editing.id) await api.updateSigningHook(editing.id, body);
      else await api.createSigningHook(body);
      setEditing(null);
      load();
    } catch (error) {
      toast({ title: 'Could not save the hook', description: getApiErrorMessage(error, 'Check the spec'), variant: 'destructive' });
    } finally {
      setSaving(false);
    }
  };

  const runPreview = async () => {
    if (!editing) return;
    const body = parse(editing);
    if (!body) return;
    try {
      setPreview(await api.previewSigningHook({ spec: body.spec, secrets: body.secrets, hook_id: editing.id,
        sample: { method: sample.method, url: sample.url, body: sample.body } }));
    } catch (error) {
      setPreview({ ok: false, error: getApiErrorMessage(error, 'Preview failed') });
    }
  };

  const rollback = async (version: number) => {
    if (!editing?.id) return;
    try {
      await api.rollbackSigningHook(editing.id, version);
      toast({ title: `Rolled back to v${version}` });
      const full = await api.getSigningHook(editing.id);
      open(full);
      load();
    } catch (error) {
      toast({ title: 'Rollback failed', description: getApiErrorMessage(error, 'Try again'), variant: 'destructive' });
    }
  };

  const toggle = async (hook: SigningHook, enabled: boolean) => {
    try {
      await api.updateSigningHook(hook.id!, { ...hook, enabled });
      load();
    } catch (error) {
      toast({ title: 'Could not update', description: getApiErrorMessage(error, 'Try again'), variant: 'destructive' });
    }
  };

  const remove = async (hook: SigningHook) => {
    if (!window.confirm(`Delete signing hook "${hook.name}" and all its versions?`)) return;
    await api.deleteSigningHook(hook.id!).catch(() => undefined);
    load();
  };

  return (
    <Card>
      <CardHeader className="flex flex-row items-start justify-between space-y-0">
        <div>
          <CardTitle className="flex items-center gap-2"><KeySquare className="h-5 w-5" /> Signing hooks</CardTitle>
          <CardDescription>
            Sign requests to APIs that require it: HMAC (SHA-256/SHA-1/SHA-512) over a template of the method, path,
            query, body hash, headers and earlier values; JWT re-signed with a stored HS secret; timestamps and
            nonces. A declarative step list, not scripts: nothing operator-written runs in the backend. Secrets are
            encrypted and never shown again. Each save is a new version you can roll back to. Fail closed refuses
            to send a request the hook cannot sign; fail open sends it unsigned and records the error.
          </CardDescription>
        </div>
        <Button onClick={() => open()}><Plus className="h-4 w-4 mr-2" />Add hook</Button>
      </CardHeader>
      <CardContent>
        {hooks.length === 0 ? (
          <p className="text-sm text-muted-foreground py-2">No signing hooks.</p>
        ) : (
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>Name</TableHead><TableHead>Match</TableHead><TableHead>Version</TableHead>
                <TableHead>On error</TableHead><TableHead>Enabled</TableHead><TableHead className="text-right" />
              </TableRow>
            </TableHeader>
            <TableBody>
              {hooks.map((hook) => (
                <TableRow key={hook.id}>
                  <TableCell className="font-medium">{hook.name}</TableCell>
                  <TableCell className="text-xs">{matchSummary(hook.match)}</TableCell>
                  <TableCell>v{hook.current_version}</TableCell>
                  <TableCell><Badge variant={hook.fail_mode === 'closed' ? 'default' : 'outline'}>fail {hook.fail_mode}</Badge></TableCell>
                  <TableCell><Switch checked={hook.enabled} onCheckedChange={(v) => toggle(hook, v)} /></TableCell>
                  <TableCell className="text-right whitespace-nowrap">
                    <Button size="sm" variant="ghost" title="Edit" onClick={() => open(hook)}><Pencil className="h-4 w-4" /></Button>
                    <Button size="sm" variant="ghost" title="Delete" onClick={() => remove(hook)}><Trash2 className="h-4 w-4" /></Button>
                  </TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        )}
      </CardContent>

      {editing && (
        <Dialog open onOpenChange={(o) => { if (!o) setEditing(null); }}>
          <DialogContent className="max-w-3xl max-h-[90vh] overflow-y-auto">
            <DialogHeader>
              <DialogTitle>{editing.id ? `Edit signing hook (v${editing.currentVersion})` : 'New signing hook'}</DialogTitle>
              <DialogDescription>
                Steps: timestamp, nonce, hmac, jwt, set_header. Template variables: {'{method} {host} {path} {query} {sorted_query} {path_query} {body} {body_sha256} {body_md5} {header:Name}'} and
                each earlier step&apos;s var. JWT claims accept &quot;$now&quot; and &quot;$now+300&quot;.
              </DialogDescription>
            </DialogHeader>
            <div className="space-y-3">
              <div className="grid grid-cols-3 gap-3">
                <div className="space-y-1 col-span-2"><Label>Name</Label>
                  <Input value={editing.name} onChange={(e) => setEditing({ ...editing, name: e.target.value })} /></div>
                <div className="space-y-1"><Label>On error</Label>
                  <select className={SELECT} value={editing.fail_mode}
                    onChange={(e) => setEditing({ ...editing, fail_mode: e.target.value as 'open' | 'closed' })}>
                    <option value="closed">fail closed (do not send)</option><option value="open">fail open (send unsigned)</option>
                  </select></div>
              </div>
              <div className="flex items-center gap-2"><Switch checked={editing.enabled}
                onCheckedChange={(v) => setEditing({ ...editing, enabled: v })} /><Label>Enabled</Label></div>
              <MatchFields draft={editing.match} withStatus={false} onChange={(match) => setEditing({ ...editing, match })} />
              <div className="space-y-1"><Label>Spec (JSON)</Label>
                <Textarea rows={10} className="font-mono text-xs" value={editing.specText}
                  onChange={(e) => setEditing({ ...editing, specText: e.target.value })} /></div>
              <div className="space-y-1"><Label>Secrets (JSON, name → value; masked values keep the stored secret)</Label>
                <Textarea rows={3} className="font-mono text-xs" value={editing.secretsText}
                  onChange={(e) => setEditing({ ...editing, secretsText: e.target.value })} /></div>
              <div className="space-y-1"><Label>Version note</Label>
                <Input value={editing.versionNote} onChange={(e) => setEditing({ ...editing, versionNote: e.target.value })} /></div>
              <div className="rounded border p-2 space-y-2">
                <p className="text-sm font-medium">Dry run</p>
                <div className="grid grid-cols-4 gap-2">
                  <Input value={sample.method} onChange={(e) => setSample({ ...sample, method: e.target.value })} />
                  <Input className="col-span-3" value={sample.url} onChange={(e) => setSample({ ...sample, url: e.target.value })} />
                </div>
                <Textarea rows={2} className="font-mono text-xs" value={sample.body}
                  onChange={(e) => setSample({ ...sample, body: e.target.value })} placeholder="request body" />
                <Button variant="outline" size="sm" onClick={runPreview}><Play className="h-4 w-4 mr-1" />Preview</Button>
                {preview && (
                  <pre className="text-xs whitespace-pre-wrap break-all bg-muted/40 rounded p-2">
                    {preview.ok
                      ? `${preview.request?.headers.map(([k, v]) => `${k}: ${v}`).join('\n')}\n\n`
                        + (preview.trace?.steps || []).map((s) => JSON.stringify(s)).join('\n')
                      : `Error: ${preview.error}`}
                  </pre>
                )}
                {preview?.ok && <SandboxReachLine reach={preview.sandbox} />}
              </div>
              {editing.versions && editing.versions.length > 1 && (
                <div className="rounded border p-2 space-y-1">
                  <p className="text-sm font-medium flex items-center gap-1"><History className="h-4 w-4" /> Versions</p>
                  {editing.versions.map((v) => (
                    <div key={v.version} className="flex items-center justify-between text-xs">
                      <span>v{v.version}{v.version === editing.currentVersion && ' (current)'} · {v.created_by || '?'} ·{' '}
                        {v.created_at ? new Date(v.created_at).toLocaleString() : ''}{v.note && ` · ${v.note}`}</span>
                      {v.version !== editing.currentVersion && (
                        <Button size="sm" variant="ghost" onClick={() => rollback(v.version)}>Roll back</Button>
                      )}
                    </div>
                  ))}
                </div>
              )}
            </div>
            <DialogFooter>
              <Button variant="outline" onClick={() => setEditing(null)}>Cancel</Button>
              <Button onClick={save} disabled={saving || !editing.name}>{saving && <Loader2 className="h-4 w-4 mr-2 animate-spin" />}Save as new version</Button>
            </DialogFooter>
          </DialogContent>
        </Dialog>
      )}
    </Card>
  );
}
