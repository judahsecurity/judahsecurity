'use client';

import { useCallback, useEffect, useMemo, useState } from 'react';
import Link from 'next/link';
import {
  ArrowLeft, FlaskConical, Loader2, Pencil, Plus, RefreshCw, Trash2, Wrench,
} from 'lucide-react';
import { MainLayout } from '@/components/layout/MainLayout';
import { Header } from '@/components/layout/Header';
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
  Select, SelectContent, SelectItem, SelectTrigger, SelectValue,
} from '@/components/ui/select';
import {
  Table, TableBody, TableCell, TableHead, TableHeader, TableRow,
} from '@/components/ui/table';
import {
  api, getApiErrorMessage, type CustomTool, type CustomToolInput, type ToolCatalog, type ToolCatalogEntry,
} from '@/lib/api';
import { useToast } from '@/hooks/use-toast';
import { useI18n, tr } from '@/i18n';

interface Draft {
  id?: number;
  name: string;
  description: string;
  kind: 'http' | 'sandbox_script';
  enabled: boolean;
  specialistsText: string;
  schemaText: string;
  method: string;
  url: string;
  headersText: string;
  bodyType: string;
  bodyText: string;
  script: string;
  timeout: string;
  secretsText: string;
}

const SAMPLE_SCHEMA = JSON.stringify({
  type: 'object',
  properties: { order_id: { type: 'string', pattern: '[0-9]+', get description() { return tr('settingsTools.orderToFetch'); } } },
  required: ['order_id'],
}, null, 2);

const emptyDraft = (): Draft => ({
  name: '', description: '', kind: 'http', enabled: true, specialistsText: '', schemaText: SAMPLE_SCHEMA,
  method: 'GET', url: '{{target}}/api/orders/{{order_id}}', headersText: '{\n  "Authorization": "Bearer {{secret.TOKEN}}"\n}',
  bodyType: 'none', bodyText: '', script: 'print(json.dumps(PARAMS))', timeout: '20', secretsText: '{}',
});

const draftFrom = (t: CustomTool): Draft => {
  const c = t.config as Record<string, unknown>;
  return {
    id: t.id, name: t.name, description: t.description, kind: t.kind, enabled: t.enabled,
    specialistsText: t.allowed_specialists.join(', '), schemaText: JSON.stringify(t.parameters_schema, null, 2),
    method: String(c.method || 'GET'), url: String(c.url || ''),
    headersText: JSON.stringify(c.headers || {}, null, 2), bodyType: String(c.body_type || 'none'),
    bodyText: c.body == null ? '' : typeof c.body === 'string' ? c.body : JSON.stringify(c.body, null, 2),
    script: String(c.script || ''), timeout: String(c.timeout_sec || 20),
    secretsText: JSON.stringify(t.secrets || {}, null, 2),
  };
};

const CLASS_VARIANT: Record<string, 'default' | 'secondary' | 'destructive' | 'outline'> = {
  read_only: 'secondary', safe_recon: 'secondary', auto: 'outline', confirm: 'default', deny: 'destructive',
};

export default function ToolsPage() {
  const { t: tl } = useI18n();
  const { toast } = useToast();
  const [tools, setTools] = useState<CustomTool[]>([]);
  const [catalog, setCatalog] = useState<ToolCatalog | null>(null);
  const [loading, setLoading] = useState(false);
  const [editing, setEditing] = useState<Draft | null>(null);
  const [testing, setTesting] = useState<{ tool: CustomTool; target: string; params: string; result?: string } | null>(null);
  const [saving, setSaving] = useState(false);
  const [filter, setFilter] = useState('');
  const [classFilter, setClassFilter] = useState('all');

  const load = useCallback(async () => {
    setLoading(true);
    try {
      const [list, cat] = await Promise.all([api.listCustomTools(), api.getToolCatalog()]);
      setTools(list);
      setCatalog(cat);
    } catch (error) {
      toast({ title: tl('settingsTools.couldNotLoadTools'), description: getApiErrorMessage(error, tl('errors.analystAccessRequired')), variant: 'destructive' });
    } finally {
      setLoading(false);
    }
  }, [toast, tl]);

  useEffect(() => { load(); }, [load]);

  const parseJson = (text: string, label: string): unknown => {
    try {
      return text.trim() ? JSON.parse(text) : {};
    } catch {
      throw new Error(`${label} is not valid JSON`);
    }
  };

  const save = async () => {
    if (!editing) return;
    let body: CustomToolInput;
    try {
      const config: Record<string, unknown> = editing.kind === 'http'
        ? {
          method: editing.method, url: editing.url, headers: parseJson(editing.headersText, 'Headers'),
          body_type: editing.bodyType,
          body: editing.bodyType === 'form' ? parseJson(editing.bodyText, 'Form body') : editing.bodyText,
          timeout_sec: Number(editing.timeout) || 20,
        }
        : { script: editing.script, timeout_sec: Number(editing.timeout) || 20 };
      body = {
        name: editing.name, description: editing.description, kind: editing.kind, enabled: editing.enabled,
        parameters_schema: parseJson(editing.schemaText, 'Parameter schema') as Record<string, unknown>,
        config, secrets: parseJson(editing.secretsText, 'Secrets') as Record<string, string>,
        allowed_specialists: editing.specialistsText.split(/[\s,]+/).map((v) => v.trim()).filter(Boolean),
      };
    } catch (error) {
      toast({ title: tl('common.invalidInput'), description: (error as Error).message, variant: 'destructive' });
      return;
    }
    setSaving(true);
    try {
      const saved = editing.id ? await api.updateCustomTool(editing.id, body) : await api.createCustomTool(body);
      setEditing(null);
      toast({ title: tl('common.saved'), description: tl('settingsTools.toolSaved', { name: saved.name }) });
      load();
    } catch (error) {
      toast({ title: tl('settingsMcpServers.couldNotSave'), description: getApiErrorMessage(error, tl('errors.adminAccessRequired')), variant: 'destructive' });
    } finally {
      setSaving(false);
    }
  };

  const remove = async (tool: CustomTool) => {
    if (!window.confirm(tl('settingsTools.deleteTool', { name: tool.name }))) return;
    try {
      await api.deleteCustomTool(tool.id);
      load();
    } catch (error) {
      toast({ title: tl('workspacePanel.couldNotDelete'), description: getApiErrorMessage(error, tl('errors.adminAccessRequired')), variant: 'destructive' });
    }
  };

  const runTest = async () => {
    if (!testing) return;
    let params: Record<string, unknown>;
    try {
      params = testing.params.trim() ? JSON.parse(testing.params) : {};
    } catch {
      toast({ title: tl('settingsTools.paramsAreNotValidJson'), variant: 'destructive' });
      return;
    }
    setSaving(true);
    try {
      const result = await api.testCustomTool(testing.tool.id, testing.target, params);
      setTesting({ ...testing, result: JSON.stringify(result, null, 2) });
      load();
    } catch (error) {
      setTesting({ ...testing, result: getApiErrorMessage(error, tl('errors.testFailed')) });
    } finally {
      setSaving(false);
    }
  };

  const setPolicy = async (entry: ToolCatalogEntry, value: string) => {
    try {
      await api.setToolPolicy(entry.name, value === 'default' ? null : value as 'auto' | 'confirm' | 'deny');
      toast({ title: tl('common.policyUpdated'), description: `${entry.name}: ${value === 'default' ? 'pattern default' : value}` });
      load();
    } catch (error) {
      toast({ title: tl('settingsTools.couldNotUpdatePolicy'), description: getApiErrorMessage(error, tl('errors.adminAccessRequired')), variant: 'destructive' });
    }
  };

  const shown = useMemo(() => (catalog?.tools || []).filter((t) =>
    (classFilter === 'all' || t.classification === classFilter || t.effective === classFilter)
    && (!filter || t.name.includes(filter.toLowerCase()) || t.description.toLowerCase().includes(filter.toLowerCase()))),
  [catalog, filter, classFilter]);

  return (
    <MainLayout>
      <Header title={tl('common.agentTools')} subtitle={tl('settingsTools.customToolsAndTheConfirmation')} />
      <div className="p-6 space-y-6">
        <Link href="/settings" className="text-sm text-muted-foreground inline-flex items-center gap-1 hover:underline">
          <ArrowLeft className="h-4 w-4" /> {tl('nav.settings')}
        </Link>

        <Card>
          <CardHeader className="flex flex-row items-start justify-between space-y-0">
            <div>
              <CardTitle className="flex items-center gap-2"><Wrench className="h-5 w-5" /> {tl('common.customTools')}</CardTitle>
              <CardDescription>
                {tl('settingsTools.httpToolsSendATemplated', { value: '{{target}}', value2: '{{param}}', value3: '{{secret.NAME}}' })}
              </CardDescription>
            </div>
            <div className="flex gap-2">
              <Button variant="outline" onClick={load} disabled={loading}>
                {loading ? <Loader2 className="h-4 w-4 animate-spin" /> : <RefreshCw className="h-4 w-4" />}
              </Button>
              <Button onClick={() => setEditing(emptyDraft())}><Plus className="h-4 w-4 mr-2" />{tl('common.newTool')}</Button>
            </div>
          </CardHeader>
          <CardContent>
            {tools.length === 0 ? (
              <p className="text-sm text-muted-foreground py-4">{tl('settingsTools.noCustomToolsRegistered')}</p>
            ) : (
              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead>{tl('common.name')}</TableHead>
                    <TableHead>{tl('common.description')}</TableHead>
                    <TableHead>{tl('common.specialists')}</TableHead>
                    <TableHead>{tl('common.policy')}</TableHead>
                    <TableHead>{tl('common.lastTest')}</TableHead>
                    <TableHead className="text-right">{tl('common.actions')}</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {tools.map((t) => (
                    <TableRow key={t.id}>
                      <TableCell className="font-medium whitespace-nowrap">
                        {t.name} <Badge variant="outline">{t.kind}</Badge>
                        {!t.enabled && <Badge variant="secondary" className="ml-1">{tl('common.disabled2')}</Badge>}
                      </TableCell>
                      <TableCell className="text-xs max-w-md">{t.description}</TableCell>
                      <TableCell className="text-xs">{t.allowed_specialists.join(', ') || tl('settingsMcpServers.mainAgentOnly')}</TableCell>
                      <TableCell><Badge variant={CLASS_VARIANT[t.policy]}>{t.policy}</Badge></TableCell>
                      <TableCell className="text-xs">{t.last_test_status || '—'}</TableCell>
                      <TableCell className="text-right whitespace-nowrap">
                        <Button size="sm" variant="ghost" title={tl('common.test')} onClick={() => setTesting({ tool: t, target: '', params: '{}' })}><FlaskConical className="h-4 w-4" /></Button>
                        <Button size="sm" variant="ghost" title={tl('common.edit')} onClick={() => setEditing(draftFrom(t))}><Pencil className="h-4 w-4" /></Button>
                        <Button size="sm" variant="ghost" title={tl('common.delete')} onClick={() => remove(t)}><Trash2 className="h-4 w-4" /></Button>
                      </TableCell>
                    </TableRow>
                  ))}
                </TableBody>
              </Table>
            )}
          </CardContent>
        </Card>

        <Card>
          <CardHeader>
            <CardTitle>{tl('common.toolCatalog')}</CardTitle>
            <CardDescription>
              {tl('settingsTools.everyToolTheAgentCan')}
              {catalog && !catalog.confirmation_enabled && ' ' + tl('settingsTools.confirmationsAreSwitchedOffFor')}
            </CardDescription>
            <div className="flex gap-2 pt-2">
              <Input placeholder={tl('common.filterTools')} value={filter} onChange={(e) => setFilter(e.target.value)} className="max-w-xs" />
              <Select value={classFilter} onValueChange={setClassFilter}>
                <SelectTrigger className="w-40"><SelectValue /></SelectTrigger>
                <SelectContent>
                  {['all', 'read_only', 'safe_recon', 'auto', 'confirm', 'deny'].map((c) => <SelectItem key={c} value={c}>{c}</SelectItem>)}
                </SelectContent>
              </Select>
            </div>
            {catalog && Object.keys(catalog.patterns).length > 0 && (
              <p className="text-xs text-muted-foreground pt-1">
                Patterns: {Object.entries(catalog.patterns).map(([k, v]) => `${k} → ${v}`).join(', ')}
              </p>
            )}
          </CardHeader>
          <CardContent>
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>{tl('common.tool')}</TableHead>
                  <TableHead>{tl('common.description')}</TableHead>
                  <TableHead>{tl('common.class')}</TableHead>
                  <TableHead>{tl('common.policy')}</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {shown.map((t) => (
                  <TableRow key={t.name}>
                    <TableCell className="font-mono text-xs whitespace-nowrap">{t.name}{t.source === 'custom' && <Badge variant="outline" className="ml-1">{tl('common.custom2')}</Badge>}</TableCell>
                    <TableCell className="text-xs max-w-xl">{t.description}</TableCell>
                    <TableCell><Badge variant={CLASS_VARIANT[t.classification]}>{t.classification.replace('_', ' ')}</Badge></TableCell>
                    <TableCell>
                      <Select value={t.policy || 'default'} onValueChange={(v) => setPolicy(t, v)}>
                        <SelectTrigger className="w-36 h-8 text-xs"><SelectValue /></SelectTrigger>
                        <SelectContent>
                          <SelectItem value="default">{t.source === 'custom' ? tl('common.defaultConfirm') : tl('settingsTools.default', { effective: t.effective })}</SelectItem>
                          <SelectItem value="auto">{tl('common.auto')}</SelectItem>
                          <SelectItem value="confirm">{tl('common.confirm')}</SelectItem>
                          <SelectItem value="deny">{tl('common.deny2')}</SelectItem>
                        </SelectContent>
                      </Select>
                    </TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          </CardContent>
        </Card>
      </div>

      {editing && (
        <Dialog open onOpenChange={(o) => { if (!o) setEditing(null); }}>
          <DialogContent className="max-w-3xl max-h-[90vh] overflow-y-auto">
            <DialogHeader>
              <DialogTitle>{editing.id ? tl('scanProfiles.edit', { name: editing.name }) : tl('settingsTools.newCustomTool')}</DialogTitle>
              <DialogDescription>{tl('settingsTools.maskedSecretsSentBackUnchanged')}</DialogDescription>
            </DialogHeader>
            <div className="space-y-4">
              <div className="grid grid-cols-3 gap-4">
                <div className="space-y-1 col-span-2">
                  <Label>{tl('common.name')}</Label>
                  <Input value={editing.name} onChange={(e) => setEditing({ ...editing, name: e.target.value })} placeholder="acme_order_lookup" />
                </div>
                <div className="space-y-1">
                  <Label>{tl('common.kind')}</Label>
                  <Select value={editing.kind} onValueChange={(v) => setEditing({ ...editing, kind: v as Draft['kind'] })}>
                    <SelectTrigger><SelectValue /></SelectTrigger>
                    <SelectContent>
                      <SelectItem value="http">{tl('common.http2')}</SelectItem>
                      <SelectItem value="sandbox_script">sandbox_script</SelectItem>
                    </SelectContent>
                  </Select>
                </div>
              </div>
              <div className="space-y-1">
                <Label>{tl('settingsTools.descriptionWhatTheAgentSees')}</Label>
                <Input value={editing.description} onChange={(e) => setEditing({ ...editing, description: e.target.value })} />
              </div>
              <div className="space-y-1">
                <Label>{tl('settingsTools.parameterSchemaJsonObjectSchema')}</Label>
                <Textarea className="font-mono text-xs min-h-[120px]" value={editing.schemaText} onChange={(e) => setEditing({ ...editing, schemaText: e.target.value })} />
              </div>
              {editing.kind === 'http' ? (
                <>
                  <div className="grid grid-cols-4 gap-4">
                    <div className="space-y-1">
                      <Label>{tl('common.method')}</Label>
                      <Select value={editing.method} onValueChange={(v) => setEditing({ ...editing, method: v })}>
                        <SelectTrigger><SelectValue /></SelectTrigger>
                        <SelectContent>
                          {['GET', 'HEAD', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS'].map((m) => <SelectItem key={m} value={m}>{m}</SelectItem>)}
                        </SelectContent>
                      </Select>
                    </div>
                    <div className="space-y-1 col-span-3">
                      <Label>{tl('common.urlTemplate')}</Label>
                      <Input className="font-mono text-xs" value={editing.url} onChange={(e) => setEditing({ ...editing, url: e.target.value })} />
                    </div>
                  </div>
                  <div className="space-y-1">
                    <Label>{tl('common.headersJson')}</Label>
                    <Textarea className="font-mono text-xs" value={editing.headersText} onChange={(e) => setEditing({ ...editing, headersText: e.target.value })} />
                  </div>
                  <div className="grid grid-cols-4 gap-4">
                    <div className="space-y-1">
                      <Label>{tl('common.body')}</Label>
                      <Select value={editing.bodyType} onValueChange={(v) => setEditing({ ...editing, bodyType: v })}>
                        <SelectTrigger><SelectValue /></SelectTrigger>
                        <SelectContent>
                          {['none', 'json', 'form', 'text'].map((m) => <SelectItem key={m} value={m}>{m}</SelectItem>)}
                        </SelectContent>
                      </Select>
                    </div>
                    {editing.bodyType !== 'none' && (
                      <div className="space-y-1 col-span-3">
                        <Label>{tl('common.bodyTemplate')}</Label>
                        <Textarea className="font-mono text-xs" value={editing.bodyText} onChange={(e) => setEditing({ ...editing, bodyText: e.target.value })} />
                      </div>
                    )}
                  </div>
                </>
              ) : (
                <div className="space-y-1">
                  <Label>{tl('settingsTools.scriptPythonParamsAndSecrets')}</Label>
                  <Textarea className="font-mono text-xs min-h-[180px]" value={editing.script} onChange={(e) => setEditing({ ...editing, script: e.target.value })} />
                </div>
              )}
              <div className="grid grid-cols-3 gap-4">
                <div className="space-y-1">
                  <Label>{tl('common.timeoutS')}</Label>
                  <Input value={editing.timeout} onChange={(e) => setEditing({ ...editing, timeout: e.target.value })} />
                </div>
                <div className="space-y-1 col-span-2">
                  <Label>{tl('settingsTools.specialistsCommaSeparatedAll')}</Label>
                  <Input value={editing.specialistsText} onChange={(e) => setEditing({ ...editing, specialistsText: e.target.value })} placeholder={tl('common.apiAuthzAuthLogic')} />
                </div>
              </div>
              <div className="space-y-1">
                <Label>{tl('settingsTools.secretsJsonNameValueStored')}</Label>
                <Textarea className="font-mono text-xs" value={editing.secretsText} onChange={(e) => setEditing({ ...editing, secretsText: e.target.value })} />
              </div>
              <label className="flex items-center gap-2 text-sm"><Switch checked={editing.enabled} onCheckedChange={(v) => setEditing({ ...editing, enabled: v })} /> {tl('common.enabled')}</label>
            </div>
            <DialogFooter>
              <Button variant="outline" onClick={() => setEditing(null)}>{tl('common.cancel')}</Button>
              <Button onClick={save} disabled={saving}>{saving && <Loader2 className="h-4 w-4 mr-2 animate-spin" />}{tl('common.save')}</Button>
            </DialogFooter>
          </DialogContent>
        </Dialog>
      )}

      {testing && (
        <Dialog open onOpenChange={(o) => { if (!o) setTesting(null); }}>
          <DialogContent className="max-w-2xl max-h-[90vh] overflow-y-auto">
            <DialogHeader>
              <DialogTitle>{tl('settingsTools.test', { name: testing.tool.name })}</DialogTitle>
              <DialogDescription>{tl('settingsTools.runsOnceAgainstAnIn')}</DialogDescription>
            </DialogHeader>
            <div className="space-y-3">
              <div className="space-y-1">
                <Label>{tl('settingsTools.targetInScopeHostOr')}</Label>
                <Input value={testing.target} onChange={(e) => setTesting({ ...testing, target: e.target.value })} placeholder="https://app.example.com" />
              </div>
              <div className="space-y-1">
                <Label>{tl('common.paramsJson')}</Label>
                <Textarea className="font-mono text-xs" value={testing.params} onChange={(e) => setTesting({ ...testing, params: e.target.value })} />
              </div>
              {testing.result && <pre className="text-xs whitespace-pre-wrap bg-muted p-3 rounded max-h-80 overflow-y-auto">{testing.result}</pre>}
            </div>
            <DialogFooter>
              <Button variant="outline" onClick={() => setTesting(null)}>{tl('common.close')}</Button>
              <Button onClick={runTest} disabled={saving || !testing.target.trim()}>{saving && <Loader2 className="h-4 w-4 mr-2 animate-spin" />}{tl('common.runTest')}</Button>
            </DialogFooter>
          </DialogContent>
        </Dialog>
      )}
    </MainLayout>
  );
}
