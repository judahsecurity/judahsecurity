'use client';

// Tool catalog overrides (f5: P24): description, default inputs, global
// disable and per-agent binding for one tool. Admin only.

import { useCallback, useEffect, useState } from 'react';
import { Loader2, RotateCcw, Save, Wrench } from 'lucide-react';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { Label } from '@/components/ui/label';
import { Badge } from '@/components/ui/badge';
import { Switch } from '@/components/ui/switch';
import { Textarea } from '@/components/ui/textarea';
import { api, getApiErrorMessage, type ToolOverride } from '@/lib/api';
import { useToast } from '@/hooks/use-toast';
import { useT } from '@/i18n';

export function ToolOverridesPanel({ tools }: { tools: string[] }) {
  const t = useT();
  const { toast } = useToast();
  const [overrides, setOverrides] = useState<ToolOverride[]>([]);
  const [agents, setAgents] = useState<string[]>([]);
  const [maxDescription, setMaxDescription] = useState(600);
  const [tool, setTool] = useState('');
  const [schema, setSchema] = useState<Record<string, { type: string; required: boolean }> | null>(null);
  const [defaultDoc, setDefaultDoc] = useState('');
  const [description, setDescription] = useState('');
  const [defaults, setDefaults] = useState('{}');
  const [disabled, setDisabled] = useState(false);
  const [bound, setBound] = useState<string[] | null>(null);
  const [busy, setBusy] = useState(false);

  const fail = useCallback((title: string, error: unknown) => {
    toast({ title, description: getApiErrorMessage(error, t('agentDefs.adminRequired')), variant: 'destructive' });
  }, [toast, t]);

  const loadList = useCallback(async () => {
    try {
      const data = await api.listToolOverrides();
      setOverrides(data.overrides);
      setAgents(data.agents);
      setMaxDescription(data.max_description);
    } catch (error) {
      fail(t('toolOverrides.loadFailed'), error);
    }
  }, [fail, t]);

  useEffect(() => { loadList(); }, [loadList]);

  const pick = async (name: string) => {
    setTool(name);
    if (!tools.includes(name)) return;
    try {
      const data = await api.getToolOverride(name);
      setSchema(data.schema);
      setDefaultDoc(data.default_doc);
      setDescription(data.override?.description ?? '');
      setDefaults(JSON.stringify(data.override?.defaults ?? {}, null, 2));
      setDisabled(Boolean(data.override?.disabled));
      setBound(data.override?.agents ?? null);
    } catch (error) {
      fail(t('toolOverrides.loadFailed'), error);
    }
  };

  const save = async () => {
    let parsed: Record<string, unknown>;
    try {
      parsed = JSON.parse(defaults || '{}');
      if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) throw new Error('object');
    } catch {
      toast({ title: t('toolOverrides.badDefaults'), variant: 'destructive' });
      return;
    }
    setBusy(true);
    try {
      await api.saveToolOverride(tool, { description: description.trim() || null, defaults: parsed, disabled, agents: bound });
      toast({ title: t('toolOverrides.saved', { tool }) });
      await loadList();
    } catch (error) {
      fail(t('toolOverrides.saveFailed'), error);
    } finally {
      setBusy(false);
    }
  };

  const reset = async (name: string) => {
    setBusy(true);
    try {
      await api.resetToolOverride(name);
      if (name === tool) await pick(name);
      await loadList();
    } catch (error) {
      fail(t('toolOverrides.saveFailed'), error);
    } finally {
      setBusy(false);
    }
  };

  const toggleAgent = (agent: string) => {
    const current = bound ?? [];
    setBound(current.includes(agent) ? current.filter((a) => a !== agent) : [...current, agent]);
  };

  return (
    <Card>
      <CardHeader>
        <CardTitle className="flex items-center gap-2"><Wrench className="h-5 w-5" /> {t('toolOverrides.title')}</CardTitle>
        <CardDescription>{t('toolOverrides.description')}</CardDescription>
      </CardHeader>
      <CardContent className="space-y-4">
        <div className="flex gap-2 items-end">
          <div className="space-y-1">
            <Label>{t('toolOverrides.tool')}</Label>
            <Input list="f5-tool-names" className="w-72" value={tool} onChange={(e) => pick(e.target.value)} />
            <datalist id="f5-tool-names">{tools.map((name) => <option key={name} value={name} />)}</datalist>
          </div>
        </div>
        {tools.includes(tool) && (
          <div className="space-y-3">
            {defaultDoc && <p className="text-xs text-muted-foreground whitespace-pre-wrap">{defaultDoc}</p>}
            <div className="space-y-1">
              <Label>{t('toolOverrides.descriptionLabel', { max: String(maxDescription) })}</Label>
              <Textarea value={description} maxLength={maxDescription} onChange={(e) => setDescription(e.target.value)} />
            </div>
            <div className="space-y-1">
              <Label>{t('toolOverrides.defaults')}</Label>
              <Textarea className="font-mono text-xs" value={defaults} onChange={(e) => setDefaults(e.target.value)} />
              <p className="text-xs text-muted-foreground">
                {schema
                  ? Object.entries(schema).map(([name, s]) => `${name}: ${s.type}${s.required ? '' : '?'}`).join(', ')
                  : t('toolOverrides.noSchema')}
              </p>
            </div>
            <div className="flex items-center gap-2">
              <Switch checked={disabled} onCheckedChange={setDisabled} />
              <Label>{t('toolOverrides.disabled')}</Label>
            </div>
            <div className="space-y-1">
              <div className="flex items-center gap-2">
                <Switch checked={bound !== null} onCheckedChange={(v) => setBound(v ? [] : null)} />
                <Label>{t('toolOverrides.bindAgents')}</Label>
              </div>
              {bound !== null && (
                <div className="flex flex-wrap gap-1">
                  {agents.map((agent) => (
                    <Badge key={agent} variant={bound.includes(agent) ? 'default' : 'outline'} className="cursor-pointer"
                      onClick={() => toggleAgent(agent)}>{agent}</Badge>
                  ))}
                </div>
              )}
            </div>
            <Button onClick={save} disabled={busy}>
              {busy ? <Loader2 className="h-4 w-4 mr-2 animate-spin" /> : <Save className="h-4 w-4 mr-2" />}{t('common.save')}
            </Button>
          </div>
        )}
        {overrides.length > 0 && (
          <div className="border rounded divide-y">
            {overrides.map((o) => (
              <div key={o.tool} className="flex items-center gap-2 px-2 py-1 text-sm">
                <button type="button" className="font-mono hover:underline" onClick={() => pick(o.tool)}>{o.tool}</button>
                {o.disabled && <Badge variant="destructive">{t('common.disabled')}</Badge>}
                {o.description && <Badge variant="outline">{t('toolOverrides.hasDescription')}</Badge>}
                {Object.keys(o.defaults).length > 0 && <Badge variant="outline">{t('toolOverrides.hasDefaults')}</Badge>}
                {o.agents && <Badge variant="outline">{o.agents.join(', ') || t('toolOverrides.noAgents')}</Badge>}
                <span className="flex-1" />
                <Button size="sm" variant="ghost" onClick={() => reset(o.tool)} disabled={busy}>
                  <RotateCcw className="h-4 w-4 mr-1" />{t('agentDefs.reset')}
                </Button>
              </div>
            ))}
          </div>
        )}
      </CardContent>
    </Card>
  );
}

export function ReporterSettingsCard() {
  const t = useT();
  const { toast } = useToast();
  const [enabled, setEnabled] = useState(false);
  const [tools, setTools] = useState<string[]>([]);

  useEffect(() => {
    api.getReporterSettings().then((data) => { setEnabled(data.enabled); setTools(data.tools); }).catch(() => undefined);
  }, []);

  const toggle = async (value: boolean) => {
    try {
      setEnabled((await api.setReporterSettings(value)).enabled);
    } catch (error) {
      toast({ title: t('reporter.saveFailed'), description: getApiErrorMessage(error, t('agentDefs.adminRequired')), variant: 'destructive' });
    }
  };

  return (
    <Card>
      <CardHeader>
        <CardTitle>{t('reporter.title')}</CardTitle>
        <CardDescription>{t('reporter.description', { tools: tools.join(', ') })}</CardDescription>
      </CardHeader>
      <CardContent className="flex items-center gap-2">
        <Switch checked={enabled} onCheckedChange={toggle} />
        <Label>{t('reporter.enable')}</Label>
      </CardContent>
    </Card>
  );
}
