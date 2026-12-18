'use client';

// Agent definitions (f5: P33, E21): built-in roles and custom specialists,
// with version history, diff and restore. Admin only.

import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { Bot, History, Loader2, Plus, RotateCcw, Save, Trash2 } from 'lucide-react';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { Label } from '@/components/ui/label';
import { Badge } from '@/components/ui/badge';
import { Switch } from '@/components/ui/switch';
import { Textarea } from '@/components/ui/textarea';
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from '@/components/ui/select';
import {
  api, getApiErrorMessage, type AgentDefinitionMeta, type AgentDefinitionPayload,
  type AgentDefinitionSummary, type AgentDefinitionVersion, type AgentDefinitionView,
} from '@/lib/api';
import { useToast } from '@/hooks/use-toast';
import { editorMayWrite, requestSequence } from '@/lib/agent-definition-editor.mjs';
import { useT } from '@/i18n';

type TriState = 'default' | 'on' | 'off';

interface Draft {
  key: string;
  display_name: string;
  description: string;
  prompt_mode: 'default' | 'append' | 'replace' | 'full';
  prompt_text: string;
  customTools: boolean;
  allowed_tools: string[];
  max_turns: string;
  run_seconds: string;
  web_search: TriState;
  interactive_shell: TriState;
  llm_profile_id: string;
  wrapup_prompt: string;
  wrapup_turns: string;
  enabled: boolean;
  skills: string[];
  mcp_servers: string[];
}

const toTri = (v: boolean | null | undefined): TriState => (v === true ? 'on' : v === false ? 'off' : 'default');
const fromTri = (v: TriState): boolean | null => (v === 'on' ? true : v === 'off' ? false : null);
const num = (v: string): number | null => (v.trim() ? Number(v) : null);

function draftFrom(view: AgentDefinitionView): Draft {
  const d = view.definition;
  const eff = view.effective;
  return {
    key: view.key,
    display_name: d?.display_name ?? '',
    description: d?.description ?? '',
    prompt_mode: (d?.prompt_mode ?? (view.kind === 'custom' ? 'full' : 'default')) as Draft['prompt_mode'],
    prompt_text: d?.prompt_text ?? '',
    customTools: d?.allowed_tools != null,
    allowed_tools: (d?.allowed_tools ?? eff.allowed_tools ?? []) as string[],
    max_turns: d?.max_turns != null ? String(d.max_turns) : '',
    run_seconds: d?.run_seconds != null ? String(d.run_seconds) : '',
    web_search: toTri(d?.web_search),
    interactive_shell: toTri(d?.interactive_shell),
    llm_profile_id: d?.llm_profile_id ? String(d.llm_profile_id) : 'none',
    wrapup_prompt: d?.wrapup_prompt ?? '',
    wrapup_turns: d?.wrapup_turns != null ? String(d.wrapup_turns) : '',
    enabled: d?.enabled ?? true,
    skills: view.skills,
    mcp_servers: view.mcp_servers,
  };
}

function emptyCustom(meta: AgentDefinitionMeta | null): Draft {
  return {
    key: '', display_name: '', description: '', prompt_mode: 'full', prompt_text: '', customTools: true,
    allowed_tools: meta?.custom_default_tools ?? [], max_turns: '', run_seconds: '', web_search: 'default',
    interactive_shell: 'default', llm_profile_id: 'none', wrapup_prompt: '', wrapup_turns: '', enabled: true,
    skills: [], mcp_servers: [],
  };
}

function payloadFrom(draft: Draft, isCommander: boolean, note: string): AgentDefinitionPayload {
  const base: AgentDefinitionPayload = {
    display_name: draft.display_name,
    description: draft.description,
    prompt_mode: draft.prompt_mode,
    prompt_text: draft.prompt_mode === 'default' ? '' : draft.prompt_text,
    wrapup_prompt: draft.wrapup_prompt.trim() ? draft.wrapup_prompt : null,
    wrapup_turns: num(draft.wrapup_turns),
    enabled: draft.enabled,
    note,
  };
  if (isCommander) return base;
  return {
    ...base,
    allowed_tools: draft.customTools ? draft.allowed_tools : null,
    max_turns: num(draft.max_turns),
    run_seconds: num(draft.run_seconds),
    web_search: fromTri(draft.web_search),
    interactive_shell: fromTri(draft.interactive_shell),
    llm_profile_id: draft.llm_profile_id === 'none' ? null : Number(draft.llm_profile_id),
    skills: draft.skills,
    mcp_servers: draft.mcp_servers,
  };
}

function Chips({ options, selected, onChange }: { options: string[]; selected: string[]; onChange: (v: string[]) => void }) {
  return (
    <div className="flex flex-wrap gap-1">
      {options.map((name) => {
        const on = selected.includes(name);
        return (
          <Badge key={name} variant={on ? 'default' : 'outline'} className="cursor-pointer select-none"
            onClick={() => onChange(on ? selected.filter((s) => s !== name) : [...selected, name])}>
            {name}
          </Badge>
        );
      })}
    </div>
  );
}

function TriSelect({ value, onChange }: { value: TriState; onChange: (v: TriState) => void }) {
  const t = useT();
  return (
    <Select value={value} onValueChange={(v) => onChange(v as TriState)}>
      <SelectTrigger className="w-40"><SelectValue /></SelectTrigger>
      <SelectContent>
        <SelectItem value="default">{t('agentDefs.roleDefault')}</SelectItem>
        <SelectItem value="on">{t('agentDefs.on')}</SelectItem>
        <SelectItem value="off">{t('agentDefs.off')}</SelectItem>
      </SelectContent>
    </Select>
  );
}

export function AgentDefinitionsPanel() {
  const t = useT();
  const { toast } = useToast();
  const [agents, setAgents] = useState<AgentDefinitionSummary[]>([]);
  const [meta, setMeta] = useState<AgentDefinitionMeta | null>(null);
  const [selected, setSelected] = useState<string>('commander');
  const [view, setView] = useState<AgentDefinitionView | null>(null);
  const [draft, setDraft] = useState<Draft | null>(null);
  const [creating, setCreating] = useState(false);
  const [note, setNote] = useState('');
  const [toolFilter, setToolFilter] = useState('');
  const [versions, setVersions] = useState<AgentDefinitionVersion[]>([]);
  const [diff, setDiff] = useState('');
  const [busy, setBusy] = useState(false);
  // q1: the key whose definition is loaded into view/draft/versions, and a
  // request sequence so a slow earlier read never lands on a later selection.
  const [loadedKey, setLoadedKey] = useState<string | null>(null);
  const loadSeq = useRef(requestSequence());
  const loadedKeyRef = useRef<string | null>(null);
  useEffect(() => { loadedKeyRef.current = loadedKey; }, [loadedKey]);

  const fail = useCallback((title: string, error: unknown) => {
    toast({ title, description: getApiErrorMessage(error, t('agentDefs.adminRequired')), variant: 'destructive' });
  }, [toast, t]);

  const loadList = useCallback(async () => {
    try {
      const [list, m] = await Promise.all([api.listAgentDefinitions(), api.getAgentDefinitionMeta()]);
      setAgents(list.agents);
      setMeta(m);
    } catch (error) {
      fail(t('agentDefs.loadFailed'), error);
    }
  }, [fail, t]);

  const loadAgent = useCallback(async (key: string) => {
    const seq = loadSeq.current.next();
    setLoadedKey(null);
    try {
      const [v, vs] = await Promise.all([api.getAgentDefinition(key), api.listAgentDefinitionVersions(key)]);
      if (!loadSeq.current.isCurrent(seq) || v.key !== key) return;
      setView(v);
      setDraft(draftFrom(v));
      setVersions(vs.versions);
      setDiff('');
      setLoadedKey(key);
    } catch (error) {
      if (!loadSeq.current.isCurrent(seq)) return;
      // Never leave another agent's draft editable under this selection.
      setView(null);
      setDraft(null);
      setVersions([]);
      setDiff('');
      fail(t('agentDefs.loadFailed'), error);
    }
  }, [fail, t]);

  useEffect(() => { loadList(); }, [loadList]);
  useEffect(() => { if (!creating) loadAgent(selected); }, [selected, creating, loadAgent]);

  const isCommander = !creating && selected === 'commander';
  // Save, delete, diff and restore act on the selected key only once its own
  // definition is loaded and the draft belongs to it.
  const loadedSelected = !creating && editorMayWrite({
    creating: false, selected, loadedKey, viewKey: view?.key, draftKey: draft?.key,
  });
  const canSave = editorMayWrite({
    creating, selected, loadedKey, viewKey: view?.key, draftKey: draft ? draft.key : null,
  });
  const isCustom = creating || view?.kind === 'custom';
  const tools = useMemo(() => (meta?.tools ?? []).filter((name) => name.includes(toolFilter.trim())), [meta, toolFilter]);

  const startCreate = () => {
    loadSeq.current.cancel(); // drop any read still in flight
    setLoadedKey(null);
    setCreating(true);
    setView(null);
    setVersions([]);
    setDiff('');
    setDraft(emptyCustom(meta));
  };

  const conflict = (error: unknown) => (error as { response?: { status?: number } })?.response?.status === 409;

  const save = async () => {
    if (!draft || !canSave) return;
    const key = draft.key;
    setBusy(true);
    try {
      const payload = payloadFrom(draft, isCommander, note);
      if (creating) {
        const created = await api.createAgentDefinition({ ...payload, key: key.trim() });
        setCreating(false);
        setSelected(created.key);
      } else {
        await api.saveAgentDefinition(key, { ...payload, base_version: view?.definition?.version ?? 0 });
        await loadAgent(key);
      }
      setNote('');
      toast({ title: t('agentDefs.saved') });
      await loadList();
    } catch (error) {
      if (conflict(error)) {
        toast({ title: t('agentDefs.conflict'), description: getApiErrorMessage(error, ''), variant: 'destructive' });
        await Promise.all([loadAgent(key), loadList()]);
      } else {
        fail(t('agentDefs.saveFailed'), error);
      }
    } finally {
      setBusy(false);
    }
  };

  const remove = async () => {
    if (!view || !loadedSelected) return;
    const message = view.kind === 'custom' ? t('agentDefs.confirmDelete', { key: view.key }) : t('agentDefs.confirmReset', { key: view.key });
    if (!window.confirm(message)) return;
    setBusy(true);
    try {
      await api.deleteAgentDefinition(view.key, view.definition?.version ?? 0);
      if (view.kind === 'custom') setSelected('commander');
      else await loadAgent(view.key);
      await loadList();
    } catch (error) {
      if (conflict(error)) {
        toast({ title: t('agentDefs.conflict'), description: getApiErrorMessage(error, ''), variant: 'destructive' });
        await Promise.all([loadAgent(view.key), loadList()]);
      } else {
        fail(t('agentDefs.saveFailed'), error);
      }
    } finally {
      setBusy(false);
    }
  };

  const showDiff = async (version: number) => {
    if (!loadedSelected || !loadedKey) return;
    const key = loadedKey;
    try {
      const result = await api.diffAgentDefinition(key, version);
      if (key !== loadedKeyRef.current) return;
      setDiff(result.diff || t('agentDefs.noDiff'));
    } catch (error) {
      fail(t('agentDefs.loadFailed'), error);
    }
  };

  const restore = async (version: number) => {
    if (!loadedSelected || !loadedKey) return;
    const key = loadedKey;
    if (!window.confirm(t('agentDefs.confirmRestore', { version: String(version) }))) return;
    try {
      await api.restoreAgentDefinition(key, version);
      await Promise.all([loadAgent(key), loadList()]);
      toast({ title: t('agentDefs.restored', { version: String(version) }) });
    } catch (error) {
      fail(t('agentDefs.saveFailed'), error);
    }
  };

  const set = (patch: Partial<Draft>) => setDraft((d) => (d ? { ...d, ...patch } : d));

  return (
    <Card>
      <CardHeader>
        <CardTitle className="flex items-center gap-2"><Bot className="h-5 w-5" /> {t('agentDefs.title')}</CardTitle>
        <CardDescription>{t('agentDefs.description')}</CardDescription>
      </CardHeader>
      <CardContent className="grid gap-6 lg:grid-cols-[260px_1fr]">
        <div className="space-y-2">
          <Button size="sm" variant="outline" className="w-full" onClick={startCreate}>
            <Plus className="h-4 w-4 mr-2" />{t('agentDefs.newAgent')}
          </Button>
          <div className="max-h-[640px] overflow-y-auto space-y-1">
            {agents.map((a) => (
              <button key={a.key} type="button"
                className={`w-full text-left rounded px-2 py-1 text-sm hover:bg-muted ${!creating && selected === a.key ? 'bg-muted' : ''}`}
                onClick={() => { setCreating(false); setSelected(a.key); }}>
                <div className="flex items-center gap-1">
                  <span className="font-mono truncate">{a.key}</span>
                  {a.kind === 'custom' && <Badge variant="secondary">{t('agentDefs.custom')}</Badge>}
                  {a.customized && a.kind === 'builtin' && <Badge variant="outline">{t('agentDefs.changed')}</Badge>}
                  {!a.enabled && <Badge variant="destructive">{t('common.disabled')}</Badge>}
                </div>
              </button>
            ))}
          </div>
        </div>
        {draft && (
          <div className="space-y-4">
            <div className="grid gap-3 md:grid-cols-2">
              {creating && (
                <div className="space-y-1">
                  <Label>{t('agentDefs.key')}</Label>
                  <Input value={draft.key} onChange={(e) => set({ key: e.target.value })} placeholder="graphql_hunter" />
                </div>
              )}
              <div className="space-y-1">
                <Label>{t('agentDefs.displayName')}</Label>
                <Input value={draft.display_name} onChange={(e) => set({ display_name: e.target.value })}
                  placeholder={view?.defaults?.display_name ?? ''} />
              </div>
              <div className="flex items-center gap-2 pt-6">
                <Switch checked={draft.enabled} disabled={view?.protected} onCheckedChange={(v) => set({ enabled: v })} />
                <Label>{t('common.enabled')}</Label>
                {view?.protected && <span className="text-xs text-muted-foreground">{t('agentDefs.protected')}</span>}
              </div>
            </div>
            <div className="space-y-1">
              <Label>{t('agentDefs.descriptionLabel')}</Label>
              <Textarea className="min-h-[60px]" value={draft.description} onChange={(e) => set({ description: e.target.value })}
                placeholder={view?.defaults?.description ?? t('agentDefs.descriptionHint')} />
            </div>
            <div className="space-y-1">
              <div className="flex items-center gap-3">
                <Label>{t('agentDefs.prompt')}</Label>
                {!isCustom && (
                  <Select value={draft.prompt_mode} onValueChange={(v) => set({ prompt_mode: v as Draft['prompt_mode'] })}>
                    <SelectTrigger className="w-36 h-8"><SelectValue /></SelectTrigger>
                    <SelectContent>
                      <SelectItem value="default">{t('agentDefs.modeDefault')}</SelectItem>
                      <SelectItem value="append">{t('agentDefs.modeAppend')}</SelectItem>
                      <SelectItem value="replace">{t('agentDefs.modeReplace')}</SelectItem>
                    </SelectContent>
                  </Select>
                )}
              </div>
              {draft.prompt_mode !== 'default' && (
                <Textarea className="font-mono text-xs min-h-[200px]" value={draft.prompt_text}
                  onChange={(e) => set({ prompt_text: e.target.value })} />
              )}
              <p className="text-xs text-muted-foreground">{t('agentDefs.promptNote')}</p>
            </div>
            {!isCommander && (
              <>
                <div className="space-y-1">
                  <div className="flex items-center gap-2">
                    <Label>{t('agentDefs.tools')}</Label>
                    {!isCustom && (
                      <>
                        <Switch checked={draft.customTools} onCheckedChange={(v) => set({ customTools: v })} />
                        <span className="text-xs text-muted-foreground">{t('agentDefs.customTools')}</span>
                      </>
                    )}
                  </div>
                  {draft.customTools || isCustom ? (
                    <>
                      <Input className="h-8 w-64" value={toolFilter} onChange={(e) => setToolFilter(e.target.value)}
                        placeholder={t('agentDefs.filterTools')} />
                      <div className="max-h-48 overflow-y-auto border rounded p-2">
                        <Chips options={tools} selected={draft.allowed_tools} onChange={(v) => set({ allowed_tools: v })} />
                      </div>
                      <p className="text-xs text-muted-foreground">{t('agentDefs.toolsSelected', { count: String(draft.allowed_tools.length) })}</p>
                    </>
                  ) : (
                    <p className="text-xs text-muted-foreground font-mono">{(view?.defaults?.allowed_tools ?? []).join(', ')}</p>
                  )}
                </div>
                <div className="grid gap-3 md:grid-cols-3">
                  <div className="space-y-1">
                    <Label>{t('agentDefs.maxTurns')}</Label>
                    <Input type="number" value={draft.max_turns} onChange={(e) => set({ max_turns: e.target.value })}
                      placeholder={String(view?.defaults?.max_turns ?? 6)} />
                  </div>
                  <div className="space-y-1">
                    <Label>{t('agentDefs.runSeconds')}</Label>
                    <Input type="number" value={draft.run_seconds} onChange={(e) => set({ run_seconds: e.target.value })} />
                  </div>
                  <div className="space-y-1">
                    <Label>{t('agentDefs.llmProfile')}</Label>
                    <Select value={draft.llm_profile_id} onValueChange={(v) => set({ llm_profile_id: v })}>
                      <SelectTrigger><SelectValue /></SelectTrigger>
                      <SelectContent>
                        <SelectItem value="none">{t('agentDefs.taskRouting')}</SelectItem>
                        {(meta?.llm_profiles ?? []).map((p) => (
                          <SelectItem key={p.id} value={String(p.id)}>{p.name} ({p.model})</SelectItem>
                        ))}
                      </SelectContent>
                    </Select>
                  </div>
                  <div className="space-y-1">
                    <Label>{t('agentDefs.webSearch')}</Label>
                    <TriSelect value={draft.web_search} onChange={(v) => set({ web_search: v })} />
                  </div>
                  <div className="space-y-1">
                    <Label>{t('agentDefs.interactiveShell')}</Label>
                    <TriSelect value={draft.interactive_shell} onChange={(v) => set({ interactive_shell: v })} />
                  </div>
                </div>
                <div className="grid gap-3 md:grid-cols-2">
                  <div className="space-y-1">
                    <Label>{t('agentDefs.skills')}</Label>
                    <Chips options={meta?.skills ?? []} selected={draft.skills} onChange={(v) => set({ skills: v })} />
                  </div>
                  <div className="space-y-1">
                    <Label>{t('agentDefs.mcpServers')}</Label>
                    <Chips options={meta?.mcp_servers ?? []} selected={draft.mcp_servers} onChange={(v) => set({ mcp_servers: v })} />
                  </div>
                </div>
              </>
            )}
            <div className="grid gap-3 md:grid-cols-[1fr_160px]">
              <div className="space-y-1">
                <Label>{t('agentDefs.wrapupPrompt')}</Label>
                <Textarea className="font-mono text-xs min-h-[100px]" value={draft.wrapup_prompt}
                  onChange={(e) => set({ wrapup_prompt: e.target.value })}
                  placeholder={String(view?.defaults?.wrapup_prompt ?? '')} />
                <p className="text-xs text-muted-foreground">{t('agentDefs.wrapupNote')}</p>
              </div>
              <div className="space-y-1">
                <Label>{t('agentDefs.wrapupTurns')}</Label>
                <Input type="number" value={draft.wrapup_turns} onChange={(e) => set({ wrapup_turns: e.target.value })}
                  placeholder={String(view?.defaults?.wrapup_turns ?? 2)} />
              </div>
            </div>
            <div className="flex flex-wrap gap-2 items-center">
              <Input className="w-72 h-9" value={note} onChange={(e) => setNote(e.target.value)} placeholder={t('agentDefs.versionNote')} />
              <Button onClick={save} disabled={busy || !canSave}>
                {busy ? <Loader2 className="h-4 w-4 mr-2 animate-spin" /> : <Save className="h-4 w-4 mr-2" />}{t('common.save')}
              </Button>
              {view?.definition && (
                <Button variant="outline" onClick={remove} disabled={busy || !loadedSelected}>
                  {view.kind === 'custom'
                    ? <><Trash2 className="h-4 w-4 mr-2" />{t('agentDefs.delete')}</>
                    : <><RotateCcw className="h-4 w-4 mr-2" />{t('agentDefs.reset')}</>}
                </Button>
              )}
            </div>
            {versions.length > 0 && (
              <div className="space-y-2">
                <Label className="flex items-center gap-2"><History className="h-4 w-4" />{t('agentDefs.versions')}</Label>
                <div className="border rounded divide-y max-h-56 overflow-y-auto">
                  {versions.map((v) => (
                    <div key={v.version} className="flex items-center gap-2 px-2 py-1 text-sm">
                      <span className="font-mono w-10">v{v.version}</span>
                      <span className="flex-1 truncate text-muted-foreground">
                        {v.note || '—'} · {v.created_by} · {v.created_at ? new Date(v.created_at).toLocaleString() : ''}
                      </span>
                      <Button size="sm" variant="ghost" disabled={!loadedSelected} onClick={() => showDiff(v.version)}>{t('agentDefs.diff')}</Button>
                      <Button size="sm" variant="ghost" disabled={!loadedSelected} onClick={() => restore(v.version)}>{t('agentDefs.restore')}</Button>
                    </div>
                  ))}
                </div>
                {diff && <pre className="text-xs whitespace-pre-wrap bg-muted p-3 rounded max-h-80 overflow-y-auto">{diff}</pre>}
              </div>
            )}
          </div>
        )}
      </CardContent>
    </Card>
  );
}
