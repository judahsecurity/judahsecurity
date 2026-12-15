'use client';

// User-created chat assistants (f5, AGENT_CUSTOM_ASSISTANTS). An analyst
// writes the prompt and picks tools and skills from the admin-allowed list;
// conversations are separate from runs. Only an admin can grant start_run.

import { useCallback, useEffect, useState } from 'react';
import { Loader2, MessageSquare, Plus, Save, Send, Trash2 } from 'lucide-react';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { Label } from '@/components/ui/label';
import { Badge } from '@/components/ui/badge';
import { Switch } from '@/components/ui/switch';
import { Textarea } from '@/components/ui/textarea';
import { api, getApiErrorMessage, type AssistantChatMessage, type CustomAssistant } from '@/lib/api';
import { useToast } from '@/hooks/use-toast';
import { useT } from '@/i18n';

interface Form { name: string; description: string; prompt: string; tools: string[]; skills: string[] }
const EMPTY: Form = { name: '', description: '', prompt: '', tools: [], skills: [] };

function Pick({ options, selected, onChange }: { options: string[]; selected: string[]; onChange: (v: string[]) => void }) {
  return (
    <div className="flex flex-wrap gap-1">
      {options.map((o) => (
        <Badge key={o} variant={selected.includes(o) ? 'default' : 'outline'} className="cursor-pointer"
          onClick={() => onChange(selected.includes(o) ? selected.filter((s) => s !== o) : [...selected, o])}>{o}</Badge>
      ))}
    </div>
  );
}

export function CustomAssistantsPanel({ isAdmin }: { isAdmin: boolean }) {
  const t = useT();
  const { toast } = useToast();
  const [unavailable, setUnavailable] = useState(false);
  const [assistants, setAssistants] = useState<CustomAssistant[]>([]);
  const [policy, setPolicy] = useState<{ tools: string[]; skills: string[]; catalog: string[] }>({ tools: [], skills: [], catalog: [] });
  const [editing, setEditing] = useState<number | 'new' | null>(null);
  const [form, setForm] = useState<Form>(EMPTY);
  const [active, setActive] = useState<CustomAssistant | null>(null);
  const [chatId, setChatId] = useState<number | undefined>(undefined);
  const [messages, setMessages] = useState<AssistantChatMessage[]>([]);
  const [message, setMessage] = useState('');
  const [busy, setBusy] = useState(false);

  const fail = useCallback((error: unknown) => {
    toast({ title: t('assistants.failed'), description: getApiErrorMessage(error), variant: 'destructive' });
  }, [toast, t]);

  const load = useCallback(async () => {
    try {
      const [list, p] = await Promise.all([api.listAssistants(), api.getAssistantPolicy()]);
      setAssistants(list);
      setPolicy(p);
    } catch {
      setUnavailable(true);
    }
  }, []);

  useEffect(() => { load(); }, [load]);

  if (unavailable) {
    return <Card><CardContent className="p-6 text-sm text-muted-foreground">{t('assistants.unavailable')}</CardContent></Card>;
  }

  const edit = (a: CustomAssistant | null) => {
    setEditing(a ? a.id : 'new');
    setForm(a ? { name: a.name, description: a.description, prompt: a.prompt, tools: a.tools, skills: a.skills } : EMPTY);
  };

  const save = async () => {
    setBusy(true);
    try {
      await api.saveAssistant(form, editing === 'new' || editing === null ? undefined : editing);
      setEditing(null);
      await load();
    } catch (error) {
      fail(error);
    } finally {
      setBusy(false);
    }
  };

  const remove = async (a: CustomAssistant) => {
    if (!window.confirm(t('assistants.confirmDelete', { name: a.name }))) return;
    try {
      await api.deleteAssistant(a.id);
      if (active?.id === a.id) setActive(null);
      await load();
    } catch (error) {
      fail(error);
    }
  };

  const grant = async (a: CustomAssistant, value: boolean) => {
    try {
      await api.grantAssistantStartRun(a.id, value);
      await load();
    } catch (error) {
      fail(error);
    }
  };

  const savePolicy = async () => {
    try {
      setPolicy({ ...policy, ...(await api.setAssistantPolicy(policy.tools, policy.skills)) });
      toast({ title: t('assistants.policySaved') });
    } catch (error) {
      fail(error);
    }
  };

  const openChat = (a: CustomAssistant) => {
    setActive(a);
    setChatId(undefined);
    setMessages([]);
  };

  const send = async () => {
    if (!active || !message.trim()) return;
    setBusy(true);
    try {
      const out = await api.sendAssistantMessage(active.id, message.trim(), chatId);
      setChatId(out.chat.id);
      setMessages(out.chat.messages);
      setMessage('');
    } catch (error) {
      fail(error);
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="space-y-6">
      {isAdmin && (
        <Card>
          <CardHeader>
            <CardTitle>{t('assistants.policyTitle')}</CardTitle>
            <CardDescription>{t('assistants.policyDescription')}</CardDescription>
          </CardHeader>
          <CardContent className="space-y-3">
            <Label>{t('assistants.allowedTools')}</Label>
            <Pick options={policy.catalog} selected={policy.tools} onChange={(tools) => setPolicy({ ...policy, tools })} />
            <Label>{t('assistants.allowedSkills')}</Label>
            <Input value={policy.skills.join(', ')}
              onChange={(e) => setPolicy({ ...policy, skills: e.target.value.split(',').map((s) => s.trim()).filter(Boolean) })} />
            <Button size="sm" onClick={savePolicy}><Save className="h-4 w-4 mr-2" />{t('common.save')}</Button>
          </CardContent>
        </Card>
      )}
      <div className="grid gap-6 lg:grid-cols-[360px_1fr]">
        <Card>
          <CardHeader>
            <CardTitle className="flex items-center justify-between">
              {t('assistants.title')}
              <Button size="sm" variant="outline" onClick={() => edit(null)}><Plus className="h-4 w-4 mr-1" />{t('assistants.new')}</Button>
            </CardTitle>
            <CardDescription>{t('assistants.description')}</CardDescription>
          </CardHeader>
          <CardContent className="space-y-2">
            {assistants.length === 0 && <p className="text-sm text-muted-foreground">{t('common.noResults')}</p>}
            {assistants.map((a) => (
              <div key={a.id} className="border rounded p-2 space-y-1">
                <div className="flex items-center gap-2">
                  <button type="button" className="font-medium hover:underline" onClick={() => openChat(a)}>{a.name}</button>
                  {a.start_run_granted && <Badge variant="secondary">start_run</Badge>}
                  <span className="flex-1" />
                  <Button size="sm" variant="ghost" onClick={() => edit(a)}>{t('assistants.edit')}</Button>
                  <Button size="sm" variant="ghost" onClick={() => remove(a)}><Trash2 className="h-4 w-4" /></Button>
                </div>
                <p className="text-xs text-muted-foreground">{a.tools.join(', ') || t('assistants.noTools')}</p>
                {isAdmin && (
                  <div className="flex items-center gap-2">
                    <Switch checked={a.start_run_granted} onCheckedChange={(v) => grant(a, v)} />
                    <span className="text-xs">{t('assistants.grantStartRun')}</span>
                  </div>
                )}
              </div>
            ))}
            {editing !== null && (
              <div className="border rounded p-2 space-y-2">
                <Label>{t('assistants.name')}</Label>
                <Input value={form.name} onChange={(e) => setForm({ ...form, name: e.target.value })} />
                <Label>{t('assistants.descriptionLabel')}</Label>
                <Input value={form.description} onChange={(e) => setForm({ ...form, description: e.target.value })} />
                <Label>{t('assistants.prompt')}</Label>
                <Textarea className="min-h-[140px] text-xs" value={form.prompt} onChange={(e) => setForm({ ...form, prompt: e.target.value })} />
                <Label>{t('assistants.tools')}</Label>
                <Pick options={policy.tools} selected={form.tools} onChange={(tools) => setForm({ ...form, tools })} />
                <Label>{t('assistants.skills')}</Label>
                <Pick options={policy.skills} selected={form.skills} onChange={(skills) => setForm({ ...form, skills })} />
                <div className="flex gap-2">
                  <Button size="sm" onClick={save} disabled={busy}>{t('common.save')}</Button>
                  <Button size="sm" variant="ghost" onClick={() => setEditing(null)}>{t('common.close')}</Button>
                </div>
              </div>
            )}
          </CardContent>
        </Card>
        <Card>
          <CardHeader>
            <CardTitle className="flex items-center gap-2"><MessageSquare className="h-5 w-5" />{active ? active.name : t('assistants.pick')}</CardTitle>
          </CardHeader>
          <CardContent className="space-y-3">
            <div className="space-y-2 max-h-[480px] overflow-y-auto">
              {messages.map((m, i) => (
                <div key={i} className={`text-sm rounded p-2 ${m.role === 'user' ? 'bg-muted' : m.role === 'tool' ? 'border text-xs' : ''}`}>
                  {m.role === 'tool'
                    ? <><Badge variant={m.ok ? 'outline' : 'destructive'}>{m.tool}</Badge> <span className="text-muted-foreground">{m.content.slice(0, 300)}</span></>
                    : <span className="whitespace-pre-wrap">{m.content}</span>}
                </div>
              ))}
            </div>
            {active && (
              <div className="flex gap-2">
                <Textarea className="min-h-[60px]" value={message} onChange={(e) => setMessage(e.target.value)} />
                <Button onClick={send} disabled={busy || !message.trim()}>
                  {busy ? <Loader2 className="h-4 w-4 animate-spin" /> : <Send className="h-4 w-4" />}
                </Button>
              </div>
            )}
          </CardContent>
        </Card>
      </div>
    </div>
  );
}
