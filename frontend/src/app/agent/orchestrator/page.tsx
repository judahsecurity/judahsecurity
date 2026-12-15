'use client';

import { useCallback, useEffect, useState } from 'react';
import Link from 'next/link';
import { ArrowLeft, Loader2, Plus, Send, Wrench } from 'lucide-react';
import { MainLayout } from '@/components/layout/MainLayout';
import { Header } from '@/components/layout/Header';
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card';
import { Button } from '@/components/ui/button';
import { Textarea } from '@/components/ui/textarea';
import { Badge } from '@/components/ui/badge';
import { api, getApiErrorMessage, type OrchestratorChatMessage } from '@/lib/api';
import { useToast } from '@/hooks/use-toast';
import { useI18n } from '@/i18n';

/**
 * N6 (E63): orchestrator chat. A conversation that manages runs through
 * operator tools, as the signed-in user. Needs AGENT_MAIN_AGENT on the server.
 * Drafted tools, skills and MCP servers stay disabled until an admin enables them.
 */
export default function OrchestratorChatPage() {
  const { t: tl } = useI18n();
  const { toast } = useToast();
  const [chats, setChats] = useState<{ id: number; title: string }[]>([]);
  const [chatId, setChatId] = useState<number | null>(null);
  const [messages, setMessages] = useState<OrchestratorChatMessage[]>([]);
  const [tools, setTools] = useState<string[]>([]);
  const [draft, setDraft] = useState('');
  const [busy, setBusy] = useState(false);
  const [disabled, setDisabled] = useState(false);

  const load = useCallback(async () => {
    try {
      const [list, toolList] = await Promise.all([api.listOrchestratorChats(), api.listOrchestratorChatTools()]);
      setChats(list);
      setTools(toolList.tools.map((t) => t.name));
    } catch {
      setDisabled(true);
    }
  }, []);

  useEffect(() => { load(); }, [load]);

  const open = async (id: number) => {
    try {
      const chat = await api.getOrchestratorChat(id);
      setChatId(chat.id);
      setMessages(chat.messages);
    } catch (err) {
      toast({ title: tl('common.orchestratorChat'), description: getApiErrorMessage(err), variant: 'destructive' });
    }
  };

  const send = async () => {
    const text = draft.trim();
    if (!text) return;
    setBusy(true);
    try {
      const out = await api.sendOrchestratorChat(text, chatId);
      setChatId(out.chat_id);
      setMessages((m) => [...m, ...out.messages]);
      setDraft('');
      if (!chatId) load();
    } catch (err) {
      toast({ title: tl('common.orchestratorChat'), description: getApiErrorMessage(err), variant: 'destructive' });
    } finally {
      setBusy(false);
    }
  };

  return (
    <MainLayout>
      <Header title={tl('common.orchestratorChat')} subtitle={tl('agentOrchestrator.startCheckSteerAndStop')} />
      <div className="p-6 space-y-4">
        <Link href="/agent"><Button variant="ghost" size="sm"><ArrowLeft className="h-4 w-4 mr-1" /> {tl('nav.agents')}</Button></Link>
        {disabled ? (
          <Card><CardContent className="pt-6 text-sm text-muted-foreground">
            {tl('agentOrchestrator.orchestratorChatIsTurnedOff')}
          </CardContent></Card>
        ) : (
          <div className="grid gap-4 md:grid-cols-[220px_1fr]">
            <Card>
              <CardHeader className="pb-2">
                <Button size="sm" variant="outline" onClick={() => { setChatId(null); setMessages([]); }}>
                  <Plus className="h-4 w-4 mr-1" /> {tl('common.newChat')}
                </Button>
              </CardHeader>
              <CardContent className="space-y-1 text-sm">
                {chats.map((c) => (
                  <button key={c.id} type="button" onClick={() => open(c.id)}
                    className={`block w-full truncate rounded px-2 py-1 text-left hover:bg-muted ${c.id === chatId ? 'bg-muted' : ''}`}>
                    {c.title || tl('agentOrchestrator.chat', { id: c.id })}
                  </button>
                ))}
              </CardContent>
            </Card>
            <Card>
              <CardHeader className="pb-2">
                <CardTitle className="text-sm flex flex-wrap items-center gap-1">
                  {tl('agentOrchestrator.toolsYouCanUse')}
                  {tools.map((t) => <Badge key={t} variant="outline" className="text-[10px]">{t}</Badge>)}
                </CardTitle>
              </CardHeader>
              <CardContent className="space-y-3">
                <div className="space-y-2 text-sm">
                  {messages.map((m, i) => (
                    m.role === 'tool' ? (
                      <div key={i} className="flex items-center gap-2 text-xs text-muted-foreground">
                        <Wrench className="h-3 w-3" /> {m.tool}
                        <Badge variant={m.ok ? 'secondary' : 'destructive'} className="text-[10px]">{m.ok ? tl('common.ok') : tl('common.refused2')}</Badge>
                      </div>
                    ) : (
                      <div key={i} className={m.role === 'user' ? 'text-right' : ''}>
                        <span className={`inline-block max-w-[85%] whitespace-pre-wrap rounded-md px-3 py-2 ${m.role === 'user' ? 'bg-primary text-primary-foreground' : 'bg-muted'}`}>
                          {m.content}
                        </span>
                      </div>
                    )
                  ))}
                </div>
                <div className="flex gap-2">
                  <Textarea value={draft} onChange={(e) => setDraft(e.target.value)} rows={2}
                    placeholder={tl('agentOrchestrator.eGStartTheLogin')}
                    onKeyDown={(e) => { if (e.key === 'Enter' && !e.shiftKey) { e.preventDefault(); send(); } }} />
                  <Button onClick={send} disabled={busy || !draft.trim()} aria-label={tl('common.send')}>
                    {busy ? <Loader2 className="h-4 w-4 animate-spin" /> : <Send className="h-4 w-4" />}
                  </Button>
                </div>
              </CardContent>
            </Card>
          </div>
        )}
      </div>
    </MainLayout>
  );
}
