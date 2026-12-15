"use client";

import { useCallback, useEffect, useState } from "react";
import { Bot, Globe, KeyRound, Loader2, MessageCircleQuestion, Plus, RefreshCw, Search, ShieldBan, Trash2, Zap } from "lucide-react";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Switch } from "@/components/ui/switch";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { Textarea } from "@/components/ui/textarea";
import { useToast } from "@/hooks/use-toast";
import { useAuth } from "@/store/auth";
import { NoiseTab, ScopeRequestsTab } from "@/components/agent/NetworkControlTabs";
import { RunWorkSection } from "@/components/agent/RunWorkSection";
import {
  api,
  AgentDeepenableFinding,
  AgentOperatorConstraint,
  AgentRunControlView,
  AgentSessionCredential,
  AgentSideQuestion,
} from "@/lib/api";
import { useI18n } from '@/i18n';

const SELECT = "h-8 rounded-md border bg-background px-2 text-xs";

function errorText(err: unknown): string {
  const detail = (err as { response?: { data?: { detail?: unknown } } })?.response?.data?.detail;
  if (typeof detail === "string") return detail;
  if (Array.isArray(detail) && detail[0] && typeof detail[0].msg === "string") return detail[0].msg;
  return "Request failed";
}

/**
 * Operator control of a live run: durable constraints and hints, the running
 * specialists (steer, answer, kill), side questions, deepen a finding, and the
 * session's saved test identities.
 */
export function RunControlPanel({ sessionId, runActive, onTakeOverBrowser }: {
  sessionId: string; runActive: boolean;
  /** P10: open the Browser tab when a question needs the shared browser. */
  onTakeOverBrowser?: () => void;
}) {
  const { t } = useI18n();
  const { toast } = useToast();
  const { user } = useAuth();
  // Steering specialists, constraints, deepen and side questions need analyst+.
  const readOnly = !!user && !user.is_superuser && user.role !== "admin" && user.role !== "analyst";
  const [view, setView] = useState<AgentRunControlView | null>(null);
  const [loading, setLoading] = useState(false);
  const [pendingNetwork, setPendingNetwork] = useState(0);

  const refresh = useCallback(async () => {
    setLoading(true);
    api.listScopeRequests({ session_id: sessionId, status: "pending" })
      .then((rows) => setPendingNetwork(rows.length))
      .catch(() => undefined);
    try {
      setView(await api.getAgentRunControl(sessionId));
    } catch {
      /* panel stays on its last view */
    } finally {
      setLoading(false);
    }
  }, [sessionId]);

  useEffect(() => {
    refresh();
    const timer = setInterval(refresh, runActive ? 4000 : 15000);
    return () => clearInterval(timer);
  }, [refresh, runActive]);

  const fail = (err: unknown) => toast({ title: t('common.runControl'), description: errorText(err), variant: "destructive" });
  const questions = view?.pending_questions ?? [];

  return (
    <Card>
      <CardHeader className="flex flex-row items-center justify-between space-y-0 pb-2">
        <CardTitle className="flex items-center gap-2 text-sm">
          {t('common.runControl')}
          {view?.run_in_progress && <Badge variant="secondary" className="h-5 text-[10px]">{t('common.live2')}</Badge>}
          {questions.length > 0 && (
            <Badge className="h-5 bg-amber-500 text-[10px] text-black">{t('runControlPanel.waitingForYou', { questionsCount: questions.length })}</Badge>
          )}
          {pendingNetwork > 0 && (
            <Badge className="h-5 bg-amber-500 text-[10px] text-black">{t('runControlPanel.networkRequest', { pendingNetwork })}</Badge>
          )}
        </CardTitle>
        <Button size="sm" variant="ghost" className="h-7 w-7 p-0" onClick={refresh} aria-label={t('runControlPanel.refreshRunControl')}>
          <RefreshCw className={loading ? "h-3.5 w-3.5 animate-spin" : "h-3.5 w-3.5"} />
        </Button>
      </CardHeader>
      <CardContent className="text-xs">
        {readOnly && (
          <p className="mb-2 text-muted-foreground">
            {t('runControlPanel.readOnlyControllingARun')}
          </p>
        )}
        <Tabs defaultValue="specialists">
          <TabsList className="mb-3 h-8 flex-wrap">
            <TabsTrigger value="specialists" className="text-xs">{t('common.specialists')}</TabsTrigger>
            <TabsTrigger value="constraints" className="text-xs">{t('common.constraints')}</TabsTrigger>
            <TabsTrigger value="ask" className="text-xs">{t('common.ask')}</TabsTrigger>
            <TabsTrigger value="deepen" className="text-xs">{t('common.deepen')}</TabsTrigger>
            <TabsTrigger value="credentials" className="text-xs">{t('common.credentials')}</TabsTrigger>
            <TabsTrigger value="network" className="text-xs">{t('common.network')}</TabsTrigger>
            <TabsTrigger value="noise" className="text-xs">{t('common.noise')}</TabsTrigger>
          </TabsList>
          <TabsContent value="specialists">
            <SpecialistsTab sessionId={sessionId} view={view} onChange={refresh} onError={fail}
              onTakeOverBrowser={onTakeOverBrowser} />
            <RunWorkSection sessionId={sessionId} runActive={runActive} readOnly={readOnly} />
          </TabsContent>
          <TabsContent value="constraints">
            <ConstraintsTab sessionId={sessionId} rows={view?.constraints ?? []} onChange={refresh} onError={fail} />
          </TabsContent>
          <TabsContent value="ask">
            <SideQuestionsTab sessionId={sessionId} onError={fail} />
          </TabsContent>
          <TabsContent value="deepen">
            <DeepenTab sessionId={sessionId} view={view} onChange={refresh} onError={fail} />
          </TabsContent>
          <TabsContent value="credentials">
            <CredentialsTab sessionId={sessionId} onError={fail} />
          </TabsContent>
          <TabsContent value="network">
            <ScopeRequestsTab sessionId={sessionId} active={runActive} onError={fail} />
          </TabsContent>
          <TabsContent value="noise">
            <NoiseTab sessionId={sessionId} active={runActive} />
          </TabsContent>
        </Tabs>
      </CardContent>
    </Card>
  );
}

type TabProps = { sessionId: string; onError: (err: unknown) => void };

function SpecialistsTab({ sessionId, view, onChange, onError, onTakeOverBrowser }: TabProps & {
  view: AgentRunControlView | null; onChange: () => void; onTakeOverBrowser?: () => void;
}) {
  const { t } = useI18n();
  const [drafts, setDrafts] = useState<Record<string, string>>({});
  const [busy, setBusy] = useState("");
  const rows = view?.specialists ?? [];

  const send = async (id: string, waiting: boolean, questionId?: string) => {
    const text = (drafts[id] || "").trim();
    if (!text) return;
    setBusy(id);
    try {
      if (waiting && questionId) await api.answerAgentSpecialist(sessionId, id, questionId, text);
      else await api.steerAgentSpecialist(sessionId, id, text);
      setDrafts((d) => ({ ...d, [id]: "" }));
      onChange();
    } catch (err) {
      onError(err);
    } finally {
      setBusy("");
    }
  };

  const kill = async (id: string, name: string) => {
    if (!window.confirm(t('runControlPanel.stopTheRestOfThe', { name }))) return;
    setBusy(id);
    try {
      await api.killAgentSpecialist(sessionId, id, "stopped from run control");
      onChange();
    } catch (err) {
      onError(err);
    } finally {
      setBusy("");
    }
  };

  if (!rows.length) {
    return <p className="text-muted-foreground">{t('runControlPanel.noSpecialistIsRunningRight')}</p>;
  }
  return (
    <div className="space-y-2">
      {rows.map((s) => {
        const waiting = s.status === "waiting_operator" && !!s.question;
        return (
          <div key={s.id} className={`rounded-md border p-2 ${waiting ? "border-amber-500/60 bg-amber-500/5" : ""}`}>
            <div className="flex items-center justify-between gap-2">
              <div className="min-w-0">
                <div className="flex items-center gap-1.5 font-medium">
                  <Bot className="h-3.5 w-3.5" /> {s.specialist}
                  <Badge variant="outline" className="h-4 text-[10px]">{s.status.replace("_", " ")}</Badge>
                  {s.tool_inflight && <Badge variant="secondary" className="h-4 text-[10px]">{t('common.toolRunning')}</Badge>}
                </div>
                <p className="truncate text-muted-foreground">
                  {t('runControlPanel.toolsS', { tool_count: s.tool_count, running_seconds: Math.round(s.running_seconds) })}
                  {s.lease_id && <> {t('runControlPanel.lease', { value: s.lease_id.slice(0, 8) })}</>}
                  {s.hypothesis_ids.length > 0 && <> {t('runControlPanel.card', { value: s.hypothesis_ids[0] })}</>}
                  {s.pending_steers > 0 && <> {t('runControlPanel.messageSQueued', { pending_steers: s.pending_steers })}</>}
                </p>
              </div>
              <Button size="sm" variant="destructive" className="h-7 px-2 text-xs" disabled={busy === s.id}
                onClick={() => kill(s.id, s.specialist)}>
                <ShieldBan className="mr-1 h-3.5 w-3.5" /> {t('common.kill')}
              </Button>
            </div>
            {waiting && s.question && (
              <div className="mt-2 rounded bg-muted/50 p-2">
                <p className="flex items-start gap-1 font-medium"><MessageCircleQuestion className="mt-0.5 h-3.5 w-3.5 shrink-0" />{s.question.question}</p>
                {s.question.screenshot_ref && (
                  <p className="mt-1 break-all text-muted-foreground">Screenshot: {s.question.screenshot_ref}</p>
                )}
                <p className="mt-1 text-muted-foreground">
                  {t('runControlPanel.endsAsBlockedIfUnanswered', { value: Math.round(s.question.timeout_seconds / 60) })}
                </p>
                {s.question.browser_hold && (
                  <div className="mt-2 flex items-center justify-between gap-2 rounded border border-amber-500/40 p-1.5">
                    <span className="text-muted-foreground">
                      {s.question.browser_hold.challenge
                        ? t('runControlPanel.theSharedBrowserIsStopped', { value: s.question.browser_hold.challenge.kind.replace("_", " ") })
                        : t('runControlPanel.theSharedBrowserIsWaiting')}
                      {' '}{t('runControlPanel.handingItBackAnswersThis')}
                    </span>
                    {onTakeOverBrowser && (
                      <Button size="sm" variant="secondary" className="h-7 shrink-0 px-2 text-xs" onClick={onTakeOverBrowser}>
                        <Globe className="mr-1 h-3.5 w-3.5" /> {t('common.takeOver')}
                      </Button>
                    )}
                  </div>
                )}
              </div>
            )}
            <div className="mt-2 flex gap-2">
              <Input value={drafts[s.id] || ""} placeholder={waiting ? t('runControlPanel.answerTheQuestion') : t('runControlPanel.steerThisSpecialist')}
                className="h-8 text-xs" maxLength={4000}
                onChange={(e) => setDrafts((d) => ({ ...d, [s.id]: e.target.value }))}
                onKeyDown={(e) => { if (e.key === "Enter") send(s.id, waiting, s.question?.question_id); }} />
              <Button size="sm" className="h-8 px-2 text-xs" disabled={busy === s.id || !(drafts[s.id] || "").trim()}
                onClick={() => send(s.id, waiting, s.question?.question_id)}>
                {waiting ? t('common.answer') : t('common.send')}
              </Button>
            </div>
          </div>
        );
      })}
    </div>
  );
}

function ConstraintsTab({ sessionId, rows, onChange, onError }: TabProps & {
  rows: AgentOperatorConstraint[]; onChange: () => void;
}) {
  const { t } = useI18n();
  const [kind, setKind] = useState<AgentOperatorConstraint["kind"]>("deny");
  const [text, setText] = useState("");
  const [busy, setBusy] = useState(false);

  const add = async () => {
    if (!text.trim()) return;
    setBusy(true);
    try {
      await api.addAgentConstraint(sessionId, kind, text.trim());
      setText("");
      onChange();
    } catch (err) {
      onError(err);
    } finally {
      setBusy(false);
    }
  };
  const run = async (fn: () => Promise<unknown>) => {
    try { await fn(); onChange(); } catch (err) { onError(err); }
  };

  return (
    <div className="space-y-2">
      <p className="text-muted-foreground">
        {t('runControlPanel.everySpecialistAndTheLead')}
      </p>
      <div className="flex gap-2">
        <select className={SELECT} value={kind} onChange={(e) => setKind(e.target.value as AgentOperatorConstraint["kind"])}
          aria-label={t('common.constraintKind')}>
          <option value="deny">{t('common.deny')}</option>
          <option value="allow">{t('common.allow')}</option>
          <option value="hint">{t('common.hint')}</option>
        </select>
        <Input value={text} onChange={(e) => setText(e.target.value)} placeholder={t('runControlPanel.eGDoNotTouch')}
          className="h-8 text-xs" maxLength={1000} onKeyDown={(e) => { if (e.key === "Enter") add(); }} />
        <Button size="sm" className="h-8 px-2" disabled={busy || !text.trim()} onClick={add} aria-label={t('common.addConstraint')}>
          <Plus className="h-3.5 w-3.5" />
        </Button>
      </div>
      {rows.length === 0 && <p className="text-muted-foreground">{t('runControlPanel.noConstraintsYet')}</p>}
      {rows.map((c) => (
        <div key={c.id} className={`flex items-start gap-2 rounded border p-2 ${c.active ? "" : "opacity-50"}`}>
          <Badge variant={c.kind === "deny" ? "destructive" : c.kind === "allow" ? "default" : "secondary"}
            className="h-5 shrink-0 text-[10px] uppercase">{c.kind}</Badge>
          <div className="min-w-0 flex-1">
            <p className="break-words">{c.text}</p>
            <p className="text-[10px] text-muted-foreground">
              {c.origin === "agent" ? t('runControlPanel.recordedByTheAgent') : c.created_by || t('common.operator')}
            </p>
          </div>
          <Switch checked={c.active} aria-label={t('common.active')}
            onCheckedChange={(v) => run(() => api.updateAgentConstraint(sessionId, c.id, { active: v }))} />
          <Button size="sm" variant="ghost" className="h-6 w-6 p-0" aria-label={t('common.deleteConstraint')}
            onClick={() => run(() => api.deleteAgentConstraint(sessionId, c.id))}>
            <Trash2 className="h-3.5 w-3.5" />
          </Button>
        </div>
      ))}
    </div>
  );
}

function SideQuestionsTab({ sessionId, onError }: TabProps) {
  const { t } = useI18n();
  const [items, setItems] = useState<AgentSideQuestion[]>([]);
  const [question, setQuestion] = useState("");
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    api.getAgentSideQuestions(sessionId).then((r) => setItems(r.items)).catch(() => {});
  }, [sessionId]);

  const ask = async () => {
    if (!question.trim()) return;
    setBusy(true);
    try {
      const answered = await api.askAgentSideQuestion(sessionId, question.trim());
      setItems((prev) => [answered, ...prev]);
      setQuestion("");
    } catch (err) {
      onError(err);
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="space-y-2">
      <p className="text-muted-foreground">
        {t('runControlPanel.askAboutTheRunWithout')}
      </p>
      <div className="flex gap-2">
        <Input value={question} onChange={(e) => setQuestion(e.target.value)} placeholder={t('runControlPanel.whyDidItSkipAdmin')}
          className="h-8 text-xs" maxLength={2000} onKeyDown={(e) => { if (e.key === "Enter") ask(); }} />
        <Button size="sm" className="h-8 px-2" disabled={busy || !question.trim()} onClick={ask} aria-label={t('common.ask')}>
          {busy ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <Search className="h-3.5 w-3.5" />}
        </Button>
      </div>
      {items.map((q) => (
        <div key={q.id} className="rounded border p-2">
          <p className="font-medium">{q.question}</p>
          <p className={`mt-1 whitespace-pre-wrap ${q.status === "failed" ? "text-amber-500" : "text-muted-foreground"}`}>{q.answer}</p>
        </div>
      ))}
    </div>
  );
}

function DeepenTab({ sessionId, view, onChange, onError }: TabProps & {
  view: AgentRunControlView | null; onChange: () => void;
}) {
  const { t } = useI18n();
  const [findings, setFindings] = useState<AgentDeepenableFinding[]>([]);
  const [title, setTitle] = useState("");
  const [note, setNote] = useState("");
  const [ref, setRef] = useState("");
  const [busy, setBusy] = useState(false);
  const { toast } = useToast();

  useEffect(() => {
    api.getAgentDeepenableFindings(sessionId).then((r) => setFindings(r.findings)).catch(() => {});
  }, [sessionId, view?.run_in_progress]);

  const pick = (value: string) => {
    const found = findings.find((f) => f.ref === value);
    setRef(value);
    if (found) setTitle(found.title);
  };

  const submit = async () => {
    if (!title.trim()) return;
    const found = findings.find((f) => f.ref === ref);
    setBusy(true);
    try {
      const queued = await api.deepenAgentFinding(sessionId, {
        title: title.trim(), note: note.trim(), finding_ref: ref,
        vuln_type: found?.vuln_type || "", target: found?.target || "",
      });
      toast({
        title: t('common.followUpQueued'),
        description: queued.run_in_progress
          ? t('runControlPanel.itBecomesATopPriority')
          : t('runControlPanel.itIsAppliedWhenThis'),
      });
      setTitle(""); setNote(""); setRef("");
      onChange();
    } catch (err) {
      onError(err);
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="space-y-2">
      <p className="text-muted-foreground">{t('runControlPanel.askTheRunToDig')}</p>
      {findings.length > 0 && (
        <select className={`${SELECT} w-full`} value={ref} onChange={(e) => pick(e.target.value)} aria-label={t('common.finding')}>
          <option value="">{t('runControlPanel.pickAFindingFromThis')}</option>
          {findings.map((f) => (
            <option key={f.ref} value={f.ref}>{f.kind === "confirmed" ? t('common.confirmed') : t('common.candidate')}: {f.title}</option>
          ))}
        </select>
      )}
      <Input value={title} onChange={(e) => setTitle(e.target.value)} placeholder={t('common.findingTitle')} className="h-8 text-xs" maxLength={300} />
      <Textarea value={note} onChange={(e) => setNote(e.target.value)} placeholder={t('runControlPanel.whatToLookForOptional')}
        className="min-h-[56px] text-xs" maxLength={1000} />
      <Button size="sm" className="h-8 text-xs" disabled={busy || !title.trim()} onClick={submit}>
        <Zap className="mr-1 h-3.5 w-3.5" /> {t('common.deepen')}
      </Button>
      {(view?.deepen_requests ?? []).slice(0, 8).map((r) => (
        <div key={r.id} className="flex items-center justify-between gap-2 rounded border p-2">
          <span className="truncate">{r.title}</span>
          <Badge variant={r.status === "failed" ? "destructive" : "outline"} className="h-5 shrink-0 text-[10px]">{r.status}</Badge>
        </div>
      ))}
    </div>
  );
}

function CredentialsTab({ sessionId, onError }: TabProps) {
  const { t } = useI18n();
  const [rows, setRows] = useState<AgentSessionCredential[]>([]);
  const [form, setForm] = useState({ name: "", target: "", username: "", password: "", cookies: "", header: "", role: "" });
  const [rotating, setRotating] = useState<string>("");
  const [busy, setBusy] = useState(false);

  const load = useCallback(() => {
    api.getAgentSessionCredentials(sessionId).then((r) => setRows(r.credentials)).catch(() => {});
  }, [sessionId]);
  useEffect(load, [load]);

  const secret = () => {
    const headers: Record<string, string> = {};
    const idx = form.header.indexOf(":");
    if (idx > 0) headers[form.header.slice(0, idx).trim()] = form.header.slice(idx + 1).trim();
    return {
      username: form.username || undefined,
      password: form.password || undefined,
      cookies: form.cookies || undefined,
      headers: Object.keys(headers).length ? headers : undefined,
    };
  };
  const clear = () => setForm({ name: "", target: "", username: "", password: "", cookies: "", header: "", role: "" });

  const save = async () => {
    setBusy(true);
    try {
      if (rotating) await api.rotateAgentSessionCredential(sessionId, rotating, secret());
      else await api.addAgentSessionCredential(sessionId, { name: form.name, target: form.target, role: form.role, ...secret() });
      clear(); setRotating(""); load();
    } catch (err) {
      onError(err);
    } finally {
      setBusy(false);
    }
  };
  const run = async (fn: () => Promise<unknown>) => {
    try { await fn(); load(); } catch (err) { onError(err); }
  };
  const set = (key: keyof typeof form) => (e: React.ChangeEvent<HTMLInputElement>) =>
    setForm((f) => ({ ...f, [key]: e.target.value }));

  return (
    <div className="space-y-2">
      <p className="text-muted-foreground">
        {t('runControlPanel.testAccountsForThisSession')}
      </p>
      {rows.map((c) => (
        <div key={c.id} className="rounded border p-2">
          <div className="flex items-center justify-between gap-2">
            <div className="min-w-0">
              <p className="flex items-center gap-1.5 font-medium">
                <KeyRound className="h-3.5 w-3.5" /> {c.name}
                {c.status === "pending_approval" && <Badge className="h-4 bg-amber-500 text-[10px] text-black">{t('runControlPanel.proposedByAgent')}</Badge>}
                <span className="text-[10px] text-muted-foreground">v{c.version}</span>
              </p>
              <p className="truncate text-muted-foreground">
                {c.target}{c.role && <> · {c.role}</>}
                {c.masked.username && <> {t('runControlPanel.user', { username: c.masked.username })}</>}
                {c.masked.password && <> {t('runControlPanel.password', { password: c.masked.password })}</>}
                {c.masked.cookies.length > 0 && <> {t('runControlPanel.cookies', { value: c.masked.cookies.map((k) => k.name).join(", ") })}</>}
                {Object.keys(c.masked.headers).length > 0 && <> {t('runControlPanel.headers', { value: Object.keys(c.masked.headers).join(", ") })}</>}
              </p>
            </div>
            <div className="flex shrink-0 gap-1">
              {c.status === "pending_approval" && (
                <Button size="sm" className="h-6 px-2 text-[10px]" onClick={() => run(() => api.approveAgentSessionCredential(sessionId, c.id))}>{t('common.approve')}</Button>
              )}
              <Button size="sm" variant="outline" className="h-6 px-2 text-[10px]"
                onClick={() => { setRotating(c.id); setForm((f) => ({ ...f, name: c.name, target: c.target })); }}>{t('common.rotate')}</Button>
              <Button size="sm" variant="ghost" className="h-6 w-6 p-0" aria-label={t('common.deleteCredential')}
                onClick={() => { if (window.confirm(t('runControlPanel.delete', { name: c.name }))) run(() => api.deleteAgentSessionCredential(sessionId, c.id)); }}>
                <Trash2 className="h-3.5 w-3.5" />
              </Button>
            </div>
          </div>
        </div>
      ))}
      <div className="space-y-2 rounded border border-dashed p-2">
        <p className="font-medium">{rotating ? t('runControlPanel.rotate', { name: form.name }) : t('common.addIdentity')}</p>
        {!rotating && (
          <div className="grid grid-cols-2 gap-2">
            <Input value={form.name} onChange={set("name")} placeholder={t('common.nameUserA')} className="h-8 text-xs" maxLength={40} />
            <Input value={form.target} onChange={set("target")} placeholder="https://app.example.com" className="h-8 text-xs" />
            <Input value={form.role} onChange={set("role")} placeholder={t('common.roleOptional2')} className="h-8 text-xs" />
          </div>
        )}
        <div className="grid grid-cols-2 gap-2">
          <Input value={form.username} onChange={set("username")} placeholder="username" className="h-8 text-xs" autoComplete="off" />
          <Input value={form.password} onChange={set("password")} placeholder="password" type="password" className="h-8 text-xs" autoComplete="new-password" />
          <Input value={form.cookies} onChange={set("cookies")} placeholder={t('runControlPanel.cookiesSidCsrftoken')} className="h-8 text-xs" autoComplete="off" />
          <Input value={form.header} onChange={set("header")} placeholder={t('runControlPanel.authorizationBearer')} className="h-8 text-xs" autoComplete="off" />
        </div>
        <div className="flex gap-2">
          <Button size="sm" className="h-8 text-xs" disabled={busy || (!rotating && (!form.name || !form.target))} onClick={save}>
            {rotating ? t('runControlPanel.saveNewSecret') : t('common.saveIdentity')}
          </Button>
          {rotating && <Button size="sm" variant="ghost" className="h-8 text-xs" onClick={() => { setRotating(""); clear(); }}>{t('common.cancel')}</Button>}
        </div>
      </div>
    </div>
  );
}
