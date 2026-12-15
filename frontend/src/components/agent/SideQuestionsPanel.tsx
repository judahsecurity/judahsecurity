"use client";

import { useCallback, useEffect, useRef, useState } from "react";
import { Loader2, Search, Square, Trash2 } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { useT } from "@/i18n";
import { api, AgentRunningSpecialist, AgentSideQuestion } from "@/lib/api";

const SELECT = "h-8 rounded-md border bg-background px-2 text-xs";
const ACTIVE = new Set(["queued", "running"]);

function newRequestId(): string {
  if (typeof crypto !== "undefined" && "randomUUID" in crypto) return crypto.randomUUID();
  return `${Date.now()}-${Math.random().toString(16).slice(2)}`;
}

/**
 * f4b: side questions about a run (or one running specialist). The answer is
 * produced in the background and streamed here; it can be stopped, and the
 * whole side conversation can be cleared. Nothing is sent to the run.
 */
export function SideQuestionsPanel({ sessionId, specialists, readOnly, onError }: {
  sessionId: string;
  specialists: AgentRunningSpecialist[];
  readOnly: boolean;
  onError: (err: unknown) => void;
}) {
  const t = useT();
  const [items, setItems] = useState<AgentSideQuestion[]>([]);
  const [cursor, setCursor] = useState(0);
  const [summary, setSummary] = useState("");
  const [question, setQuestion] = useState("");
  const [target, setTarget] = useState("");
  const [busy, setBusy] = useState(false);
  const stream = useRef<AbortController | null>(null);

  const upsert = useCallback((row: AgentSideQuestion) => {
    setItems((prev) => {
      const at = prev.findIndex((p) => p.id === row.id);
      if (at < 0) return [row, ...prev];
      if ((prev[at].seq ?? 0) > (row.seq ?? 0)) return prev;
      const next = prev.slice();
      next[at] = row;
      return next;
    });
  }, []);

  const follow = useCallback((row: AgentSideQuestion) => {
    if (!row.request_id) return;
    stream.current?.abort();
    const controller = new AbortController();
    stream.current = controller;
    api.streamAgentSideQuestion(sessionId, row.request_id, (snap) => {
      if (snap) upsert(snap);
      else setItems((prev) => prev.filter((p) => p.id !== row.id));
    }, controller.signal).catch(() => undefined);
  }, [sessionId, upsert]);

  useEffect(() => {
    api.getAgentSideQuestions(sessionId).then((page) => {
      setItems(page.items);
      setCursor(page.next_cursor);
      setSummary(page.memory?.summary ?? "");
      if (page.current) follow(page.current);
    }).catch(() => undefined);
    return () => stream.current?.abort();
  }, [sessionId, follow]);

  const ask = async () => {
    if (!question.trim()) return;
    setBusy(true);
    try {
      const row = await api.askAgentSideQuestion(sessionId, question.trim(), {
        specialist: target || undefined, client_request_id: newRequestId(),
      });
      upsert(row);
      follow(row);
      setQuestion("");
    } catch (err) {
      onError(err);
    } finally {
      setBusy(false);
    }
  };

  const stop = async (row: AgentSideQuestion) => {
    if (!row.request_id) return;
    try {
      upsert(await api.cancelAgentSideQuestion(sessionId, row.request_id));
    } catch (err) {
      onError(err);
    }
  };

  const clear = async () => {
    try {
      stream.current?.abort();
      await api.clearAgentSideQuestions(sessionId);
      setItems([]);
      setCursor(0);
      setSummary("");
    } catch (err) {
      onError(err);
    }
  };

  const older = async () => {
    try {
      const page = await api.getAgentSideQuestions(sessionId, cursor);
      setItems((prev) => [...prev, ...page.items.filter((r) => !prev.some((p) => p.id === r.id))]);
      setCursor(page.next_cursor);
    } catch (err) {
      onError(err);
    }
  };

  const running = items.some((r) => ACTIVE.has(r.status));

  return (
    <div className="space-y-2">
      <p className="text-muted-foreground">{t("sideQuestions.intro")}</p>
      {!readOnly && (
        <div className="flex gap-2">
          <select className={SELECT} value={target} onChange={(e) => setTarget(e.target.value)}
            aria-label={t("sideQuestions.target")}>
            <option value="">{t("sideQuestions.wholeRun")}</option>
            {specialists.map((s) => (
              <option key={s.id} value={s.id}>{s.specialist}</option>
            ))}
          </select>
          <Input value={question} onChange={(e) => setQuestion(e.target.value)}
            placeholder={t("sideQuestions.placeholder")} className="h-8 text-xs" maxLength={4000}
            onKeyDown={(e) => { if (e.key === "Enter") ask(); }} />
          <Button size="sm" className="h-8 px-2" disabled={busy || running || !question.trim()} onClick={ask}
            aria-label={t("sideQuestions.ask")}>
            {busy ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <Search className="h-3.5 w-3.5" />}
          </Button>
          <Button size="sm" variant="ghost" className="h-8 px-2" disabled={!items.length} onClick={clear}
            aria-label={t("sideQuestions.clear")} title={t("sideQuestions.clear")}>
            <Trash2 className="h-3.5 w-3.5" />
          </Button>
        </div>
      )}
      {summary && (
        <p className="rounded border border-dashed p-2 text-muted-foreground">
          {t("sideQuestions.memoryNote")}
        </p>
      )}
      {items.map((q) => (
        <div key={q.id} className="rounded border p-2">
          <div className="flex items-start justify-between gap-2">
            <p className="font-medium">
              {q.question}
              {q.target && <span className="ml-1 text-muted-foreground">({q.target})</span>}
            </p>
            {ACTIVE.has(q.status) && !readOnly && (
              <Button size="sm" variant="ghost" className="h-6 px-1" onClick={() => stop(q)}
                aria-label={t("sideQuestions.stop")}>
                <Square className="h-3 w-3" />
              </Button>
            )}
          </div>
          <p className={`mt-1 whitespace-pre-wrap ${q.status === "failed" ? "text-amber-500" : "text-muted-foreground"}`}>
            {q.answer || (ACTIVE.has(q.status) ? t("sideQuestions.answering") : "")}
          </p>
          {(q.status === "cancelled" || q.status === "interrupted") && (
            <p className="mt-1 text-[10px] text-muted-foreground">
              {q.status === "cancelled" ? t("sideQuestions.cancelled") : t("sideQuestions.interrupted")}
            </p>
          )}
        </div>
      ))}
      {cursor > 0 && (
        <Button size="sm" variant="ghost" className="h-7 text-xs" onClick={older}>
          {t("sideQuestions.older")}
        </Button>
      )}
    </div>
  );
}
