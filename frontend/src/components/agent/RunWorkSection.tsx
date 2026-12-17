"use client";

import { useCallback, useEffect, useState } from "react";
import { Clock, Infinity as InfinityIcon, Loader2, RotateCcw, Timer } from "lucide-react";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import {
  Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle,
} from "@/components/ui/dialog";
import { useToast } from "@/hooks/use-toast";
import { api, AgentRunWorkItem, AgentRunWorkView } from "@/lib/api";
import { useI18n, tr } from '@/i18n';

const SHOWN_STATES = new Set(["blocked", "exhausted", "delayed"]);

function errorText(err: unknown): string {
  const detail = (err as { response?: { data?: { detail?: unknown } } })?.response?.data?.detail;
  if (typeof detail === "string") return detail;
  if (Array.isArray(detail) && detail[0] && typeof detail[0].msg === "string") return detail[0].msg;
  return tr("common.requestFailed");
}

function formatRemaining(seconds: number): string {
  const s = Math.max(0, Math.floor(seconds));
  const h = Math.floor(s / 3600);
  const m = Math.floor((s % 3600) / 60);
  return h > 0 ? `${h}h ${m}m` : `${m}m ${s % 60}s`;
}

/**
 * N6 (E65, E66, E68): the run's deadline with an Extend button, and its
 * blocked, exhausted and delayed specialist work items with Rerun buttons.
 * Shown under the running specialists in the run control panel.
 */
export function RunWorkSection({ sessionId, runActive, readOnly }: {
  sessionId: string; runActive: boolean; readOnly: boolean;
}) {
  const { t } = useI18n();
  const { toast } = useToast();
  const [view, setView] = useState<AgentRunWorkView | null>(null);
  const [busy, setBusy] = useState("");
  const [confirmRemove, setConfirmRemove] = useState(false);
  const [removeError, setRemoveError] = useState("");

  const refresh = useCallback(async () => {
    try {
      setView(await api.getAgentRunWork(sessionId));
    } catch {
      /* keep the last view */
    }
  }, [sessionId]);

  useEffect(() => {
    refresh();
    const timer = setInterval(refresh, runActive ? 5000 : 20000);
    return () => clearInterval(timer);
  }, [refresh, runActive]);

  const fail = (err: unknown) =>
    toast({ title: t('common.runWork'), description: errorText(err), variant: "destructive" });

  const rerun = async (item: AgentRunWorkItem) => {
    let acknowledge = false;
    if (item.recovery_required) {
      acknowledge = window.confirm(
        `${item.title}\n\n${t('runWorkSection.confirmRerunInFlight')}`);
      if (!acknowledge) return;
    }
    setBusy(item.id);
    try {
      const out = await api.rerunAgentWorkItem(sessionId, item.id, { acknowledge_reconciliation: acknowledge });
      toast({
        title: t('common.rerunQueued'),
        description: out.applied === "next_turn"
          ? t('runWorkSection.theRunPicksItUp')
          : out.revived ? t('runWorkSection.theRunWasRevivedTo') : t('runWorkSection.savedStartAFollowUp'),
      });
      refresh();
    } catch (err) {
      fail(err);
    } finally {
      setBusy("");
    }
  };

  const rerunAll = async () => {
    setBusy("all");
    try {
      const out = await api.rerunBlockedAgentWork(sessionId, {});
      toast({
        title: t('runWorkSection.itemReQueued', { count: out.count }),
        description: out.skipped.length ? t('runWorkSection.skippedSeeEachItem', { skippedCount: out.skipped.length }) : undefined,
      });
      refresh();
    } catch (err) {
      fail(err);
    } finally {
      setBusy("");
    }
  };

  const extend = async () => {
    const raw = window.prompt(t('runWorkSection.extendTheRunDeadlineBy'), "15");
    const minutes = Number(raw);
    if (!raw || !Number.isFinite(minutes) || minutes <= 0) return;
    setBusy("extend");
    try {
      const out = await api.extendAgentRun(sessionId, Math.round(minutes * 60));
      toast({ title: t('common.deadlineExtended'), description: `${formatRemaining(out.remaining_seconds)} left.` });
      refresh();
    } catch (err) {
      fail(err);
    } finally {
      setBusy("");
    }
  };

  const removeDeadline = async () => {
    setBusy("deadline");
    setRemoveError("");
    try {
      const out = await api.removeAgentRunDeadline(sessionId);
      setConfirmRemove(false);
      toast({
        title: out.removed ? t('runWorkSection.timeLimitRemoved') : t('runWorkSection.timeLimitAlreadyNone'),
        description: out.hard_limit_seconds
          ? t('runWorkSection.hardLimitStillApplies', { remaining: formatRemaining(out.hard_limit_seconds) })
          : undefined,
      });
      refresh();
    } catch (err) {
      // Keep the dialog open with the server's reason (e.g. the deadline already passed).
      setRemoveError(errorText(err));
    } finally {
      setBusy("");
    }
  };

  const items = (view?.items ?? []).filter((i) => SHOWN_STATES.has(i.state));
  const deadline = view?.deadline;
  const rerunnable = items.filter((i) => i.rerunnable).length;
  if (!items.length && !deadline) return null;

  return (
    <div className="mt-3 space-y-2 border-t pt-3">
      <Dialog open={confirmRemove} onOpenChange={(open) => { if (!open && busy !== "deadline") setConfirmRemove(false); }}>
        <DialogContent className="max-w-md">
          <DialogHeader>
            <DialogTitle>{t('runWorkSection.removeTimeLimitTitle')}</DialogTitle>
            <DialogDescription>{t('runWorkSection.removeTimeLimitBody')}</DialogDescription>
          </DialogHeader>
          {removeError && (
            <p className="rounded-md border border-destructive/50 p-2 text-xs text-destructive" role="alert">{removeError}</p>
          )}
          <DialogFooter>
            <Button variant="outline" size="sm" disabled={busy === "deadline"} onClick={() => setConfirmRemove(false)}>
              {t('common.cancel')}
            </Button>
            <Button variant="destructive" size="sm" disabled={busy === "deadline"} onClick={removeDeadline}>
              {busy === "deadline" && <Loader2 className="mr-1 h-3 w-3 animate-spin" />}
              {t('runWorkSection.removeTimeLimit')}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
      {deadline && (
        <div className="flex items-center justify-between gap-2">
          <span className="flex items-center gap-1.5">
            <Timer className="h-3.5 w-3.5" />
            {deadline.expired ? t('runWorkSection.deadlineReachedWrappingUp') : t('runWorkSection.timeLeft', { remaining: formatRemaining(deadline.remaining_seconds) })}
            {deadline.extended_seconds > 0 && (
              <span className="text-muted-foreground">{t('runWorkSection.mExtended', { value: Math.round(deadline.extended_seconds / 60) })}</span>
            )}
          </span>
          {!readOnly && (
            <span className="flex items-center gap-1">
              <Button size="sm" variant="outline" className="h-7 text-xs" disabled={busy === "extend"} onClick={extend}>
                {busy === "extend" ? <Loader2 className="h-3 w-3 animate-spin" /> : t('common.extend')}
              </Button>
              {!deadline.expired && (
                <Button size="sm" variant="outline" className="h-7 text-xs" disabled={busy === "deadline"}
                  onClick={() => { setRemoveError(""); setConfirmRemove(true); }}
                  title={t('runWorkSection.removeTimeLimitHint')}>
                  <InfinityIcon className="mr-1 h-3 w-3" /> {t('runWorkSection.removeTimeLimit')}
                </Button>
              )}
            </span>
          )}
        </div>
      )}
      {items.length > 0 && (
        <>
          <div className="flex items-center justify-between gap-2">
            <span className="font-medium">{t('runWorkSection.stalledAndDelayedWork')}</span>
            {!readOnly && rerunnable > 1 && (
              <Button size="sm" variant="outline" className="h-7 text-xs" disabled={busy === "all"} onClick={rerunAll}>
                <RotateCcw className="mr-1 h-3 w-3" /> {t('runWorkSection.rerunAllBlocked')}
              </Button>
            )}
          </div>
          {view && view.budget.bounded && !view.budget.admits && (
            <p className="text-muted-foreground">{t('runWorkSection.theRunBudgetCannotStart', { reason: view.budget.reason })}</p>
          )}
          {items.map((item) => (
            <div key={item.id} className="rounded-md border p-2">
              <div className="flex items-start justify-between gap-2">
                <div className="min-w-0">
                  <div className="flex items-center gap-1.5">
                    <Badge variant={item.state === "delayed" ? "secondary" : "destructive"} className="h-5 text-[10px]">
                      {item.state}
                    </Badge>
                    <span className="truncate">{item.specialist}: {item.title}</span>
                  </div>
                  <p className="mt-1 text-muted-foreground">
                    {item.state === "delayed" ? (
                      <span className="flex items-center gap-1"><Clock className="h-3 w-3" /> {t('runWorkSection.waitingUntil', { waiting_until: item.waiting_until })}</span>
                    ) : (
                      item.blocked_reason || item.last_failure || t('runWorkSection.attempts', { attempts: item.attempts, max_attempts: item.max_attempts })
                    )}
                  </p>
                  {item.not_rerunnable_reason && (
                    <p className="mt-1 text-muted-foreground">{item.not_rerunnable_reason}</p>
                  )}
                </div>
                {!readOnly && item.rerunnable && (
                  <Button size="sm" variant="outline" className="h-7 shrink-0 text-xs" disabled={busy === item.id}
                    onClick={() => rerun(item)}>
                    {busy === item.id ? <Loader2 className="h-3 w-3 animate-spin" /> : t('common.rerun')}
                  </Button>
                )}
              </div>
            </div>
          ))}
        </>
      )}
    </div>
  );
}
