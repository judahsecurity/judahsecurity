"use client";

import { useCallback, useEffect, useState } from "react";
import { Loader2, RefreshCw, RotateCcw, SkipForward, Undo2, Users } from "lucide-react";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import {
  Dialog, DialogContent, DialogDescription, DialogHeader, DialogTitle,
} from "@/components/ui/dialog";
import {
  Table, TableBody, TableCell, TableHead, TableHeader, TableRow,
} from "@/components/ui/table";
import { useToast } from "@/hooks/use-toast";
import {
  api, getApiErrorMessage, type AgentTrafficDetail, type IdentityMatrixCell, type IdentityMatrixCellAction,
  type IdentityMatrixCellState, type IdentityMatrixView,
} from "@/lib/api";
import { useT } from "@/i18n";
import { useAuth } from "@/store/auth";

type Key = Parameters<ReturnType<typeof useT>>[0];

const STATES: IdentityMatrixCellState[] = [
  "open", "needs_model", "candidate", "finding", "tested_clean",
  "no_identity_with_role", "identity_blocked", "skipped",
];

const STATE_LABEL: Record<IdentityMatrixCellState, Key> = {
  open: "identityMatrix.stateOpen",
  needs_model: "identityMatrix.stateNeedsModel",
  candidate: "identityMatrix.stateCandidate",
  finding: "identityMatrix.stateFinding",
  tested_clean: "identityMatrix.stateTestedClean",
  no_identity_with_role: "identityMatrix.stateNoRole",
  identity_blocked: "identityMatrix.stateBlocked",
  skipped: "identityMatrix.stateSkipped",
};

const STATE_CLASS: Record<IdentityMatrixCellState, string> = {
  open: "border-muted-foreground/40 text-muted-foreground",
  needs_model: "border-amber-500/60 text-amber-600",
  candidate: "border-orange-500/60 bg-orange-500/10 text-orange-600",
  finding: "border-red-500/60 bg-red-500/10 text-red-600",
  tested_clean: "border-emerald-500/60 bg-emerald-500/10 text-emerald-600",
  no_identity_with_role: "border-sky-500/60 text-sky-600",
  identity_blocked: "border-zinc-500/60 bg-zinc-500/10 text-zinc-500",
  skipped: "border-zinc-400/60 text-zinc-500",
};

const ACTION_LABEL: Record<IdentityMatrixCellAction, Key> = {
  skip: "identityMatrix.actionSkip",
  reopen: "identityMatrix.actionReopen",
  requeue: "identityMatrix.actionRequeue",
};

const ACTION_HINT: Record<IdentityMatrixCellAction, Key> = {
  skip: "identityMatrix.actionSkipHint",
  reopen: "identityMatrix.actionReopenHint",
  requeue: "identityMatrix.actionRequeueHint",
};

const ACTION_ICON: Record<IdentityMatrixCellAction, typeof SkipForward> = {
  skip: SkipForward,
  reopen: Undo2,
  requeue: RotateCcw,
};

/**
 * n3 (k1/m1): the run's identity matrix as an operations x actors grid
 * (anonymous plus every registered identity), with each cell's state, the
 * reason it was skipped, the truncation note and links to its evidence.
 */
export function IdentityMatrixPanel({ sessionId, runActive }: { sessionId: string; runActive: boolean }) {
  const t = useT();
  const { toast } = useToast();
  const [view, setView] = useState<IdentityMatrixView | null>(null);
  const [loading, setLoading] = useState(false);
  const [open, setOpen] = useState<{ op: IdentityMatrixView["operations"][number]; actor: string; cell: IdentityMatrixCell } | null>(null);
  const [evidence, setEvidence] = useState<{ id: string; data: AgentTrafficDetail } | null>(null);
  const [evidenceBusy, setEvidenceBusy] = useState("");
  const { user } = useAuth();
  const readOnly = !!user && !user.is_superuser && user.role !== "admin" && user.role !== "analyst";
  const [reason, setReason] = useState("");
  const [acting, setActing] = useState<IdentityMatrixCellAction | null>(null);

  const refresh = useCallback(async () => {
    setLoading(true);
    try {
      setView(await api.getAgentIdentityMatrix(sessionId));
    } catch {
      /* keep the last view */
    } finally {
      setLoading(false);
    }
  }, [sessionId]);

  useEffect(() => {
    refresh();
    if (!runActive) return;
    const timer = setInterval(refresh, 15000);
    return () => clearInterval(timer);
  }, [refresh, runActive]);

  const openEvidence = async (id: string) => {
    setEvidenceBusy(id);
    try {
      setEvidence({ id, data: await api.getAgentTrafficDetail(sessionId, id) });
    } catch (err) {
      toast({ variant: "destructive", title: t("identityMatrix.evidenceFailed"), description: getApiErrorMessage(err) });
    } finally {
      setEvidenceBusy("");
    }
  };

  const act = async (action: IdentityMatrixCellAction) => {
    if (!open) return;
    if (action === "skip" && !reason.trim()) {
      toast({ variant: "destructive", title: t("identityMatrix.reasonRequired") });
      return;
    }
    setActing(action);
    try {
      const out = await api.identityMatrixCellAction(sessionId, open.cell.cell_id, action, reason.trim());
      toast({
        title: out.applied === "next_turn" ? t("identityMatrix.actionQueued") : t("identityMatrix.actionSaved"),
        description: out.message || undefined,
      });
      setOpen(null);
      setEvidence(null);
      setReason("");
      await refresh();
    } catch (err) {
      toast({ variant: "destructive", title: t("identityMatrix.actionFailed"), description: getApiErrorMessage(err) });
    } finally {
      setActing(null);
    }
  };

  const roster = new Map((view?.roster ?? []).map((r) => [r.name, r]));
  const blocked = (view?.roster ?? []).filter((r) => r.status === "blocked");

  return (
    <Card>
      <CardHeader className="flex flex-row items-center justify-between space-y-0 py-3">
        <CardTitle className="flex items-center gap-2 text-sm">
          <Users className="h-4 w-4" /> {t("identityMatrix.title")}
        </CardTitle>
        <Button variant="ghost" size="icon" className="h-7 w-7" onClick={refresh} aria-label={t("identityMatrix.refresh")}>
          {loading ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <RefreshCw className="h-3.5 w-3.5" />}
        </Button>
      </CardHeader>
      <CardContent className="space-y-3 pb-4 text-xs">
        {!view || view.cell_count === 0 ? (
          <p className="text-muted-foreground">
            {view && !view.enabled ? t("identityMatrix.disabled") : t("identityMatrix.empty")}
          </p>
        ) : (
          <>
            <div className="flex flex-wrap gap-1">
              {STATES.filter((s) => view.counts[s]).map((s) => (
                <Badge key={s} variant="outline" className={`h-5 text-[10px] ${STATE_CLASS[s]}`}>
                  {t(STATE_LABEL[s])}: {view.counts[s]}
                </Badge>
              ))}
            </div>
            {view.truncation.note && (
              <p className="rounded-md border border-amber-500/40 p-2 text-amber-600" role="status">
                {t("identityMatrix.truncated", { dropped: view.truncation.dropped ?? 0, cap: view.truncation.cap ?? 0 })}
              </p>
            )}
            {view.operations_truncated && (
              <p className="text-muted-foreground">
                {t("identityMatrix.operationsTruncated", { shown: view.operations.length, total: view.operation_count })}
              </p>
            )}
            {blocked.map((r) => (
              <p key={r.name} className="text-muted-foreground">
                {t("identityMatrix.blockedIdentity", { name: r.name, reason: r.reason || "-" })}
              </p>
            ))}
            {view.role_notes.map((note, i) => (
              <p key={i} className="text-muted-foreground">{note}</p>
            ))}
            <div className="overflow-x-auto">
              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead className="min-w-[12rem]">{t("identityMatrix.operation")}</TableHead>
                    {view.actors.map((actor) => {
                      const r = roster.get(actor);
                      return (
                        <TableHead key={actor} className="whitespace-nowrap text-center"
                          title={r ? [r.role, r.tenant, r.host].filter(Boolean).join(" · ") : t("identityMatrix.anonymousHint")}>
                          {actor}
                          {r?.status === "blocked" && <span className="ml-1 text-zinc-500">({t("identityMatrix.stateBlocked")})</span>}
                        </TableHead>
                      );
                    })}
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {view.operations.map((op) => (
                    <TableRow key={op.operation_id}>
                      <TableCell className="max-w-[18rem]">
                        <span className="font-mono">{op.method}</span>{" "}
                        <span className="break-all font-mono" title={op.host}>{op.path}</span>
                        {op.reasons.length > 0 && (
                          <span className="block text-[10px] text-muted-foreground">{op.reasons.join(", ")}</span>
                        )}
                      </TableCell>
                      {view.actors.map((actor) => {
                        const cell = op.cells[actor];
                        if (!cell) {
                          return (
                            <TableCell key={actor} className="text-center text-muted-foreground" title={t("identityMatrix.noCell")}>
                              —
                            </TableCell>
                          );
                        }
                        return (
                          <TableCell key={actor} className="text-center">
                            <button type="button" onClick={() => setOpen({ op, actor, cell })} title={cell.reason || undefined}
                              className={`rounded border px-1.5 py-0.5 text-[10px] ${STATE_CLASS[cell.state]}`}>
                              {t(STATE_LABEL[cell.state])}
                            </button>
                          </TableCell>
                        );
                      })}
                    </TableRow>
                  ))}
                </TableBody>
              </Table>
            </div>
          </>
        )}
      </CardContent>

      <Dialog open={open !== null} onOpenChange={(o) => { if (!o) { setOpen(null); setEvidence(null); setReason(""); } }}>
        <DialogContent className="max-w-2xl">
          {open && (
            <>
              <DialogHeader>
                <DialogTitle className="break-all font-mono text-sm">{open.op.method} {open.op.host}{open.op.path}</DialogTitle>
                <DialogDescription>
                  {t("identityMatrix.cellAs", { actor: open.actor, baseline: open.cell.baseline || "-" })}
                </DialogDescription>
              </DialogHeader>
              <div className="space-y-2 text-xs">
                <p>
                  <Badge variant="outline" className={`h-5 text-[10px] ${STATE_CLASS[open.cell.state]}`}>
                    {t(STATE_LABEL[open.cell.state])}
                  </Badge>
                  <span className="ml-2 text-muted-foreground">{open.cell.status}</span>
                </p>
                {open.cell.reason && <p className="break-words">{open.cell.reason}</p>}
                {open.cell.replay && (
                  <p className="text-muted-foreground">
                    {t("identityMatrix.replay", {
                      outcome: open.cell.replay.outcome || open.cell.replay.status,
                      baseline: String(open.cell.replay.baseline_status ?? "-"),
                      actor: String(open.cell.replay.actor_status ?? "-"),
                    })}
                    {open.cell.replay.reason ? ` ${open.cell.replay.reason}` : ""}
                  </p>
                )}
                {open.cell.candidate_id && <p>{t("identityMatrix.candidate", { id: open.cell.candidate_id })}</p>}
                {open.cell.finding_id && <p>{t("identityMatrix.finding", { id: open.cell.finding_id })}</p>}
                <div>
                  <p className="font-medium">{t("identityMatrix.evidence")}</p>
                  {open.cell.evidence_ids.length === 0 ? (
                    <p className="text-muted-foreground">{t("identityMatrix.noEvidence")}</p>
                  ) : (
                    <div className="mt-1 flex flex-wrap gap-1">
                      {open.cell.evidence_ids.map((id) => (
                        <Button key={id} size="sm" variant="outline" className="h-6 px-2 font-mono text-[10px]"
                          disabled={evidenceBusy === id} onClick={() => openEvidence(id)}>
                          {evidenceBusy === id && <Loader2 className="mr-1 h-3 w-3 animate-spin" />}
                          {id.slice(0, 12)}
                        </Button>
                      ))}
                    </div>
                  )}
                </div>
                {(open.cell.analyst_actions ?? []).length > 0 && (
                  <div>
                    <p className="font-medium">{t("identityMatrix.analystHistory")}</p>
                    <ul className="mt-1 space-y-0.5 text-muted-foreground">
                      {(open.cell.analyst_actions ?? []).map((a, i) => (
                        <li key={i} className="break-words">
                          {t(ACTION_LABEL[a.action])} · {a.by || "-"}{a.reason ? ` · ${a.reason}` : ""}
                        </li>
                      ))}
                    </ul>
                  </div>
                )}
                {!readOnly && (open.cell.actions ?? []).length > 0 && (
                  <div className="space-y-2 rounded-md border p-2">
                    <p className="font-medium">{t("identityMatrix.actionsTitle")}</p>
                    <Input className="h-8 text-xs" value={reason} maxLength={400}
                      placeholder={t("identityMatrix.reasonPlaceholder")} aria-label={t("identityMatrix.reasonPlaceholder")}
                      onChange={(e) => setReason(e.target.value)} />
                    <div className="flex flex-wrap gap-1">
                      {(open.cell.actions ?? []).map((action) => {
                        const Icon = ACTION_ICON[action];
                        return (
                          <Button key={action} size="sm" variant="outline" className="h-7 px-2 text-xs"
                            disabled={acting !== null || (action === "skip" && !reason.trim())}
                            title={t(ACTION_HINT[action])} onClick={() => act(action)}>
                            {acting === action ? <Loader2 className="mr-1 h-3 w-3 animate-spin" /> : <Icon className="mr-1 h-3 w-3" />}
                            {t(ACTION_LABEL[action])}
                          </Button>
                        );
                      })}
                    </div>
                    <p className="text-muted-foreground">
                      {view?.running ? t("identityMatrix.actionsLiveNote") : t("identityMatrix.actionsSnapshotNote")}
                    </p>
                  </div>
                )}
                {evidence && (
                  <div className="space-y-1 rounded-md border p-2">
                    <p className="break-all font-mono">{evidence.data.request.method} {evidence.data.request.url}</p>
                    <p className="font-medium">
                      {t("orgTraffic.response", { status: evidence.data.response.status ?? "-", length: evidence.data.response.length })}
                    </p>
                    <pre className="max-h-64 overflow-auto whitespace-pre-wrap break-all rounded bg-muted/40 p-2 font-mono">
                      {evidence.data.response.body || evidence.data.request.body}
                    </pre>
                  </div>
                )}
              </div>
            </>
          )}
        </DialogContent>
      </Dialog>
    </Card>
  );
}
