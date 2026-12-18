"use client";

import { useCallback, useEffect, useState } from "react";
import { Archive, CheckCircle2, FileCode, FileDown, FileText, GitBranch, Loader2, RefreshCw, RotateCcw, ShieldCheck, Target } from "lucide-react";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Switch } from "@/components/ui/switch";
import { useToast } from "@/hooks/use-toast";
import {
  api, getApiErrorMessage, RetargetIdentityMapping, RetargetIdentityOption, RunArchive, RunGoal, RunOutcome, RunRelation,
} from "@/lib/api";
import { WafCorroborationCard } from "@/components/agent/WafCorroborationCard";
import { useI18n, tr } from '@/i18n';
import { RunGoalEditor } from "@/components/agent/RunGoalEditor";

const SEVERITIES = ["critical", "high", "medium", "low", "info"] as const;
const SEV_CLASS: Record<string, string> = {
  critical: "text-red-500",
  high: "text-orange-500",
  medium: "text-yellow-500",
  low: "text-blue-400",
  info: "text-muted-foreground",
};
const RELATION_LABEL: Record<RunRelation["kind"], string> = {
  get retest_of() { return tr('common.retestOf'); },
  get follow_up_of() { return tr('common.followUpOf'); },
  get spawned_from_finding() { return tr('runObjectsPanel.spawnedFromFindingIn'); },
  get retargeted_from() { return tr('common.retargetedFrom'); },
  get triggered_by() { return tr('common.triggeredBy'); },
};

function errorText(err: unknown): string {
  const detail = (err as { response?: { data?: { detail?: unknown } } })?.response?.data?.detail;
  if (typeof detail === "string") return detail;
  if (detail && typeof detail === "object" && "message" in detail) return String((detail as { message: unknown }).message);
  if (Array.isArray(detail) && detail[0] && typeof detail[0].msg === "string") return detail[0].msg;
  return tr("common.requestFailed");
}

function duration(seconds: number): string {
  if (seconds < 60) return `${seconds}s`;
  const m = Math.floor(seconds / 60);
  if (m < 60) return `${m}m ${seconds % 60}s`;
  return `${Math.floor(m / 60)}h ${m % 60}m`;
}

/**
 * The run as an object: outcome card, goals (with operator waiver), relations
 * to other runs, archives, and retarget to a new host.
 */
export function RunObjectsPanel({
  sessionId,
  runActive,
  onOpenSession,
}: {
  sessionId: string;
  runActive: boolean;
  onOpenSession?: (sessionId: string) => void;
}) {
  const { t } = useI18n();
  const { toast } = useToast();
  const [outcome, setOutcome] = useState<RunOutcome | null>(null);
  const [goals, setGoals] = useState<{ enabled: boolean; goals: RunGoal[] } | null>(null);
  const [relations, setRelations] = useState<{ parents: RunRelation[]; children: RunRelation[] } | null>(null);
  const [archives, setArchives] = useState<RunArchive[]>([]);
  const [loading, setLoading] = useState(false);
  const [busy, setBusy] = useState<string | null>(null);
  const [waiveFor, setWaiveFor] = useState<string | null>(null);
  const [waiveReason, setWaiveReason] = useState("");
  const [trim, setTrim] = useState(false);
  const [oldHost, setOldHost] = useState("");
  const [newHost, setNewHost] = useState("");
  const [startRetarget, setStartRetarget] = useState(false);
  const [identityOptions, setIdentityOptions] = useState<RetargetIdentityOption[] | null>(null);
  const [identityMap, setIdentityMap] = useState<Record<string, RetargetIdentityMapping>>({});

  const refresh = useCallback(async () => {
    setLoading(true);
    const [o, g, r, a] = await Promise.allSettled([
      api.getRunOutcome(sessionId),
      api.getRunGoals(sessionId),
      api.getRunRelations(sessionId),
      api.getRunArchives(sessionId),
    ]);
    if (o.status === "fulfilled") setOutcome(o.value);
    if (g.status === "fulfilled") setGoals(g.value);
    if (r.status === "fulfilled") setRelations(r.value);
    if (a.status === "fulfilled") setArchives(a.value);
    setLoading(false);
  }, [sessionId]);

  useEffect(() => {
    refresh();
    const timer = setInterval(refresh, runActive ? 10000 : 30000);
    return () => clearInterval(timer);
  }, [refresh, runActive]);

  const fail = (title: string, err: unknown) => toast({ title, description: errorText(err), variant: "destructive" });

  const waive = async (goalId: string) => {
    setBusy(`waive-${goalId}`);
    try {
      await api.waiveRunGoal(sessionId, goalId, waiveReason.trim());
      setWaiveFor(null);
      setWaiveReason("");
      toast({ title: t('runObjectsPanel.goalWaived', { goalId }) });
      refresh();
    } catch (err) {
      fail(t('runObjectsPanel.failWaiveGoal'), err);
    } finally {
      setBusy(null);
    }
  };

  const archive = async () => {
    setBusy("archive");
    try {
      const row = await api.archiveRun(sessionId, trim);
      toast({ title: t('common.runArchived'), description: t('runObjectsPanel.filesVerifiedSha256', { files: row.files, value: row.sha256.slice(0, 12) }) });
      refresh();
    } catch (err) {
      fail(t('runObjectsPanel.failArchive'), err);
    } finally {
      setBusy(null);
    }
  };

  const verify = async (id: number) => {
    setBusy(`verify-${id}`);
    try {
      const res = await api.verifyRunArchive(id);
      toast(res.ok
        ? { title: t('common.archiveVerified'), description: t('runObjectsPanel.everyFileMatchesItsRecorded') }
        : { title: t('runObjectsPanel.archiveDoesNotVerify'), description: res.error, variant: "destructive" });
    } catch (err) {
      fail(t('runObjectsPanel.failVerify'), err);
    } finally {
      setBusy(null);
    }
  };

  const restore = async (id: number) => {
    setBusy(`restore-${id}`);
    try {
      await api.restoreRunArchive(id);
      toast({ title: t('common.archiveRestored'), description: t('runObjectsPanel.reloadTheConversationToSee') });
      refresh();
    } catch (err) {
      fail(t('runObjectsPanel.failRestore'), err);
    } finally {
      setBusy(null);
    }
  };

  const loadIdentityOptions = async () => {
    setBusy("identities");
    try {
      const res = await api.getRetargetIdentityOptions(sessionId, { [oldHost.trim()]: newHost.trim() });
      setIdentityOptions(res.identities);
      setIdentityMap({});
    } catch (err) {
      fail(t('runObjectsPanel.failIdentities'), err);
    } finally {
      setBusy(null);
    }
  };

  const setMapping = (name: string, patch: Partial<RetargetIdentityMapping>) =>
    setIdentityMap((prev) => ({ ...prev, [name]: { ...(prev[name] ?? { action: "drop" }), ...patch } }));

  const retarget = async () => {
    setBusy("retarget");
    try {
      const res = await api.retargetRun(sessionId, {
        host_map: { [oldHost.trim()]: newHost.trim() }, start: startRetarget, identity_map: identityMap,
      });
      toast({
        title: t('runObjectsPanel.retargetedRunCreated'),
        description: t(res.started ? 'runObjectsPanel.retargetClonedStarted' : 'runObjectsPanel.retargetCloned', { hypotheses: res.cloned.hypotheses, constraints: res.cloned.constraints, goals: res.cloned.goals, identities: res.cloned.identities ?? 0 }),
      });
      setOldHost("");
      setNewHost("");
      setIdentityOptions(null);
      setIdentityMap({});
      refresh();
      onOpenSession?.(res.session_id);
    } catch (err) {
      fail(t('runObjectsPanel.failRetarget'), err);
    } finally {
      setBusy(null);
    }
  };

  const allRelations = [
    ...(relations?.parents ?? []).map((r) => ({ ...r, direction: "parent" as const })),
    ...(relations?.children ?? []).map((r) => ({ ...r, direction: "child" as const })),
  ];

  const downloadReport = async (format: "md" | "html" | "pdf" | "docx") => {
    setBusy(`report-${format}`);
    try {
      const blob = format === "md"
        ? new Blob([await api.getRunReport(sessionId)], { type: "text/markdown" })
        : await api.downloadRunReport(sessionId, format);
      const url = window.URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = `run-report-${sessionId.replace(/[^A-Za-z0-9._-]+/g, "-").slice(0, 64)}.${format}`;
      document.body.appendChild(a);
      a.click();
      window.URL.revokeObjectURL(url);
      document.body.removeChild(a);
    } catch (err) {
      toast({ variant: "destructive", title: t('runReport.failed'), description: getApiErrorMessage(err) });
    } finally {
      setBusy(null);
    }
  };

  return (
    <div className="space-y-3">
      <Card>
        <CardHeader className="flex flex-row items-center justify-between space-y-0 py-3">
          <CardTitle className="flex items-center gap-2 text-sm">
            <CheckCircle2 className="h-4 w-4" /> {t('common.outcome')}
          </CardTitle>
          <div className="flex items-center gap-1">
            <Button variant="outline" size="sm" className="h-7 px-2 text-xs" onClick={() => downloadReport("md")}
              disabled={busy === "report-md"} title={t('runReport.hint')}>
              {busy === "report-md" ? <Loader2 className="mr-1 h-3.5 w-3.5 animate-spin" /> : <FileDown className="mr-1 h-3.5 w-3.5" />}
              {t('runReport.button')}
            </Button>
            <Button variant="outline" size="sm" className="h-7 px-2 text-xs" onClick={() => downloadReport("html")}
              disabled={busy === "report-html"} title={t('runReport.htmlHint')}>
              {busy === "report-html" ? <Loader2 className="mr-1 h-3.5 w-3.5 animate-spin" /> : <FileCode className="mr-1 h-3.5 w-3.5" />}
              {t('runReport.html')}
            </Button>
            <Button variant="outline" size="sm" className="h-7 px-2 text-xs" onClick={() => downloadReport("pdf")}
              disabled={busy === "report-pdf"} title={t('runReport.pdfHint')}>
              {busy === "report-pdf" ? <Loader2 className="mr-1 h-3.5 w-3.5 animate-spin" /> : <FileText className="mr-1 h-3.5 w-3.5" />}
              {t('runReport.pdf')}
            </Button>
            <Button variant="outline" size="sm" className="h-7 px-2 text-xs" onClick={() => downloadReport("docx")}
              disabled={busy === "report-docx"} title={t('runReport.docxHint')}>
              {busy === "report-docx" ? <Loader2 className="mr-1 h-3.5 w-3.5 animate-spin" /> : <FileText className="mr-1 h-3.5 w-3.5" />}
              {t('runReport.docx')}
            </Button>
            <Button variant="ghost" size="icon" className="h-7 w-7" onClick={refresh} aria-label={t('common.refreshOutcome')}>
              {loading ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <RefreshCw className="h-3.5 w-3.5" />}
            </Button>
          </div>
        </CardHeader>
        <CardContent className="space-y-3 pb-4 text-xs">
          {!outcome ? (
            <p className="text-muted-foreground">{t('runObjectsPanel.noOutcomeYet')}</p>
          ) : (
            <>
              <div className="grid grid-cols-3 gap-2">
                <div className="rounded-md border p-2">
                  <p className="text-muted-foreground">{t('nav.findings')}</p>
                  <p className="text-base font-semibold">{outcome.findings.total}</p>
                  <p className="text-muted-foreground">{t('runObjectsPanel.confirmed', { confirmed: outcome.findings.confirmed })}</p>
                </div>
                <div className="rounded-md border p-2">
                  <p className="text-muted-foreground">{t('common.cost')}</p>
                  <p className="text-base font-semibold">${outcome.usage.cost_usd.toFixed(2)}</p>
                  <p className="text-muted-foreground">
                    {outcome.cost_per_confirmed_finding_usd != null
                      ? t('runObjectsPanel.confirmed2', { value: outcome.cost_per_confirmed_finding_usd.toFixed(2) })
                      : t('runObjectsPanel.noConfirmedFinding')}
                  </p>
                </div>
                <div className="rounded-md border p-2">
                  <p className="text-muted-foreground">{t('common.wallTime')}</p>
                  <p className="text-base font-semibold">{duration(outcome.wall_seconds)}</p>
                  <p className="text-muted-foreground">{t('runObjectsPanel.run', { runs: outcome.runs })}</p>
                </div>
              </div>
              <div className="flex flex-wrap gap-3">
                {SEVERITIES.map((s) => (
                  <span key={s} className={SEV_CLASS[s]}>
                    {s} {outcome.findings.by_severity[s] ?? 0}
                  </span>
                ))}
                {(outcome.findings.by_severity.unrated ?? 0) > 0 && (
                  <span className="text-muted-foreground">
                    {t('runObjectsPanel.unrated', { count: outcome.findings.by_severity.unrated })}
                  </span>
                )}
              </div>
              {(outcome.findings.invalid ?? 0) > 0 && (
                <p className="text-muted-foreground">
                  {t('runObjectsPanel.invalidNotCounted', { count: outcome.findings.invalid ?? 0 })}
                </p>
              )}
              {Object.keys(outcome.findings.by_verification ?? {}).length > 0 && (
                <p className="text-muted-foreground">
                  {t('runObjectsPanel.byVerification', { value: Object.entries(outcome.findings.by_verification ?? {}).map(([k, v]) => `${k.replaceAll('_', ' ')} ${v}`).join(' · ') })}
                </p>
              )}
              {Object.keys(outcome.findings.by_status).length > 0 && (
                <p className="text-muted-foreground">
                  Disposition: {Object.entries(outcome.findings.by_status).map(([k, v]) => `${k} ${v}`).join(" · ")}
                </p>
              )}
              {Object.keys(outcome.findings.by_poe).length > 0 && (
                <p className="text-muted-foreground">
                  {t('runObjectsPanel.proofOfExploitation', { value: Object.entries(outcome.findings.by_poe).map(([k, v]) => `L${k} ${v}`).join(" · ") })}
                </p>
              )}
              {outcome.retests.total > 0 && (
                <p className="text-muted-foreground">
                  Retests: {Object.entries(outcome.retests.by_verdict).map(([k, v]) => `${k} ${v}`).join(" · ")}
                </p>
              )}
              <p className="text-muted-foreground">
                {t('runObjectsPanel.modelCallsInOutTokens', { llm_calls: outcome.usage.llm_calls, input_tokens: outcome.usage.input_tokens.toLocaleString(), output_tokens: outcome.usage.output_tokens.toLocaleString(), total: outcome.tool_calls.total, value2: outcome.tool_calls.failed ? ` (${outcome.tool_calls.failed} failed)` : "" })}
              </p>
              {outcome.skill_misses && outcome.skill_misses.total > 0 && (
                <p className="text-muted-foreground" title={t('runObjectsPanel.skillsOrProceduresTheAgents')}>
                  {t('runObjectsPanel.skillMisses', { total: outcome.skill_misses.total, value2: outcome.skill_misses.items.slice(0, 8).map((m) => `${m.name}${m.count > 1 ? ` ×${m.count}` : ""}`).join(", "), value3: outcome.skill_misses.distinct > 8 ? ` +${outcome.skill_misses.distinct - 8} more` : "" })}
                </p>
              )}
              {outcome.specialists.length > 0 && (
                <p className="text-muted-foreground">Specialists: {outcome.specialists.join(", ")}</p>
              )}
            </>
          )}
        </CardContent>
      </Card>

      <WafCorroborationCard sessionId={sessionId} />

      {goals && (
        <Card>
          <CardHeader className="py-3">
            <CardTitle className="flex items-center gap-2 text-sm">
              <Target className="h-4 w-4" /> {t('common.goals')}
              {!goals.enabled && <Badge variant="outline" className="text-[10px]">{t('common.gateOff')}</Badge>}
            </CardTitle>
          </CardHeader>
          <CardContent className="space-y-2 pb-4 text-xs">
            {goals.goals.map((g) => (
              <div key={g.id} className="rounded-md border p-2">
                <div className="flex items-start gap-2">
                  <Badge variant={g.status === "open" ? "outline" : "secondary"} className="shrink-0 text-[10px]">
                    {g.id} · {g.status}
                  </Badge>
                  <span className="flex-1">{g.title}</span>
                  {g.status === "open" && waiveFor !== g.id && (
                    <Button variant="ghost" size="sm" className="h-6 px-2 text-[11px]" onClick={() => setWaiveFor(g.id)}>
                      {t('common.waive')}
                    </Button>
                  )}
                </div>
                {g.scope && ((g.scope.hosts?.length ?? 0) > 0 || (g.scope.asset_ids?.length ?? 0) > 0) && (
                  <p className="mt-1 text-muted-foreground">
                    Scope: {[...(g.scope.hosts ?? []), ...(g.scope.asset_ids ?? []).map((a) => `asset ${a}`)].join(", ")}
                  </p>
                )}
                {g.warning && <p className="mt-1 text-amber-600">{g.warning}</p>}
                {g.status === "proven" && (
                  <p className="mt-1 text-muted-foreground">
                    Proof: {[...g.evidence_ids.map((e) => e.slice(0, 10)), ...g.finding_ids.map((f) => `#${f}`)].join(", ")}
                    {g.note ? ` — ${g.note}` : ""}
                  </p>
                )}
                {g.status === "waived" && <p className="mt-1 text-muted-foreground">Waived: {g.waiver_reason}</p>}
                {g.status === "withdrawn" && g.note && <p className="mt-1 text-muted-foreground">{g.note}</p>}
                {waiveFor === g.id && (
                  <div className="mt-2 flex gap-2">
                    <Input
                      className="h-7 text-xs"
                      placeholder={t('runObjectsPanel.whyThisGoalNoLonger')}
                      value={waiveReason}
                      onChange={(e) => setWaiveReason(e.target.value)}
                    />
                    <Button size="sm" className="h-7" disabled={waiveReason.trim().length < 5 || busy !== null}
                      onClick={() => waive(g.id)}>
                      {t('common.waive')}
                    </Button>
                    <Button size="sm" variant="ghost" className="h-7" onClick={() => setWaiveFor(null)}>{t('common.cancel')}</Button>
                  </div>
                )}
              </div>
            ))}
            <RunGoalEditor sessionId={sessionId} goals={goals.goals} onChanged={refresh} />
          </CardContent>
        </Card>
      )}

      {allRelations.length > 0 && (
        <Card>
          <CardHeader className="py-3">
            <CardTitle className="flex items-center gap-2 text-sm">
              <GitBranch className="h-4 w-4" /> {t('common.relatedRuns')}
            </CardTitle>
          </CardHeader>
          <CardContent className="space-y-1 pb-4 text-xs">
            {allRelations.map((r) => (
              <div key={`${r.direction}-${r.id}`} className="flex items-center gap-2">
                <Badge variant="outline" className="text-[10px]">
                  {r.direction === "parent" ? RELATION_LABEL[r.kind] : `${r.kind.replace(/_/g, " ")} (child)`}
                </Badge>
                {r.other_session_id ? (
                  <button
                    type="button"
                    className="truncate text-left text-primary hover:underline"
                    onClick={() => r.other_session_id && onOpenSession?.(r.other_session_id)}
                  >
                    {r.other_title || r.other_session_id.slice(0, 8)}
                  </button>
                ) : (
                  <span className="text-muted-foreground">—</span>
                )}
                {r.finding_id != null && <span className="text-muted-foreground">{t('runObjectsPanel.finding', { finding_id: r.finding_id })}</span>}
              </div>
            ))}
          </CardContent>
        </Card>
      )}

      <Card>
        <CardHeader className="py-3">
          <CardTitle className="flex items-center gap-2 text-sm">
            <Archive className="h-4 w-4" /> {t('common.archive')}
          </CardTitle>
        </CardHeader>
        <CardContent className="space-y-2 pb-4 text-xs">
          <div className="flex items-center gap-2">
            <Switch id="archive-trim" checked={trim} onCheckedChange={setTrim} />
            <label htmlFor="archive-trim" className="flex-1">{t('runObjectsPanel.trimTheTranscriptAfterA')}</label>
            <Button size="sm" className="h-7" disabled={runActive || busy !== null} onClick={archive}>
              {busy === "archive" ? <Loader2 className="mr-1 h-3 w-3 animate-spin" /> : <Archive className="mr-1 h-3 w-3" />}
              {t('common.archive')}
            </Button>
          </div>
          {runActive && <p className="text-muted-foreground">{t('runObjectsPanel.stopTheRunBeforeArchiving')}</p>}
          {archives.map((a) => (
            <div key={a.id} className="flex items-center gap-2 rounded-md border p-2">
              <div className="min-w-0 flex-1">
                <p className="truncate">
                  {t('runObjectsPanel.filesKb', { id: a.id, storage: a.storage, files: a.files, value: (a.size_bytes / 1024).toFixed(0) })}
                  {a.trimmed ? ' ' + t('common.trimmed') : ""}
                </p>
                <p className="truncate font-mono text-[10px] text-muted-foreground">{a.sha256}</p>
              </div>
              <Badge variant={a.status === "verified" ? "secondary" : "destructive"} className="text-[10px]">{a.status}</Badge>
              <Button variant="ghost" size="icon" className="h-6 w-6" title={t('common.verify')} disabled={busy !== null}
                onClick={() => verify(a.id)}>
                <ShieldCheck className="h-3 w-3" />
              </Button>
              <Button variant="ghost" size="icon" className="h-6 w-6" title={t('common.restore')} disabled={busy !== null || a.status !== "verified"}
                onClick={() => restore(a.id)}>
                <RotateCcw className="h-3 w-3" />
              </Button>
            </div>
          ))}
        </CardContent>
      </Card>

      <Card>
        <CardHeader className="py-3">
          <CardTitle className="flex items-center gap-2 text-sm">
            <GitBranch className="h-4 w-4" /> {t('common.retarget')}
          </CardTitle>
        </CardHeader>
        <CardContent className="space-y-2 pb-4 text-xs">
          <p className="text-muted-foreground">
            {t('runObjectsPanel.cloneThisRunSBrain')}
          </p>
          <div className="flex gap-2">
            <Input className="h-7 text-xs" placeholder={t('runObjectsPanel.oldHostAppExampleCom')} value={oldHost}
              onChange={(e) => { setOldHost(e.target.value); setIdentityOptions(null); }} />
            <Input className="h-7 text-xs" placeholder={t('runObjectsPanel.newHostStagingExampleCom')} value={newHost}
              onChange={(e) => { setNewHost(e.target.value); setIdentityOptions(null); }} />
            <Button size="sm" variant="outline" className="h-7" disabled={!oldHost.trim() || !newHost.trim() || busy !== null}
              onClick={loadIdentityOptions}>
              {busy === "identities" && <Loader2 className="mr-1 h-3 w-3 animate-spin" />}
              {t('common.identities')}
            </Button>
          </div>
          {identityOptions && identityOptions.length === 0 && (
            <p className="text-muted-foreground">{t('runObjectsPanel.thisRunHasNoSaved')}</p>
          )}
          {identityOptions?.map((opt) => {
            const name = opt.identity.name;
            const m = identityMap[name] ?? { action: "drop" as const };
            return (
              <div key={opt.identity.id} className="space-y-1 rounded border p-2">
                <div className="flex items-center gap-2">
                  <span className="font-mono">{name}</span>
                  <span className="text-muted-foreground truncate">{opt.identity.target} → {opt.new_target}</span>
                  <select className="ml-auto h-6 rounded border bg-background px-1 text-xs" value={m.action}
                    onChange={(e) => setIdentityMap((prev) => ({ ...prev, [name]: { action: e.target.value as RetargetIdentityMapping["action"] } }))}>
                    <option value="drop">{t('common.drop')}</option>
                    <option value="reenter">{t('runObjectsPanel.reEnterForNewHost')}</option>
                    <option value="existing" disabled={opt.existing.length === 0}>{t('runObjectsPanel.useASavedIdentityFor')}</option>
                    <option value="copy">{t('runObjectsPanel.copyTheSameSecretExplicit')}</option>
                  </select>
                </div>
                {m.action === "reenter" && (
                  <div className="flex gap-2">
                    <Input className="h-7 text-xs" placeholder="username" value={m.secret?.username ?? ""}
                      onChange={(e) => setMapping(name, { secret: { ...m.secret, username: e.target.value } })} />
                    <Input className="h-7 text-xs" type="password" placeholder="password" value={m.secret?.password ?? ""}
                      onChange={(e) => setMapping(name, { secret: { ...m.secret, password: e.target.value } })} />
                    <Input className="h-7 text-xs" placeholder={t('runObjectsPanel.cookiesABCD')} value={m.secret?.cookies ?? ""}
                      onChange={(e) => setMapping(name, { secret: { ...m.secret, cookies: e.target.value } })} />
                  </div>
                )}
                {m.action === "existing" && (
                  <select className="h-7 w-full rounded border bg-background px-1 text-xs" value={m.credential_id ?? ""}
                    onChange={(e) => setMapping(name, { credential_id: e.target.value })}>
                    <option value="">{t('runObjectsPanel.chooseAnIdentitySavedFor', { new_target: opt.new_target })}</option>
                    {opt.existing.map((c) => (
                      <option key={c.id} value={c.id}>{c.name} ({c.role || t('common.noRole')}, {c.masked.fingerprint})</option>
                    ))}
                  </select>
                )}
                {m.action === "copy" && (
                  <label className="flex items-center gap-2 text-amber-600">
                    <input type="checkbox" checked={m.acknowledge_secret_copy === true}
                      onChange={(e) => setMapping(name, { acknowledge_secret_copy: e.target.checked })} />
                    {t('runObjectsPanel.sendThisSecretToOnly', { new_target: opt.new_target })}
                  </label>
                )}
              </div>
            );
          })}
          <div className="flex items-center gap-2">
            <Switch id="retarget-start" checked={startRetarget} onCheckedChange={setStartRetarget} />
            <label htmlFor="retarget-start" className="flex-1">{t('runObjectsPanel.startTheNewRunNow')}</label>
            <Button size="sm" className="h-7" disabled={!oldHost.trim() || !newHost.trim() || busy !== null} onClick={retarget}>
              {busy === "retarget" && <Loader2 className="mr-1 h-3 w-3 animate-spin" />}
              {t('common.retarget')}
            </Button>
          </div>
        </CardContent>
      </Card>
    </div>
  );
}

export default RunObjectsPanel;
