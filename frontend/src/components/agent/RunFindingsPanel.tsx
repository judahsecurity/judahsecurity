"use client";

import { useCallback, useEffect, useState } from "react";
import Link from "next/link";
import { Bug, Loader2, RefreshCw } from "lucide-react";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import {
  Table, TableBody, TableCell, TableHead, TableHeader, TableRow,
} from "@/components/ui/table";
import { api, type RunFindingRow } from "@/lib/api";
import { useT } from "@/i18n";

type Key = Parameters<ReturnType<typeof useT>>[0];

const SEVERITY_CLASS: Record<string, string> = {
  critical: "border-red-600/60 bg-red-600/10 text-red-600",
  high: "border-orange-500/60 bg-orange-500/10 text-orange-600",
  medium: "border-amber-500/60 text-amber-600",
  low: "border-sky-500/60 text-sky-600",
  info: "border-zinc-400/60 text-zinc-500",
};

const DRAFT_LABEL: Record<RunFindingRow["report_draft"]["state"], Key> = {
  none: "runFindings.draftNone",
  draft: "runFindings.draftDraft",
  accepted: "runFindings.draftAccepted",
  discarded: "runFindings.draftDiscarded",
};

/**
 * s5: the findings this run filed or retested, with severity, status,
 * verification level and report-draft state (including out of date), each
 * linking to the finding. Read-only for every role.
 */
export function RunFindingsPanel({ sessionId, runActive }: { sessionId: string; runActive: boolean }) {
  const t = useT();
  const [rows, setRows] = useState<RunFindingRow[] | null>(null);
  const [total, setTotal] = useState(0);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState(false);

  const refresh = useCallback(async () => {
    setLoading(true);
    try {
      const out = await api.getRunFindings(sessionId);
      setRows(out.findings);
      setTotal(out.total);
      setError(false);
    } catch {
      setError(true);
    } finally {
      setLoading(false);
    }
  }, [sessionId]);

  useEffect(() => {
    refresh();
    if (!runActive) return;
    const timer = setInterval(refresh, 20000);
    return () => clearInterval(timer);
  }, [refresh, runActive]);

  return (
    <Card>
      <CardHeader className="flex flex-row items-center justify-between space-y-0 py-3">
        <CardTitle className="flex items-center gap-2 text-sm">
          <Bug className="h-4 w-4" /> {t("runFindings.title")}
          {rows && <Badge variant="secondary" className="h-5 text-[10px]">{total}</Badge>}
        </CardTitle>
        <Button variant="ghost" size="icon" className="h-7 w-7" onClick={refresh} aria-label={t("runFindings.refresh")}>
          {loading ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <RefreshCw className="h-3.5 w-3.5" />}
        </Button>
      </CardHeader>
      <CardContent className="pb-4 text-xs">
        {error && !rows ? (
          <p className="text-destructive" role="alert">{t("runFindings.failed")}</p>
        ) : !rows ? (
          <p className="text-muted-foreground">{t("runFindings.loading")}</p>
        ) : rows.length === 0 ? (
          <p className="text-muted-foreground">{t("runFindings.empty")}</p>
        ) : (
          <div className="overflow-x-auto">
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead className="min-w-[14rem]">{t("runFindings.colFinding")}</TableHead>
                  <TableHead>{t("runFindings.colSeverity")}</TableHead>
                  <TableHead>{t("runFindings.colStatus")}</TableHead>
                  <TableHead>{t("runFindings.colVerification")}</TableHead>
                  <TableHead>{t("runFindings.colReport")}</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {rows.map((f) => (
                  <TableRow key={f.id}>
                    <TableCell className="max-w-[22rem]">
                      <Link href={`/findings?id=${f.id}`} className="break-words text-primary hover:underline">
                        #{f.id} {f.title}
                      </Link>
                      <span className="block text-[10px] text-muted-foreground">
                        {[f.asset, f.created_here ? t("runFindings.filedHere") : null,
                          f.retested_here ? t("runFindings.retestedHere") : null].filter(Boolean).join(" · ")}
                      </span>
                    </TableCell>
                    <TableCell>
                      <Badge variant="outline" className={`h-5 text-[10px] ${SEVERITY_CLASS[f.severity] ?? SEVERITY_CLASS.info}`}>
                        {f.severity || "-"}
                      </Badge>
                    </TableCell>
                    <TableCell className="whitespace-nowrap">
                      {f.status || "-"}
                      {f.invalid && <span className="ml-1 text-muted-foreground">({t("runFindings.invalid")})</span>}
                    </TableCell>
                    <TableCell className="whitespace-nowrap">
                      {f.verification_level || t("runFindings.unverified")}
                      {f.poe_level != null && <span className="ml-1 text-muted-foreground">L{f.poe_level}</span>}
                      {f.confirmed && <Badge variant="outline" className="ml-1 h-5 border-emerald-500/60 text-[10px] text-emerald-600">{t("runFindings.confirmed")}</Badge>}
                    </TableCell>
                    <TableCell className="whitespace-nowrap">
                      {t(DRAFT_LABEL[f.report_draft.state] ?? "runFindings.draftDraft")}
                      {f.report_draft.stale === true && (
                        <Badge variant="outline" className="ml-1 h-5 border-amber-500/60 text-[10px] text-amber-600"
                          title={t("runFindings.outOfDateHint")}>
                          {t("runFindings.outOfDate")}
                        </Badge>
                      )}
                    </TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
            {total > rows.length && (
              <p className="mt-1 text-muted-foreground">{t("runFindings.truncated", { shown: rows.length, total })}</p>
            )}
          </div>
        )}
      </CardContent>
    </Card>
  );
}
