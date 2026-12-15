"use client";

import { useEffect, useMemo, useState } from "react";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Badge } from "@/components/ui/badge";
import { api } from "@/lib/api";
import type { AgentCandidate } from "@/components/agent/ReviewQueuePanel";
import { useI18n, tr } from '@/i18n';

type Verdict = "confirmed" | "refuted" | "inconclusive" | "pending";

const VERDICTS: { key: Verdict; label: string; meaning: string; className: string }[] = [
  {
    key: "confirmed",
    get label() { return tr('common.truePositive'); },
    get meaning() { return tr('findingValidationPanel.meaningConfirmed'); },
    className: "border-red-500/40 bg-red-500/10 text-red-700 dark:text-red-300",
  },
  {
    key: "refuted",
    get label() { return tr('common.falsePositive'); },
    get meaning() { return tr('findingValidationPanel.meaningRefuted'); },
    className: "border-emerald-500/40 bg-emerald-500/10 text-emerald-700 dark:text-emerald-300",
  },
  {
    key: "inconclusive",
    get label() { return tr('common.inconclusive'); },
    get meaning() { return tr('findingValidationPanel.meaningInconclusive'); },
    className: "border-amber-500/40 bg-amber-500/10 text-amber-700 dark:text-amber-300",
  },
  {
    key: "pending",
    get label() { return tr('findingValidationPanel.notYetVerified'); },
    get meaning() { return tr('findingValidationPanel.meaningPending'); },
    className: "border-border bg-muted text-muted-foreground",
  },
];

const SOURCE_LABELS: Record<string, string> = {
  get budget_settlement() { return tr('findingValidationPanel.savedAtBudgetEnd'); },
  get vanguard_external() { return tr('common.externalLead'); },
};

function verdictOf(row: AgentCandidate): Verdict {
  const status = String(row.status || "pending").toLowerCase();
  return (["confirmed", "refuted", "inconclusive"].includes(status) ? status : "pending") as Verdict;
}

/**
 * Every candidate this session produced, grouped by the independent
 * verifier's verdict, so true and false positives are visible side by side.
 */
export function FindingValidationPanel({ sessionId, refreshKey }: { sessionId: string; refreshKey?: unknown }) {
  const { t } = useI18n();
  const [rows, setRows] = useState<AgentCandidate[]>([]);
  const [filter, setFilter] = useState<Verdict | "all">("all");
  const [open, setOpen] = useState<string | null>(null);

  useEffect(() => {
    let active = true;
    api.listAgentCandidates(sessionId)
      .then((data: { candidates?: AgentCandidate[] }) => { if (active) setRows(data.candidates || []); })
      .catch(() => { if (active) setRows([]); });
    return () => { active = false; };
  }, [sessionId, refreshKey]);

  const counts = useMemo(() => {
    const out: Record<Verdict, number> = { confirmed: 0, refuted: 0, inconclusive: 0, pending: 0 };
    rows.forEach((row) => { out[verdictOf(row)] += 1; });
    return out;
  }, [rows]);

  if (!rows.length) return null;
  const shown = filter === "all" ? rows : rows.filter((row) => verdictOf(row) === filter);
  const decided = counts.confirmed + counts.refuted;

  return (
    <Card>
      <CardHeader className="pb-2">
        <CardTitle className="flex items-center gap-2 text-sm">
          {t('findingValidationPanel.findingsAndValidation')}
          <Badge variant="outline" className="ml-auto">{rows.length}</Badge>
        </CardTitle>
      </CardHeader>
      <CardContent className="space-y-3 text-xs">
        <div className="flex flex-wrap gap-2" role="group" aria-label={t('findingValidationPanel.filterByVerdict')}>
          <button
            type="button"
            onClick={() => setFilter("all")}
            aria-pressed={filter === "all"}
            className={`rounded border px-2 py-1 ${filter === "all" ? "border-foreground" : "border-border"}`}
          >
            {t('findingValidationPanel.all', { rowsCount: rows.length })}
          </button>
          {VERDICTS.map((v) => (
            <button
              key={v.key}
              type="button"
              onClick={() => setFilter(v.key)}
              aria-pressed={filter === v.key}
              title={v.meaning}
              className={`rounded border px-2 py-1 ${v.className} ${filter === v.key ? "ring-1 ring-foreground" : ""}`}
            >
              {v.label} {counts[v.key]}
            </button>
          ))}
        </div>
        {decided > 0 && (
          <p className="text-muted-foreground">
            {t('findingValidationPanel.ofCandidatesTheVerifierDecided', { decided, confirmed: counts.confirmed, refuted: counts.refuted })}
          </p>
        )}
        {shown.map((row) => {
          const verdict = VERDICTS.find((v) => v.key === verdictOf(row))!;
          const source = row.specialist ? SOURCE_LABELS[row.specialist] : undefined;
          return (
            <div key={row.id} className="rounded border border-border p-2">
              <button
                type="button"
                className="flex w-full items-start gap-2 text-left"
                onClick={() => setOpen(open === row.id ? null : row.id)}
                aria-expanded={open === row.id}
              >
                <span className={`shrink-0 rounded border px-1.5 py-0.5 ${verdict.className}`}>{verdict.label}</span>
                <span className="font-medium">{row.title}</span>
                {row.severity && (
                  <Badge variant="outline" className="ml-auto shrink-0 capitalize">{row.severity}</Badge>
                )}
              </button>
              <p className="mt-1 text-muted-foreground">
                {[row.vulnerability_class, source].filter(Boolean).join(" · ")}
              </p>
              {row.target && <p className="mt-1 break-all text-muted-foreground">{row.target}</p>}
              {open === row.id && (
                <div className="mt-2 space-y-1 border-t border-border pt-2">
                  <p className="text-muted-foreground">{verdict.meaning}</p>
                  {row.verifier_summary ? (
                    <p className="whitespace-pre-wrap break-words">
                      <span className="text-muted-foreground">Verifier: </span>{row.verifier_summary}
                    </p>
                  ) : (
                    <p className="text-muted-foreground">{t('findingValidationPanel.noVerifierResultYet')}</p>
                  )}
                  {row.proof_gap?.reason && (
                    <p><span className="text-muted-foreground">{t('common.proofGap')} </span>{row.proof_gap.reason}</p>
                  )}
                </div>
              )}
            </div>
          );
        })}
      </CardContent>
    </Card>
  );
}
