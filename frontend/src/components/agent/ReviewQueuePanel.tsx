"use client";

import { useEffect, useState } from "react";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Badge } from "@/components/ui/badge";
import { api } from "@/lib/api";

export type AgentCandidate = {
  id: string;
  title: string;
  severity?: string;
  target?: string;
  status?: string;
  vulnerability_class?: string;
  specialist?: string;
  verifier_summary?: string;
  review_status?: string;
  challenge?: Record<string, string>;
  proof_gap?: { reason?: string; next_step?: string };
  reproduction?: { status?: string; markers?: string[]; replay_evidence_id?: string; replay_status?: number };
};

const CHALLENGE_LABELS: Record<string, string> = {
  reachability: "Reachability",
  preconditions: "Preconditions",
  downstream_controls: "Downstream controls",
  scope: "Scope",
  benign_explanation: "Benign explanation",
  strongest_objection: "Strongest objection",
  disproof_test: "Disproof test",
};

/**
 * Candidates verification could not confirm but that are worth a person's
 * time: "reproduced" ones (replaying the hunter's request showed the same
 * proof marker again) first, then inconclusive ones with hunter evidence and
 * a completed self-challenge.
 */
export function ReviewQueuePanel({ sessionId, refreshKey }: { sessionId: string; refreshKey?: unknown }) {
  const [rows, setRows] = useState<AgentCandidate[]>([]);
  const [open, setOpen] = useState<string | null>(null);

  useEffect(() => {
    let active = true;
    api.listAgentCandidates(sessionId)
      .then((data: { candidates?: AgentCandidate[] }) => {
        if (!active) return;
        const rank = (c: AgentCandidate) => (c.review_status === "reproduced" ? 0 : 1);
        setRows(
          (data.candidates || [])
            .filter((c) => c.review_status === "reproduced" || c.review_status === "needs_analyst_review")
            .sort((a, b) => rank(a) - rank(b)),
        );
      })
      .catch(() => { if (active) setRows([]); });
    return () => { active = false; };
  }, [sessionId, refreshKey]);

  if (!rows.length) return null;
  return (
    <Card>
      <CardHeader className="pb-2">
        <CardTitle className="flex items-center gap-2 text-sm">
          Needs analyst review
          <Badge variant="outline" className="ml-auto">{rows.length}</Badge>
        </CardTitle>
      </CardHeader>
      <CardContent className="space-y-3 text-xs">
        <p className="text-muted-foreground">
          Independent verification could not prove these. &quot;Reproduced&quot; means replaying the
          hunter&apos;s own request showed the same proof again; the others carry hunter evidence and a
          self-review. None is a finding until someone confirms it.
        </p>
        {rows.map((row) => (
          <div key={row.id} className="rounded border border-border p-2">
            <button
              type="button"
              className="flex w-full items-start gap-2 text-left"
              onClick={() => setOpen(open === row.id ? null : row.id)}
              aria-expanded={open === row.id}
            >
              <span className="font-medium">{row.title}</span>
              {row.review_status === "reproduced" && (
                <Badge className="ml-auto shrink-0 bg-emerald-600/15 text-emerald-700 dark:text-emerald-300">Reproduced</Badge>
              )}
              {row.severity && (
                <Badge variant="outline" className="ml-auto shrink-0 capitalize">{row.severity}</Badge>
              )}
            </button>
            {row.target && <p className="mt-1 break-all text-muted-foreground">{row.target}</p>}
            {row.reproduction?.status === "reproduced" && (
              <p className="mt-1">
                <span className="text-muted-foreground">Replay showed: </span>
                <span className="font-mono">{(row.reproduction.markers || []).slice(0, 2).join(", ")}</span>
                {row.reproduction.replay_evidence_id && (
                  <span className="text-muted-foreground"> (evidence {row.reproduction.replay_evidence_id})</span>
                )}
              </p>
            )}
            {row.proof_gap?.reason && (
              <p className="mt-1"><span className="text-muted-foreground">Proof gap: </span>{row.proof_gap.reason}</p>
            )}
            {row.proof_gap?.next_step && (
              <p className="mt-1"><span className="text-muted-foreground">Next step: </span>{row.proof_gap.next_step}</p>
            )}
            {open === row.id && row.challenge && (
              <dl className="mt-2 space-y-1 border-t border-border pt-2">
                {Object.entries(CHALLENGE_LABELS).map(([key, label]) =>
                  row.challenge?.[key] ? (
                    <div key={key}>
                      <dt className="text-muted-foreground">{label}</dt>
                      <dd className="break-words">{row.challenge[key]}</dd>
                    </div>
                  ) : null,
                )}
              </dl>
            )}
          </div>
        ))}
      </CardContent>
    </Card>
  );
}
