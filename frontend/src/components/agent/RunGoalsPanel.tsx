"use client";

import { useCallback, useEffect, useState } from "react";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Textarea } from "@/components/ui/textarea";
import { api, type AgentRunGoalInput, type AgentRunState } from "@/lib/api";

/**
 * The run's goals, which close only when the verifier confirms a finding with
 * traffic recorded in this run, plus the egress audit and the size of the
 * goal -> task -> fact -> finding graph. Goals can be replaced between runs.
 */
export function RunGoalsPanel({ sessionId, refreshKey }: { sessionId: string; refreshKey?: string }) {
  const [state, setState] = useState<AgentRunState | null>(null);
  const [editing, setEditing] = useState(false);
  const [draft, setDraft] = useState("");
  const [message, setMessage] = useState("");
  const [busy, setBusy] = useState(false);

  const refresh = useCallback(() => {
    api.getAgentRunState(sessionId).then(setState).catch(() => {});
  }, [sessionId]);

  useEffect(() => {
    refresh();
    const timer = setInterval(refresh, 15000);
    return () => clearInterval(timer);
  }, [refresh, refreshKey]);

  if (!state || state.mode === "off") return null;

  const errorText = (err: unknown) => {
    const detail = (err as { response?: { data?: { detail?: unknown } } })?.response?.data?.detail;
    return typeof detail === "string" ? detail : "Request failed";
  };

  const startEditing = () => {
    const rows: AgentRunGoalInput[] = state.goals.goals.map((g) => ({
      id: g.id, title: g.title, classes: g.classes, ...(g.pattern ? { pattern: g.pattern } : {}),
    }));
    setDraft(JSON.stringify(rows, null, 2));
    setMessage("");
    setEditing(true);
  };

  const save = async () => {
    setBusy(true);
    setMessage("");
    try {
      const goals = JSON.parse(draft);
      await api.setAgentRunGoals(sessionId, goals);
      setEditing(false);
      refresh();
    } catch (err) {
      setMessage(err instanceof SyntaxError ? "The goals are not valid JSON." : errorText(err));
    } finally {
      setBusy(false);
    }
  };

  const reset = async () => {
    setBusy(true);
    setMessage("");
    try {
      await api.clearAgentRunGoals(sessionId);
      setEditing(false);
      refresh();
    } catch (err) {
      setMessage(errorText(err));
    } finally {
      setBusy(false);
    }
  };

  const { goals, egress, exploration } = state;
  const nodes = exploration.summary.nodes || {};

  return (
    <Card>
      <CardHeader className="flex flex-row items-center justify-between pb-2">
        <CardTitle className="text-sm">Run goals</CardTitle>
        <Badge variant={goals.all_met ? "default" : "secondary"}>
          {goals.met}/{goals.total} met by proof
        </Badge>
      </CardHeader>
      <CardContent className="space-y-3 text-xs">
        <p className="text-muted-foreground">
          A goal closes only when the verifier confirms a finding that cites traffic recorded in this run.
          {state.mode === "enforce" ? " When every goal is met the run may finish." : ""}
        </p>
        <ul className="space-y-1.5">
          {goals.goals.map((goal) => (
            <li key={goal.id} className="flex items-start gap-2">
              <span aria-hidden className={goal.status === "met" ? "text-emerald-400" : "text-muted-foreground"}>
                {goal.status === "met" ? "✓" : "○"}
              </span>
              <div className="min-w-0">
                <span className="font-medium">{goal.id}</span> {goal.title}
                {goal.status === "met" && goal.met_title && (
                  <div className="truncate text-muted-foreground">Proved by {goal.met_by}: {goal.met_title}</div>
                )}
                {goal.status !== "met" && (goal.unbound?.length ?? 0) > 0 && (
                  <div className="text-amber-400">
                    {goal.unbound!.length} confirmed without traffic from this run ({goal.unbound!.slice(0, 3).join(", ")})
                  </div>
                )}
              </div>
            </li>
          ))}
        </ul>

        <div className="grid grid-cols-2 gap-2 border-t pt-2">
          <div>
            <div className="text-muted-foreground">Egress decisions</div>
            {egress ? (
              <div>
                {egress.allowed} allowed, {egress.denied} denied{" "}
                <span className={egress.intact ? "text-emerald-400" : "text-red-400"}>
                  {egress.intact ? "(log intact)" : "(log altered)"}
                </span>
              </div>
            ) : (
              <div>No run yet</div>
            )}
          </div>
          <div>
            <div className="text-muted-foreground">Exploration graph</div>
            <div>
              {nodes.task ?? 0} tasks, {nodes.fact ?? 0} facts, {nodes.finding ?? 0} findings
            </div>
          </div>
        </div>
        {egress && !egress.intact && egress.problems.length > 0 && (
          <p className="text-red-400">{egress.problems[0]}</p>
        )}

        {editing ? (
          <div className="space-y-2">
            <Textarea
              aria-label="Run goals as JSON"
              className="min-h-40 font-mono text-xs"
              value={draft}
              onChange={(e) => setDraft(e.target.value)}
            />
            <p className="text-muted-foreground">
              Each goal: a title and the proof classes that close it (for example xss, sql_injection,
              authorization, exposure), with an optional pattern the finding title must match.
            </p>
            <div className="flex gap-2">
              <Button size="sm" onClick={save} disabled={busy}>Save goals</Button>
              <Button size="sm" variant="outline" onClick={() => setEditing(false)} disabled={busy}>Cancel</Button>
            </div>
          </div>
        ) : (
          <div className="flex gap-2">
            <Button size="sm" variant="outline" onClick={startEditing} disabled={busy || state.run_in_progress}>
              Edit goals
            </Button>
            {state.goal_spec && (
              <Button size="sm" variant="ghost" onClick={reset} disabled={busy || state.run_in_progress}>
                Use default goals
              </Button>
            )}
          </div>
        )}
        {state.run_in_progress && !editing && (
          <p className="text-muted-foreground">Goals can be changed after the current run ends.</p>
        )}
        {message && <p className="text-red-400" role="alert">{message}</p>}
      </CardContent>
    </Card>
  );
}
