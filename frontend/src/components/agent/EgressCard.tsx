"use client";

import { useCallback, useEffect, useState } from "react";
import { Globe, Loader2, RefreshCw, ShieldX } from "lucide-react";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { api, type SessionEgress } from "@/lib/api";

function when(at: number | null | undefined): string {
  return at ? new Date(at * 1000).toLocaleTimeString() : "";
}

/**
 * Where this session's traffic may go and what was refused: the effective
 * allowlist (scope hosts), recent egress denials from the sandbox proxy and
 * the in-process scope guard, and counts by host. A host refused earlier but
 * approved since is marked; the agent is told to retry it.
 */
export function EgressCard({ sessionId, runActive }: { sessionId: string; runActive: boolean }) {
  const [view, setView] = useState<SessionEgress | null>(null);
  const [loading, setLoading] = useState(false);
  const [showAll, setShowAll] = useState(false);

  const refresh = useCallback(async () => {
    setLoading(true);
    try {
      setView(await api.getSessionEgress(sessionId));
    } catch {
      /* keep the last view */
    } finally {
      setLoading(false);
    }
  }, [sessionId]);

  useEffect(() => {
    refresh();
    if (!runActive) return;
    const timer = window.setInterval(refresh, 10000);
    return () => window.clearInterval(timer);
  }, [refresh, runActive]);

  const denials = view?.denials ?? [];
  const shown = showAll ? denials : denials.slice(0, 8);
  return (
    <Card>
      <CardHeader className="flex flex-row items-center justify-between space-y-0 pb-2">
        <CardTitle className="flex items-center gap-2 text-sm">
          <Globe className="h-4 w-4" /> Egress
          {view && (
            <span className="text-xs font-normal text-muted-foreground">
              {view.totals.allowed} allowed · {view.totals.denied} refused · {view.totals.hosts} hosts
            </span>
          )}
        </CardTitle>
        <Button size="icon" variant="ghost" className="h-7 w-7" onClick={refresh} aria-label="Refresh egress">
          {loading ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <RefreshCw className="h-3.5 w-3.5" />}
        </Button>
      </CardHeader>
      <CardContent className="space-y-3 text-xs">
        <div>
          <div className="mb-1 font-medium text-muted-foreground">Allowlist (scope)</div>
          {view?.allowlist.length ? (
            <div className="flex flex-wrap gap-1">
              {view.allowlist.map((host) => (
                <Badge key={host} variant="outline" className="font-mono text-[11px]">{host}</Badge>
              ))}
            </div>
          ) : (
            <p className="text-muted-foreground">No scope recorded yet for this session.</p>
          )}
        </div>
        {view && view.inflight_sandbox_jobs.length > 0 && (
          <p className="text-muted-foreground">{view.inflight_sandbox_jobs.length} sandbox job(s) running.</p>
        )}
        <div>
          <div className="mb-1 font-medium text-muted-foreground">Recent refusals</div>
          {shown.length === 0 ? (
            <p className="text-muted-foreground">Nothing refused.</p>
          ) : (
            <ul className="space-y-1">
              {shown.map((d) => (
                <li key={d.seq} className="flex items-start gap-2">
                  <ShieldX className="mt-0.5 h-3 w-3 shrink-0 text-red-400" />
                  <span className="font-mono">{d.host}{d.port ? `:${d.port}` : ""}</span>
                  <span className="text-muted-foreground">{d.reason}</span>
                  <Badge variant="secondary" className="text-[10px]">{d.source.replace("_", " ")}</Badge>
                  {d.approved_now && <Badge className="bg-emerald-600 text-[10px]">approved now</Badge>}
                  <span className="ml-auto shrink-0 text-muted-foreground">{when(d.at)}</span>
                </li>
              ))}
            </ul>
          )}
          {denials.length > 8 && (
            <Button variant="link" size="sm" className="h-6 px-0 text-xs" onClick={() => setShowAll(!showAll)}>
              {showAll ? "Show fewer" : `Show all ${denials.length}`}
            </Button>
          )}
        </div>
        {view && view.hosts.length > 0 && (
          <div>
            <div className="mb-1 font-medium text-muted-foreground">By host</div>
            <table className="w-full">
              <thead className="text-left text-muted-foreground">
                <tr><th className="font-normal">Host</th><th className="font-normal">Allowed</th><th className="font-normal">Refused</th></tr>
              </thead>
              <tbody>
                {view.hosts.slice(0, 20).map((h) => (
                  <tr key={h.host}>
                    <td className="font-mono">{h.host}</td>
                    <td>{h.allowed}</td>
                    <td className={h.denied ? "text-red-400" : ""}>{h.denied}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
        {view?.agent_note_preview && (
          <p className="rounded border border-dashed p-2 text-muted-foreground">
            Next note to the agent: {view.agent_note_preview}
          </p>
        )}
      </CardContent>
    </Card>
  );
}
