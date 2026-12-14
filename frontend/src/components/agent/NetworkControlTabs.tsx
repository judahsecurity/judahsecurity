"use client";

import { useCallback, useEffect, useState } from "react";
import { Ban, Check, Gauge, Globe, X } from "lucide-react";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { api, NoiseStatus, ScopeRequest } from "@/lib/api";

/**
 * Hosts the agent asked to reach outside its scope (request_network_access).
 * Approving adds the host to this session's scope, pinned to the addresses it
 * resolves to now; the server refuses any host the Rules of Engagement exclude.
 * An approval can be revoked mid-run (T60): the host leaves the session's
 * scope before its next tool call. "All sessions" lists every approved pin of
 * the organization.
 */
export function ScopeRequestsTab({
  sessionId,
  active,
  onError,
}: {
  sessionId: string;
  active: boolean;
  onError: (err: unknown) => void;
}) {
  const [rows, setRows] = useState<ScopeRequest[]>([]);
  const [notes, setNotes] = useState<Record<number, string>>({});
  const [busy, setBusy] = useState<number | null>(null);
  const [orgWide, setOrgWide] = useState(false);
  const [confirmRevoke, setConfirmRevoke] = useState<number | null>(null);

  const load = useCallback(async () => {
    try {
      setRows(orgWide ? await api.listScopePins() : await api.listScopeRequests({ session_id: sessionId }));
    } catch {
      /* keep the last list */
    }
  }, [sessionId, orgWide]);

  useEffect(() => {
    load();
    const timer = setInterval(load, active ? 4000 : 15000);
    return () => clearInterval(timer);
  }, [load, active]);

  const decide = async (row: ScopeRequest, approve: boolean) => {
    setBusy(row.id);
    try {
      await api.decideScopeRequest(row.id, approve, notes[row.id] || "");
      await load();
    } catch (err) {
      onError(err);
    } finally {
      setBusy(null);
    }
  };

  const revoke = async (row: ScopeRequest) => {
    setBusy(row.id);
    try {
      await api.revokeScopePin(row.id, notes[row.id] || "");
      setConfirmRevoke(null);
      await load();
    } catch (err) {
      onError(err);
    } finally {
      setBusy(null);
    }
  };

  const scopeToggle = (
    <div className="flex justify-end gap-1">
      <Button size="sm" variant={orgWide ? "ghost" : "secondary"} className="h-6 px-2 text-[10px]"
        onClick={() => setOrgWide(false)}>
        This session
      </Button>
      <Button size="sm" variant={orgWide ? "secondary" : "ghost"} className="h-6 px-2 text-[10px]"
        onClick={() => setOrgWide(true)}>
        All sessions (approved)
      </Button>
    </div>
  );

  if (rows.length === 0) {
    return (
      <div className="space-y-2">
        {scopeToggle}
        <p className="text-muted-foreground">
          {orgWide
            ? "No approved hosts in any session of this organization."
            : "No network access requests. When the agent needs a host outside its scope it asks here."}
        </p>
      </div>
    );
  }
  return (
    <div className="space-y-2">
      {scopeToggle}
      {rows.map((row) => (
        <div key={row.id} className="rounded border p-2">
          <div className="flex items-start justify-between gap-2">
            <div className="min-w-0">
              <p className="flex items-center gap-1 font-medium">
                <Globe className="h-3.5 w-3.5" />
                <span className="truncate font-mono">{row.host}</span>
                <Badge
                  variant={row.status === "pending" ? "secondary" : row.status === "approved" ? "default" : "outline"}
                  className="h-5 text-[10px]"
                >
                  {row.status}
                </Badge>
              </p>
              {orgWide && (
                <p className="mt-1 font-mono text-[10px] text-muted-foreground">session {row.session_id}</p>
              )}
              {row.reason && <p className="mt-1 text-muted-foreground">{row.reason}</p>}
              {row.status !== "pending" && (
                <p className="mt-1 text-[10px] text-muted-foreground">
                  {row.status === "revoked" ? "approved" : row.status} by {row.decided_by || "?"}
                  {row.pinned_addresses.length > 0 && <> · pinned to {row.pinned_addresses.join(", ")}</>}
                  {row.decision_note && <> · {row.decision_note}</>}
                </p>
              )}
              {row.status === "revoked" && (
                <p className="mt-1 text-[10px] text-muted-foreground">
                  revoked by {row.revoked_by || "?"}
                  {row.revoked_at && <> at {new Date(row.revoked_at).toLocaleString()}</>}
                  {row.revoke_note && <> · {row.revoke_note}</>}
                </p>
              )}
            </div>
            {row.status === "approved" && confirmRevoke !== row.id && (
              <Button size="sm" variant="outline" className="h-7 shrink-0 px-2 text-[10px]"
                disabled={busy === row.id} onClick={() => setConfirmRevoke(row.id)}>
                <Ban className="mr-1 h-3 w-3" />Revoke
              </Button>
            )}
          </div>
          {row.status === "approved" && confirmRevoke === row.id && (
            <div className="mt-2 flex gap-2">
              <Input
                value={notes[row.id] || ""}
                onChange={(e) => setNotes((n) => ({ ...n, [row.id]: e.target.value }))}
                placeholder="why (optional, audited)"
                className="h-7 text-xs"
                maxLength={1000}
              />
              <Button size="sm" variant="destructive" className="h-7 px-2 text-[10px]" disabled={busy === row.id}
                onClick={() => revoke(row)}>
                <Ban className="mr-1 h-3 w-3" />Revoke now
              </Button>
              <Button size="sm" variant="ghost" className="h-7 px-2 text-[10px]" onClick={() => setConfirmRevoke(null)}>
                Cancel
              </Button>
            </div>
          )}
          {row.status === "pending" && (
            <div className="mt-2 flex gap-2">
              <Input
                value={notes[row.id] || ""}
                onChange={(e) => setNotes((n) => ({ ...n, [row.id]: e.target.value }))}
                placeholder="note for the agent (optional)"
                className="h-7 text-xs"
                maxLength={1000}
              />
              <Button size="sm" className="h-7 px-2 text-[10px]" disabled={busy === row.id} onClick={() => decide(row, true)}>
                <Check className="mr-1 h-3 w-3" />Approve
              </Button>
              <Button size="sm" variant="outline" className="h-7 px-2 text-[10px]" disabled={busy === row.id}
                onClick={() => decide(row, false)}>
                <X className="mr-1 h-3 w-3" />Deny
              </Button>
            </div>
          )}
        </div>
      ))}
    </div>
  );
}

/** Active egress profile and the per-host governor counters of this session. */
export function NoiseTab({ sessionId, active }: { sessionId: string; active: boolean }) {
  const [status, setStatus] = useState<NoiseStatus | null>(null);

  const load = useCallback(async () => {
    try {
      setStatus(await api.getNoiseStatus(sessionId));
    } catch {
      /* keep the last view */
    }
  }, [sessionId]);

  useEffect(() => {
    load();
    const timer = setInterval(load, active ? 3000 : 15000);
    return () => clearInterval(timer);
  }, [load, active]);

  if (!status) return <p className="text-muted-foreground">Loading…</p>;
  const profile = status.profile;
  const hosts = status.runs.flatMap((run) => run.hosts.map((h) => ({ ...h, run: run.run_id })));
  const totals = status.runs.reduce(
    (acc, run) => ({
      requests: acc.requests + run.stats.requests,
      backoffs: acc.backoffs + run.stats.backoffs,
      waited: acc.waited + run.stats.waited_seconds,
      cache: acc.cache + run.stats.cache_hits,
    }),
    { requests: 0, backoffs: 0, waited: 0, cache: 0 },
  );
  return (
    <div className="space-y-3">
      <div className="rounded border p-2">
        <p className="flex items-center gap-2 font-medium">
          <Gauge className="h-3.5 w-3.5" /> Egress profile
          <Badge variant={profile.enabled ? "default" : "secondary"} className="h-5 text-[10px]">{profile.name}</Badge>
        </p>
        {profile.enabled ? (
          <p className="mt-1 text-muted-foreground">
            {profile.rate_per_second}/s per host (burst {profile.burst}), {profile.max_concurrent} in flight,
            jitter {profile.jitter_ms} ms, backoff {profile.backoff_base_seconds}s up to {profile.backoff_cap_seconds}s
            {profile.cache_ttl_seconds > 0 && <>, GET cache {profile.cache_ttl_seconds}s</>}
          </p>
        ) : (
          <p className="mt-1 text-muted-foreground">No pacing: requests leave as tools send them (AGENT_EGRESS_PROFILE).</p>
        )}
        <p className="mt-1 text-[10px] text-muted-foreground">
          Shaping {status.shaping.enabled ? "on" : "off"}
          {status.shaping.rewrite_rules !== null && <> · {status.shaping.rewrite_rules} rewrite rules</>}
          {status.shaping.signing_hooks !== null && <> · {status.shaping.signing_hooks} signing hooks</>}
          {status.shaping.identification_user_agent && <> · UA “{status.shaping.identification_user_agent}”</>}
          {status.shaping.upstream_proxy && <> · via {status.shaping.upstream_proxy}</>}
        </p>
      </div>
      {status.runs.length > 0 && (
        <p className="text-muted-foreground">
          {totals.requests} requests · {totals.backoffs} backoffs · {totals.waited.toFixed(1)}s queued · {totals.cache} cache hits
        </p>
      )}
      {hosts.length === 0 ? (
        <p className="text-muted-foreground">No governed traffic in this session yet.</p>
      ) : (
        <table className="w-full text-[11px]">
          <thead className="text-muted-foreground">
            <tr><th className="text-left">Host</th><th>In flight</th><th>Tokens</th><th>Cooldown</th><th>Backoffs</th></tr>
          </thead>
          <tbody>
            {hosts.map((h) => (
              <tr key={`${h.run}-${h.host}`} className="border-t">
                <td className="truncate py-1 font-mono">{h.host}</td>
                <td className="text-center">{h.in_flight}</td>
                <td className="text-center">{h.tokens}</td>
                <td className={h.cooldown_seconds > 0 ? "text-center text-amber-600" : "text-center"}>
                  {h.cooldown_seconds > 0 ? `${h.cooldown_seconds}s` : "-"}
                </td>
                <td className="text-center">{h.consecutive_backoffs}</td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </div>
  );
}
