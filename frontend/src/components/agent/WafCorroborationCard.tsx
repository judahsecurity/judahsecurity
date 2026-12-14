"use client";

import { useEffect, useMemo, useState } from "react";
import { Download, Loader2, ShieldCheck, Upload } from "lucide-react";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { useToast } from "@/hooks/use-toast";
import {
  api, getApiErrorMessage, type WafCorroborationRequest, type WafCorroborationRow,
  type WafCorroborationSources, type WafCorroborationSummary, type WafLabel,
} from "@/lib/api";

const LABELS: { key: WafLabel; title: string; className: string; hint: string }[] = [
  { key: "corroborated", title: "Corroborated", className: "text-emerald-600",
    hint: "A WAF event with the same host, path and method, from the run's egress IP, within the window" },
  { key: "candidate", title: "Candidate", className: "text-sky-600",
    hint: "An event for the same host and path within the window; method or client IP not confirmed" },
  { key: "outside_window", title: "Outside window", className: "text-amber-600",
    hint: "Matching events exist only outside the time window" },
  { key: "unmatched", title: "Unmatched", className: "text-red-600",
    hint: "The WAF data covers the host and time but logged nothing for the request" },
  { key: "unresolved", title: "Unresolved", className: "text-muted-foreground",
    hint: "No time or host, or the WAF data does not cover the request's host or time" },
];
const ACTIONS = ["blocked", "challenged", "logged", "allowed", "other"] as const;
const SELECT = "h-8 rounded-md border bg-background px-2 text-xs";

function percent(value: number | null): string {
  return value == null ? "n/a" : `${Math.round(value * 1000) / 10}%`;
}

/**
 * n5 (T62): does the customer's WAF see this run? Labels each recorded
 * request against WAF events from a connector or an uploaded export.
 */
export function WafCorroborationCard({ sessionId }: { sessionId: string }) {
  const { toast } = useToast();
  const [sources, setSources] = useState<WafCorroborationSources | null>(null);
  const [source, setSource] = useState("upload");
  const [events, setEvents] = useState<unknown>(null);
  const [fileName, setFileName] = useState("");
  const [windowSeconds, setWindowSeconds] = useState("5");
  const [egress, setEgress] = useState("");
  const [busy, setBusy] = useState(false);
  const [result, setResult] = useState<{ summary: WafCorroborationSummary; rows: WafCorroborationRow[] } | null>(null);
  const [filter, setFilter] = useState<WafLabel | "">("");

  useEffect(() => {
    api.getWafCorroborationSources().then((data) => {
      setSources(data);
      setEgress(data.default_egress_ips.join(", "));
    }).catch(() => setSources(null));
  }, []);

  const request = (): WafCorroborationRequest | null => {
    const ips = egress.split(/[\s,]+/).map((s) => s.trim()).filter(Boolean);
    const base = { window_seconds: Number(windowSeconds) || 5, egress_ips: ips };
    if (source === "upload") {
      if (!events) {
        toast({ title: "Choose a WAF events file first", variant: "destructive" });
        return null;
      }
      return { ...base, source: "upload", events };
    }
    const [kind, id] = source.split(":");
    return { ...base, source: kind as "cloudflare" | "akamai", integration_id: Number(id) };
  };

  const run = async () => {
    const body = request();
    if (!body) return;
    setBusy(true);
    try {
      setResult(await api.corroborateSessionWaf(sessionId, body));
    } catch (err) {
      toast({ title: "Corroboration failed", description: getApiErrorMessage(err), variant: "destructive" });
    } finally {
      setBusy(false);
    }
  };

  const exportCsv = async () => {
    const body = request();
    if (!body) return;
    try {
      const blob = await api.corroborateSessionWafCsv(sessionId, body);
      const url = URL.createObjectURL(blob);
      const link = document.createElement("a");
      link.href = url;
      link.download = `waf-corroboration-${sessionId.slice(0, 12)}.csv`;
      link.click();
      URL.revokeObjectURL(url);
    } catch (err) {
      toast({ title: "Export failed", description: getApiErrorMessage(err), variant: "destructive" });
    }
  };

  const onFile = async (file: File | undefined) => {
    if (!file) return;
    try {
      setEvents(JSON.parse(await file.text()));
      setFileName(file.name);
    } catch {
      toast({ title: "Not a JSON file", description: `Expected ${sources?.schema ?? "prowl.waf_events.v1"}`, variant: "destructive" });
    }
  };

  const rows = useMemo(
    () => (result?.rows ?? []).filter((r) => !filter || r.label === filter).slice(0, 200),
    [result, filter],
  );

  return (
    <Card>
      <CardHeader className="py-3">
        <CardTitle className="flex items-center gap-2 text-sm">
          <ShieldCheck className="h-4 w-4" /> WAF detection coverage
        </CardTitle>
      </CardHeader>
      <CardContent className="space-y-3 pb-4 text-xs">
        <p className="text-muted-foreground">
          Match this run&apos;s recorded requests with the WAF&apos;s events (time window, host, path, method,
          egress IP) to see which tests the WAF detected and how it reacted.
        </p>
        <div className="flex flex-wrap items-end gap-2">
          <label className="space-y-1">
            <span className="block text-muted-foreground">Events from</span>
            <select className={SELECT} value={source} onChange={(e) => setSource(e.target.value)}>
              <option value="upload">Uploaded JSON</option>
              {(sources?.sources ?? []).map((s) => (
                <option key={`${s.source}:${s.integration_id}`} value={`${s.source}:${s.integration_id}`}>
                  {s.source === "cloudflare" ? "Cloudflare" : "Akamai"}: {s.name}
                </option>
              ))}
            </select>
          </label>
          {source === "upload" && (
            <label className="inline-flex h-8 cursor-pointer items-center gap-1 rounded-md border px-2">
              <Upload className="h-3.5 w-3.5" /> {fileName || "Choose file"}
              <input type="file" accept="application/json,.json" className="hidden"
                onChange={(e) => void onFile(e.target.files?.[0])} />
            </label>
          )}
          <label className="space-y-1">
            <span className="block text-muted-foreground">Window (s)</span>
            <Input className="h-8 w-20 text-xs" value={windowSeconds} onChange={(e) => setWindowSeconds(e.target.value)} />
          </label>
          <label className="flex-1 space-y-1 min-w-[12rem]">
            <span className="block text-muted-foreground">Egress IPs</span>
            <Input className="h-8 text-xs" value={egress} onChange={(e) => setEgress(e.target.value)}
              placeholder="IPs the run's traffic leaves from" />
          </label>
          <Button size="sm" onClick={() => void run()} disabled={busy}>
            {busy ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : "Corroborate"}
          </Button>
          <Button size="sm" variant="outline" onClick={() => void exportCsv()} disabled={busy}>
            <Download className="h-3.5 w-3.5 mr-1" /> CSV
          </Button>
        </div>
        {result && (
          <>
            <div className="grid grid-cols-5 gap-2">
              {LABELS.map((l) => (
                <button key={l.key} type="button" title={l.hint}
                  className={`rounded-md border p-2 text-left ${filter === l.key ? "ring-1 ring-primary" : ""}`}
                  onClick={() => setFilter(filter === l.key ? "" : l.key)}>
                  <p className="text-muted-foreground">{l.title}</p>
                  <p className={`text-base font-semibold ${l.className}`}>{result.summary.labels[l.key] ?? 0}</p>
                </button>
              ))}
            </div>
            <p className="text-muted-foreground">
              Detection coverage {percent(result.summary.detection_coverage)} corroborated
              ({percent(result.summary.detection_coverage_incl_candidates)} with candidates) of{" "}
              {result.summary.judged_requests} judged requests · {result.summary.events.total} WAF events,{" "}
              {result.summary.events.unmatched_from_egress_ips} from the egress IPs not tied to a recorded request ·
              source {result.summary.source}
            </p>
            <div className="flex flex-wrap gap-1">
              {ACTIONS.map((a) => {
                const item = result.summary.by_action[a];
                const total = item ? item.corroborated + item.candidate : 0;
                return total ? <Badge key={a} variant="outline">{a} {item.corroborated}{item.candidate ? ` (+${item.candidate})` : ""}</Badge> : null;
              })}
            </div>
            {result.summary.by_rule.length > 0 && (
              <div className="rounded-md border">
                <div className="grid grid-cols-[1fr_5rem_4rem_4rem] gap-2 border-b p-1.5 font-medium">
                  <span>Rule</span><span>Action</span><span>Corr.</span><span>Cand.</span>
                </div>
                {result.summary.by_rule.slice(0, 15).map((r) => (
                  <div key={`${r.rule_id}-${r.action}`} className="grid grid-cols-[1fr_5rem_4rem_4rem] gap-2 p-1.5">
                    <span className="truncate" title={r.rule}>{r.rule_id || "(no rule id)"} {r.rule}</span>
                    <span>{r.action}</span><span>{r.corroborated}</span><span>{r.candidate}</span>
                  </div>
                ))}
              </div>
            )}
            <div className="max-h-72 overflow-auto rounded-md border">
              {rows.map((r, i) => (
                <div key={`${r.id}-${i}`} className="grid grid-cols-[6.5rem_3.5rem_1fr_6rem] gap-2 border-b p-1.5 last:border-b-0"
                  title={r.reason}>
                  <span className="text-muted-foreground">{r.time ? r.time.slice(11, 23) : "-"}</span>
                  <span>{r.method}</span>
                  <span className="truncate font-mono">{r.host}{r.path}</span>
                  <span className={LABELS.find((l) => l.key === r.label)?.className}>
                    {r.label.replace("_", " ")}{r.action ? ` · ${r.action}` : ""}
                  </span>
                </div>
              ))}
              {rows.length === 0 && <p className="p-2 text-muted-foreground">No requests with this label.</p>}
            </div>
          </>
        )}
      </CardContent>
    </Card>
  );
}
