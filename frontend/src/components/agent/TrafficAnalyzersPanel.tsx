"use client";

import { useEffect, useState } from "react";
import { FlaskConical, Loader2, Play } from "lucide-react";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import {
  Table, TableBody, TableCell, TableHead, TableHeader, TableRow,
} from "@/components/ui/table";
import { useToast } from "@/hooks/use-toast";
import { api, getApiErrorMessage, type TrafficAnalyzerName } from "@/lib/api";
import { useT } from "@/i18n";

type Key = Parameters<ReturnType<typeof useT>>[0];
type Row = Record<string, unknown>;

const SELECT = "h-8 rounded-md border border-input bg-background px-2 text-xs";
const ID_FIELDS: { key: "baseline_ids" | "probe_ids" | "false_ids"; label: Key }[] = [
  { key: "baseline_ids", label: "trafficAnalyzers.baselineIds" },
  { key: "probe_ids", label: "trafficAnalyzers.probeIds" },
  { key: "false_ids", label: "trafficAnalyzers.falseIds" },
];
const ANALYZERS: { id: TrafficAnalyzerName; label: Key; hint: Key }[] = [
  { id: "traffic_surface", label: "trafficAnalyzers.trafficSurface", hint: "trafficAnalyzers.trafficSurfaceHint" },
  { id: "ai_surface", label: "trafficAnalyzers.aiSurface", hint: "trafficAnalyzers.aiSurfaceHint" },
  { id: "object_flow", label: "trafficAnalyzers.objectFlow", hint: "trafficAnalyzers.objectFlowHint" },
  { id: "blind_diff", label: "trafficAnalyzers.blindDiff", hint: "trafficAnalyzers.blindDiffHint" },
];

function list(value: unknown): string {
  return Array.isArray(value) ? value.map(String).join(", ") : value == null ? "" : String(value);
}

function rows(value: unknown): Row[] {
  return Array.isArray(value) ? value.filter((v): v is Row => !!v && typeof v === "object") : [];
}

function ResultTable({ columns, data }: { columns: { key: string; label: string }[]; data: Row[] }) {
  return (
    <div className="overflow-x-auto">
      <Table>
        <TableHeader>
          <TableRow>
            {columns.map((c) => <TableHead key={c.key} className="whitespace-nowrap">{c.label}</TableHead>)}
          </TableRow>
        </TableHeader>
        <TableBody>
          {data.map((row, i) => (
            <TableRow key={i}>
              {columns.map((c) => (
                <TableCell key={c.key} className="max-w-[16rem] break-all align-top font-mono text-[11px]">
                  {list(row[c.key])}
                </TableCell>
              ))}
            </TableRow>
          ))}
        </TableBody>
      </Table>
    </div>
  );
}

/**
 * n3 (g1): run the read-only traffic analyzers (route surface, AI surface,
 * object flow, blind diff) over the traffic this run already recorded. They
 * send no traffic; results are names, counts and evidence ids, never values.
 */
export function TrafficAnalyzersPanel({ sessionId }: { sessionId: string }) {
  const t = useT();
  const { toast } = useToast();
  const [analyzer, setAnalyzer] = useState<TrafficAnalyzerName>("traffic_surface");
  const [hosts, setHosts] = useState<string[]>([]);
  const [host, setHost] = useState("");
  const [limit, setLimit] = useState("");
  const [ids, setIds] = useState({ baseline_ids: "", probe_ids: "", false_ids: "", canary: "" });
  const [busy, setBusy] = useState(false);
  const [result, setResult] = useState<{ analyzer: TrafficAnalyzerName; data: Row } | null>(null);

  useEffect(() => {
    let cancelled = false;
    api.getAgentTrafficHosts(sessionId).then((out) => {
      if (cancelled) return;
      const names = out.hosts.map((h) => h.host);
      setHosts(names);
      setHost((current) => current || names[0] || "");
    }).catch(() => { /* the host can still be typed */ });
    return () => { cancelled = true; };
  }, [sessionId]);

  const run = async () => {
    setBusy(true);
    try {
      const params = analyzer === "blind_diff"
        ? { ...ids }
        : { host: host.trim(), limit: Number(limit) > 0 ? Math.min(200, Math.round(Number(limit))) : undefined };
      const out = await api.runAgentTrafficAnalyzer(sessionId, analyzer, params);
      setResult({ analyzer, data: out.result });
    } catch (err) {
      toast({ variant: "destructive", title: t("trafficAnalyzers.failed"), description: getApiErrorMessage(err) });
    } finally {
      setBusy(false);
    }
  };

  const meta = ANALYZERS.find((a) => a.id === analyzer)!;
  const data = result?.data;
  const ok = data?.ok === true;

  return (
    <Card>
      <CardHeader className="py-3">
        <CardTitle className="flex items-center gap-2 text-sm">
          <FlaskConical className="h-4 w-4" /> {t("trafficAnalyzers.title")}
        </CardTitle>
        <p className="text-xs text-muted-foreground">{t("trafficAnalyzers.subtitle")}</p>
      </CardHeader>
      <CardContent className="space-y-3 pb-4 text-xs">
        <form className="flex flex-wrap items-end gap-2" onSubmit={(e) => { e.preventDefault(); run(); }}>
          <label className="flex flex-col gap-1">
            <span className="text-muted-foreground">{t("trafficAnalyzers.analyzer")}</span>
            <select className={SELECT} value={analyzer}
              onChange={(e) => { setAnalyzer(e.target.value as TrafficAnalyzerName); setResult(null); }}>
              {ANALYZERS.map((a) => <option key={a.id} value={a.id}>{t(a.label)}</option>)}
            </select>
          </label>
          {analyzer !== "blind_diff" ? (
            <>
              <label className="flex flex-col gap-1">
                <span className="text-muted-foreground">{t("trafficAnalyzers.host")}</span>
                <Input className="h-8 w-56 text-xs" list={`analyzer-hosts-${sessionId}`} value={host}
                  onChange={(e) => setHost(e.target.value)} required />
                <datalist id={`analyzer-hosts-${sessionId}`}>
                  {hosts.map((h) => <option key={h} value={h} />)}
                </datalist>
              </label>
              <label className="flex flex-col gap-1">
                <span className="text-muted-foreground">{t("trafficAnalyzers.limit")}</span>
                <Input className="h-8 w-20 text-xs" type="number" min={1} max={200} value={limit}
                  onChange={(e) => setLimit(e.target.value)} />
              </label>
            </>
          ) : (
            <>
              {ID_FIELDS.map(({ key, label }) => (
                <label key={key} className="flex flex-col gap-1">
                  <span className="text-muted-foreground">{t(label)}</span>
                  <Input className="h-8 w-56 font-mono text-xs" value={ids[key]} placeholder={t("trafficAnalyzers.idsPlaceholder")}
                    onChange={(e) => setIds((v) => ({ ...v, [key]: e.target.value }))} />
                </label>
              ))}
              <label className="flex flex-col gap-1">
                <span className="text-muted-foreground">{t("trafficAnalyzers.canary")}</span>
                <Input className="h-8 w-32 font-mono text-xs" value={ids.canary} maxLength={64}
                  onChange={(e) => setIds((v) => ({ ...v, canary: e.target.value }))} />
              </label>
            </>
          )}
          <Button type="submit" size="sm" className="h-8" disabled={busy}>
            {busy ? <Loader2 className="mr-1 h-3.5 w-3.5 animate-spin" /> : <Play className="mr-1 h-3.5 w-3.5" />}
            {t("trafficAnalyzers.run")}
          </Button>
        </form>
        <p className="text-muted-foreground">{t(meta.hint)}</p>

        {data && !ok && (
          <p className="rounded-md border border-destructive/50 p-2 text-destructive" role="alert">
            {String(data.error || t("trafficAnalyzers.failed"))}
          </p>
        )}
        {data && ok && (
          <div className="space-y-2">
            {typeof data.scanned === "number" && (
              <p className="text-muted-foreground">
                {t("trafficAnalyzers.scanned", { count: data.scanned as number })}
                {data.scan_truncated ? ` ${t("trafficAnalyzers.scanTruncated")}` : ""}
              </p>
            )}
            {result?.analyzer === "traffic_surface" && (
              <ResultTable data={rows(data.routes)} columns={[
                { key: "method", label: t("trafficAnalyzers.colMethod") },
                { key: "template", label: t("trafficAnalyzers.colRoute") },
                { key: "count", label: t("trafficAnalyzers.colCount") },
                { key: "statuses", label: t("trafficAnalyzers.colStatuses") },
                { key: "query_params", label: t("trafficAnalyzers.colQuery") },
                { key: "body_params", label: t("trafficAnalyzers.colBody") },
                { key: "actors", label: t("trafficAnalyzers.colActors") },
                { key: "sample_id", label: t("trafficAnalyzers.colSample") },
              ]} />
            )}
            {result?.analyzer === "ai_surface" && (
              <>
                <div className="flex flex-wrap gap-1">
                  {(Array.isArray(data.categories) ? data.categories : []).map((c) => (
                    <Badge key={String(c)} variant="outline" className="h-5 text-[10px]">{String(c)}</Badge>
                  ))}
                  {(data.observed_models as unknown[] | undefined)?.length ? (
                    <span className="text-muted-foreground">{t("trafficAnalyzers.models", { models: list(data.observed_models) })}</span>
                  ) : null}
                </div>
                <ResultTable data={rows(data.endpoints)} columns={[
                  { key: "method", label: t("trafficAnalyzers.colMethod") },
                  { key: "template", label: t("trafficAnalyzers.colRoute") },
                  { key: "categories", label: t("trafficAnalyzers.colCategories") },
                  { key: "indicators", label: t("trafficAnalyzers.colIndicators") },
                  { key: "hit_count", label: t("trafficAnalyzers.colCount") },
                  { key: "sample_id", label: t("trafficAnalyzers.colSample") },
                ]} />
              </>
            )}
            {result?.analyzer === "object_flow" && (
              <ResultTable data={rows(data.leads)} columns={[
                { key: "kind", label: t("trafficAnalyzers.colKind") },
                { key: "producer_route", label: t("trafficAnalyzers.colProducer") },
                { key: "producer_field", label: t("trafficAnalyzers.colField") },
                { key: "consumer_route", label: t("trafficAnalyzers.colConsumer") },
                { key: "producer_actor", label: t("trafficAnalyzers.colProducerActor") },
                { key: "untested_actors", label: t("trafficAnalyzers.colUntested") },
                { key: "state_changing", label: t("trafficAnalyzers.colStateChanging") },
              ]} />
            )}
            {result?.analyzer === "blind_diff" && (
              <ResultTable data={[
                { oracle: t("trafficAnalyzers.oracleBoolean"), anomaly: (data.boolean as Row | undefined)?.boolean_anomaly,
                  summary: (data.boolean as Row | undefined)?.summary },
                { oracle: t("trafficAnalyzers.oracleTiming"), anomaly: (data.timing as Row | undefined)?.consistent_delay,
                  summary: (data.timing as Row | undefined)?.summary },
                ...rows((data.reflection as Row | undefined)?.hits).map((r) => ({
                  oracle: t("trafficAnalyzers.oracleReflection"), anomaly: true,
                  summary: [r.context, list(r.unescaped_meta), r.snippet].filter(Boolean).join(" | "),
                })),
              ]} columns={[
                { key: "oracle", label: t("trafficAnalyzers.colOracle") },
                { key: "anomaly", label: t("trafficAnalyzers.colAnomaly") },
                { key: "summary", label: t("trafficAnalyzers.colSummary") },
              ]} />
            )}
            {typeof data.note === "string" && <p className="text-muted-foreground">{data.note}</p>}
            <details>
              <summary className="cursor-pointer text-muted-foreground">{t("trafficAnalyzers.rawResult")}</summary>
              <pre className="mt-1 max-h-96 overflow-auto whitespace-pre-wrap break-all rounded border bg-muted/40 p-2 font-mono text-[11px]">
                {JSON.stringify(data, null, 2)}
              </pre>
            </details>
          </div>
        )}
      </CardContent>
    </Card>
  );
}
