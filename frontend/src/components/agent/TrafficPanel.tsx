"use client";

import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { Download, GitCompare, History, Loader2, PenLine, Radio, RefreshCw, Repeat, Search, ShieldAlert, Trash2 } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Badge } from "@/components/ui/badge";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Switch } from "@/components/ui/switch";
import { Checkbox } from "@/components/ui/checkbox";
import { Textarea } from "@/components/ui/textarea";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import {
  Dialog, DialogContent, DialogDescription, DialogHeader, DialogTitle,
} from "@/components/ui/dialog";
import { useToast } from "@/hooks/use-toast";
import { useT } from "@/i18n";
import {
  api,
  type AgentTcpCapturePreview,
  type AgentTrafficDetail,
  type AgentTrafficFilters,
  type AgentTrafficItem,
  type AgentTrafficBodyDiff,
  type AgentTrafficDiff,
  type AgentTrafficHeaderChange,
  type AgentTrafficReplayEntry,
} from "@/lib/api";
import { useI18n, tr } from '@/i18n';

const PAGE = 50;
const LIVE_MAX = 500;
const METHODS = ["", "GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS", "TCP", "UDP"];
const REPLAY_METHODS = ["GET", "HEAD", "OPTIONS", "POST", "PUT", "PATCH", "DELETE"];
const SAFE = new Set(["GET", "HEAD", "OPTIONS"]);
const selectClass =
  "h-8 rounded-md border border-input bg-background px-2 text-xs focus:outline-none focus:ring-1 focus:ring-ring";

function errorText(err: unknown): string {
  const detail = (err as { response?: { data?: { detail?: unknown } } })?.response?.data?.detail;
  if (typeof detail === "string") return detail;
  return err instanceof Error ? err.message : tr("common.requestFailed");
}

function statusVariant(status: number | null): "default" | "secondary" | "destructive" | "outline" {
  if (!status) return "outline";
  if (status >= 500) return "destructive";
  if (status >= 400) return "secondary";
  return "default";
}

function timeOf(ts: number): string {
  return new Date(ts * 1000).toLocaleTimeString();
}

function headersToText(headers: Record<string, string>): string {
  return Object.entries(headers).map(([k, v]) => `${k}: ${v}`).join("\n");
}

function textToHeaders(text: string): Record<string, string> {
  const out: Record<string, string> = {};
  text.split("\n").forEach((line) => {
    const at = line.indexOf(":");
    if (at > 0) out[line.slice(0, at).trim()] = line.slice(at + 1).trim();
  });
  return out;
}

function MessageView({ title, headers, body, truncated }: {
  title: string; headers: Record<string, string>; body: string; truncated: boolean;
}) {
  const { t } = useI18n();
  return (
    <div className="space-y-2">
      <pre className="max-h-48 overflow-auto rounded bg-muted/40 p-2 text-[11px] leading-snug">
        {title}
        {"\n"}
        {headersToText(headers)}
      </pre>
      <pre className="max-h-80 overflow-auto whitespace-pre-wrap break-all rounded bg-muted/40 p-2 text-[11px] leading-snug">
        {body || <span className="text-muted-foreground">(empty body)</span>}
      </pre>
      {truncated && <p className="text-[11px] text-amber-500">{t('common.bodyTruncated')}</p>}
    </div>
  );
}

function WebSocketFrames({ detail }: { detail: AgentTrafficDetail }) {
  const { t } = useI18n();
  const ws = detail.websocket;
  if (!ws) return null;
  return (
    <div className="space-y-1 text-[11px]">
      <p className="text-muted-foreground">
        {t('trafficPanel.frames', { framesCount: ws.frames.length })}{ws.frames_dropped > 0 && ' ' + t('trafficPanel.notKept', { frames_dropped: ws.frames_dropped })}
        {ws.closed && ' ' + t('common.closed')}{t('trafficPanel.payloadsCappedAt4Kb', { value: ws.error && ` · error: ${ws.error}` })}
      </p>
      {ws.origin === "sandbox" && (
        <p className="text-muted-foreground">
          {t("traffic.wsSandboxStats", {
            up: ws.bytes_up ?? 0, down: ws.bytes_down ?? 0,
            code: ws.close_code ?? "-", reason: ws.end_reason || "-",
          })}
        </p>
      )}
      <div className="max-h-96 divide-y overflow-auto rounded border">
        {ws.frames.map((frame, index) => (
          <div key={index} className="flex gap-2 px-2 py-1 font-mono">
            <span className={frame.direction === "sent" ? "w-4 shrink-0 text-primary" : "w-4 shrink-0 text-green-600"}>
              {frame.direction === "sent" ? "→" : "←"}
            </span>
            <span className="w-14 shrink-0 text-muted-foreground">{t('trafficPanel.ms', { t_ms: frame.t_ms })}</span>
            <span className="w-12 shrink-0 text-muted-foreground">{frame.opcode === 2 ? t('common.binary') : t('common.text')}</span>
            <span className="min-w-0 flex-1 whitespace-pre-wrap break-all">
              {frame.payload ?? (frame.payload_b64 ? `base64:${frame.payload_b64}` : "")}
              {frame.truncated && <span className="text-amber-500"> … ({frame.size} bytes)</span>}
            </span>
          </div>
        ))}
      </div>
    </div>
  );
}

function SseEvents({ detail }: { detail: AgentTrafficDetail }) {
  const { t } = useI18n();
  const events = detail.sse_events;
  if (!events) return null;
  const stream = detail.stream;
  return (
    <div className="max-h-96 divide-y overflow-auto rounded border text-[11px]">
      {stream && (
        <p className="p-2 text-muted-foreground">
          {t('traffic.streamSummary', {
            reason: stream.end_reason || '?', bytes: stream.bytes_down ?? 0,
            seconds: stream.duration_s ?? '?', dropped: stream.events_dropped,
          })}
        </p>
      )}
      {events.length === 0 && <p className="p-2 text-muted-foreground">{t('trafficPanel.noEventsInTheRecorded')}</p>}
      {events.map((event, index) => (
        <div key={index} className="px-2 py-1 font-mono">
          <span className="text-muted-foreground">
            {event.event || t('common.message')}{event.id ? ` #${event.id}` : ""}
            {event.t_ms != null ? ` · +${event.t_ms} ms` : ""}
          </span>
          <pre className="whitespace-pre-wrap break-all">{event.data}</pre>
        </div>
      ))}
    </div>
  );
}

function downloadBlob(blob: Blob, name: string) {
  const url = URL.createObjectURL(blob);
  const link = document.createElement("a");
  link.href = url;
  link.download = name;
  link.click();
  URL.revokeObjectURL(url);
}

function shortHash(value: string | null): string {
  if (!value) return "none";
  return value.startsWith("hmac:") ? value : value.slice(0, 12);
}

function RewriteTrace({ detail }: { detail: AgentTrafficDetail }) {
  const { t: tl } = useI18n();
  const trace = detail.rewrite_trace || [];
  if (!trace.length) return null;
  return (
    <div className="space-y-1">
      <p className="font-medium">{tl('common.rewriteTrace')}</p>
      <table className="w-full font-mono text-[11px]">
        <thead className="text-muted-foreground">
          <tr><th className="text-left">{tl('common.rule')}</th><th className="text-left">{tl('common.phase')}</th><th className="text-left">{tl('common.part')}</th>
            <th className="text-left">{tl('common.before')}</th><th className="text-left">{tl('common.after')}</th></tr>
        </thead>
        <tbody>
          {trace.map((t, i) => (
            <tr key={i}>
              <td>{String(t.rule)}</td><td>{t.phase}</td><td className="break-all">{t.part}{t.sensitive ? " (sensitive)" : ""}</td>
              <td title={t.before_sha256 || ""}>{shortHash(t.before_sha256)}</td>
              <td title={t.after_sha256 || ""}>{shortHash(t.after_sha256)}</td>
            </tr>
          ))}
        </tbody>
      </table>
      <p className="text-muted-foreground">{tl('trafficPanel.sha256OfTheTouched')}</p>
    </div>
  );
}

function TcpDirection({ sessionId, evidenceId, direction }: {
  sessionId: string; evidenceId: string; direction: "up" | "down";
}) {
  const t = useT();
  const { toast } = useToast();
  const [preview, setPreview] = useState<AgentTcpCapturePreview | null>(null);
  const [error, setError] = useState("");
  useEffect(() => {
    let live = true;
    api.getAgentTcpCapture(sessionId, evidenceId, direction)
      .then((data) => { if (live) setPreview(data); })
      .catch((err) => { if (live) setError(errorText(err)); });
    return () => { live = false; };
  }, [sessionId, evidenceId, direction]);
  return (
    <div className="space-y-1">
      <div className="flex items-center justify-between">
        <p className="font-medium">
          {direction === "up" ? t("traffic.tcpClientToTarget") : t("traffic.tcpTargetToClient")}
          {preview && <span className="ml-1 text-muted-foreground">({t("traffic.tcpBytes", { count: preview.bytes })})</span>}
        </p>
        <Button size="sm" variant="ghost" className="h-6 text-[11px]" onClick={async () => {
          try {
            downloadBlob(await api.downloadAgentTcpCapture(sessionId, evidenceId, direction),
              `${evidenceId}.${direction}.bin`);
          } catch (err) {
            toast({ title: t("traffic.tcpDownloadFailed"), description: errorText(err), variant: "destructive" });
          }
        }}>
          <Download className="mr-1 h-3 w-3" />{t("traffic.tcpDownload")}
        </Button>
      </div>
      {error && <p className="text-destructive">{error}</p>}
      {preview && (
        <pre className="max-h-64 overflow-auto whitespace-pre-wrap break-all rounded border bg-muted/40 p-2 font-mono text-[11px]">
          {preview.text ?? preview.hex}
          {preview.truncated && <span className="text-amber-500"> … {t("traffic.tcpPreviewCut")}</span>}
        </pre>
      )}
    </div>
  );
}

function TcpStreamView({ detail, sessionId }: { detail: AgentTrafficDetail; sessionId?: string }) {
  const t = useT();
  const tcp = detail.tcp;
  if (!tcp) return null;
  const capture = tcp.capture;
  return (
    <div className="space-y-2 text-[11px]">
      <p className="text-muted-foreground">
        {t("traffic.tcpSummary", {
          host: tcp.host, port: tcp.port, up: tcp.bytes_up, down: tcp.bytes_down,
          seconds: tcp.duration_s ?? "?",
        })}
      </p>
      {!capture && <p className="text-muted-foreground">{t("traffic.tcpNoCapture")}</p>}
      {capture && !capture.available && <p className="text-amber-600">{t("traffic.tcpCaptureExpired")}</p>}
      {capture && capture.available && sessionId && (
        <>
          <p className="text-muted-foreground">{t("traffic.tcpCaptureNote")}</p>
          <TcpDirection sessionId={sessionId} evidenceId={detail.evidence_id} direction="up" />
          <TcpDirection sessionId={sessionId} evidenceId={detail.evidence_id} direction="down" />
        </>
      )}
    </div>
  );
}

function UdpFlowView({ detail }: { detail: AgentTrafficDetail }) {
  const t = useT();
  const udp = detail.udp;
  if (!udp) return null;
  return (
    <div className="space-y-2 text-[11px]">
      <p className="text-muted-foreground">
        {t("traffic.udpSummary", {
          host: udp.host, port: udp.port, up: udp.datagrams_up, down: udp.datagrams_down,
          bytesUp: udp.bytes_up, bytesDown: udp.bytes_down,
        })}
      </p>
      <p className="text-muted-foreground">{t("traffic.udpNote")}</p>
      {udp.datagrams.map((d, i) => (
        <div key={i} className="rounded border p-2">
          <div className="mb-1 flex items-center gap-2 text-muted-foreground">
            <Badge variant="outline" className="text-[10px]">
              {d.dir === "out" ? t("traffic.udpSent") : t("traffic.udpReceived")}
            </Badge>
            <span>{t("traffic.tcpBytes", { count: d.bytes ?? 0 })}</span>
            {d.dns?.qname && <span className="font-mono">{d.dns.qname}</span>}
          </div>
          <pre className="max-h-40 overflow-auto whitespace-pre-wrap break-all font-mono">
            {d.text ?? d.hex ?? ""}
            {d.truncated && <span className="text-amber-500"> …</span>}
          </pre>
        </div>
      ))}
      {Boolean(udp.previews_dropped) && (
        <p className="text-amber-600">{t("traffic.udpPreviewsDropped", { count: udp.previews_dropped ?? 0 })}</p>
      )}
    </div>
  );
}

function ExchangeView({ detail, sessionId }: { detail: AgentTrafficDetail; sessionId?: string }) {
  const { t } = useI18n();
  const ws = Boolean(detail.websocket);
  const sse = Boolean(detail.sse_events);
  const tcp = Boolean(detail.tcp);
  const udp = Boolean(detail.udp);
  return (
    <Tabs defaultValue={tcp ? "tcp" : udp ? "udp" : ws ? "frames" : sse ? "events" : "response"}>
      <TabsList className="h-8">
        {tcp && <TabsTrigger value="tcp" className="text-xs">{t("traffic.tcpTab")}</TabsTrigger>}
        {udp && <TabsTrigger value="udp" className="text-xs">{t("traffic.udpTab")}</TabsTrigger>}
        <TabsTrigger value="request" className="text-xs">{t('common.request')}</TabsTrigger>
        <TabsTrigger value="response" className="text-xs">
          {t('trafficPanel.response', { value: detail.response.status ?? "" })}
        </TabsTrigger>
        {ws && <TabsTrigger value="frames" className="text-xs">{t('trafficPanel.frames2', { framesCount: detail.websocket?.frames.length })}</TabsTrigger>}
        {sse && <TabsTrigger value="events" className="text-xs">{t('trafficPanel.events', { sse_eventsCount: detail.sse_events?.length })}</TabsTrigger>}
      </TabsList>
      {tcp && <TabsContent value="tcp"><TcpStreamView detail={detail} sessionId={sessionId} /></TabsContent>}
      {udp && <TabsContent value="udp"><UdpFlowView detail={detail} /></TabsContent>}
      {ws && <TabsContent value="frames"><WebSocketFrames detail={detail} /></TabsContent>}
      {sse && <TabsContent value="events"><SseEvents detail={detail} /></TabsContent>}
      <TabsContent value="request">
        <MessageView title={`${detail.request.method} ${detail.request.url}`}
          headers={detail.request.headers} body={detail.request.body} truncated={detail.request.truncated} />
      </TabsContent>
      <TabsContent value="response">
        <MessageView title={t('trafficPanel.httpBytes', { value: detail.response.status ?? "?", responseCount: detail.response.length })}
          headers={detail.response.headers} body={detail.response.body} truncated={detail.response.truncated} />
      </TabsContent>
    </Tabs>
  );
}

/**
 * Recorded HTTP traffic of one agent session: filter, inspect, follow live,
 * export as HAR and resend an edited request (Repeater). Bodies and headers
 * are the redacted record; replay credentials come from a registered identity.
 */
export function TrafficPanel({ sessionId }: { sessionId: string }) {
  const { t } = useI18n();
  const { toast } = useToast();
  const [draft, setDraft] = useState<AgentTrafficFilters>({});
  const [filters, setFilters] = useState<AgentTrafficFilters>({});
  const [items, setItems] = useState<AgentTrafficItem[]>([]);
  const [total, setTotal] = useState(0);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");
  const [hosts, setHosts] = useState<{ host: string; count: number }[]>([]);
  const [identities, setIdentities] = useState<string[]>([]);
  const [live, setLive] = useState(false);
  const [selected, setSelected] = useState<AgentTrafficDetail | null>(null);
  const [detailLoading, setDetailLoading] = useState(false);
  const [exporting, setExporting] = useState(false);
  const [prefill, setPrefill] = useState<AgentTrafficReplayEntry | null>(null);
  const [history, setHistory] = useState<AgentTrafficReplayEntry[]>([]);
  const [historyKeep, setHistoryKeep] = useState(0);
  const [showHistory, setShowHistory] = useState(false);
  const [compare, setCompare] = useState<string[]>([]);
  const [diff, setDiff] = useState<AgentTrafficDiff | null>(null);
  const [diffLoading, setDiffLoading] = useState(false);

  const load = useCallback(async (offset = 0) => {
    setLoading(true);
    setError("");
    try {
      const page = await api.listAgentTraffic(sessionId, filters, PAGE, offset);
      setItems((prev) => (offset ? [...prev, ...page.items] : page.items));
      setTotal(page.total);
    } catch (err) {
      setError(errorText(err));
    } finally {
      setLoading(false);
    }
  }, [sessionId, filters]);

  const [deleting, setDeleting] = useState(false);
  const deleteTraffic = async () => {
    const host = filters.host || "";
    const what = host ? `all recorded traffic with ${host}` : "all recorded traffic of this session";
    if (!window.confirm(t('trafficPanel.deleteEvidenceBoundToFindings', { what }))) return;
    setDeleting(true);
    try {
      const result = await api.deleteAgentTraffic(sessionId, host ? { host } : {});
      toast({
        title: t('trafficPanel.deletedExchange', { deleted: result.deleted }),
        description: result.kept_count ? t('trafficPanel.boundToFindingsKept', { kept_count: result.kept_count }) : undefined,
      });
      setSelected(null);
      load(0);
      loadHosts();
    } catch (err) {
      toast({ title: t('common.deleteFailed'), description: errorText(err), variant: "destructive" });
    } finally {
      setDeleting(false);
    }
  };

  const loadHosts = useCallback(() => {
    api.getAgentTrafficHosts(sessionId)
      .then((h) => { setHosts(h.hosts); setIdentities(h.identities); })
      .catch(() => {});
  }, [sessionId]);

  const loadHistory = useCallback(() => {
    api.getAgentTrafficReplays(sessionId)
      .then((h) => { setHistory(h.items); setHistoryKeep(h.keep); })
      .catch(() => {});
  }, [sessionId]);

  useEffect(() => { load(0); }, [load]);
  useEffect(() => { loadHosts(); }, [loadHosts]);
  useEffect(() => { loadHistory(); }, [loadHistory]);

  useEffect(() => {
    if (!live) return;
    const controller = new AbortController();
    api.streamAgentTraffic(sessionId, filters, (fresh) => {
      setItems((prev) => {
        const seen = new Set(prev.map((i) => i.evidence_id));
        const added = fresh.filter((i) => !seen.has(i.evidence_id)).reverse();
        return [...added, ...prev].slice(0, LIVE_MAX);
      });
      setTotal((n) => n + fresh.length);
    }, controller.signal)
      .then(() => { if (!controller.signal.aborted) setLive(false); })
      .catch((err) => {
        if (!controller.signal.aborted) {
          setLive(false);
          setError(errorText(err));
        }
      });
    return () => controller.abort();
  }, [live, sessionId, filters]);

  const apply = () => setFilters(Object.fromEntries(
    Object.entries(draft).filter(([, v]) => v !== undefined && v !== ""),
  ) as AgentTrafficFilters);

  const open = async (item: AgentTrafficItem) => {
    setDetailLoading(true);
    try {
      setSelected(await api.getAgentTrafficDetail(sessionId, item.evidence_id));
    } catch (err) {
      toast({ title: t('trafficPanel.couldNotOpenTheExchange'), description: errorText(err), variant: "destructive" });
    } finally {
      setDetailLoading(false);
    }
  };

  // Re-open a Repeater history entry in the editor: load the exchange it was
  // made from (or the replay itself if that has expired) and prefill the edit.
  const reopen = async (entry: AgentTrafficReplayEntry) => {
    setDetailLoading(true);
    try {
      let base: AgentTrafficDetail;
      try {
        base = await api.getAgentTrafficDetail(sessionId, entry.original_evidence_id);
      } catch {
        base = await api.getAgentTrafficDetail(sessionId, entry.evidence_id);
      }
      setPrefill(entry);
      setSelected(base);
    } catch (err) {
      toast({ title: t('trafficPanel.couldNotReOpenThe'), description: errorText(err), variant: "destructive" });
    } finally {
      setDetailLoading(false);
    }
  };

  const removeEntry = async (entry: AgentTrafficReplayEntry) => {
    try {
      await api.deleteAgentTrafficReplay(sessionId, entry.id);
      setHistory((h) => h.filter((e) => e.id !== entry.id));
    } catch (err) {
      toast({ title: t('trafficPanel.couldNotDeleteTheEntry'), description: errorText(err), variant: "destructive" });
    }
  };

  const toggleCompare = (evidenceId: string) => setCompare((prev) => {
    if (prev.includes(evidenceId)) return prev.filter((x) => x !== evidenceId);
    return [...prev, evidenceId].slice(-2);
  });

  const runDiff = async (a: string, b: string) => {
    setDiffLoading(true);
    try {
      setDiff(await api.diffAgentTraffic(sessionId, a, b));
    } catch (err) {
      toast({ title: t('common.diffFailed'), description: errorText(err), variant: "destructive" });
    } finally {
      setDiffLoading(false);
    }
  };

  const exportHar = async () => {
    setExporting(true);
    try {
      const blob = await api.downloadAgentTrafficHar(sessionId, filters);
      downloadBlob(blob, `prowl-${sessionId.slice(0, 12)}.har`);
    } catch (err) {
      toast({ title: t('trafficPanel.harExportFailed'), description: errorText(err), variant: "destructive" });
    } finally {
      setExporting(false);
    }
  };

  const setField = (key: keyof AgentTrafficFilters) => (value: string) =>
    setDraft((d) => ({ ...d, [key]: value }));

  return (
    <div className="space-y-3 text-xs">
      <div className="flex items-center justify-between gap-2">
        <div>
          <p className="text-sm font-medium">{t('common.traffic')}</p>
          <p className="text-muted-foreground">{t('trafficPanel.exchangeRecordedRedacted', { total })}</p>
        </div>
        <div className="flex items-center gap-2">
          <label className="flex items-center gap-1.5" title={t('trafficPanel.followNewExchangesAsThey')}>
            <Radio className={`h-3.5 w-3.5 ${live ? "text-green-500" : "text-muted-foreground"}`} />
            <span>{t('common.live')}</span>
            <Switch checked={live} onCheckedChange={setLive} aria-label={t('common.liveTail')} />
          </label>
          <Button size="sm" variant="outline" className="h-8 px-2" onClick={() => { load(0); loadHosts(); }}
            disabled={loading} aria-label={t('common.refresh')}>
            <RefreshCw className={`h-3.5 w-3.5 ${loading ? "animate-spin" : ""}`} />
          </Button>
          <Button size="sm" variant="outline" className="h-8" disabled={compare.length !== 2 || diffLoading}
            onClick={() => runDiff(compare[0], compare[1])}
            title={t('trafficPanel.tickTwoExchangesInThe')}>
            {diffLoading ? <Loader2 className="mr-1 h-3.5 w-3.5 animate-spin" /> : <GitCompare className="mr-1 h-3.5 w-3.5" />}
            {t('trafficPanel.compare', { value: compare.length ? ` (${compare.length}/2)` : "" })}
          </Button>
          <Button size="sm" variant="outline" className="h-8" onClick={exportHar} disabled={exporting}>
            {exporting ? <Loader2 className="mr-1 h-3.5 w-3.5 animate-spin" /> : <Download className="mr-1 h-3.5 w-3.5" />}
            HAR
          </Button>
          <Button size="sm" variant="outline" className="h-8" onClick={deleteTraffic} disabled={deleting}
            title={filters.host ? t('trafficPanel.deleteTheRecordedTrafficWith', { host: filters.host }) : t('trafficPanel.deleteAllRecordedTrafficOf')}>
            {deleting ? <Loader2 className="mr-1 h-3.5 w-3.5 animate-spin" /> : <Trash2 className="mr-1 h-3.5 w-3.5" />}
            {filters.host ? t('common.deleteHost') : t('common.deleteAll')}
          </Button>
        </div>
      </div>

      <form className="grid grid-cols-2 gap-2" onSubmit={(e) => { e.preventDefault(); apply(); }}>
        <div className="col-span-2 flex gap-2">
          <Input className="h-8 text-xs" placeholder={t('trafficPanel.searchUrlBodiesHeaders3')}
            value={draft.q || ""} onChange={(e) => setField("q")(e.target.value)} />
          <Button type="submit" size="sm" className="h-8"><Search className="mr-1 h-3.5 w-3.5" />{t('common.filter')}</Button>
        </div>
        <select className={selectClass} value={draft.host || ""} onChange={(e) => setField("host")(e.target.value)}
          aria-label={t('common.host')}>
          <option value="">{t('common.allHosts')}</option>
          {hosts.map((h) => <option key={h.host} value={h.host}>{h.host} ({h.count})</option>)}
        </select>
        <select className={selectClass} value={draft.method || ""} onChange={(e) => setField("method")(e.target.value)}
          aria-label={t('common.method')}>
          {METHODS.map((m) => <option key={m} value={m}>{m || t('common.anyMethod')}</option>)}
        </select>
        <Input className="h-8 text-xs" placeholder={t('trafficPanel.status404Or4xx')} value={draft.status || ""}
          onChange={(e) => setField("status")(e.target.value)} />
        <Input className="h-8 text-xs" placeholder={t('common.pathContains')} value={draft.path || ""}
          onChange={(e) => setField("path")(e.target.value)} />
        <select className={selectClass} value={draft.identity || ""}
          onChange={(e) => setField("identity")(e.target.value)} aria-label={t('common.identity')}>
          <option value="">{t('common.anyIdentity')}</option>
          {identities.map((i) => <option key={i} value={i}>{i}</option>)}
        </select>
        <select className={selectClass} value={draft.source || ""} onChange={(e) => setField("source")(e.target.value)}
          aria-label={t('common.source')}>
          <option value="">{t('common.anySource')}</option>
          <option value="http_exchange">{t('common.agentRequests')}</option>
          <option value="operator_capture">{t('common.operatorCapture')}</option>
          <option value="analyst_replay">{t('common.analystReplays')}</option>
          <option value="websocket">{t('common.websocket')}</option>
          <option value="socks_tcp">{t("traffic.sourceSocksTcp")}</option>
          <option value="socks_udp">{t("traffic.sourceSocksUdp")}</option>
        </select>
        <select className={selectClass} value={draft.rewritten === undefined ? "" : String(draft.rewritten)}
          onChange={(e) => setDraft((d) => ({ ...d, rewritten: e.target.value === "" ? undefined : e.target.value === "true" }))}
          aria-label={t('common.rewritten')}>
          <option value="">{t('trafficPanel.rewrittenOrNot')}</option>
          <option value="true">{t('trafficPanel.changedByARuleOr')}</option>
          <option value="false">{t('common.notRewritten')}</option>
        </select>
      </form>

      {error && <p className="text-destructive" role="alert">{error}</p>}

      <div className="divide-y rounded-md border">
        {items.length === 0 && !loading && (
          <p className="p-4 text-center text-muted-foreground">
            {t('trafficPanel.noRecordedExchangesMatchTraffic')}
          </p>
        )}
        {items.map((item) => (
          <div key={item.evidence_id} className="flex items-center hover:bg-muted/50">
          <span className="pl-2">
            <Checkbox checked={compare.includes(item.evidence_id)}
              onCheckedChange={() => toggleCompare(item.evidence_id)}
              aria-label={t('trafficPanel.selectForCompare', { method: item.method, path: item.path })} />
          </span>
          <button type="button" onClick={() => open(item)}
            className="flex min-w-0 flex-1 items-center gap-2 px-2 py-1.5 text-left">
            <span className="w-12 shrink-0 font-mono font-semibold">{item.method}</span>
            <Badge variant={statusVariant(item.status)} className="shrink-0 px-1.5 py-0 text-[10px]">
              {item.status ?? "-"}
            </Badge>
            <span className="min-w-0 flex-1 truncate font-mono" title={item.url}>
              <span className="text-muted-foreground">{item.host}</span>{item.path}
            </span>
            {item.identity && item.identity !== "anonymous" && (
              <span className="shrink-0 text-muted-foreground">{item.identity}</span>
            )}
            {item.source === "analyst_replay" && <Repeat className="h-3 w-3 shrink-0 text-primary" />}
            {item.rewritten && (
              <span title={t('trafficPanel.changedByARewriteRule')}><PenLine className="h-3 w-3 shrink-0 text-amber-500" /></span>
            )}
            <span className="shrink-0 text-muted-foreground">{timeOf(item.created_at)}</span>
          </button>
          </div>
        ))}
      </div>
      {items.length < total && !live && (
        <Button size="sm" variant="ghost" className="w-full" onClick={() => load(items.length)} disabled={loading}>
          {loading ? <Loader2 className="mr-1 h-3.5 w-3.5 animate-spin" /> : null}
          {t('trafficPanel.loadMoreLeft', { value: total - items.length })}
        </Button>
      )}
      {detailLoading && <p className="text-muted-foreground">{t('common.opening')}</p>}

      <div className="rounded-md border">
        <button type="button" className="flex w-full items-center justify-between px-2 py-1.5 text-left"
          onClick={() => setShowHistory((v) => !v)} aria-expanded={showHistory}>
          <span className="flex items-center gap-1.5 font-medium">
            <History className="h-3.5 w-3.5" />{t('common.repeaterHistory')}
            <span className="font-normal text-muted-foreground">
              {t('trafficPanel.saved', { historyCount: history.length, value: historyKeep ? ` (last ${historyKeep} kept)` : "" })}
            </span>
          </span>
          <span className="text-muted-foreground">{showHistory ? t('common.hide') : t('common.show')}</span>
        </button>
        {showHistory && (
          <div className="divide-y border-t">
            {history.length === 0 && (
              <p className="p-3 text-center text-muted-foreground">
                {t('trafficPanel.replaysYouSendFromAn')}
              </p>
            )}
            {history.map((entry) => (
              <div key={entry.id} className="flex items-center gap-2 px-2 py-1.5">
                <span className="w-12 shrink-0 font-mono font-semibold">{entry.method}</span>
                <Badge variant={statusVariant(entry.response_status)} className="shrink-0 px-1.5 py-0 text-[10px]">
                  {entry.response_status ?? "-"}
                </Badge>
                <span className="min-w-0 flex-1 truncate font-mono" title={entry.url}>
                  {entry.label ? <span className="mr-1 font-sans font-medium">{entry.label}</span> : null}
                  {entry.url}
                </span>
                {entry.identity && entry.identity !== "anonymous" && (
                  <span className="shrink-0 text-muted-foreground">{entry.identity}</span>
                )}
                <Button size="sm" variant="ghost" className="h-7 px-2" onClick={() => reopen(entry)}
                  title={t('trafficPanel.reOpenInTheEditor')}>
                  <Repeat className="mr-1 h-3 w-3" />{t('common.open')}
                </Button>
                <Button size="sm" variant="ghost" className="h-7 px-2"
                  disabled={!entry.evidence_id || diffLoading}
                  onClick={() => runDiff(entry.original_evidence_id, entry.evidence_id)}
                  title={t('trafficPanel.compareThisReplayWithThe')}>
                  <GitCompare className="mr-1 h-3 w-3" />{t('common.diff')}
                </Button>
                <Button size="sm" variant="ghost" className="h-7 px-2" onClick={() => removeEntry(entry)}
                  aria-label={t('trafficPanel.deleteHistoryEntry')}>
                  <Trash2 className="h-3 w-3" />
                </Button>
              </div>
            ))}
          </div>
        )}
      </div>

      <TrafficDetailDialog sessionId={sessionId} detail={selected} identities={identities} prefill={prefill}
        onClose={() => { setSelected(null); setPrefill(null); }}
        onReplayed={(result) => { setSelected(result); setPrefill(null); loadHistory(); if (!live) load(0); }} />
      <TrafficDiffDialog diff={diff} onClose={() => setDiff(null)} />
    </div>
  );
}

function TrafficDetailDialog({ sessionId, detail, identities, prefill, onClose, onReplayed }: {
  sessionId: string;
  detail: AgentTrafficDetail | null;
  identities: string[];
  prefill?: AgentTrafficReplayEntry | null;
  onClose: () => void;
  onReplayed: (result: AgentTrafficDetail) => void;
}) {
  const { t } = useI18n();
  const { toast } = useToast();
  const [editing, setEditing] = useState(false);
  const [method, setMethod] = useState("GET");
  const [url, setUrl] = useState("");
  const [headerText, setHeaderText] = useState("");
  const [body, setBody] = useState("");
  const [identity, setIdentity] = useState("");
  const [allowStateChange, setAllowStateChange] = useState(false);
  const [label, setLabel] = useState("");
  const [sending, setSending] = useState(false);
  const [result, setResult] = useState<AgentTrafficDetail | null>(null);
  const originalId = useRef("");

  useEffect(() => {
    if (!detail) return;
    if (!editing) {
      originalId.current = detail.evidence_id;
      setMethod(detail.request.method);
      setUrl(detail.request.url);
      setHeaderText(headersToText(detail.request.headers));
      setBody(detail.request.body);
      setIdentity(detail.identity && !["anonymous", "legacy"].includes(detail.identity) ? detail.identity : "");
      setAllowStateChange(false);
      setLabel("");
      setResult(null);
    }
  }, [detail, editing]);

  // A re-opened history entry starts in the editor with what was sent last
  // time (redacted record; credentials still come from the identity).
  useEffect(() => {
    if (!detail || !prefill) return;
    setMethod(prefill.method);
    setUrl(prefill.url);
    setHeaderText(headersToText(prefill.headers));
    setBody(prefill.body);
    setIdentity(prefill.identity && !["anonymous", "legacy"].includes(prefill.identity) ? prefill.identity : "");
    setAllowStateChange(false);
    setLabel(prefill.label);
    setResult(null);
    setEditing(true);
  }, [detail, prefill]);

  const stateChanging = useMemo(() => !SAFE.has(method), [method]);

  const send = async () => {
    setSending(true);
    try {
      const replayed = await api.replayAgentTraffic(sessionId, originalId.current, {
        method, url, headers: textToHeaders(headerText), body: body || undefined,
        identity: identity || undefined, allow_state_change: allowStateChange,
        label: label.trim() || undefined,
      });
      setResult(replayed);
      onReplayed(replayed);
      if (replayed.dropped_headers?.length) {
        toast({ title: t('trafficPanel.someHeadersWereNotSent'),
          description: t('trafficPanel.credentialsComeFromTheIdentity', { value: replayed.dropped_headers.join(", ") }) });
      }
    } catch (err) {
      toast({ title: t('common.replayRefused'), description: errorText(err), variant: "destructive" });
    } finally {
      setSending(false);
    }
  };

  const close = () => { setEditing(false); setResult(null); onClose(); };

  return (
    <Dialog open={detail !== null} onOpenChange={(o) => { if (!o) close(); }}>
      <DialogContent className="max-h-[90vh] max-w-4xl overflow-y-auto">
        {detail && (
          <>
            <DialogHeader>
              <DialogTitle className="break-all font-mono text-sm">
                {detail.request.method} {detail.request.url}
              </DialogTitle>
              <DialogDescription className="text-xs">
                {t('trafficPanel.evidence', { evidence_id: detail.evidence_id, value: new Date(detail.created_at * 1000).toLocaleString() })}
                {detail.timing.elapsed_s != null && ` · ${Math.round(detail.timing.elapsed_s * 1000)} ms`}
                {detail.identity && ' ' + t('trafficPanel.identity', { identity: detail.identity })}
                {(detail.source || detail.test_type) && ` · ${detail.source || detail.test_type}`}
                {detail.replay_of && ' ' + t('trafficPanel.replayOf', { value: detail.replay_of.slice(0, 8) })}
              </DialogDescription>
            </DialogHeader>
            {((detail.rewritten_by?.length ?? 0) > 0 || (detail.signed_by?.length ?? 0) > 0
              || (detail.signing_errors?.length ?? 0) > 0) && (
              <p className="text-xs text-amber-600">
                <PenLine className="mr-1 inline h-3 w-3" />
                {(detail.rewritten_by?.length ?? 0) > 0 && <>{t('trafficPanel.rewrittenByRule', { value: detail.rewritten_by?.join(", ") })} </>}
                {(detail.signed_by?.length ?? 0) > 0 && (
                  <>{t('trafficPanel.signedByHook', { value: detail.signed_by?.map((s) => `${s.hook} v${s.version}`).join(", ") })} </>
                )}
                {(detail.signing_errors?.length ?? 0) > 0 && (
                  <>{t('trafficPanel.signingFailedOpen', { value: detail.signing_errors?.map((s) => `hook ${s.hook}: ${s.error}`).join("; ") })}</>
                )}
                {' '}{t('trafficPanel.theRequestShownIsWhat')}
              </p>
            )}
            {detail.bot_checkpoint && (
              <p className="text-xs text-amber-600">
                <ShieldAlert className="mr-1 inline h-3 w-3" />
                {t('trafficPanel.botCheckpointTheHostWas', { vendor: detail.bot_checkpoint.vendor, marker: detail.bot_checkpoint.marker, value: detail.bot_checkpoint.note ? ` ${detail.bot_checkpoint.note}` : "" })}
              </p>
            )}
            {detail.response.full_body_stored && (
              <Button size="sm" variant="outline" className="h-7 text-xs" onClick={async () => {
                try {
                  downloadBlob(await api.downloadAgentTrafficBody(sessionId, detail.evidence_id), `${detail.evidence_id}.body`);
                } catch (err) {
                  toast({ title: t('common.downloadFailed'), description: errorText(err), variant: "destructive" });
                }
              }}>
                <Download className="mr-1 h-3.5 w-3.5" />{t('trafficPanel.fullResponseBodyBytes', { responseCount: detail.response.length })}
              </Button>
            )}
            <RewriteTrace detail={detail} />
            {detail.bound_findings && detail.bound_findings.length > 0 && (
              <p className="text-xs">
                {t('trafficPanel.boundToFinding', { count: detail.bound_findings.length, value3: detail.bound_findings.map((f) => `#${f.id} ${f.title}`).join("; ") })}
              </p>
            )}
            {!editing ? (
              <>
                <ExchangeView detail={detail} sessionId={sessionId} />
                <div className="flex justify-end">
                  <Button size="sm" onClick={() => setEditing(true)}>
                    <Repeat className="mr-1 h-3.5 w-3.5" />{t('trafficPanel.editAndReplay')}
                  </Button>
                </div>
              </>
            ) : (
              <div className="space-y-3 text-xs">
                <p className="text-muted-foreground">
                  {t('trafficPanel.sentThroughThisSessionS')}
                </p>
                <div className="flex gap-2">
                  <select className={selectClass} value={method} onChange={(e) => setMethod(e.target.value)}
                    aria-label={t('common.replayMethod')}>
                    {REPLAY_METHODS.map((m) => <option key={m} value={m}>{m}</option>)}
                  </select>
                  <Input className="h-8 font-mono text-xs" value={url} onChange={(e) => setUrl(e.target.value)}
                    aria-label={t('common.replayUrl')} />
                </div>
                <div className="space-y-1">
                  <Label className="text-xs">{t('trafficPanel.headersOnePerLineName')}</Label>
                  <Textarea className="min-h-[110px] font-mono text-[11px]" value={headerText}
                    onChange={(e) => setHeaderText(e.target.value)} />
                </div>
                <div className="space-y-1">
                  <Label className="text-xs">{t('common.body')}</Label>
                  <Textarea className="min-h-[90px] font-mono text-[11px]" value={body}
                    onChange={(e) => setBody(e.target.value)} />
                </div>
                <div className="flex flex-wrap items-center gap-4">
                  <div className="flex items-center gap-2">
                    <Label className="text-xs" htmlFor="replay-identity">{t('common.identity')}</Label>
                    <Input id="replay-identity" className="h-8 w-40 text-xs" placeholder="anonymous"
                      list="replay-identities" value={identity} onChange={(e) => setIdentity(e.target.value)} />
                    <datalist id="replay-identities">
                      {identities.filter((i) => i !== "anonymous").map((i) => <option key={i} value={i} />)}
                    </datalist>
                  </div>
                  <div className="flex items-center gap-2">
                    <Label className="text-xs" htmlFor="replay-label">{t('common.label')}</Label>
                    <Input id="replay-label" className="h-8 w-40 text-xs" placeholder="optional" maxLength={120}
                      value={label} onChange={(e) => setLabel(e.target.value)} />
                  </div>
                  {stateChanging && (
                    <label className="flex items-center gap-2 text-amber-600">
                      <Checkbox checked={allowStateChange}
                        onCheckedChange={(v) => setAllowStateChange(v === true)} />
                      {t('trafficPanel.iUnderstandCanChangeData', { method })}
                    </label>
                  )}
                </div>
                <div className="flex justify-end gap-2">
                  <Button size="sm" variant="ghost" onClick={() => { setEditing(false); setResult(null); }}>
                    {t('common.back')}
                  </Button>
                  <Button size="sm" onClick={send} disabled={sending || (stateChanging && !allowStateChange)}>
                    {sending ? <Loader2 className="mr-1 h-3.5 w-3.5 animate-spin" /> : <Repeat className="mr-1 h-3.5 w-3.5" />}
                    {t('common.send')}
                  </Button>
                </div>
                {result && (
                  <div className="space-y-1 border-t pt-3">
                    <p className="font-medium">
                      {t('trafficPanel.resultHttpEvidence', { value: result.response.status ?? "?", evidence_id: result.evidence_id })}
                      {result.timing.elapsed_s != null && ` · ${Math.round(result.timing.elapsed_s * 1000)} ms`}
                    </p>
                    <ExchangeView detail={result} />
                  </div>
                )}
              </div>
            )}
          </>
        )}
      </DialogContent>
    </Dialog>
  );
}

function HeaderChanges({ title, changes }: { title: string; changes: AgentTrafficHeaderChange[] }) {
  const { t } = useI18n();
  return (
    <div className="space-y-1">
      <p className="font-medium">{title}</p>
      {changes.length === 0 ? (
        <p className="text-muted-foreground">{t('trafficPanel.sameOnBothSides')}</p>
      ) : (
        <div className="overflow-x-auto rounded-md border">
          <table className="w-full table-fixed font-mono text-[11px]">
            <thead className="bg-muted/50 text-left">
              <tr><th className="w-1/4 px-2 py-1">{t('common.header')}</th><th className="px-2 py-1">A</th><th className="px-2 py-1">B</th></tr>
            </thead>
            <tbody className="divide-y">
              {changes.map((c) => (
                <tr key={`${c.name}-${c.change}`}>
                  <td className="break-all px-2 py-1">{c.name}</td>
                  <td className={`break-all px-2 py-1 ${c.change !== "added" ? "bg-red-500/10" : "text-muted-foreground"}`}>
                    {c.a ?? "(absent)"}
                  </td>
                  <td className={`break-all px-2 py-1 ${c.change !== "removed" ? "bg-green-500/10" : "text-muted-foreground"}`}>
                    {c.b ?? "(absent)"}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}

function BodyDiff({ title, diff }: { title: string; diff: AgentTrafficBodyDiff }) {
  const { t } = useI18n();
  return (
    <div className="space-y-1">
      <p className="font-medium">{title}</p>
      {diff.equal ? (
        <p className="text-muted-foreground">Identical.</p>
      ) : diff.equal_normalized ? (
        <p className="text-muted-foreground">{t('trafficPanel.sameJsonContentOnlyKey')}</p>
      ) : (
        <pre className="max-h-72 overflow-auto rounded-md border bg-muted/30 p-2 font-mono text-[11px]">
          {diff.lines.map((line, i) => (
            <div key={i} className={
              line.startsWith("+") && !line.startsWith("+++") ? "bg-green-500/15"
                : line.startsWith("-") && !line.startsWith("---") ? "bg-red-500/15"
                  : line.startsWith("@@") ? "text-primary" : ""
            }>{line || " "}</div>
          ))}
        </pre>
      )}
      {(diff.lines_truncated || diff.input_truncated) && (
        <p className="text-muted-foreground">{t('trafficPanel.diffTruncatedBodiesAreCapped')}</p>
      )}
    </div>
  );
}

/** Side-by-side comparison of two recorded exchanges (redacted records). */
function TrafficDiffDialog({ diff, onClose }: { diff: AgentTrafficDiff | null; onClose: () => void }) {
  const { t } = useI18n();
  return (
    <Dialog open={diff !== null} onOpenChange={(o) => { if (!o) onClose(); }}>
      <DialogContent className="max-h-[90vh] max-w-5xl overflow-y-auto">
        {diff && (
          <>
            <DialogHeader>
              <DialogTitle className="text-sm">{t('common.compareExchanges')}</DialogTitle>
              <DialogDescription className="text-xs">
                {t('trafficPanel.redactedRecordsJsonBodiesAre')}
              </DialogDescription>
            </DialogHeader>
            <div className="grid grid-cols-2 gap-3 text-xs">
              {(["a", "b"] as const).map((side) => {
                const s = diff[side];
                return (
                  <div key={side} className="space-y-0.5 rounded-md border p-2">
                    <p className="font-semibold uppercase text-muted-foreground">{side}</p>
                    <p className="break-all font-mono">{s.method} {s.url}</p>
                    <p>
                      {t('trafficPanel.httpBytes2', { value: s.status ?? "?", sCount: s.length })}
                      {s.elapsed_s != null && ` · ${Math.round(s.elapsed_s * 1000)} ms`}
                      {s.identity && ` · ${s.identity}`}
                    </p>
                    <p className="text-muted-foreground">{t('trafficPanel.evidence2', { evidence_id: s.evidence_id, value: s.source && ` · ${s.source}` })}</p>
                  </div>
                );
              })}
            </div>
            <p className="text-xs">
              {diff.request_line_equal ? t('trafficPanel.sameRequestLine') : t('trafficPanel.requestLineDiffers')}
              {" · "}
              {diff.status_equal ? t('common.sameStatus') : t('common.statusDiffers')}
            </p>
            <div className="space-y-3 text-xs">
              <HeaderChanges title={t('common.requestHeaders')} changes={diff.request_headers} />
              <BodyDiff title={t('common.requestBody')} diff={diff.request_body} />
              <HeaderChanges title={t('common.responseHeaders')} changes={diff.response_headers} />
              <BodyDiff title={t('common.responseBody')} diff={diff.response_body} />
            </div>
          </>
        )}
      </DialogContent>
    </Dialog>
  );
}
