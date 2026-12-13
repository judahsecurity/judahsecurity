"use client";

import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { Download, Loader2, PenLine, Radio, RefreshCw, Repeat, Search } from "lucide-react";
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
import {
  api,
  type AgentTrafficDetail,
  type AgentTrafficFilters,
  type AgentTrafficItem,
} from "@/lib/api";

const PAGE = 50;
const LIVE_MAX = 500;
const METHODS = ["", "GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"];
const REPLAY_METHODS = ["GET", "HEAD", "OPTIONS", "POST", "PUT", "PATCH", "DELETE"];
const SAFE = new Set(["GET", "HEAD", "OPTIONS"]);
const selectClass =
  "h-8 rounded-md border border-input bg-background px-2 text-xs focus:outline-none focus:ring-1 focus:ring-ring";

function errorText(err: unknown): string {
  const detail = (err as { response?: { data?: { detail?: unknown } } })?.response?.data?.detail;
  if (typeof detail === "string") return detail;
  return err instanceof Error ? err.message : "Request failed";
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
      {truncated && <p className="text-[11px] text-amber-500">Body truncated.</p>}
    </div>
  );
}

function WebSocketFrames({ detail }: { detail: AgentTrafficDetail }) {
  const ws = detail.websocket;
  if (!ws) return null;
  return (
    <div className="space-y-1 text-[11px]">
      <p className="text-muted-foreground">
        {ws.frames.length} frames{ws.frames_dropped > 0 && ` (+${ws.frames_dropped} not kept)`}
        {ws.closed && " · closed"}{ws.error && ` · error: ${ws.error}`} · payloads capped at 4 KB, redacted
      </p>
      <div className="max-h-96 divide-y overflow-auto rounded border">
        {ws.frames.map((frame, index) => (
          <div key={index} className="flex gap-2 px-2 py-1 font-mono">
            <span className={frame.direction === "sent" ? "w-4 shrink-0 text-primary" : "w-4 shrink-0 text-green-600"}>
              {frame.direction === "sent" ? "→" : "←"}
            </span>
            <span className="w-14 shrink-0 text-muted-foreground">+{frame.t_ms} ms</span>
            <span className="w-12 shrink-0 text-muted-foreground">{frame.opcode === 2 ? "binary" : "text"}</span>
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
  const events = detail.sse_events;
  if (!events) return null;
  return (
    <div className="max-h-96 divide-y overflow-auto rounded border text-[11px]">
      {events.length === 0 && <p className="p-2 text-muted-foreground">No events in the recorded body.</p>}
      {events.map((event, index) => (
        <div key={index} className="px-2 py-1 font-mono">
          <span className="text-muted-foreground">{event.event || "message"}{event.id ? ` #${event.id}` : ""}</span>
          <pre className="whitespace-pre-wrap break-all">{event.data}</pre>
        </div>
      ))}
    </div>
  );
}

function ExchangeView({ detail }: { detail: AgentTrafficDetail }) {
  const ws = Boolean(detail.websocket);
  const sse = Boolean(detail.sse_events);
  return (
    <Tabs defaultValue={ws ? "frames" : sse ? "events" : "response"}>
      <TabsList className="h-8">
        <TabsTrigger value="request" className="text-xs">Request</TabsTrigger>
        <TabsTrigger value="response" className="text-xs">
          Response {detail.response.status ?? ""}
        </TabsTrigger>
        {ws && <TabsTrigger value="frames" className="text-xs">Frames ({detail.websocket?.frames.length})</TabsTrigger>}
        {sse && <TabsTrigger value="events" className="text-xs">Events ({detail.sse_events?.length})</TabsTrigger>}
      </TabsList>
      {ws && <TabsContent value="frames"><WebSocketFrames detail={detail} /></TabsContent>}
      {sse && <TabsContent value="events"><SseEvents detail={detail} /></TabsContent>}
      <TabsContent value="request">
        <MessageView title={`${detail.request.method} ${detail.request.url}`}
          headers={detail.request.headers} body={detail.request.body} truncated={detail.request.truncated} />
      </TabsContent>
      <TabsContent value="response">
        <MessageView title={`HTTP ${detail.response.status ?? "?"} (${detail.response.length} bytes)`}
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

  const loadHosts = useCallback(() => {
    api.getAgentTrafficHosts(sessionId)
      .then((h) => { setHosts(h.hosts); setIdentities(h.identities); })
      .catch(() => {});
  }, [sessionId]);

  useEffect(() => { load(0); }, [load]);
  useEffect(() => { loadHosts(); }, [loadHosts]);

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
      toast({ title: "Could not open the exchange", description: errorText(err), variant: "destructive" });
    } finally {
      setDetailLoading(false);
    }
  };

  const exportHar = async () => {
    setExporting(true);
    try {
      const blob = await api.downloadAgentTrafficHar(sessionId, filters);
      const url = URL.createObjectURL(blob);
      const link = document.createElement("a");
      link.href = url;
      link.download = `prowl-${sessionId.slice(0, 12)}.har`;
      link.click();
      URL.revokeObjectURL(url);
    } catch (err) {
      toast({ title: "HAR export failed", description: errorText(err), variant: "destructive" });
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
          <p className="text-sm font-medium">Traffic</p>
          <p className="text-muted-foreground">{total} exchange{total === 1 ? "" : "s"} recorded (redacted)</p>
        </div>
        <div className="flex items-center gap-2">
          <label className="flex items-center gap-1.5" title="Follow new exchanges as they are recorded">
            <Radio className={`h-3.5 w-3.5 ${live ? "text-green-500" : "text-muted-foreground"}`} />
            <span>Live</span>
            <Switch checked={live} onCheckedChange={setLive} aria-label="Live tail" />
          </label>
          <Button size="sm" variant="outline" className="h-8 px-2" onClick={() => { load(0); loadHosts(); }}
            disabled={loading} aria-label="Refresh">
            <RefreshCw className={`h-3.5 w-3.5 ${loading ? "animate-spin" : ""}`} />
          </Button>
          <Button size="sm" variant="outline" className="h-8" onClick={exportHar} disabled={exporting}>
            {exporting ? <Loader2 className="mr-1 h-3.5 w-3.5 animate-spin" /> : <Download className="mr-1 h-3.5 w-3.5" />}
            HAR
          </Button>
        </div>
      </div>

      <form className="grid grid-cols-2 gap-2" onSubmit={(e) => { e.preventDefault(); apply(); }}>
        <div className="col-span-2 flex gap-2">
          <Input className="h-8 text-xs" placeholder="Search URL, bodies, headers (3+ chars)"
            value={draft.q || ""} onChange={(e) => setField("q")(e.target.value)} />
          <Button type="submit" size="sm" className="h-8"><Search className="mr-1 h-3.5 w-3.5" />Filter</Button>
        </div>
        <select className={selectClass} value={draft.host || ""} onChange={(e) => setField("host")(e.target.value)}
          aria-label="Host">
          <option value="">All hosts</option>
          {hosts.map((h) => <option key={h.host} value={h.host}>{h.host} ({h.count})</option>)}
        </select>
        <select className={selectClass} value={draft.method || ""} onChange={(e) => setField("method")(e.target.value)}
          aria-label="Method">
          {METHODS.map((m) => <option key={m} value={m}>{m || "Any method"}</option>)}
        </select>
        <Input className="h-8 text-xs" placeholder="Status (404 or 4xx)" value={draft.status || ""}
          onChange={(e) => setField("status")(e.target.value)} />
        <Input className="h-8 text-xs" placeholder="Path contains" value={draft.path || ""}
          onChange={(e) => setField("path")(e.target.value)} />
        <select className={selectClass} value={draft.identity || ""}
          onChange={(e) => setField("identity")(e.target.value)} aria-label="Identity">
          <option value="">Any identity</option>
          {identities.map((i) => <option key={i} value={i}>{i}</option>)}
        </select>
        <select className={selectClass} value={draft.source || ""} onChange={(e) => setField("source")(e.target.value)}
          aria-label="Source">
          <option value="">Any source</option>
          <option value="http_exchange">Agent requests</option>
          <option value="operator_capture">Operator capture</option>
          <option value="analyst_replay">Analyst replays</option>
          <option value="websocket">WebSocket</option>
        </select>
        <select className={selectClass} value={draft.rewritten === undefined ? "" : String(draft.rewritten)}
          onChange={(e) => setDraft((d) => ({ ...d, rewritten: e.target.value === "" ? undefined : e.target.value === "true" }))}
          aria-label="Rewritten">
          <option value="">Rewritten or not</option>
          <option value="true">Changed by a rule or hook</option>
          <option value="false">Not rewritten</option>
        </select>
      </form>

      {error && <p className="text-destructive" role="alert">{error}</p>}

      <div className="divide-y rounded-md border">
        {items.length === 0 && !loading && (
          <p className="p-4 text-center text-muted-foreground">
            No recorded exchanges match. Traffic appears as the run sends requests.
          </p>
        )}
        {items.map((item) => (
          <button key={item.evidence_id} type="button" onClick={() => open(item)}
            className="flex w-full items-center gap-2 px-2 py-1.5 text-left hover:bg-muted/50">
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
              <span title="Changed by a rewrite rule or signing hook"><PenLine className="h-3 w-3 shrink-0 text-amber-500" /></span>
            )}
            <span className="shrink-0 text-muted-foreground">{timeOf(item.created_at)}</span>
          </button>
        ))}
      </div>
      {items.length < total && !live && (
        <Button size="sm" variant="ghost" className="w-full" onClick={() => load(items.length)} disabled={loading}>
          {loading ? <Loader2 className="mr-1 h-3.5 w-3.5 animate-spin" /> : null}
          Load more ({total - items.length} left)
        </Button>
      )}
      {detailLoading && <p className="text-muted-foreground">Opening…</p>}

      <TrafficDetailDialog sessionId={sessionId} detail={selected} identities={identities}
        onClose={() => setSelected(null)}
        onReplayed={(result) => { setSelected(result); if (!live) load(0); }} />
    </div>
  );
}

function TrafficDetailDialog({ sessionId, detail, identities, onClose, onReplayed }: {
  sessionId: string;
  detail: AgentTrafficDetail | null;
  identities: string[];
  onClose: () => void;
  onReplayed: (result: AgentTrafficDetail) => void;
}) {
  const { toast } = useToast();
  const [editing, setEditing] = useState(false);
  const [method, setMethod] = useState("GET");
  const [url, setUrl] = useState("");
  const [headerText, setHeaderText] = useState("");
  const [body, setBody] = useState("");
  const [identity, setIdentity] = useState("");
  const [allowStateChange, setAllowStateChange] = useState(false);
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
      setResult(null);
    }
  }, [detail, editing]);

  const stateChanging = useMemo(() => !SAFE.has(method), [method]);

  const send = async () => {
    setSending(true);
    try {
      const replayed = await api.replayAgentTraffic(sessionId, originalId.current, {
        method, url, headers: textToHeaders(headerText), body: body || undefined,
        identity: identity || undefined, allow_state_change: allowStateChange,
      });
      setResult(replayed);
      onReplayed(replayed);
      if (replayed.dropped_headers?.length) {
        toast({ title: "Some headers were not sent",
          description: `${replayed.dropped_headers.join(", ")}: credentials come from the identity, not the record.` });
      }
    } catch (err) {
      toast({ title: "Replay refused", description: errorText(err), variant: "destructive" });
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
                Evidence {detail.evidence_id} · {new Date(detail.created_at * 1000).toLocaleString()}
                {detail.timing.elapsed_s != null && ` · ${Math.round(detail.timing.elapsed_s * 1000)} ms`}
                {detail.identity && ` · identity ${detail.identity}`}
                {(detail.source || detail.test_type) && ` · ${detail.source || detail.test_type}`}
                {detail.replay_of && ` · replay of ${detail.replay_of.slice(0, 8)}`}
              </DialogDescription>
            </DialogHeader>
            {((detail.rewritten_by?.length ?? 0) > 0 || (detail.signed_by?.length ?? 0) > 0
              || (detail.signing_errors?.length ?? 0) > 0) && (
              <p className="text-xs text-amber-600">
                <PenLine className="mr-1 inline h-3 w-3" />
                {(detail.rewritten_by?.length ?? 0) > 0 && <>Rewritten by rule {detail.rewritten_by?.join(", ")}. </>}
                {(detail.signed_by?.length ?? 0) > 0 && (
                  <>Signed by hook {detail.signed_by?.map((s) => `${s.hook} v${s.version}`).join(", ")}. </>
                )}
                {(detail.signing_errors?.length ?? 0) > 0 && (
                  <>Signing failed open: {detail.signing_errors?.map((s) => `hook ${s.hook}: ${s.error}`).join("; ")}.</>
                )}
                {" "}The request shown is what was sent; the response is what the agent saw.
              </p>
            )}
            {detail.bound_findings && detail.bound_findings.length > 0 && (
              <p className="text-xs">
                Bound to finding{detail.bound_findings.length > 1 ? "s" : ""}:{" "}
                {detail.bound_findings.map((f) => `#${f.id} ${f.title}`).join("; ")}
              </p>
            )}
            {!editing ? (
              <>
                <ExchangeView detail={detail} />
                <div className="flex justify-end">
                  <Button size="sm" onClick={() => setEditing(true)}>
                    <Repeat className="mr-1 h-3.5 w-3.5" />Edit and replay
                  </Button>
                </div>
              </>
            ) : (
              <div className="space-y-3 text-xs">
                <p className="text-muted-foreground">
                  Sent through this session&apos;s scope, the Rules of Engagement and the assessment proxy.
                  Cookie and Authorization headers and redacted values are not sent: pick a registered
                  test identity for credentials. The result is recorded as new evidence.
                </p>
                <div className="flex gap-2">
                  <select className={selectClass} value={method} onChange={(e) => setMethod(e.target.value)}
                    aria-label="Replay method">
                    {REPLAY_METHODS.map((m) => <option key={m} value={m}>{m}</option>)}
                  </select>
                  <Input className="h-8 font-mono text-xs" value={url} onChange={(e) => setUrl(e.target.value)}
                    aria-label="Replay URL" />
                </div>
                <div className="space-y-1">
                  <Label className="text-xs">Headers (one per line, Name: value)</Label>
                  <Textarea className="min-h-[110px] font-mono text-[11px]" value={headerText}
                    onChange={(e) => setHeaderText(e.target.value)} />
                </div>
                <div className="space-y-1">
                  <Label className="text-xs">Body</Label>
                  <Textarea className="min-h-[90px] font-mono text-[11px]" value={body}
                    onChange={(e) => setBody(e.target.value)} />
                </div>
                <div className="flex flex-wrap items-center gap-4">
                  <div className="flex items-center gap-2">
                    <Label className="text-xs" htmlFor="replay-identity">Identity</Label>
                    <Input id="replay-identity" className="h-8 w-40 text-xs" placeholder="anonymous"
                      list="replay-identities" value={identity} onChange={(e) => setIdentity(e.target.value)} />
                    <datalist id="replay-identities">
                      {identities.filter((i) => i !== "anonymous").map((i) => <option key={i} value={i} />)}
                    </datalist>
                  </div>
                  {stateChanging && (
                    <label className="flex items-center gap-2 text-amber-600">
                      <Checkbox checked={allowStateChange}
                        onCheckedChange={(v) => setAllowStateChange(v === true)} />
                      I understand {method} can change data on the target
                    </label>
                  )}
                </div>
                <div className="flex justify-end gap-2">
                  <Button size="sm" variant="ghost" onClick={() => { setEditing(false); setResult(null); }}>
                    Back
                  </Button>
                  <Button size="sm" onClick={send} disabled={sending || (stateChanging && !allowStateChange)}>
                    {sending ? <Loader2 className="mr-1 h-3.5 w-3.5 animate-spin" /> : <Repeat className="mr-1 h-3.5 w-3.5" />}
                    Send
                  </Button>
                </div>
                {result && (
                  <div className="space-y-1 border-t pt-3">
                    <p className="font-medium">
                      Result: HTTP {result.response.status ?? "?"} · evidence {result.evidence_id}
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
