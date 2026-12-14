"use client";

import { useCallback, useEffect, useRef, useState } from "react";
import type { ClipboardEvent, KeyboardEvent, MouseEvent, WheelEvent } from "react";
import { Eye, Globe, Hand, Loader2, Lock, RefreshCw, ShieldAlert, Undo2 } from "lucide-react";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { useToast } from "@/hooks/use-toast";
import { api, AgentBrowserInputEvent, AgentSharedBrowserState } from "@/lib/api";

const MOVE_THROTTLE_MS = 80;
const SPECIAL_KEYS = new Set([
  "Enter", "Backspace", "Tab", "Escape", "Delete", "ArrowLeft", "ArrowRight", "ArrowUp", "ArrowDown",
  "Home", "End", "PageUp", "PageDown",
]);

function errorText(err: unknown): string {
  const detail = (err as { response?: { data?: { detail?: unknown } } })?.response?.data?.detail;
  if (typeof detail === "string") return detail;
  if (Array.isArray(detail) && detail[0] && typeof detail[0].msg === "string") return detail[0].msg;
  return "Request failed";
}

function modifiers(e: { altKey: boolean; ctrlKey: boolean; metaKey: boolean; shiftKey: boolean }): string[] {
  const out: string[] = [];
  if (e.altKey) out.push("alt");
  if (e.ctrlKey) out.push("ctrl");
  if (e.metaKey) out.push("meta");
  if (e.shiftKey) out.push("shift");
  return out;
}

const CHALLENGE_LABEL: Record<string, string> = {
  captcha: "CAPTCHA",
  otp: "one-time code / 2FA",
  bot_challenge: "anti-bot challenge",
};

/**
 * The session's shared browser (P10): a live view of the agent's page, and
 * take-over / hand-back. While you hold the lock the agent's browser actions
 * are refused, and your clicks, keys and navigation (to in-scope origins
 * only) are relayed to the page.
 */
export function BrowserPanel({ sessionId, takeOverNonce = 0 }: { sessionId: string; takeOverNonce?: number }) {
  const { toast } = useToast();
  const [state, setState] = useState<AgentSharedBrowserState | null>(null);
  const [myUserId, setMyUserId] = useState<number | null>(null);
  const [streaming, setStreaming] = useState<"off" | "connecting" | "live">("off");
  const [hasFrame, setHasFrame] = useState(false);
  const [busy, setBusy] = useState(false);
  const [navUrl, setNavUrl] = useState("");
  const [note, setNote] = useState("");
  const imgRef = useRef<HTMLImageElement | null>(null);
  const frameSize = useRef<{ width: number; height: number }>({ width: 1280, height: 720 });
  const wsRef = useRef<WebSocket | null>(null);
  const lastMove = useRef(0);
  const handledNonce = useRef(0);

  const fail = useCallback((err: unknown) => {
    toast({ title: "Shared browser", description: errorText(err), variant: "destructive" });
  }, [toast]);

  const refresh = useCallback(async () => {
    try {
      setState(await api.getAgentSharedBrowser(sessionId));
    } catch {
      /* keep the last state */
    }
  }, [sessionId]);

  useEffect(() => {
    refresh();
    const timer = setInterval(refresh, 5000);
    return () => clearInterval(timer);
  }, [refresh]);

  useEffect(() => {
    api.getCurrentUser().then((me: { id?: number }) => setMyUserId(typeof me?.id === "number" ? me.id : null))
      .catch(() => setMyUserId(null));
  }, []);

  const active = !!state?.enabled && !!state?.active;

  // Live view: one WebSocket per open panel while the browser exists.
  useEffect(() => {
    if (!active) return;
    let closed = false;
    let ws: WebSocket | null = null;
    const connect = async () => {
      setStreaming("connecting");
      const token = await api.ensureFreshToken();
      if (!token || closed) { setStreaming("off"); return; }
      ws = new WebSocket(api.getAgentBrowserStreamUrl(sessionId));
      wsRef.current = ws;
      ws.onopen = () => ws?.send(JSON.stringify({ type: "init", token }));
      ws.onmessage = (msg) => {
        let data: { type?: string; [key: string]: unknown };
        try { data = JSON.parse(String(msg.data)); } catch { return; }
        if (data.type === "frame" && typeof data.data === "string") {
          frameSize.current = {
            width: Number(data.width) || 1280,
            height: Number(data.height) || 720,
          };
          if (imgRef.current) imgRef.current.src = `data:image/jpeg;base64,${data.data}`;
          setHasFrame(true);
        } else if (data.type === "ready" || data.type === "state") {
          setStreaming("live");
          if (data.state) setState(data.state as AgentSharedBrowserState);
        } else if (data.type === "error" && typeof data.message === "string") {
          toast({ title: "Shared browser", description: data.message, variant: "destructive" });
        } else if (data.type === "closed") {
          setStreaming("off");
        }
      };
      ws.onclose = () => { if (wsRef.current === ws) wsRef.current = null; setStreaming("off"); };
    };
    connect();
    return () => {
      closed = true;
      if (ws && ws.readyState <= WebSocket.OPEN) ws.close();
      wsRef.current = null;
    };
  }, [active, sessionId, toast]);

  const holding = !!state?.lock && myUserId !== null && state.lock.holder_user_id === myUserId;
  const heldByOther = !!state?.lock && !holding;

  const takeOver = useCallback(async () => {
    setBusy(true);
    try {
      const next = await api.takeOverAgentBrowser(sessionId);
      setState(next);
      if (next.lock?.holder_user_id != null) setMyUserId(next.lock.holder_user_id);
    } catch (err) {
      fail(err);
    } finally {
      setBusy(false);
    }
  }, [sessionId, fail]);

  // "Take over" on a run-control question opens this tab and asks here.
  useEffect(() => {
    if (takeOverNonce > handledNonce.current && active) {
      handledNonce.current = takeOverNonce;
      if (!state?.lock) takeOver();
    }
  }, [takeOverNonce, active, state?.lock, takeOver]);

  const handBack = async () => {
    setBusy(true);
    try {
      const next = await api.handBackAgentBrowser(sessionId, note.trim());
      setState(next);
      setNote("");
      if (next.answered_questions || next.answered_commander) {
        const parts = [];
        if (next.answered_questions) parts.push(`answered ${next.answered_questions} specialist question(s)`);
        if (next.answered_commander) parts.push("your note answered the commander's question; the run resumes");
        toast({ title: "Handed back", description: parts.join("; ") + "." });
      }
    } catch (err) {
      fail(err);
    } finally {
      setBusy(false);
    }
  };

  const navigate = async () => {
    const url = navUrl.trim();
    if (!url) return;
    setBusy(true);
    try {
      setState(await api.navigateAgentBrowser(sessionId, url));
    } catch (err) {
      fail(err);
    } finally {
      setBusy(false);
    }
  };

  const send = (event: AgentBrowserInputEvent) => {
    if (!holding) return;
    const ws = wsRef.current;
    if (ws && ws.readyState === WebSocket.OPEN) {
      ws.send(JSON.stringify({ type: "input", event }));
    } else {
      api.sendAgentBrowserInput(sessionId, event).catch(fail);
    }
  };

  const point = (e: { clientX: number; clientY: number }) => {
    const img = imgRef.current;
    if (!img) return { x: 0, y: 0 };
    const rect = img.getBoundingClientRect();
    const { width, height } = frameSize.current;
    return {
      x: Math.round(((e.clientX - rect.left) / Math.max(1, rect.width)) * width),
      y: Math.round(((e.clientY - rect.top) / Math.max(1, rect.height)) * height),
    };
  };

  const onMouse = (type: "down" | "up") => (e: MouseEvent<HTMLImageElement>) => {
    if (!holding) return;
    e.preventDefault();
    const button = e.button === 1 ? "middle" : e.button === 2 ? "right" : "left";
    send({ kind: "mouse", type, ...point(e), button, click_count: Math.min(3, Math.max(1, e.detail || 1)),
           modifiers: modifiers(e) });
  };

  const onMove = (e: MouseEvent<HTMLImageElement>) => {
    if (!holding) return;
    const now = Date.now();
    if (now - lastMove.current < MOVE_THROTTLE_MS) return;
    lastMove.current = now;
    send({ kind: "mouse", type: "move", ...point(e) });
  };

  const onWheel = (e: WheelEvent<HTMLImageElement>) => {
    if (!holding) return;
    send({ kind: "mouse", type: "wheel", ...point(e), delta_x: e.deltaX, delta_y: e.deltaY });
  };

  const onKey = (e: KeyboardEvent<HTMLDivElement>) => {
    if (!holding) return;
    const mods = modifiers(e);
    const chord = e.ctrlKey || e.metaKey || e.altKey;
    if (e.key.length === 1 && !chord) {
      e.preventDefault();
      send({ kind: "text", text: e.key });
    } else if (SPECIAL_KEYS.has(e.key) || (e.key.length === 1 && chord)) {
      e.preventDefault();
      send({ kind: "key", type: "press", key: e.key, code: e.code, modifiers: mods });
    }
  };

  const onPaste = (e: ClipboardEvent<HTMLDivElement>) => {
    if (!holding) return;
    const text = e.clipboardData.getData("text").slice(0, 1000);
    if (text) {
      e.preventDefault();
      send({ kind: "text", text });
    }
  };

  if (state && !state.enabled) {
    return (
      <p className="p-4 text-sm text-muted-foreground">
        The shared browser is off for this deployment (AGENT_SHARED_BROWSER). Each browser call runs in its
        own private browser; use the capture extension to hand over a login.
      </p>
    );
  }

  const challenge = state?.challenge;
  return (
    <Card>
      <CardHeader className="flex flex-row items-center justify-between space-y-0 pb-2">
        <CardTitle className="flex items-center gap-2 text-sm">
          <Globe className="h-4 w-4" /> Shared browser
          {streaming === "live" && <Badge variant="secondary" className="h-5 text-[10px]">live</Badge>}
          {streaming === "connecting" && <Loader2 className="h-3.5 w-3.5 animate-spin" />}
          {state?.lock ? (
            <Badge className="h-5 bg-amber-500 text-[10px] text-black">
              <Lock className="mr-1 h-3 w-3" /> {holding ? "you hold it" : `held by ${state.lock.holder}`}
            </Badge>
          ) : state?.agent_busy ? (
            <Badge variant="outline" className="h-5 text-[10px]">agent acting</Badge>
          ) : null}
        </CardTitle>
        <div className="flex items-center gap-2 text-xs text-muted-foreground">
          <span className="flex items-center gap-1" title="Viewers"><Eye className="h-3.5 w-3.5" />{state?.viewers ?? 0}</span>
          <Button size="sm" variant="ghost" className="h-7 w-7 p-0" onClick={refresh} aria-label="Refresh browser state">
            <RefreshCw className="h-3.5 w-3.5" />
          </Button>
        </div>
      </CardHeader>
      <CardContent className="space-y-2 text-xs">
        {!active && (
          <p className="text-muted-foreground">
            The agent has not opened its browser in this session yet. The live view appears after its first browser action.
          </p>
        )}
        {challenge && (
          <div className="flex items-start justify-between gap-2 rounded-md border border-amber-500/60 bg-amber-500/5 p-2">
            <p className="flex items-start gap-1">
              <ShieldAlert className="mt-0.5 h-3.5 w-3.5 shrink-0 text-amber-500" />
              <span>
                Human verification needed: {CHALLENGE_LABEL[challenge.kind] || challenge.kind}
                {challenge.provider ? ` (${challenge.provider})` : ""} at <span className="break-all">{challenge.url}</span>.
                The agent waits until you take over, complete it, and hand back.
              </span>
            </p>
            {!state?.lock && (
              <Button size="sm" className="h-7 shrink-0 px-2 text-xs" disabled={busy} onClick={takeOver}>
                <Hand className="mr-1 h-3.5 w-3.5" /> Take over
              </Button>
            )}
          </div>
        )}
        {active && (
          <>
            <div className="flex items-center gap-2">
              <span className="min-w-0 flex-1 truncate font-mono text-[11px] text-muted-foreground" title={state?.url}>
                {state?.url || "about:blank"}
              </span>
              {!state?.lock && (
                <Button size="sm" variant="secondary" className="h-7 px-2 text-xs" disabled={busy} onClick={takeOver}>
                  <Hand className="mr-1 h-3.5 w-3.5" /> Take over
                </Button>
              )}
              {holding && (
                <Button size="sm" className="h-7 px-2 text-xs" disabled={busy} onClick={handBack}>
                  <Undo2 className="mr-1 h-3.5 w-3.5" /> Hand back
                </Button>
              )}
            </div>
            <div
              tabIndex={holding ? 0 : -1}
              onKeyDown={onKey}
              onPaste={onPaste}
              className={`relative overflow-hidden rounded-md border bg-black outline-none ${holding ? "ring-2 ring-amber-500 focus:ring-amber-400" : ""}`}
              aria-label={holding ? "Shared browser: your input goes to the page" : "Shared browser live view"}
            >
              {/* eslint-disable-next-line @next/next/no-img-element */}
              <img
                ref={imgRef}
                alt="Live view of the agent's browser"
                className={`block w-full select-none ${hasFrame ? "" : "invisible"} ${holding ? "cursor-crosshair" : ""}`}
                style={{ aspectRatio: `${state?.viewport.width ?? 1280} / ${state?.viewport.height ?? 720}` }}
                draggable={false}
                onMouseDown={onMouse("down")}
                onMouseUp={onMouse("up")}
                onMouseMove={onMove}
                onWheel={onWheel}
                onContextMenu={(e) => holding && e.preventDefault()}
              />
              {!hasFrame && (
                <p className="absolute inset-0 flex items-center justify-center text-muted-foreground">
                  {streaming === "live" ? "Waiting for the first frame…" : "Connecting to the live view…"}
                </p>
              )}
            </div>
            {state?.lock && (
              <p className="text-muted-foreground">
                {holding
                  ? "Click the view to focus it, then type. The agent's browser actions are refused until you hand back. "
                  : `${state.lock.holder} is driving; the agent waits. `}
                Lock expires after {Math.round(state.lock.expires_in_seconds / 60)} min without input.
              </p>
            )}
            {heldByOther && <p className="text-muted-foreground">Only the holder can send input or hand back.</p>}
            {holding && (
              <div className="space-y-2">
                <div className="flex gap-2">
                  <Input value={navUrl} onChange={(e) => setNavUrl(e.target.value)} maxLength={4000}
                    placeholder={state?.allowed_origins[0] ? `${state.allowed_origins[0]}/…` : "https://…"}
                    className="h-8 text-xs" onKeyDown={(e) => { if (e.key === "Enter") navigate(); }} />
                  <Button size="sm" variant="secondary" className="h-8 px-2 text-xs" disabled={busy || !navUrl.trim()}
                    onClick={navigate}>Go</Button>
                </div>
                <Input value={note} onChange={(e) => setNote(e.target.value)} maxLength={1000} className="h-8 text-xs"
                  placeholder="Note for the agent on hand-back (optional; answers a waiting commander question), e.g. logged in as the test user" />
                <p className="text-muted-foreground">
                  In scope: {state?.allowed_origins.join(", ") || "none"}. Requests to other origins, and DELETE, are blocked.
                </p>
              </div>
            )}
            {(state?.history.length ?? 0) > 0 && (
              <details>
                <summary className="cursor-pointer text-muted-foreground">Browser control history</summary>
                <ul className="mt-1 space-y-0.5">
                  {state!.history.slice().reverse().map((h, i) => (
                    <li key={`${h.at}-${i}`} className="text-muted-foreground">
                      {new Date(h.at * 1000).toLocaleTimeString()} · {h.event.replace(/_/g, " ")} · {h.detail}
                    </li>
                  ))}
                </ul>
              </details>
            )}
          </>
        )}
      </CardContent>
    </Card>
  );
}
