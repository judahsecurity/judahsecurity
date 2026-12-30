"use client";

import { useCallback, useEffect, useRef, useState } from "react";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { api, type DavidBrowserFrame } from "@/lib/api";

/** What a David worker asks the person at the page to do. */
export interface DavidBrowserAsk {
  url: string;
  reason: string;
  name: string;
  account: string;
}

type PageEvent = Record<string, unknown>;

const SPECIAL = new Set(["Enter", "Tab", "Backspace", "Delete", "Escape", "ArrowLeft", "ArrowRight",
  "ArrowUp", "ArrowDown", "Home", "End", "PageUp", "PageDown"]);
/** Time between two pictures while nothing is typed or clicked. */
const IDLE_MS = 900;

function errorText(err: unknown) {
  const detail = (err as { response?: { data?: { detail?: unknown } } })?.response?.data?.detail;
  return typeof detail === "string" ? detail : "The request failed";
}

/**
 * The browser of David's sandbox, driven by the person at this page: for a
 * second factor, a CAPTCHA, or a password David must not see. Input goes to
 * the browser and nowhere else; at the end David keeps the session as a test
 * account, in memory only.
 */
export function DavidBrowserPanel({ sessionId, ask, target, onDone }: {
  sessionId: string;
  ask: DavidBrowserAsk | null;
  target: string;
  onDone: () => void;
}) {
  const [url, setUrl] = useState(ask?.url ?? (target ? `https://${target.replace(/^https?:\/\//, "")}` : ""));
  const [hosts, setHosts] = useState("");
  const [name, setName] = useState(ask?.name ?? "");
  const [account, setAccount] = useState(ask?.account.includes("@") ? ask.account : "");
  const [open, setOpen] = useState(false);
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState("");
  const [frame, setFrame] = useState<DavidBrowserFrame | null>(null);
  const events = useRef<PageEvent[]>([]);
  const wake = useRef<() => void>(() => {});
  const pressed = useRef(false);

  // One request at a time: what was typed since the last one, then a picture.
  useEffect(() => {
    if (!open) return;
    let active = true;
    const loop = async () => {
      while (active) {
        const batch = events.current.splice(0, 50);
        try {
          const next = await api.davidBrowser<DavidBrowserFrame>(sessionId, { action: "input", events: batch });
          if (!active) return;
          setFrame((old) => ({ ...next, image: next.image ?? old?.image }));
        } catch (err) {
          if (!active) return;
          setMessage(errorText(err));
          setOpen(false);
          setFrame(null);
          return;
        }
        if (!events.current.length) {
          await new Promise<void>((resolve) => {
            const timer = setTimeout(resolve, IDLE_MS);
            wake.current = () => { clearTimeout(timer); resolve(); };
          });
        }
      }
    };
    void loop();
    return () => { active = false; wake.current(); };
  }, [open, sessionId]);

  const push = useCallback((event: PageEvent) => {
    const last = events.current[events.current.length - 1];
    if (event.type === "text" && last?.type === "text") last.text = `${last.text}${event.text}`;
    else if (event.type === "move" && last?.type === "move") events.current[events.current.length - 1] = event;
    else events.current.push(event);
    wake.current();
  }, []);

  const start = async (extra: string[] = []) => {
    setBusy(true);
    setMessage("");
    const listed = [...hosts.split(/[\s,]+/).filter(Boolean), ...extra];
    try {
      setOpen(false);
      setFrame(null);
      await api.davidBrowser(sessionId, { action: "start", url: url.trim(), sign_in_hosts: Array.from(new Set(listed)) });
      setHosts(Array.from(new Set(listed)).join(" "));
      setOpen(true);
    } catch (err) {
      setMessage(errorText(err));
    } finally {
      setBusy(false);
    }
  };

  const finish = async (save: boolean) => {
    setBusy(true);
    setMessage("");
    try {
      if (save) await api.davidBrowser(sessionId, { action: "save", name: name.trim(), account: account.trim() });
      else await api.davidBrowser(sessionId, { action: "close" });
      setOpen(false);
      onDone();
    } catch (err) {
      setMessage(errorText(err));
      if (save) setOpen(false);
    } finally {
      setBusy(false);
    }
  };

  const at = (e: { clientX: number; clientY: number; currentTarget: Element }) => {
    const box = e.currentTarget.getBoundingClientRect();
    return {
      x: ((e.clientX - box.left) / box.width) * (frame?.width ?? 1200),
      y: ((e.clientY - box.top) / box.height) * (frame?.height ?? 760),
    };
  };

  const blocked = frame?.blocked ?? [];

  return (
    <section aria-label="David live browser" className="space-y-3 rounded-lg border border-border bg-card p-3 text-xs">
      <div className="flex items-start justify-between gap-3">
        <div>
          <h3 className="text-sm font-medium">{ask ? "David needs you to sign in" : "Sign in for David"}</h3>
          <p className="text-muted-foreground">
            {ask?.reason ? `${ask.reason} ` : ""}
            David keeps the session for this run only. It does not see what you type, and neither do its models.
          </p>
        </div>
        <Button size="sm" variant="ghost" disabled={busy} onClick={() => finish(false)}>
          {ask ? "Decline" : "Close"}
        </Button>
      </div>

      {!open && (
        <form className="grid gap-2 sm:grid-cols-[1fr_1fr_auto] sm:items-end"
              onSubmit={(e) => { e.preventDefault(); void start(); }}>
          <div>
            <Label htmlFor="david-browser-url">Sign-in page</Label>
            <Input id="david-browser-url" value={url} onChange={(e) => setUrl(e.target.value)}
                   placeholder="https://app.example.com/login" />
          </div>
          <div>
            <Label htmlFor="david-browser-hosts">Sign-in service hosts (optional)</Label>
            <Input id="david-browser-hosts" value={hosts} onChange={(e) => setHosts(e.target.value)}
                   placeholder="login.microsoftonline.com" />
          </div>
          <Button size="sm" type="submit" disabled={busy || !url.trim()}>
            {busy ? "Opening…" : "Open browser"}
          </Button>
        </form>
      )}

      {open && (
        <>
          <div className="flex items-center gap-2">
            <Button size="sm" variant="outline" onClick={() => push({ type: "back" })}>Back</Button>
            <span className="min-w-0 flex-1 truncate rounded bg-muted px-2 py-1 font-mono" title={frame?.url}>
              {frame?.url || "Loading…"}
            </span>
          </div>
          {blocked.length > 0 && (
            <div className="flex flex-wrap items-center gap-2 rounded border border-border p-2">
              <span className="min-w-0 flex-1">
                Not loaded, because out of scope: <span className="font-mono">{blocked.join(", ")}</span>
              </span>
              {blocked.slice(0, 4).map((h) => (
                <Button key={h} size="sm" variant="outline" disabled={busy} onClick={() => start([h])}>
                  Allow {h} and reopen
                </Button>
              ))}
            </div>
          )}
          <div
            role="application"
            aria-label="Live page. Click it, then type."
            tabIndex={0}
            className="overflow-hidden rounded border border-border bg-muted focus:outline-none focus:ring-2 focus:ring-ring"
            style={{ aspectRatio: `${frame?.width ?? 1200} / ${frame?.height ?? 760}` }}
            onPointerDown={(e) => {
              pressed.current = true;
              e.currentTarget.setPointerCapture(e.pointerId);
              push({ type: "down", ...at(e) });
            }}
            onPointerMove={(e) => { if (pressed.current) push({ type: "move", ...at(e) }); }}
            onPointerUp={(e) => { pressed.current = false; push({ type: "up", ...at(e) }); }}
            onWheel={(e) => push({ type: "scroll", dy: e.deltaY, ...at(e) })}
            onPaste={(e) => { e.preventDefault(); push({ type: "text", text: e.clipboardData.getData("text") }); }}
            onKeyDown={(e) => {
              if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "a") {
                e.preventDefault();
                push({ type: "key", key: "Control+a" });
              } else if (e.ctrlKey || e.metaKey) {
                return; // copy, paste and the browser's own shortcuts
              } else if (SPECIAL.has(e.key)) {
                e.preventDefault();
                push({ type: "key", key: e.key });
              } else if (e.key.length === 1) {
                e.preventDefault();
                push({ type: "text", text: e.key });
              }
            }}
          >
            {frame?.image && (
              // eslint-disable-next-line @next/next/no-img-element
              <img src={`data:image/jpeg;base64,${frame.image}`} alt={frame.title || "Live page"}
                   draggable={false} className="h-full w-full select-none" />
            )}
          </div>
          {frame?.note && <p className="text-muted-foreground">{frame.note}</p>}
          <form className="grid gap-2 sm:grid-cols-[1fr_1fr_auto] sm:items-end"
                onSubmit={(e) => { e.preventDefault(); void finish(true); }}>
            <div>
              <Label htmlFor="david-browser-name">Name for the account</Label>
              <Input id="david-browser-name" value={name} maxLength={32} placeholder="alice"
                     onChange={(e) => setName(e.target.value)} />
            </div>
            <div>
              <Label htmlFor="david-browser-account">Its email or user name</Label>
              <Input id="david-browser-account" value={account} maxLength={200} placeholder="alice@example.com"
                     onChange={(e) => setAccount(e.target.value)} />
            </div>
            <Button size="sm" type="submit" disabled={busy || !name.trim() || !account.trim()}>
              I am signed in
            </Button>
          </form>
        </>
      )}
      {message && <p role="status">{message}</p>}
    </section>
  );
}
