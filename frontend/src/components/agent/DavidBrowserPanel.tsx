'use client';

import { useCallback, useEffect, useRef, useState } from 'react';
import type { KeyboardEvent, PointerEvent } from 'react';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import {
  Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle,
} from '@/components/ui/dialog';
import {
  api, getApiErrorMessage,
  type DavidBrowserAnswer, type DavidBrowserInput, type DavidBrowserOffer,
} from '@/lib/api';

const KEYS = new Set([
  'Enter', 'Tab', 'Escape', 'Backspace', 'Delete', 'Home', 'End', 'PageUp', 'PageDown',
  'ArrowLeft', 'ArrowRight', 'ArrowUp', 'ArrowDown',
]);
const INPUTS_AT_ONCE = 100;

/** Adds an input, joined with the one before where that changes nothing. */
function enqueue(queue: DavidBrowserInput[], next: DavidBrowserInput) {
  const last = queue[queue.length - 1];
  if (last?.do === 'text' && next.do === 'text') last.text += next.text;
  else if (last?.do === 'scroll' && next.do === 'scroll') last.dy += next.dy;
  else if (last?.do === 'move' && next.do === 'move' && !last.held && !next.held) queue[queue.length - 1] = next;
  else queue.push(next);
}

/**
 * Lets the operator sign a David test account in by hand (second factor,
 * CAPTCHA, a password they keep to themselves). Shows the sandbox's browser as
 * pictures and sends back mouse and keyboard. `event` is the run's latest
 * `david_takeover` event and only says that something changed.
 */
export function DavidBrowserPanel({ sessionId, event }: { sessionId: string; event: unknown }) {
  const [offers, setOffers] = useState<DavidBrowserOffer[]>([]);
  const [running, setRunning] = useState<string | null>(null);
  const [identity, setIdentity] = useState<string | null>(null);
  const [page, setPage] = useState<DavidBrowserAnswer | null>(null);
  const [address, setAddress] = useState('');
  const [text, setText] = useState('');
  const [error, setError] = useState('');
  const [message, setMessage] = useState('');
  const [busy, setBusy] = useState(false);
  const queue = useRef<DavidBrowserInput[]>([]);
  const wake = useRef<() => void>(() => {});
  const held = useRef(false);

  const learn = useCallback((s: DavidBrowserAnswer) => {
    if (s.offers) setOffers(s.offers);
    if (s.state === 'closed') {
      setRunning(null);
      setIdentity(null);
      if (s.message) setMessage(s.message);
    } else if (s.identity) setRunning(s.identity);
  }, []);

  useEffect(() => {
    let current = true;
    api.davidBrowser(sessionId, { action: 'status' })
      .then((s) => { if (current) learn(s); })
      // Not this user's run, or it is over.
      .catch(() => { if (current) { setOffers([]); setRunning(null); setIdentity(null); } });
    return () => { current = false; };
  }, [sessionId, event, learn]);

  const send = useCallback((input: DavidBrowserInput) => {
    enqueue(queue.current, input);
    wake.current();
  }, []);

  // One request at a time: what the person did, answered with the next picture.
  useEffect(() => {
    if (!identity || busy) return;
    let current = true;
    let failures = 0;
    const loop = async () => {
      while (current) {
        const inputs = queue.current.splice(0, INPUTS_AT_ONCE);
        try {
          const answer = await api.davidBrowser(sessionId, { action: 'act', inputs });
          if (!current) return;
          failures = 0;
          if (answer.state === 'closed') { learn(answer); return; }
          if (answer.frame) setPage(answer);
          setError(answer.problem || '');
        } catch (err) {
          if (!current) return;
          setError(getApiErrorMessage(err as Error));
          failures += 1;
          if (failures >= 5) { setIdentity(null); setMessage('The browser no longer answers.'); return; }
        }
        if (!queue.current.length) {
          await new Promise<void>((resolve) => {
            const timer = setTimeout(resolve, 600);
            wake.current = () => { clearTimeout(timer); resolve(); };
          });
        }
      }
    };
    loop();
    return () => { current = false; wake.current(); };
  }, [identity, busy, sessionId, learn]);

  const show = (name: string) => {
    queue.current = [];
    held.current = false;
    setPage(null); setError(''); setMessage(''); setAddress(''); setText('');
    setIdentity(name);
  };

  const open = async (name: string) => {
    setBusy(true);
    try {
      await api.davidBrowser(sessionId, { action: 'open', identity: name });
      setRunning(name);
      show(name);
    } catch (err) {
      setMessage(getApiErrorMessage(err as Error));
    } finally {
      setBusy(false);
    }
  };

  const close = async (keep: boolean) => {
    if (busy) return;
    setBusy(true);
    try {
      const s = await api.davidBrowser(sessionId, { action: 'close', keep });
      learn(s);
      if (s.state !== 'closed') setError('The browser has not ended yet. Try again.');
    } catch (err) {
      setError(getApiErrorMessage(err as Error));
    } finally {
      setBusy(false);
    }
  };

  const decline = (name: string) => {
    api.davidBrowser(sessionId, { action: 'decline', identity: name })
      .then(learn)
      .catch((err) => setMessage(getApiErrorMessage(err as Error)));
  };

  const at = (e: { clientX: number; clientY: number; currentTarget: Element }) => {
    const box = e.currentTarget.getBoundingClientRect();
    const part = (v: number, size: number) => Math.min(1, Math.max(0, size ? v / size : 0));
    return { x: part(e.clientX - box.left, box.width), y: part(e.clientY - box.top, box.height) };
  };

  const onPointerDown = (e: PointerEvent<HTMLDivElement>) => {
    if (e.button !== 0) return;
    e.currentTarget.setPointerCapture(e.pointerId);
    held.current = true;
    send({ do: 'down', ...at(e) });
  };
  const onPointerUp = (e: PointerEvent<HTMLDivElement>) => {
    if (!held.current) return;
    held.current = false;
    send({ do: 'up', ...at(e) });
  };

  const onKeyDown = (e: KeyboardEvent<HTMLDivElement>) => {
    // Shift+Tab leaves the picture, for people who use only the keyboard.
    if (e.key === 'Tab' && e.shiftKey) return;
    const shortcut = (e.ctrlKey || e.metaKey || e.altKey) && !e.getModifierState('AltGraph');
    if (shortcut) return;
    if (KEYS.has(e.key)) send({ do: 'key', key: e.key });
    else if ([...e.key].length === 1) send({ do: 'text', text: e.key });
    else return;
    e.preventDefault();
    e.stopPropagation();
  };

  const left = page?.seconds_left ?? 0;
  return (
    <>
      {!identity && (offers.length > 0 || running || message) && (
        <div className="mb-2 space-y-2 rounded-lg border bg-muted/40 p-3 text-xs">
          {running && !identity && (
            <div className="flex items-center gap-2">
              <span className="flex-1">The browser to sign <strong>{running}</strong> in is still open.</span>
              <Button size="sm" className="h-7 text-xs" onClick={() => show(running)}>Continue</Button>
            </div>
          )}
          {!running && offers.map((o) => (
            <div key={o.identity} className="flex items-center gap-2">
              <span className="min-w-0 flex-1 break-words">
                David needs you to sign <strong>{o.identity}</strong> in: {o.reason}
              </span>
              <Button size="sm" className="h-7 text-xs" disabled={busy} onClick={() => open(o.identity)}>Open browser</Button>
              <Button size="sm" variant="ghost" className="h-7 text-xs" disabled={busy} onClick={() => decline(o.identity)}>Skip</Button>
            </div>
          ))}
          {message && <p role="status" className="text-muted-foreground">{message}</p>}
        </div>
      )}
      <Dialog open={identity !== null} onOpenChange={(o) => { if (!o) close(false); }}>
        <DialogContent
          className="max-w-5xl"
          onEscapeKeyDown={(e) => e.preventDefault()}
          onInteractOutside={(e) => e.preventDefault()}
        >
          <DialogHeader>
            <DialogTitle>Sign {identity} in</DialogTitle>
            <DialogDescription>
              Click the picture and type. David keeps the session, not what you type.
              {page && ` ${Math.floor(left / 60)}:${String(left % 60).padStart(2, '0')} left.`}
            </DialogDescription>
          </DialogHeader>
          <form
            className="flex gap-2"
            onSubmit={(e) => { e.preventDefault(); if (address.trim()) send({ do: 'open', url: address.trim() }); setAddress(''); }}
          >
            <Button type="button" variant="outline" size="sm" onClick={() => send({ do: 'back' })}>Back</Button>
            <Input
              aria-label="Address"
              className="h-9 font-mono text-xs"
              placeholder={page?.url || 'Address'}
              value={address}
              onChange={(e) => setAddress(e.target.value)}
            />
          </form>
          <div className="flex min-h-[200px] items-center justify-center overflow-hidden rounded border bg-white">
            {page?.frame ? (
              <div
                role="application"
                aria-label="Browser. Shift+Tab leaves it."
                tabIndex={0}
                ref={(el) => { if (el && !el.dataset.focused) { el.dataset.focused = 'true'; el.focus(); } }}
                className="max-h-[60vh] cursor-default touch-none select-none outline-none ring-inset focus:ring-2 focus:ring-ring"
                onPointerDown={onPointerDown}
                onPointerMove={(e) => send({ do: 'move', ...at(e), held: held.current })}
                onPointerUp={onPointerUp}
                onPointerCancel={onPointerUp}
                onWheel={(e) => send({ do: 'scroll', ...at(e), dy: e.deltaY })}
                onKeyDown={onKeyDown}
                onPaste={(e) => { e.preventDefault(); const t = e.clipboardData.getData('text'); if (t) send({ do: 'text', text: t }); }}
              >
                {/* eslint-disable-next-line @next/next/no-img-element */}
                <img
                  src={`data:image/jpeg;base64,${page.frame}`}
                  alt={page.title || 'The page'}
                  draggable={false}
                  className="pointer-events-none block max-h-[60vh] w-auto max-w-full"
                />
              </div>
            ) : (
              <p className="text-sm text-neutral-600">Starting the browser…</p>
            )}
          </div>
          <form
            className="flex gap-2"
            onSubmit={(e) => { e.preventDefault(); if (text) send({ do: 'text', text }); setText(''); }}
          >
            <Input
              aria-label="Text to type into the page"
              type="password"
              autoComplete="off"
              className="h-9 text-xs"
              placeholder="On a phone: click a field in the picture, then type its text here"
              value={text}
              onChange={(e) => setText(e.target.value)}
            />
            <Button type="submit" variant="outline" size="sm" disabled={!text}>Type it</Button>
          </form>
          {error && <p role="alert" className="text-xs text-destructive">{error}</p>}
          <DialogFooter>
            <Button variant="outline" disabled={busy} onClick={() => close(false)}>Cancel</Button>
            <Button disabled={busy || !page} onClick={() => close(true)}>{busy ? 'Ending…' : 'Done, signed in'}</Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </>
  );
}
