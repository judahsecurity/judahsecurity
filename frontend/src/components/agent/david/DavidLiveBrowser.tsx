'use client';

import { useCallback, useEffect, useRef, useState } from 'react';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { api, getApiErrorMessage } from '@/lib/api';

type BrowserStatus = Awaited<ReturnType<typeof api.getDavidBrowser>>;

const KEYS = ['Enter', 'Tab', 'Backspace', 'Escape'];

/**
 * Live view of a David run's browser. The operator watches what the agent
 * sees, takes over to solve a CAPTCHA or enter a one-time code, then hands it
 * back; the agent continues on the same page. What the operator types is sent
 * to the page only and is never recorded in the run.
 */
export function DavidLiveBrowser({ sessionId, onClose }: { sessionId: string; onClose?: () => void }) {
  const [status, setStatus] = useState<BrowserStatus | null>(null);
  const [image, setImage] = useState<string>('');
  const [text, setText] = useState('');
  const [url, setUrl] = useState('');
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);
  const imgRef = useRef<HTMLImageElement | null>(null);
  const lastUrl = useRef<string>('');

  const refresh = useCallback(async () => {
    try {
      const s = await api.getDavidBrowser(sessionId);
      setStatus(s);
      if (!s.running) return;
      const blob = await api.getDavidBrowserScreenshot(sessionId);
      const next = URL.createObjectURL(blob);
      if (lastUrl.current) URL.revokeObjectURL(lastUrl.current);
      lastUrl.current = next;
      setImage(next);
    } catch {
      // The browser may be busy or closed; the next poll retries.
    }
  }, [sessionId]);

  useEffect(() => {
    refresh();
    const timer = setInterval(refresh, 1500);
    return () => {
      clearInterval(timer);
      if (lastUrl.current) URL.revokeObjectURL(lastUrl.current);
    };
  }, [refresh]);

  const send = async (action: 'takeover' | 'handback' | 'input', events: Record<string, unknown>[] = []) => {
    setBusy(true);
    setError('');
    try {
      await api.controlDavidBrowser(sessionId, action, events);
      await refresh();
    } catch (err) {
      setError(getApiErrorMessage(err, 'The browser did not accept that.'));
    } finally {
      setBusy(false);
    }
  };

  const inControl = Boolean(status?.operator_control);
  const vw = status?.viewport?.width || 1280;
  const vh = status?.viewport?.height || 800;

  const onImageClick = (e: React.MouseEvent<HTMLImageElement>) => {
    if (!inControl || !imgRef.current) return;
    const rect = imgRef.current.getBoundingClientRect();
    const x = ((e.clientX - rect.left) / rect.width) * vw;
    const y = ((e.clientY - rect.top) / rect.height) * vh;
    send('input', [{ type: 'click', x, y }]);
  };

  return (
    <div className="space-y-1.5 rounded border border-sky-500/40 bg-background/60 p-2">
      <div className="flex items-center justify-between gap-2">
        <span className="truncate text-[11px] text-muted-foreground">
          Live browser{status?.url ? ` — ${status.url}` : ''}
          {status?.human_check ? ` — human check: ${status.human_check.replace(/_/g, ' ')}` : ''}
        </span>
        <div className="flex gap-1">
          {status?.running ? (
            inControl ? (
              <Button size="sm" className="h-6 px-2 text-[11px]" disabled={busy} onClick={() => send('handback')}>
                Hand back to David
              </Button>
            ) : (
              <Button size="sm" variant="outline" className="h-6 px-2 text-[11px]" disabled={busy}
                onClick={() => send('takeover')}>
                Take over
              </Button>
            )
          ) : null}
          {onClose ? (
            <Button size="sm" variant="ghost" className="h-6 px-2 text-[11px]" onClick={onClose}>Close</Button>
          ) : null}
        </div>
      </div>
      {!status ? (
        <div className="text-[11px] text-muted-foreground">Loading…</div>
      ) : !status.running ? (
        <div className="text-[11px] text-muted-foreground">
          {status.enabled === false ? 'The run browser is turned off on this deployment.' : 'This run has no open browser.'}
        </div>
      ) : (
        <>
          {image ? (
            // eslint-disable-next-line @next/next/no-img-element
            <img ref={imgRef} src={image} alt="The run's browser" onClick={onImageClick}
              className={`w-full rounded border border-border/50 ${inControl ? 'cursor-crosshair' : ''}`} />
          ) : null}
          {inControl ? (
            <div className="space-y-1">
              <div className="flex gap-1">
                <Input className="h-7 text-xs" value={text} placeholder="Type into the focused field (click it first)"
                  onChange={(e) => setText(e.target.value)} />
                <Button size="sm" variant="outline" className="h-7 px-2 text-[11px]" disabled={busy || !text}
                  onClick={() => { const t = text; setText(''); send('input', [{ type: 'type', text: t }]); }}>
                  Type
                </Button>
              </div>
              <div className="flex flex-wrap gap-1">
                {KEYS.map((k) => (
                  <Button key={k} size="sm" variant="outline" className="h-6 px-2 text-[11px]" disabled={busy}
                    onClick={() => send('input', [{ type: 'key', key: k }])}>{k}</Button>
                ))}
                <Button size="sm" variant="outline" className="h-6 px-2 text-[11px]" disabled={busy}
                  onClick={() => send('input', [{ type: 'scroll', dy: 400 }])}>Scroll</Button>
                <Button size="sm" variant="outline" className="h-6 px-2 text-[11px]" disabled={busy}
                  onClick={() => send('input', [{ type: 'back' }])}>Back</Button>
                <Button size="sm" variant="outline" className="h-6 px-2 text-[11px]" disabled={busy}
                  onClick={() => send('input', [{ type: 'reload' }])}>Reload</Button>
              </div>
              <div className="flex gap-1">
                <Input className="h-7 text-xs" value={url} placeholder="Go to an in-scope URL"
                  onChange={(e) => setUrl(e.target.value)} />
                <Button size="sm" variant="outline" className="h-7 px-2 text-[11px]" disabled={busy || !url.trim()}
                  onClick={() => send('input', [{ type: 'navigate', url: url.trim() }])}>Go</Button>
              </div>
              <div className="text-[10px] text-muted-foreground">
                Agents wait while you have control. Reload the page if a CAPTCHA widget did not load.
              </div>
            </div>
          ) : status.holder ? (
            <div className="text-[10px] text-muted-foreground">
              {status.held_for_operator ? 'Held for you by' : 'Driven by'} {status.holder_label || status.holder}
            </div>
          ) : null}
        </>
      )}
      {error ? <div className="text-[11px] text-red-400">{error}</div> : null}
    </div>
  );
}
