'use client';

/**
 * Run concurrency queue (f4a): running count against the org limit, queued
 * launches with their position (analysts can cancel), and the admin dialog
 * for `max_running_runs`.
 */

import { useCallback, useEffect, useState } from 'react';
import { ListOrdered, Settings2, X } from 'lucide-react';
import { Badge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card';
import {
  Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle,
} from '@/components/ui/dialog';
import { Input } from '@/components/ui/input';
import { Label } from '@/components/ui/label';
import { useToast } from '@/hooks/use-toast';
import { useT } from '@/i18n';
import { api, getApiErrorMessage, type RunQueueSettings, type RunQueueState } from '@/lib/api';

export function RunQueueCard({ refreshMs = 10000 }: { refreshMs?: number }) {
  const t = useT();
  const { toast } = useToast();
  const [state, setState] = useState<RunQueueState | null>(null);
  const [settings, setSettings] = useState<RunQueueSettings | null>(null);
  const [open, setOpen] = useState(false);
  const [limit, setLimit] = useState('0');
  const [busy, setBusy] = useState(false);

  const load = useCallback(async () => {
    try {
      setState(await api.getRunQueue());
    } catch (err) {
      setState(null);
      if (open) toast({ title: t('runQueue.loadFailed'), description: getApiErrorMessage(err), variant: 'destructive' });
    }
  }, [open, t, toast]);

  useEffect(() => {
    load();
    const timer = setInterval(load, refreshMs);
    return () => clearInterval(timer);
  }, [load, refreshMs]);

  const openSettings = async () => {
    try {
      const value = await api.getRunQueueSettings();
      setSettings(value);
      setLimit(String(value.max_running_runs));
      setOpen(true);
    } catch (err) {
      toast({ title: t('runQueue.loadFailed'), description: getApiErrorMessage(err), variant: 'destructive' });
    }
  };

  const save = async () => {
    setBusy(true);
    try {
      setSettings(await api.updateRunQueueSettings(Number(limit)));
      toast({ title: t('runQueue.saved') });
      setOpen(false);
      load();
    } catch (err) {
      toast({ title: t('runQueue.saveFailed'), description: getApiErrorMessage(err), variant: 'destructive' });
    } finally {
      setBusy(false);
    }
  };

  const cancel = async (id: number) => {
    try {
      await api.cancelQueuedRun(id);
      toast({ title: t('runQueue.cancelled') });
      load();
    } catch (err) {
      toast({ title: t('runQueue.cancelFailed'), description: getApiErrorMessage(err), variant: 'destructive' });
    }
  };

  const limitValid = /^\d+$/.test(limit) && Number(limit) <= 1000;

  return (
    <Card>
      <CardHeader>
        <CardTitle className="flex items-center gap-2">
          <ListOrdered className="h-5 w-5" /> {t('runQueue.title')}
          <Button variant="ghost" size="sm" className="ml-auto h-7" onClick={openSettings}>
            <Settings2 className="h-4 w-4 mr-1" /> {t('runQueue.settings')}
          </Button>
        </CardTitle>
        <CardDescription>{t('runQueue.description')}</CardDescription>
      </CardHeader>
      <CardContent className="space-y-2 text-xs">
        {state && (
          <div className="flex flex-wrap items-center gap-2">
            <Badge variant="secondary">{t('runQueue.running', { running: state.running })}</Badge>
            <Badge variant="outline">
              {state.max_running_runs ? t('runQueue.limit', { limit: state.max_running_runs }) : t('runQueue.noLimit')}
            </Badge>
            {state.global_cap > 0 && <Badge variant="outline">{t('runQueue.globalLimit', { limit: state.global_cap })}</Badge>}
            {state.halted && <Badge variant="destructive">{t('runQueue.halted')}</Badge>}
          </div>
        )}
        {state && state.queued.length === 0 && <p className="text-muted-foreground">{t('runQueue.empty')}</p>}
        {state?.queued.map((entry) => (
          <div key={entry.id} className="flex items-center gap-2 rounded-md border p-2">
            <Badge variant="outline">{t('runQueue.position', { position: entry.position ?? '?' })}</Badge>
            <Badge variant="secondary">{entry.kind}</Badge>
            <a className="font-mono hover:underline" href={`/agent?session=${encodeURIComponent(entry.session_id)}`}>
              {entry.session_id.slice(0, 8)}
            </a>
            <span className="flex-1 truncate text-muted-foreground">{entry.objective_preview}</span>
            <Button variant="ghost" size="sm" className="h-6 px-2" onClick={() => cancel(entry.id)}>
              <X className="h-3 w-3 mr-1" /> {t('runQueue.cancel')}
            </Button>
          </div>
        ))}
        {state && state.recent.length > 0 && (
          <details>
            <summary className="cursor-pointer text-muted-foreground">{t('runQueue.recent')}</summary>
            <div className="mt-1 space-y-1">
              {state.recent.map((entry) => (
                <div key={entry.id} className="flex items-center gap-2">
                  <Badge variant="outline" className="text-[10px]">{entry.status}</Badge>
                  <span className="font-mono">{entry.session_id.slice(0, 8)}</span>
                  <span className="truncate text-muted-foreground">{entry.kind}{entry.reason ? ` · ${entry.reason}` : ''}</span>
                </div>
              ))}
            </div>
          </details>
        )}
      </CardContent>

      <Dialog open={open} onOpenChange={setOpen}>
        <DialogContent>
          <DialogHeader>
            <DialogTitle>{t('runQueue.settingsTitle')}</DialogTitle>
            <DialogDescription>{t('runQueue.settingsDescription')}</DialogDescription>
          </DialogHeader>
          <div className="space-y-2">
            <Label htmlFor="max-running-runs">{t('runQueue.maxRunning')}</Label>
            <Input id="max-running-runs" type="number" min={0} max={1000} value={limit}
              onChange={(e) => setLimit(e.target.value)} />
            {settings && settings.global_cap > 0 && (
              <p className="text-xs text-muted-foreground">{t('runQueue.globalLimit', { limit: settings.global_cap })}</p>
            )}
            {settings && !settings.worker_enabled && <Badge variant="outline">{t('runQueue.workerOff')}</Badge>}
          </div>
          <DialogFooter>
            <Button disabled={busy || !limitValid} onClick={save}>{t('runQueue.save')}</Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </Card>
  );
}
