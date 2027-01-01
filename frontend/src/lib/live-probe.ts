import { api } from '@/lib/api';

const POLL_MS = 3000;
const MAX_WAIT_MS = 15 * 60 * 1000;

export interface ProbeNotice {
  title: string;
  description: string;
  variant?: 'destructive';
}

const sleep = (ms: number, signal: AbortSignal) =>
  new Promise<void>((resolve) => {
    if (signal.aborted) return resolve();
    const timer = setTimeout(resolve, ms);
    signal.addEventListener('abort', () => { clearTimeout(timer); resolve(); }, { once: true });
  });

/**
 * Queue a live probe and follow its scan until it ends. `notify` gets each
 * message for the user. Resolves true when asset data changed and should be
 * reloaded. Aborting stops the following, not the scan.
 */
export async function runLiveProbe(
  organizationId: number,
  notify: (notice: ProbeNotice) => void,
  signal: AbortSignal,
): Promise<boolean> {
  const { data: queued } = await api.post('/assets/probe-live', undefined, {
    params: { organization_id: organizationId, limit: 500 },
  });
  if (signal.aborted) return false;
  if (!queued.scan_id) {
    notify({ title: 'Nothing to probe', description: queued.message });
    return false;
  }
  notify({
    title: queued.already_running ? 'Live probe already running' : 'Live probe started',
    description: `${queued.message} You can keep working.`,
  });

  const deadline = Date.now() + MAX_WAIT_MS;
  while (Date.now() < deadline) {
    await sleep(POLL_MS, signal);
    if (signal.aborted) return false;
    let scan;
    try {
      scan = await api.getScan(queued.scan_id);
    } catch {
      continue; // a missed poll does not mean the scan failed
    }
    if (signal.aborted) return false;
    if (scan.status === 'completed') {
      notify({
        title: 'Live probe complete',
        description: `Probed ${scan.results?.targets ?? 0} assets. ${scan.results?.live ?? 0} are live.`,
      });
      return true;
    }
    if (scan.status === 'failed' || scan.status === 'cancelled') {
      notify({
        title: `Live probe ${scan.status}`,
        description: scan.error_message || 'Assets checked before it stopped were updated.',
        variant: 'destructive',
      });
      return true;
    }
  }
  notify({
    title: 'Live probe still running',
    description: 'It is taking longer than usual. Follow it on the Scans page.',
  });
  return false;
}
