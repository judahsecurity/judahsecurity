'use client';

import { useEffect, useState } from 'react';
import Link from 'next/link';
import { XOctagon } from 'lucide-react';
import { api, type EmergencyStopState } from '@/lib/api';

/** Red bar on every page while the organization's emergency stop is engaged. */
export function EmergencyStopBanner() {
  const [state, setState] = useState<EmergencyStopState | null>(null);

  useEffect(() => {
    let cancelled = false;
    const load = () => {
      api.getEmergencyStop()
        .then((next) => { if (!cancelled) setState(next); })
        .catch(() => { /* not in an organization, or offline: show nothing */ });
    };
    load();
    const timer = window.setInterval(load, 30000);
    const onChange = () => load();
    window.addEventListener('prowl:emergency-stop', onChange);
    return () => {
      cancelled = true;
      window.clearInterval(timer);
      window.removeEventListener('prowl:emergency-stop', onChange);
    };
  }, []);

  if (!state?.engaged) return null;
  return (
    <div className="flex items-center gap-3 border-b border-red-500/40 bg-red-600/90 px-4 py-2 text-sm text-white"
         role="alert">
      <XOctagon className="h-4 w-4 shrink-0" />
      <span className="font-semibold">Emergency stop engaged.</span>
      <span className="truncate">
        No agent runs or sandbox jobs can start
        {state.engaged_by ? ` (by ${state.engaged_by}` : ''}
        {state.engaged_at ? ` at ${new Date(state.engaged_at).toLocaleString()}` : ''}
        {state.engaged_by ? ')' : ''}
        {state.reason ? `: ${state.reason}` : '.'}
      </span>
      <Link href="/settings/sandbox" className="ml-auto shrink-0 underline underline-offset-2">
        Sandbox safety
      </Link>
    </div>
  );
}
