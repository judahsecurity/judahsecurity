'use client';

import { useEffect, useState } from 'react';
import Link from 'next/link';
import { XOctagon } from 'lucide-react';
import { api, type EmergencyStopState } from '@/lib/api';
import { useI18n } from '@/i18n';
import { formatDate } from '@/lib/utils';

/** Red bar on every page while the organization's emergency stop is engaged. */
export function EmergencyStopBanner() {
  const { t } = useI18n();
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
      <span className="font-semibold">{t('emergencyStopBanner.emergencyStopEngaged')}</span>
      <span className="truncate">
        {t('emergencyStopBanner.noAgentRunsOrSandbox')}
        {state.engaged_by && state.engaged_at
          ? ' ' + t('emergencyStopBanner.engagedByAt', { who: state.engaged_by, when: formatDate(state.engaged_at) })
          : state.engaged_by
          ? ' ' + t('emergencyStopBanner.engagedBy', { who: state.engaged_by })
          : state.engaged_at
          ? ' ' + t('emergencyStopBanner.engagedAt', { when: formatDate(state.engaged_at) })
          : ''}
        {state.reason ? `: ${state.reason}` : '.'}
      </span>
      <Link href="/settings/sandbox" className="ml-auto shrink-0 underline underline-offset-2">
        {t('settings.sandbox.title')}
      </Link>
    </div>
  );
}
