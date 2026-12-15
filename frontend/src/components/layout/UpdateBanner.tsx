'use client';

import { useEffect, useState } from 'react';
import { ArrowUpCircle, X } from 'lucide-react';
import { api, type UpdateCheckStatus } from '@/lib/api';
import { useT } from '@/i18n';

const DISMISS_KEY = 'update-banner-dismissed';

/**
 * Admin-only notice of a newer release. The backend check is opt-in
 * (UPDATE_CHECK_ENABLED) and cached for 24 hours; when it is off this
 * renders nothing.
 */
export function UpdateBanner() {
  const t = useT();
  const [status, setStatus] = useState<UpdateCheckStatus | null>(null);
  const [dismissed, setDismissed] = useState<string | null>(null);

  useEffect(() => {
    setDismissed(typeof window !== 'undefined' ? window.localStorage.getItem(DISMISS_KEY) : null);
    api.getUpdateCheck().then(setStatus).catch(() => setStatus(null));
  }, []);

  if (!status?.enabled || !status.update_available || dismissed === status.latest) return null;

  return (
    <div className="flex items-center gap-3 border-b border-primary/30 bg-primary/10 px-4 py-2 text-sm">
      <ArrowUpCircle className="h-4 w-4 text-primary shrink-0" />
      <span>
        {t('shell.updateAvailable', { latest: status.latest, current: status.current })}
        {status.release_url && (
          <> <a className="underline" href={status.release_url} target="_blank" rel="noopener noreferrer">{t('shell.releaseNotes')}</a></>
        )}
      </span>
      <button
        type="button"
        className="ml-auto text-muted-foreground hover:text-foreground"
        aria-label={t('common.dismiss')}
        onClick={() => { window.localStorage.setItem(DISMISS_KEY, status.latest); setDismissed(status.latest); }}
      >
        <X className="h-4 w-4" />
      </button>
    </div>
  );
}
