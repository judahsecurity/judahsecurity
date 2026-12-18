'use client';

// Reporter agent draft (f5): a Markdown report the reporter agent wrote from
// the finding and its bound evidence, for analyst review. The P56
// pre-submission review reads it unless it is discarded; an accepted draft is
// used by the findings export and the reports (q4).
//
// q4: the draft is shown rendered (SafeMarkdown: escaped, no raw HTML) with an
// edit mode, and is marked out of date when the finding's evidence changed
// after it was written.

import { useEffect, useRef, useState } from 'react';
import { AlertTriangle, FileText, Loader2 } from 'lucide-react';
import { api, getApiErrorMessage, type ReportDraft } from '@/lib/api';
import { Badge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';
import { Textarea } from '@/components/ui/textarea';
import { useToast } from '@/hooks/use-toast';
import { useT } from '@/i18n';
import { SafeMarkdown } from './SafeMarkdown';

const STATUS_KEY = {
  draft: 'reportDraft.status.draft',
  accepted: 'reportDraft.status.accepted',
  discarded: 'reportDraft.status.discarded',
} as const;

export function ReportDraftPanel({ findingId, canEdit }: { findingId: number; canEdit: boolean }) {
  const t = useT();
  const { toast } = useToast();
  const [draft, setDraft] = useState<ReportDraft | null>(null);
  const [text, setText] = useState('');
  const [editing, setEditing] = useState(false);
  const [busy, setBusy] = useState(false);
  const current = useRef(findingId);

  useEffect(() => {
    current.current = findingId;
    setDraft(null); setText(''); setEditing(false);
    api.getReportDraft(findingId).then((data) => {
      // A slow answer for a finding the user already left is ignored.
      if (current.current !== findingId) return;
      setDraft(data.report_draft);
      setText(data.report_draft?.markdown ?? '');
    }).catch(() => undefined);
  }, [findingId]);

  const run = async (action: () => Promise<{ report_draft: ReportDraft }>, after?: () => void) => {
    setBusy(true);
    try {
      const data = await action();
      if (current.current !== findingId) return;
      setDraft(data.report_draft);
      setText(data.report_draft?.markdown ?? '');
      after?.();
    } catch (error) {
      toast({ title: t('reportDraft.failed'), description: getApiErrorMessage(error), variant: 'destructive' });
    } finally {
      setBusy(false);
    }
  };

  const statusKey = draft ? STATUS_KEY[draft.status as keyof typeof STATUS_KEY] : undefined;
  const changed = Boolean(draft && text !== draft.markdown);

  return (
    <details className="rounded-md border p-3" open={Boolean(draft && (draft.status === 'draft' || draft.stale))}>
      <summary className="cursor-pointer text-sm font-medium flex items-center gap-2">
        <FileText className="h-4 w-4" />{t('reportDraft.title')}
        {statusKey && <Badge variant={draft?.status === 'accepted' ? 'default' : 'outline'}>{t(statusKey)}</Badge>}
        {draft?.stale && <Badge variant="destructive">{t('reportDraft.staleBadge')}</Badge>}
      </summary>
      <div className="space-y-2 pt-2">
        {!draft && <p className="text-xs text-muted-foreground">{t('reportDraft.none')}</p>}
        {draft && (
          <>
            <p className="text-xs text-muted-foreground">
              {t('reportDraft.meta', { model: draft.model || '?', by: draft.created_by || '?' })}
            </p>
            {draft.stale && (
              <div role="alert" className="flex items-start gap-2 rounded-md border border-amber-500/50 bg-amber-500/10 p-2 text-xs">
                <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-amber-600" />
                <div className="space-y-2">
                  <p>{t('reportDraft.stale')}</p>
                  {canEdit && (
                    <Button size="sm" variant="outline" disabled={busy}
                      onClick={() => run(() => api.updateReportDraft(findingId, { acknowledge_evidence: true }))}>
                      {t('reportDraft.markChecked')}
                    </Button>
                  )}
                </div>
              </div>
            )}
            {editing && canEdit ? (
              <Textarea className="font-mono text-xs min-h-[240px]" value={text} aria-label={t('reportDraft.title')}
                onChange={(e) => setText(e.target.value)} />
            ) : draft.markdown?.trim() ? (
              <div className="max-h-[480px] overflow-auto rounded-md border p-3">
                <SafeMarkdown markdown={draft.markdown} />
              </div>
            ) : (
              <p className="text-xs text-muted-foreground">{t('reportDraft.empty')}</p>
            )}
          </>
        )}
        {canEdit && (
          <div className="flex flex-wrap gap-2">
            <Button size="sm" variant="outline" disabled={busy || editing} onClick={() => run(() => api.writeReportDraft(findingId))}>
              {busy && <Loader2 className="h-4 w-4 mr-2 animate-spin" />}{draft ? t('reportDraft.rewrite') : t('reportDraft.write')}
            </Button>
            {draft && !editing && (
              <>
                <Button size="sm" variant="outline" disabled={busy} onClick={() => { setText(draft.markdown ?? ''); setEditing(true); }}>
                  {t('common.edit')}
                </Button>
                {draft.status !== 'accepted' && (
                  <Button size="sm" disabled={busy || !draft.markdown?.trim()}
                    onClick={() => run(() => api.updateReportDraft(findingId, { status: 'accepted' }))}>{t('reportDraft.accept')}</Button>
                )}
                {draft.status !== 'discarded' && (
                  <Button size="sm" variant="ghost" disabled={busy}
                    onClick={() => run(() => api.updateReportDraft(findingId, { status: 'discarded' }))}>{t('reportDraft.discard')}</Button>
                )}
              </>
            )}
            {draft && editing && (
              <>
                <Button size="sm" disabled={busy || !changed || !text.trim()}
                  onClick={() => run(() => api.updateReportDraft(findingId, { markdown: text }), () => setEditing(false))}>{t('common.save')}</Button>
                <Button size="sm" variant="outline" disabled={busy || !text.trim()}
                  onClick={() => run(() => api.updateReportDraft(findingId, { markdown: text, status: 'accepted' }), () => setEditing(false))}>
                  {t('reportDraft.saveAndAccept')}
                </Button>
                <Button size="sm" variant="ghost" disabled={busy} onClick={() => { setText(draft.markdown ?? ''); setEditing(false); }}>
                  {t('common.cancel')}
                </Button>
              </>
            )}
          </div>
        )}
      </div>
    </details>
  );
}
