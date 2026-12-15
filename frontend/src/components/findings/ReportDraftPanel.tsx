'use client';

// Reporter agent draft (f5): a Markdown report the reporter agent wrote from
// the finding and its bound evidence, for analyst review. The P56
// pre-submission review reads it unless it is discarded.

import { useEffect, useState } from 'react';
import { FileText, Loader2 } from 'lucide-react';
import { api, getApiErrorMessage, type ReportDraft } from '@/lib/api';
import { Badge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';
import { Textarea } from '@/components/ui/textarea';
import { useToast } from '@/hooks/use-toast';
import { useT } from '@/i18n';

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
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    api.getReportDraft(findingId).then((data) => {
      setDraft(data.report_draft);
      setText(data.report_draft?.markdown ?? '');
    }).catch(() => undefined);
  }, [findingId]);

  const run = async (action: () => Promise<{ report_draft: ReportDraft }>) => {
    setBusy(true);
    try {
      const data = await action();
      setDraft(data.report_draft);
      setText(data.report_draft.markdown);
    } catch (error) {
      toast({ title: t('reportDraft.failed'), description: getApiErrorMessage(error), variant: 'destructive' });
    } finally {
      setBusy(false);
    }
  };

  return (
    <details className="rounded-md border p-3" open={Boolean(draft && draft.status === 'draft')}>
      <summary className="cursor-pointer text-sm font-medium flex items-center gap-2">
        <FileText className="h-4 w-4" />{t('reportDraft.title')}
        {draft && <Badge variant={draft.status === 'accepted' ? 'default' : 'outline'}>{t(STATUS_KEY[draft.status])}</Badge>}
      </summary>
      <div className="space-y-2 pt-2">
        {!draft && <p className="text-xs text-muted-foreground">{t('reportDraft.none')}</p>}
        {draft && (
          <>
            <p className="text-xs text-muted-foreground">
              {t('reportDraft.meta', { model: draft.model || '?', by: draft.created_by || '?' })}
            </p>
            <Textarea className="font-mono text-xs min-h-[240px]" value={text} readOnly={!canEdit}
              onChange={(e) => setText(e.target.value)} />
          </>
        )}
        {canEdit && (
          <div className="flex flex-wrap gap-2">
            <Button size="sm" variant="outline" disabled={busy} onClick={() => run(() => api.writeReportDraft(findingId))}>
              {busy && <Loader2 className="h-4 w-4 mr-2 animate-spin" />}{draft ? t('reportDraft.rewrite') : t('reportDraft.write')}
            </Button>
            {draft && (
              <>
                <Button size="sm" disabled={busy || text === draft.markdown}
                  onClick={() => run(() => api.updateReportDraft(findingId, { markdown: text }))}>{t('common.save')}</Button>
                <Button size="sm" variant="outline" disabled={busy}
                  onClick={() => run(() => api.updateReportDraft(findingId, { markdown: text, status: 'accepted' }))}>{t('reportDraft.accept')}</Button>
                <Button size="sm" variant="ghost" disabled={busy}
                  onClick={() => run(() => api.updateReportDraft(findingId, { status: 'discarded' }))}>{t('reportDraft.discard')}</Button>
              </>
            )}
          </div>
        )}
      </div>
    </details>
  );
}
