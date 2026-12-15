'use client';

/**
 * Extra actions for the run sidebar's batch bar (f4a): set the category of
 * the selected runs, and archive them (admin; the server checks the role).
 */

import { Archive } from 'lucide-react';
import { Button } from '@/components/ui/button';
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from '@/components/ui/select';
import { useToast } from '@/hooks/use-toast';
import { useT } from '@/i18n';
import { api, getApiErrorMessage, type RunCategory } from '@/lib/api';

export function BatchRunActions({
  sessionIds,
  categories,
  onDone,
}: {
  sessionIds: string[];
  categories: RunCategory[];
  onDone: () => void;
}) {
  const t = useT();
  const { toast } = useToast();
  const fail = (err: unknown) =>
    toast({ title: t('runBatch.failed'), description: getApiErrorMessage(err), variant: 'destructive' });

  const setCategory = async (value: string) => {
    try {
      const res = await api.batchSetRunCategory(sessionIds, value === 'none' ? null : Number(value));
      toast({ title: t('runBatch.categorySet', { count: res.updated.length }) });
      onDone();
    } catch (err) {
      fail(err);
    }
  };

  const archive = async () => {
    try {
      const res = await api.batchArchiveRuns({ session_ids: sessionIds });
      toast({
        title: t('runBatch.archived', { count: res.archived.length }),
        description: res.skipped.concat(res.failed.map((f) => ({ session_id: f.session_id, reason: f.error })))
          .slice(0, 3).map((s) => `${s.session_id.slice(0, 8)}: ${s.reason}`).join('; ') || undefined,
      });
      onDone();
    } catch (err) {
      fail(err);
    }
  };

  return (
    <>
      {categories.length > 0 && (
        <Select onValueChange={setCategory}>
          <SelectTrigger className="h-6 w-24 px-2 text-[11px]"><SelectValue placeholder={t('runBatch.category')} /></SelectTrigger>
          <SelectContent>
            <SelectItem value="none">{t('runBatch.noCategory')}</SelectItem>
            {categories.map((c) => <SelectItem key={c.id} value={String(c.id)}>{c.name}</SelectItem>)}
          </SelectContent>
        </Select>
      )}
      <Button variant="outline" size="sm" className="h-6 px-2 text-[11px]" onClick={archive} title={t('runBatch.archive')}>
        <Archive className="h-3 w-3" />
      </Button>
    </>
  );
}
