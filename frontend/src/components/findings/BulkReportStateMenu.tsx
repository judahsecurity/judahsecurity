'use client';

/** Bulk disclosure/bounty state for the selected findings (f4a). */

import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from '@/components/ui/select';
import { useToast } from '@/hooks/use-toast';
import { useT, type MessageKey } from '@/i18n';
import { api, getApiErrorMessage } from '@/lib/api';

const STATES: { value: string; label: MessageKey }[] = [
  { value: 'none', label: 'findings.reportState.none' },
  { value: 'submitted', label: 'findings.reportState.submitted' },
  { value: 'accepted', label: 'findings.reportState.accepted' },
  { value: 'rejected', label: 'findings.reportState.rejected' },
  { value: 'duplicate', label: 'findings.reportState.duplicate' },
  { value: 'paid', label: 'findings.reportState.paid' },
];

export function BulkReportStateMenu({
  findingIds,
  disabled,
  onDone,
}: {
  findingIds: number[];
  disabled?: boolean;
  onDone?: () => void;
}) {
  const t = useT();
  const { toast } = useToast();

  const apply = async (state: string) => {
    try {
      const res = await api.bulkUpdateVulnerabilities({ vulnerability_ids: findingIds, report_state: state });
      toast({ title: t('findings.bulkReportStateDone', { count: res.report_state_changed ?? findingIds.length }) });
      onDone?.();
    } catch (err) {
      toast({ title: t('findings.bulkReportStateFailed'), description: getApiErrorMessage(err), variant: 'destructive' });
    }
  };

  return (
    <Select value="" onValueChange={apply} disabled={disabled || findingIds.length === 0}>
      <SelectTrigger className="h-8 w-36 text-xs"><SelectValue placeholder={t('findings.bulkReportState')} /></SelectTrigger>
      <SelectContent>
        {STATES.map((s) => <SelectItem key={s.value} value={s.value}>{t(s.label)}</SelectItem>)}
      </SelectContent>
    </Select>
  );
}
