'use client';

import { Button } from '@/components/ui/button';
import { useI18n } from '@/i18n';
import { cn } from '@/lib/utils';

interface TablePaginationProps {
  /** Zero-based offset of the first row on this page. */
  offset: number;
  pageSize: number;
  total: number;
  onOffsetChange: (offset: number) => void;
  disabled?: boolean;
  className?: string;
}

/** Offset/limit pager with a localised "Showing x–y of n" summary. */
export function TablePagination({ offset, pageSize, total, onOffsetChange, disabled, className }: TablePaginationProps) {
  const { t, formatNumber } = useI18n();
  const from = total ? offset + 1 : 0;
  const to = Math.min(offset + pageSize, total);
  const page = Math.floor(offset / pageSize) + 1;
  const pages = Math.max(1, Math.ceil(total / pageSize));
  return (
    <div className={cn('flex items-center justify-between gap-2', className)}>
      <span className="text-sm text-muted-foreground">
        {t('pagination.range', { from: formatNumber(from), to: formatNumber(to), total: formatNumber(total) })}
      </span>
      <div className="flex items-center gap-2">
        <Button variant="outline" size="sm" disabled={disabled || offset === 0} onClick={() => onOffsetChange(Math.max(0, offset - pageSize))}>
          {t('common.previous')}
        </Button>
        <span className="text-sm">{t('pagination.pageOf', { page: formatNumber(page), pages: formatNumber(pages) })}</span>
        <Button variant="outline" size="sm" disabled={disabled || offset + pageSize >= total} onClick={() => onOffsetChange(offset + pageSize)}>
          {t('common.next')}
        </Button>
      </div>
    </div>
  );
}
