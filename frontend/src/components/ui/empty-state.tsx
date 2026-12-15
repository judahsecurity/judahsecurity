'use client';

import type { ReactNode } from 'react';
import type { LucideIcon } from 'lucide-react';
import { cn } from '@/lib/utils';
import { useT } from '@/i18n';

interface EmptyStateProps {
  icon?: LucideIcon;
  /** Already-translated title; defaults to the generic "nothing to show" text. */
  title?: ReactNode;
  hint?: ReactNode;
  action?: ReactNode;
  className?: string;
}

export function EmptyState({ icon: Icon, title, hint, action, className }: EmptyStateProps) {
  const t = useT();
  return (
    <div className={cn('flex flex-col items-center justify-center py-6 text-center text-muted-foreground', className)}>
      {Icon && <Icon className="mb-3 h-10 w-10 opacity-50" />}
      <p className="text-sm">{title ?? t('common.noResults')}</p>
      {hint && <p className="mt-1 text-xs">{hint}</p>}
      {action && <div className="mt-3">{action}</div>}
    </div>
  );
}
