'use client';

import { Languages } from 'lucide-react';
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from '@/components/ui/select';
import { LOCALES, isLocale, useI18n } from '@/i18n';
import { cn } from '@/lib/utils';

interface LanguageSwitcherProps {
  className?: string;
  /** Icon-sized trigger for tight spots (sidebar footer, login corner). */
  compact?: boolean;
}

/** Locale picker. Each language is listed in its own name so anyone can find theirs. */
export function LanguageSwitcher({ className, compact }: LanguageSwitcherProps) {
  const { locale, setLocale, t } = useI18n();
  return (
    <Select value={locale} onValueChange={(value) => isLocale(value) && setLocale(value)}>
      <SelectTrigger
        aria-label={t('language.label')}
        title={t('language.label')}
        className={cn(compact ? 'h-8 w-auto gap-1.5 border-none bg-transparent px-2 text-xs' : 'w-64', className)}
      >
        <Languages className="h-4 w-4 shrink-0 text-muted-foreground" />
        <SelectValue />
      </SelectTrigger>
      <SelectContent>
        {LOCALES.map((l) => (
          <SelectItem key={l.code} value={l.code} lang={l.code}>
            {l.label}
          </SelectItem>
        ))}
      </SelectContent>
    </Select>
  );
}
