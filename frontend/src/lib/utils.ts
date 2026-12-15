import { type ClassValue, clsx } from 'clsx';
import { twMerge } from 'tailwind-merge';
import type { Locale as DateFnsLocale } from 'date-fns';
import { de, enUS, es, fr, ja, ptBR, zhCN } from 'date-fns/locale';
import { getActiveLocale, intlLocale } from '@/i18n/core.mjs';

export function cn(...inputs: ClassValue[]) {
  return twMerge(clsx(inputs));
}

/** Intl tag for the active UI locale (works outside React). */
function activeIntlLocale(): string {
  return intlLocale(getActiveLocale());
}

const DATE_FNS_LOCALES: Record<string, DateFnsLocale> = {
  en: enUS,
  es,
  fr,
  de,
  'pt-BR': ptBR,
  ja,
  'zh-CN': zhCN,
};

/** date-fns locale for the active UI locale, for relative times such as "3 days ago". */
export function dateFnsLocale(): DateFnsLocale {
  return DATE_FNS_LOCALES[getActiveLocale()] ?? enUS;
}

export function formatDate(date: string | Date): string {
  return new Date(date).toLocaleDateString(activeIntlLocale(), {
    year: 'numeric',
    month: 'short',
    day: 'numeric',
    hour: '2-digit',
    minute: '2-digit',
  });
}

export function formatNumber(num: number): string {
  return new Intl.NumberFormat(activeIntlLocale()).format(num);
}

export function getSeverityColor(severity: string): string {
  const colors: Record<string, string> = {
    critical: 'text-red-500',
    high: 'text-orange-500',
    medium: 'text-yellow-500',
    low: 'text-green-500',
    info: 'text-blue-500',
  };
  return colors[severity.toLowerCase()] || 'text-gray-500';
}

export function getSeverityBgColor(severity: string): string {
  const colors: Record<string, string> = {
    critical: 'bg-red-600/20 border-red-600/30',
    high: 'bg-orange-600/20 border-orange-600/30',
    medium: 'bg-yellow-600/20 border-yellow-600/30',
    low: 'bg-green-600/20 border-green-600/30',
    info: 'bg-blue-600/20 border-blue-600/30',
  };
  return colors[severity.toLowerCase()] || 'bg-gray-600/20 border-gray-600/30';
}

export function truncate(str: string, length: number): string {
  if (str.length <= length) return str;
  return str.slice(0, length) + '...';
}

export function downloadCSV(data: Record<string, any>[], filename: string) {
  if (data.length === 0) return;
  
  const headers = Object.keys(data[0]);
  const csvContent = [
    headers.join(','),
    ...data.map(row => 
      headers.map(header => {
        const value = row[header];
        const stringValue = String(value ?? '');
        // Escape quotes and wrap in quotes if contains comma
        if (stringValue.includes(',') || stringValue.includes('"') || stringValue.includes('\n')) {
          return `"${stringValue.replace(/"/g, '""')}"`;
        }
        return stringValue;
      }).join(',')
    ),
  ].join('\n');

  const blob = new Blob([csvContent], { type: 'text/csv;charset=utf-8;' });
  const link = document.createElement('a');
  link.href = URL.createObjectURL(blob);
  link.download = `${filename}-${new Date().toISOString().split('T')[0]}.csv`;
  link.click();
}














