import type { MessageKey } from '@/i18n';

/** Message keys for the severity / priority enums the backend returns. */
export const SEVERITY_KEYS = {
  critical: 'severity.critical',
  high: 'severity.high',
  medium: 'severity.medium',
  low: 'severity.low',
  info: 'severity.info',
  none: 'severity.none',
} as const satisfies Record<string, MessageKey>;

/** Key for a severity string from the API (any case), or null if it is not a known level. */
export function severityKey(value: string | null | undefined): MessageKey | null {
  const k = (value ?? '').toLowerCase();
  return Object.prototype.hasOwnProperty.call(SEVERITY_KEYS, k) ? SEVERITY_KEYS[k as keyof typeof SEVERITY_KEYS] : null;
}
