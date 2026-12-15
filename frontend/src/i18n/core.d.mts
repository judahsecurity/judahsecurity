export type Locale = 'en' | 'es' | 'fr' | 'de' | 'pt-BR' | 'ja' | 'zh-CN';

export interface LocaleInfo {
  code: Locale;
  label: string;
  intl: string;
}

export type MessageVars = Record<string, string | number | null | undefined>;
export type Catalogue = Record<string, string>;

export const SOURCE_LOCALE: 'en';
export const LOCALE_STORAGE_KEY: string;
export const LOCALES: readonly LocaleInfo[];
export function isLocale(value: unknown): value is Locale;
export function intlLocale(locale: Locale): string;
export function matchLocale(tags: readonly string[] | null | undefined): Locale | null;
export function resolveLocale(saved: string | null | undefined, browserTags: readonly string[] | null | undefined): Locale;
export type MessagePart = string | { arg: string } | { hash: true } | { plural: string; options: Record<string, MessagePart[]> };
export function parseMessage(template: string): MessagePart[];
export function interpolate(template: string, vars?: MessageVars, locale?: Locale): string;
export function placeholders(template: string): string[];
export function pluralArgs(template: string): string[];
export function getActiveLocale(): Locale;
export function setActiveLocale(locale: Locale): void;
export function translate(
  catalogues: Partial<Record<Locale, Catalogue>>,
  locale: Locale,
  key: string,
  vars?: MessageVars,
  onMissing?: (locale: Locale, key: string) => void,
): string;
