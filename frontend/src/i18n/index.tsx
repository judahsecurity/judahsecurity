'use client';

/**
 * UI localisation.
 *
 * Keys are dotted ids (`nav.dashboard`) defined in messages/en.json, the
 * source catalogue. `MessageKey` is derived from that file, so `t('typo.key')`
 * fails `tsc`. Other locales are partial: a key they lack renders the English
 * text (and is logged once per key in development).
 *
 * The locale comes from the user's saved choice (localStorage), then the
 * browser languages, then English. It is applied after mount so the server
 * render and the first client render match (both English). Changing locale
 * remounts the provider's subtree (no page reload) so memoised values and
 * module-level label tables read through `tr()` pick up the new language too.
 *
 * Messages may use ICU-style plurals:
 * `{count, plural, one {# host} other {# hosts}}` (see core.mjs).
 *
 * `tr()` is the same lookup for code outside components (module-level label
 * tables via getters, helpers, lib/utils formatters); it reads the active
 * locale kept in core.mjs.
 */

import { Fragment, createContext, useCallback, useContext, useEffect, useMemo, useState, type ReactNode } from 'react';
import {
  LOCALE_STORAGE_KEY,
  SOURCE_LOCALE,
  getActiveLocale,
  intlLocale,
  isLocale,
  resolveLocale,
  setActiveLocale,
  translate,
  type Catalogue,
  type Locale,
  type MessageVars,
} from './core.mjs';
import en from './messages/en.json';
import es from './messages/es.json';
import fr from './messages/fr.json';
import de from './messages/de.json';
import ptBR from './messages/pt-BR.json';
import ja from './messages/ja.json';
import zhCN from './messages/zh-CN.json';

export { LOCALES, isLocale, type Locale, type LocaleInfo } from './core.mjs';

export type MessageKey = keyof typeof en;

const CATALOGUES: Record<Locale, Catalogue> = {
  en,
  es,
  fr,
  de,
  'pt-BR': ptBR,
  ja,
  'zh-CN': zhCN,
};

const reportedMissing = new Set<string>();

function reportMissing(locale: Locale, key: string) {
  if (process.env.NODE_ENV === 'production') return;
  const id = `${locale}:${key}`;
  if (reportedMissing.has(id)) return;
  reportedMissing.add(id);
  console.warn(`[i18n] "${key}" has no ${locale} translation; showing English.`);
}

export type TranslateFn = (key: MessageKey, vars?: MessageVars) => string;

/**
 * Translate outside React: module-level label tables (use a getter so the
 * lookup happens when the label is read), helpers and non-component code.
 */
export const tr: TranslateFn = (key, vars) => translate(CATALOGUES, getActiveLocale(), key, vars, reportMissing);

export interface I18nContextValue {
  locale: Locale;
  setLocale: (locale: Locale) => void;
  t: TranslateFn;
  formatNumber: (value: number, options?: Intl.NumberFormatOptions) => string;
  formatPercent: (ratio: number, options?: Intl.NumberFormatOptions) => string;
  formatDate: (value: string | number | Date, options?: Intl.DateTimeFormatOptions) => string;
  formatDateTime: (value: string | number | Date, options?: Intl.DateTimeFormatOptions) => string;
}

function buildValue(locale: Locale, setLocale: (locale: Locale) => void): I18nContextValue {
  const tag = intlLocale(locale);
  const toDate = (value: string | number | Date) => (value instanceof Date ? value : new Date(value));
  return {
    locale,
    setLocale,
    t: (key, vars) => translate(CATALOGUES, locale, key, vars, reportMissing),
    formatNumber: (value, options) => new Intl.NumberFormat(tag, options).format(value),
    formatPercent: (ratio, options) =>
      new Intl.NumberFormat(tag, { style: 'percent', maximumFractionDigits: 0, ...options }).format(ratio),
    formatDate: (value, options) =>
      new Intl.DateTimeFormat(tag, options ?? { dateStyle: 'medium' }).format(toDate(value)),
    formatDateTime: (value, options) =>
      new Intl.DateTimeFormat(tag, options ?? { dateStyle: 'medium', timeStyle: 'short' }).format(toDate(value)),
  };
}

// Components rendered outside the provider (tests, portals mounted early) get English.
const I18nContext = createContext<I18nContextValue>(buildValue(SOURCE_LOCALE, () => {}));

function readSavedLocale(): string | null {
  try {
    return window.localStorage.getItem(LOCALE_STORAGE_KEY);
  } catch {
    return null; // storage blocked
  }
}

export function I18nProvider({ children }: { children: ReactNode }) {
  const [locale, setLocaleState] = useState<Locale>(SOURCE_LOCALE);

  useEffect(() => {
    const browser = window.navigator.languages?.length ? window.navigator.languages : [window.navigator.language];
    const resolved = resolveLocale(readSavedLocale(), browser);
    setActiveLocale(resolved);
    setLocaleState(resolved);
  }, []);

  useEffect(() => {
    document.documentElement.lang = locale;
  }, [locale]);

  const setLocale = useCallback((next: Locale) => {
    if (!isLocale(next)) return;
    try {
      window.localStorage.setItem(LOCALE_STORAGE_KEY, next);
    } catch {
      /* storage blocked: the choice still applies for this page view */
    }
    setActiveLocale(next);
    setLocaleState(next);
  }, []);

  const value = useMemo(() => buildValue(locale, setLocale), [locale, setLocale]);
  return (
    <I18nContext.Provider value={value}>
      <Fragment key={locale}>{children}</Fragment>
    </I18nContext.Provider>
  );
}

export function useI18n(): I18nContextValue {
  return useContext(I18nContext);
}

/** Shorthand when a component only needs `t`. */
export function useT(): TranslateFn {
  return useContext(I18nContext).t;
}
