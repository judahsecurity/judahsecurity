// Framework-free i18n core: locale list, detection and message lookup.
//
// Kept as plain ESM so `node --test` and scripts/check-i18n.mjs can use it
// without a TypeScript toolchain. Types live in core.d.ts; the React layer is
// in ./index.tsx.

/** English is the source catalogue and the fallback for every missing key. */
export const SOURCE_LOCALE = 'en';

/** localStorage key for the user's explicit choice. */
export const LOCALE_STORAGE_KEY = 'prowl.locale';

/**
 * Supported UI locales. `label` is the language's own name (shown in the
 * switcher regardless of the active locale); `intl` is the BCP 47 tag handed
 * to Intl.* formatters.
 */
export const LOCALES = Object.freeze([
  { code: 'en', label: 'English', intl: 'en-US' },
  { code: 'es', label: 'Español', intl: 'es-ES' },
  { code: 'fr', label: 'Français', intl: 'fr-FR' },
  { code: 'de', label: 'Deutsch', intl: 'de-DE' },
  { code: 'pt-BR', label: 'Português (Brasil)', intl: 'pt-BR' },
  { code: 'ja', label: '日本語', intl: 'ja-JP' },
  { code: 'zh-CN', label: '简体中文', intl: 'zh-CN' },
]);

const CODES = new Set(LOCALES.map((l) => l.code));

export function isLocale(value) {
  return typeof value === 'string' && CODES.has(value);
}

export function intlLocale(locale) {
  return LOCALES.find((l) => l.code === locale)?.intl ?? 'en-US';
}

/**
 * Pick the best supported locale for a list of BCP 47 tags (e.g.
 * navigator.languages). Exact tag first, then same base language. Any
 * Chinese tag maps to zh-CN (the only Chinese catalogue); any Portuguese tag
 * to pt-BR. Returns null when nothing matches.
 */
export function matchLocale(tags) {
  for (const raw of tags || []) {
    if (typeof raw !== 'string' || !raw) continue;
    const tag = raw.toLowerCase();
    const exact = LOCALES.find((l) => l.code.toLowerCase() === tag);
    if (exact) return exact.code;
    const base = tag.split(/[-_]/)[0];
    const byBase = LOCALES.find((l) => l.code.toLowerCase().split('-')[0] === base);
    if (byBase) return byBase.code;
  }
  return null;
}

/** Resolve the initial locale: saved choice, then browser languages, then English. */
export function resolveLocale(saved, browserTags) {
  if (isLocale(saved)) return saved;
  return matchLocale(browserTags) ?? SOURCE_LOCALE;
}

/** Replace {name} placeholders. Unknown placeholders are left as-is. */
export function interpolate(template, vars) {
  if (!vars) return template;
  return template.replace(/\{(\w+)\}/g, (match, name) =>
    Object.prototype.hasOwnProperty.call(vars, name) && vars[name] != null ? String(vars[name]) : match,
  );
}

/** Placeholder names used in a message, sorted, for catalogue checks. */
export function placeholders(template) {
  const names = new Set();
  for (const m of String(template).matchAll(/\{(\w+)\}/g)) names.add(m[1]);
  return [...names].sort();
}

/**
 * Look a key up in `catalogues[locale]`, falling back to the English source.
 * `onMissing(locale, key)` is called when the active (non-English) catalogue
 * lacks the key; if English lacks it too the key itself is returned.
 * Only own properties count, so "constructor" or "__proto__" never resolve
 * to Object.prototype members.
 */
export function translate(catalogues, locale, key, vars, onMissing) {
  const own = (cat) =>
    cat && Object.prototype.hasOwnProperty.call(cat, key) && typeof cat[key] === 'string' ? cat[key] : undefined;
  let message = locale === SOURCE_LOCALE ? undefined : own(catalogues[locale]);
  if (message === undefined) {
    if (locale !== SOURCE_LOCALE && onMissing) onMissing(locale, key);
    message = own(catalogues[SOURCE_LOCALE]);
  }
  if (message === undefined) message = key;
  return interpolate(message, vars);
}
