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

// ---------------------------------------------------------------------------
// Message format: plain text with `{name}` placeholders, plus ICU-style plural
// blocks: `{count, plural, =0 {no items} one {# item} other {# items}}`.
// Selectors are `=N` (exact match) and the Intl.PluralRules categories (zero,
// one, two, few, many, other); `other` is required. Inside a branch `#` is the
// count formatted for the locale and `{name}` placeholders still work.
// ---------------------------------------------------------------------------

const PLURAL_CATEGORIES = new Set(['zero', 'one', 'two', 'few', 'many', 'other']);

/**
 * Parse a message into parts: strings, `{ arg }` and
 * `{ plural, options: { selector: parts } }`. Throws on malformed plural blocks.
 */
export function parseMessage(template) {
  let i = 0;
  const src = String(template);
  function parseParts(stopAtBrace) {
    const parts = [];
    let buf = '';
    while (i < src.length) {
      const ch = src[i];
      if (ch === '}' && stopAtBrace) break;
      if (ch === '{') {
        const simple = /^\{(\w+)\}/.exec(src.slice(i));
        if (simple) {
          if (buf) parts.push(buf), (buf = '');
          parts.push({ arg: simple[1] });
          i += simple[0].length;
          continue;
        }
        const head = /^\{\s*(\w+)\s*,\s*plural\s*,/.exec(src.slice(i));
        if (head) {
          if (buf) parts.push(buf), (buf = '');
          i += head[0].length;
          const options = {};
          for (;;) {
            while (/\s/.test(src[i] ?? '')) i++;
            if (src[i] === '}') {
              i++;
              break;
            }
            const sel = /^(=\d+|[a-z]+)\s*\{/.exec(src.slice(i));
            if (!sel) throw new Error(`bad plural selector at ${i} in "${src}"`);
            if (!sel[1].startsWith('=') && !PLURAL_CATEGORIES.has(sel[1])) throw new Error(`unknown plural category "${sel[1]}" in "${src}"`);
            i += sel[0].length;
            options[sel[1]] = parseParts(true);
            if (src[i] !== '}') throw new Error(`unclosed plural branch in "${src}"`);
            i++;
          }
          if (!options.other) throw new Error(`plural without "other" in "${src}"`);
          parts.push({ plural: head[1], options });
          continue;
        }
      }
      if (ch === '#' && stopAtBrace) {
        if (buf) parts.push(buf), (buf = '');
        parts.push({ hash: true });
        i++;
        continue;
      }
      buf += ch;
      i++;
    }
    if (buf) parts.push(buf);
    return parts;
  }
  const parts = parseParts(false);
  return parts;
}

const pluralRulesCache = new Map();
function pluralCategory(locale, n) {
  const tag = intlLocale(isLocale(locale) ? locale : SOURCE_LOCALE);
  let rules = pluralRulesCache.get(tag);
  if (!rules) pluralRulesCache.set(tag, (rules = new Intl.PluralRules(tag)));
  return rules.select(n);
}

function formatParts(parts, vars, locale, hash) {
  let out = '';
  for (const p of parts) {
    if (typeof p === 'string') out += p;
    else if (p.hash) out += hash ?? '#';
    else if (p.arg !== undefined) {
      const has = vars && Object.prototype.hasOwnProperty.call(vars, p.arg) && vars[p.arg] != null;
      out += has ? String(vars[p.arg]) : `{${p.arg}}`;
    } else if (p.plural !== undefined) {
      const raw = vars && Object.prototype.hasOwnProperty.call(vars, p.plural) ? vars[p.plural] : undefined;
      const n = typeof raw === 'number' ? raw : Number(raw);
      if (raw == null || Number.isNaN(n)) {
        out += formatParts(p.options.other, vars, locale, `{${p.plural}}`);
        continue;
      }
      const branch = p.options[`=${n}`] ?? p.options[pluralCategory(locale, n)] ?? p.options.other;
      const shown = new Intl.NumberFormat(intlLocale(isLocale(locale) ? locale : SOURCE_LOCALE)).format(n);
      out += formatParts(branch, vars, locale, shown);
    }
  }
  return out;
}

/**
 * Replace {name} placeholders and resolve plural blocks for `locale`
 * (default English). Unknown placeholders are left as-is.
 */
export function interpolate(template, vars, locale = SOURCE_LOCALE) {
  if (!vars && !String(template).includes('{')) return template;
  try {
    return formatParts(parseMessage(template), vars, locale, undefined);
  } catch {
    return template; // malformed message: show it raw rather than crash the page
  }
}

/** Placeholder names used in a message (plural arguments included), sorted, for catalogue checks. */
export function placeholders(template) {
  const names = new Set();
  const walk = (parts) => {
    for (const p of parts) {
      if (typeof p === 'string' || p.hash) continue;
      if (p.arg !== undefined) names.add(p.arg);
      else if (p.plural !== undefined) {
        names.add(p.plural);
        for (const branch of Object.values(p.options)) walk(branch);
      }
    }
  };
  walk(parseMessage(template));
  return [...names].sort();
}

/** Plural argument names used in a message, sorted. */
export function pluralArgs(template) {
  const names = new Set();
  const walk = (parts) => {
    for (const p of parts) {
      if (p && p.plural !== undefined) {
        names.add(p.plural);
        for (const branch of Object.values(p.options)) walk(branch);
      }
    }
  };
  walk(parseMessage(template));
  return [...names].sort();
}

// ---------------------------------------------------------------------------
// Active locale for code outside React (formatters in lib/utils, module-level
// label tables). The provider in ./index.tsx keeps it in step with the UI.
// ---------------------------------------------------------------------------

let activeLocale = SOURCE_LOCALE;

export function getActiveLocale() {
  return activeLocale;
}

export function setActiveLocale(locale) {
  if (isLocale(locale)) activeLocale = locale;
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
  return interpolate(message, vars, locale);
}
