# B2: every page localised (P57, DONE)

N8 (`docs/parity/n8-i18n.md`) shipped the i18n framework, the switcher and
the app shell, login, dashboard and settings index. B2 converts every other
page and the components they render to message keys, so P57 moves from
PARTIAL to DONE.

Frontend only. No backend change, no settings flag (English users see the
same text as before).

## Catalogues

- `frontend/src/i18n/messages/{en,es,fr,de,pt-BR,ja,zh-CN}.json`: 6338 keys
  each (N8 had 279). `npm run lint:i18n` reports 0 errors and 0 warnings, so
  no locale falls back to English for any key.
- **en is the source. es, fr, de, pt-BR, ja and zh-CN are machine-drafted**:
  written by the agent, not reviewed by native speakers. No external
  translation service was used. Product and tool names, code identifiers,
  environment variable names, HTTP methods, CVE ids, JSON keys and example
  hosts are left as they are.
- The ~370 English keys that F1, F2, F4a, F4b, F5 and F6 added on the base
  branch were merged (union of `en.json`) and translated in all six locales.

## Framework changes since N8

- **Plurals.** `core.mjs` supports ICU-style plural blocks:
  `{count, plural, one {# host} other {# hosts}}`, chosen with
  `Intl.PluralRules` for the active locale; `#` is formatted with
  `Intl.NumberFormat`. ja and zh-CN catalogues use only `other`. The checker
  compares the variables of plural blocks like plain placeholders.
- **`tr()` and the active locale.** `tr(key, vars)` translates outside React
  (module tables, helpers, `throw new Error(...)`). Module-level tables keep
  their shape and use getters, e.g. `get label() { return tr('...'); }`, so
  they resolve at render time. The provider remounts the tree on a locale
  change (`<Fragment key={locale}>`), so getters and `tr()` never show a
  stale language; `t` is stable per locale, which made adding it to
  `useEffect`/`useCallback` dependency lists safe.
- **Formatters.** `lib/utils.ts` `formatDate`/`formatNumber` and friends use
  the active locale instead of `en-US`; `dateFnsLocale()` gives date-fns
  relative times ("3 minutes ago") in the active language.
- **Literal checker.** `scripts/check-i18n-literals.mjs` (run by
  `npm run lint:i18n`) fails on English JSX text and user-facing JSX
  attributes (`placeholder`, `title`, `aria-label`, `alt`, `label`, ...)
  under `src/app` and `src/components`. Exceptions live in
  `scripts/i18n-literals-allowlist.json`: 7 per-file entries (JSON/regex
  placeholders, template variable lists, example values), no global entries
  and an empty `pending` list.

## Fixes made while converting

Several places built sentences from English fragments passed as variables
(`value: n !== 1 ? 's' : ''`, `value: editing ? ' (optional)' : ''`) or with
`cond && 'text'`, which rendered `false` or an English suffix in every
language. These now use whole keys or plural blocks (integrations counts,
Wiz/Tenable/NetBrain credential labels, pentest status lines, lesson usage,
LLM usage run chain, run ledger, trigger cooldown cell, traffic purge
result, sitemap import summary, assets scope toast, among others).

The JSX checker cannot see strings outside JSX. A separate scan of template
literals and string tables found English in toast descriptions,
`window.confirm` texts, error fallbacks (`getApiErrorMessage(err, '...')`,
now `errors.*` keys), label arrays (tabs, analytics tiles, import options,
risk factors, scan profile limits, weekday names) and helper functions
(discovery path relationships, finding evidence lines). Those were
converted too.

## Checks

- `npx tsc --noEmit -p .` clean.
- `npm run -s lint:i18n`: 6338 keys, 7 locales, 0 errors, 0 warnings;
  literal check 0 untranslated literals.
- `npm run -s test:i18n`: 25 pass, 0 fail.
- `npx eslint src`: 0 errors; warnings are the pre-existing ones (missing
  hook dependencies on fetch helpers, `<img>`).
- `npx next build`: succeeds offline.

## Deliberately left in English

- Server-provided text: API error details, finding titles and evidence,
  agent output, scanner names and statuses, audit entries.
- Text sent to the agent or stored as data rather than shown as UI: the
  retest objective built on the CVE page, batch approval reasons
  ("Approved in batch"), the operator deny reason, evidence citation strings
  that the finding review stores in `evidence_references`, the default
  workflow script and its name, the acquisitions import example name.
- The assets CSV export header row and its CDN column values (a file for
  tools and spreadsheets; column names stay stable).
- `console.*` messages, the asset DSL field list (query identifiers) and the
  `<title>`/meta description in `app/layout.tsx`.
- Locale choice is still per browser (no user-preferences endpoint).
