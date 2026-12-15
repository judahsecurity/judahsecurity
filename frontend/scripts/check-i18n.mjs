#!/usr/bin/env node
// Catalogue lint for src/i18n/messages.
//
// Fails (exit 1) when:
//   - a locale has a key that en.json (the source) does not have;
//   - a translation's {placeholders} differ from the English message;
//   - a value is not a non-empty string;
//   - an en.json key is not referenced anywhere under src/ as a string literal;
//   - a catalogue file and the LOCALES list in src/i18n/core.mjs disagree.
// Keys missing from a non-English locale are reported as warnings only: the
// UI falls back to English for them.

import { readFileSync, readdirSync, statSync } from 'node:fs';
import { dirname, join, relative } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { LOCALES, SOURCE_LOCALE, placeholders } from '../src/i18n/core.mjs';

const SOURCE_EXT = /\.(ts|tsx|js|jsx|mjs)$/;

function sameList(a, b) {
  return a.length === b.length && a.every((v, i) => v === b[i]);
}

function escapeRegExp(s) {
  return s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

/**
 * Pure check over already-loaded data, exported for tests.
 * @param {{ catalogues: Record<string, Record<string, unknown>>, sourceText: string, registered?: string[] }} input
 */
export function checkCatalogues({ catalogues, sourceText, registered }) {
  const errors = [];
  const warnings = [];
  const source = catalogues[SOURCE_LOCALE];
  if (!source) return { errors: [`missing ${SOURCE_LOCALE} catalogue`], warnings };
  const sourceKeys = Object.keys(source);

  if (registered) {
    for (const code of registered) if (!catalogues[code]) errors.push(`locale ${code} is registered but has no catalogue file`);
    for (const code of Object.keys(catalogues)) if (!registered.includes(code)) errors.push(`catalogue ${code}.json is not registered in LOCALES`);
  }

  for (const [code, cat] of Object.entries(catalogues)) {
    for (const [key, value] of Object.entries(cat)) {
      if (typeof value !== 'string' || !value.trim()) errors.push(`${code}: "${key}" must be a non-empty string`);
    }
    if (code === SOURCE_LOCALE) continue;
    for (const key of Object.keys(cat)) {
      if (!Object.prototype.hasOwnProperty.call(source, key)) {
        errors.push(`${code}: "${key}" is not in ${SOURCE_LOCALE}.json`);
        continue;
      }
      if (typeof cat[key] === 'string' && typeof source[key] === 'string') {
        const want = placeholders(source[key]);
        const got = placeholders(cat[key]);
        if (!sameList(want, got)) {
          errors.push(`${code}: "${key}" placeholders {${got.join(', ')}} differ from ${SOURCE_LOCALE} {${want.join(', ')}}`);
        }
      }
    }
    const missing = sourceKeys.filter((k) => !Object.prototype.hasOwnProperty.call(cat, k));
    if (missing.length) warnings.push(`${code}: ${missing.length} key(s) untranslated (English shown): ${missing.slice(0, 5).join(', ')}${missing.length > 5 ? ', …' : ''}`);
  }

  for (const key of sourceKeys) {
    const literal = new RegExp(`(['"\`])${escapeRegExp(key)}\\1`);
    if (!literal.test(sourceText)) errors.push(`${SOURCE_LOCALE}: "${key}" is not used in src/ (remove it or reference it as a string literal)`);
  }
  return { errors, warnings };
}

function walk(dir, out = []) {
  for (const name of readdirSync(dir)) {
    const full = join(dir, name);
    if (statSync(full).isDirectory()) {
      if (name === 'node_modules' || name === 'messages') continue;
      walk(full, out);
    } else if (SOURCE_EXT.test(name) && !/\.test\./.test(name) && !name.endsWith('.d.ts')) {
      out.push(full);
    }
  }
  return out;
}

export function loadProject(root) {
  const messagesDir = join(root, 'src', 'i18n', 'messages');
  const catalogues = {};
  for (const name of readdirSync(messagesDir)) {
    if (!name.endsWith('.json')) continue;
    catalogues[name.slice(0, -5)] = JSON.parse(readFileSync(join(messagesDir, name), 'utf8'));
  }
  const files = walk(join(root, 'src'));
  const sourceText = files.map((f) => readFileSync(f, 'utf8')).join('\n');
  return { catalogues, sourceText, registered: LOCALES.map((l) => l.code), fileCount: files.length };
}

if (import.meta.url === pathToFileURL(process.argv[1] ?? '').href) {
  const root = join(dirname(fileURLToPath(import.meta.url)), '..');
  const project = loadProject(root);
  const { errors, warnings } = checkCatalogues(project);
  for (const w of warnings) console.warn(`warning: ${w}`);
  for (const e of errors) console.error(`error: ${e}`);
  const keys = Object.keys(project.catalogues[SOURCE_LOCALE] ?? {}).length;
  console.log(
    `i18n: ${keys} keys, ${Object.keys(project.catalogues).length} locales, ${project.fileCount} source files under ${relative(process.cwd(), join(root, 'src')) || 'src'}: ${errors.length} error(s), ${warnings.length} warning(s)`,
  );
  process.exit(errors.length ? 1 : 0);
}
