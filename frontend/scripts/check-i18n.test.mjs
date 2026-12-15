import test from 'node:test';
import assert from 'node:assert/strict';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { checkCatalogues, loadProject } from './check-i18n.mjs';

const used = "t('a.one'); t(\"a.two\", { n: 1 });";

test('clean catalogues pass', () => {
  const r = checkCatalogues({
    catalogues: { en: { 'a.one': 'One', 'a.two': '{n} two' }, fr: { 'a.one': 'Un', 'a.two': '{n} deux' } },
    sourceText: used,
  });
  assert.deepEqual(r.errors, []);
});

test('extra locale key fails', () => {
  const r = checkCatalogues({
    catalogues: { en: { 'a.one': 'One', 'a.two': 'Two' }, fr: { 'a.one': 'Un', 'a.three': 'Trois' } },
    sourceText: used,
  });
  assert.ok(r.errors.some((e) => e.includes('"a.three" is not in en.json')));
  assert.ok(r.warnings.some((w) => w.startsWith('fr: 1 key(s) untranslated')));
});

test('unused English key fails; substring matches do not count', () => {
  const r = checkCatalogues({
    catalogues: { en: { 'a.one': 'One', 'a.two': 'Two', 'a.on': 'On' } },
    sourceText: used,
  });
  assert.deepEqual(r.errors, ['en: "a.on" is not used in src/ (remove it or reference it as a string literal)']);
});

test('placeholder mismatch and empty values fail', () => {
  const r = checkCatalogues({
    catalogues: { en: { 'a.one': 'One', 'a.two': '{n} two' }, de: { 'a.one': ' ', 'a.two': '{count} zwei' } },
    sourceText: used,
  });
  assert.equal(r.errors.length, 2);
});

test('registered locales must match catalogue files', () => {
  const r = checkCatalogues({
    catalogues: { en: { 'a.one': 'One', 'a.two': 'Two' }, xx: {} },
    sourceText: used,
    registered: ['en', 'fr'],
  });
  assert.ok(r.errors.some((e) => e.includes('fr is registered')));
  assert.ok(r.errors.some((e) => e.includes('xx.json is not registered')));
});

test('the real project catalogues are clean', () => {
  const root = join(dirname(fileURLToPath(import.meta.url)), '..');
  const r = checkCatalogues(loadProject(root));
  assert.deepEqual(r.errors, []);
});
