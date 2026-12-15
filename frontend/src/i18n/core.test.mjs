import test from 'node:test';
import assert from 'node:assert/strict';
import { interpolate, intlLocale, matchLocale, placeholders, resolveLocale, translate } from './core.mjs';

const catalogues = {
  en: { 'a.hello': 'Hello {name}', 'a.only': 'English only' },
  fr: { 'a.hello': 'Bonjour {name}' },
};

test('translate uses the active catalogue and interpolates', () => {
  assert.equal(translate(catalogues, 'fr', 'a.hello', { name: 'Ana' }), 'Bonjour Ana');
  assert.equal(translate(catalogues, 'en', 'a.hello', { name: 'Ana' }), 'Hello Ana');
});

test('missing translation falls back to English and reports once per call', () => {
  const seen = [];
  assert.equal(translate(catalogues, 'fr', 'a.only', undefined, (l, k) => seen.push(`${l}:${k}`)), 'English only');
  assert.deepEqual(seen, ['fr:a.only']);
  // English lookups never report.
  translate(catalogues, 'en', 'a.only', undefined, () => seen.push('x'));
  assert.equal(seen.length, 1);
});

test('unknown key returns the key; prototype names never resolve', () => {
  assert.equal(translate(catalogues, 'fr', 'nope.key'), 'nope.key');
  assert.equal(translate(catalogues, 'en', 'constructor'), 'constructor');
  assert.equal(translate(catalogues, 'fr', '__proto__'), '__proto__');
});

test('interpolate keeps unknown placeholders and stringifies numbers', () => {
  assert.equal(interpolate('{a} of {b}', { a: 1 }), '1 of {b}');
  assert.equal(interpolate('{a}', { a: 0 }), '0');
  assert.equal(interpolate('{a}', { a: null }), '{a}');
});

test('placeholders are sorted and unique', () => {
  assert.deepEqual(placeholders('{b} {a} {b}'), ['a', 'b']);
});

test('matchLocale prefers exact tag, then base language', () => {
  assert.equal(matchLocale(['pt-BR']), 'pt-BR');
  assert.equal(matchLocale(['pt-PT']), 'pt-BR');
  assert.equal(matchLocale(['zh-TW']), 'zh-CN');
  assert.equal(matchLocale(['de-AT', 'fr']), 'de');
  assert.equal(matchLocale(['ko-KR', 'ja']), 'ja');
  assert.equal(matchLocale(['ko-KR']), null);
  assert.equal(matchLocale(undefined), null);
});

test('resolveLocale: saved choice beats browser, English is the default', () => {
  assert.equal(resolveLocale('fr', ['de-DE']), 'fr');
  assert.equal(resolveLocale('xx', ['de-DE']), 'de');
  assert.equal(resolveLocale(null, ['ko']), 'en');
});

test('intlLocale maps codes to Intl tags', () => {
  assert.equal(intlLocale('de'), 'de-DE');
  assert.equal(intlLocale('zh-CN'), 'zh-CN');
});
