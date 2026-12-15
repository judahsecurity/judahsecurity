import test from 'node:test';
import assert from 'node:assert/strict';
import { getActiveLocale, interpolate, intlLocale, matchLocale, parseMessage, placeholders, pluralArgs, resolveLocale, setActiveLocale, translate } from './core.mjs';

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

test('plural blocks pick the branch by Intl.PluralRules and format #', () => {
  const msg = '{count, plural, =0 {No hosts} one {# host} other {# hosts}} in {zone}';
  assert.equal(interpolate(msg, { count: 0, zone: 'dmz' }), 'No hosts in dmz');
  assert.equal(interpolate(msg, { count: 1, zone: 'dmz' }), '1 host in dmz');
  assert.equal(interpolate(msg, { count: 1234, zone: 'dmz' }), '1,234 hosts in dmz');
  assert.equal(interpolate(msg, { count: 1234, zone: 'dmz' }, 'de'), '1.234 hosts in dmz');
  // a missing count falls back to "other" and keeps the placeholder visible
  assert.equal(interpolate('{n, plural, one {# x} other {# xs}}', {}), '{n} xs');
});

test('plural categories follow the locale', () => {
  const fr = '{n, plural, one {# élément} other {# éléments}}';
  // French treats 0 and 1 as "one"; English treats 0 as "other".
  assert.equal(interpolate(fr, { n: 0 }, 'fr'), '0 élément');
  assert.equal(interpolate('{n, plural, one {# item} other {# items}}', { n: 0 }, 'en'), '0 items');
  assert.equal(translate({ en: { k: '{n, plural, one {# file} other {# files}}' } }, 'en', 'k', { n: 2 }), '2 files');
});

test('plural placeholders include the count and branch arguments', () => {
  assert.deepEqual(placeholders('{n, plural, one {# by {who}} other {# by {who} in {where}}}'), ['n', 'where', 'who']);
  assert.deepEqual(pluralArgs('{n, plural, one {#} other {#}} {m}'), ['n']);
  assert.throws(() => parseMessage('{n, plural, one {#}}'), /other/);
  assert.throws(() => parseMessage('{n, plural, lots {#} other {#}}'), /unknown plural category/);
});

test('malformed messages render raw instead of throwing', () => {
  assert.equal(interpolate('{n, plural, one {#}}', { n: 1 }), '{n, plural, one {#}}');
});

test('active locale is shared with non-React callers', () => {
  assert.equal(getActiveLocale(), 'en');
  setActiveLocale('ja');
  assert.equal(getActiveLocale(), 'ja');
  setActiveLocale('xx');
  assert.equal(getActiveLocale(), 'ja');
  setActiveLocale('en');
});
