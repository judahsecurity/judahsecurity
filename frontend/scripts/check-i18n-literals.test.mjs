import test from 'node:test';
import assert from 'node:assert/strict';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { checkProject, checkSource, loadAllowlist, looksLikeProse, renderedJsxText } from './check-i18n-literals.mjs';

const none = { global: new Set(), files: new Map() };
const texts = (src, allow = none) => checkSource('src/app/x/page.tsx', src, allow).map((f) => `${f.kind}:${f.text}`);

test('JSX text with words is flagged; translated calls are not', () => {
  assert.deepEqual(texts(`export const A = () => <p>No assets yet</p>;`), ['jsx-text:No assets yet']);
  assert.deepEqual(texts(`export const A = () => <p>{t('assets.none')}</p>;`), []);
});

test('text props and conditional literals are flagged', () => {
  assert.deepEqual(texts(`const A = () => <input placeholder="Search hosts" />;`), ['prop:placeholder:Search hosts']);
  assert.deepEqual(texts(`const A = ({b}) => <Button title={b ? 'Save now' : 'Saved'}>x</Button>;`), [
    'prop:title:Save now',
    'prop:title:Saved',
  ]);
  assert.deepEqual(texts(`const A = ({b}) => <span>{b ? 'Running' : 'Idle'}</span>;`), ['jsx-expr:Running', 'jsx-expr:Idle']);
  assert.deepEqual(texts(`const A = ({n}) => <span>{\`\${n} hosts found\`}</span>;`), ['jsx-expr:`${n} hosts found`']);
});

test('code, tokens and non-text props are ignored', () => {
  assert.deepEqual(texts(`const A = () => <code>curl -s https://x</code>;`), []);
  assert.deepEqual(texts(`const A = () => <Badge>CVE</Badge>;`), []);
  assert.deepEqual(texts(`const A = () => <div className="flex gap-2" data-x="Some words" />;`), []);
  assert.deepEqual(texts(`const A = () => <input placeholder="nmap" />;`), []);
  assert.deepEqual(texts(`const A = () => <p>  {' '}  </p>;`), []);
});

test('allowlist entries are honoured globally and per file', () => {
  const allow = { global: new Set(['Shodan']), files: new Map([['src/app/x/page.tsx', new Set(['Judah Capture'])]]) };
  assert.deepEqual(texts(`const A = () => <><b>Shodan</b><i>Judah Capture</i><u>Other text</u></>;`, allow), ['jsx-text:Other text']);
});

test('JSX whitespace follows React rules', () => {
  assert.equal(renderedJsxText('\n    Hello\n    world\n  '), 'Hello world');
  assert.equal(renderedJsxText(' a b '), ' a b ');
  assert.equal(looksLikeProse('HTTP'), false);
  assert.equal(looksLikeProse('api_key'), false);
  assert.equal(looksLikeProse('Open the report'), true);
});

test('the real tree is clean apart from pending files', () => {
  const root = join(dirname(fileURLToPath(import.meta.url)), '..');
  const allow = loadAllowlist(join(root, 'scripts', 'i18n-literals-allowlist.json'));
  assert.deepEqual(checkProject(root, allow), []);
});
