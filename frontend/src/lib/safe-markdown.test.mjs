import assert from 'node:assert/strict';
import test from 'node:test';

import { formatEvidence, isJsonEvidence } from './evidence-format.mjs';
import { parseInline, parseMarkdown, safeHref } from './safe-markdown.mjs';

test('raw HTML stays text', () => {
  const blocks = parseMarkdown('<script>alert(1)</script>\n\n<img src=x onerror=alert(1)>');
  assert.equal(blocks.length, 2);
  assert.deepEqual(blocks[0], { type: 'paragraph', inline: [{ type: 'text', text: '<script>alert(1)</script>' }] });
  assert.equal(blocks[1].inline[0].text, '<img src=x onerror=alert(1)>');
});

test('only http(s) links become links', () => {
  assert.equal(safeHref('https://example.test/a'), 'https://example.test/a');
  assert.equal(safeHref('javascript:alert(1)'), null);
  assert.equal(safeHref('JaVaScRiPt:alert(1)'), null);
  assert.equal(safeHref('data:text/html,x'), null);
  const inline = parseInline('see [docs](https://example.test) and [x](javascript:alert(1))');
  assert.equal(inline.find((n) => n.type === 'link').href, 'https://example.test');
  assert.ok(!JSON.stringify(inline).includes('"href":"javascript'));
});

test('headings, lists, code fences and quotes', () => {
  const md = '## Summary\nText **bold** and *em* and `code`.\n\n- one\n- two\n\n1. a\n2. b\n\n```http\nGET / HTTP/1.1\n<b>x</b>\n```\n> quoted';
  const blocks = parseMarkdown(md);
  assert.deepEqual(blocks.map((b) => b.type), ['heading', 'paragraph', 'list', 'list', 'code', 'quote']);
  assert.equal(blocks[0].level, 2);
  assert.equal(blocks[2].ordered, false);
  assert.equal(blocks[3].ordered, true);
  assert.equal(blocks[4].lang, 'http');
  assert.equal(blocks[4].text, 'GET / HTTP/1.1\n<b>x</b>');
  const kinds = blocks[1].inline.map((n) => n.type);
  assert.ok(kinds.includes('strong') && kinds.includes('em') && kinds.includes('code'));
});

test('an unclosed fence keeps the rest as code', () => {
  const blocks = parseMarkdown('intro\n```\nopen fence\n# not a heading');
  assert.deepEqual(blocks.map((b) => b.type), ['paragraph', 'code']);
  assert.equal(blocks[1].text, 'open fence\n# not a heading');
});

test('snake_case is not emphasis', () => {
  assert.deepEqual(parseInline('user_id and session_token'), [{ type: 'text', text: 'user_id and session_token' }]);
});

test('JSON evidence is pretty-printed, other text is unchanged', () => {
  assert.equal(formatEvidence('{"a":1,"b":[1,2]}'), '{\n  "a": 1,\n  "b": [\n    1,\n    2\n  ]\n}');
  assert.equal(formatEvidence('HTTP/1.1 200 OK'), 'HTTP/1.1 200 OK');
  assert.equal(formatEvidence('{not json'), '{not json');
  assert.equal(formatEvidence('"just a string"'), '"just a string"');
  assert.equal(formatEvidence(null), '');
  assert.equal(formatEvidence({ x: '<b>' }), '{\n  "x": "<b>"\n}');
  assert.ok(isJsonEvidence('[1]'));
  assert.ok(!isJsonEvidence('plain'));
});
