import assert from 'node:assert/strict';
import test from 'node:test';

import { appendLines, lastSeq, lineKey, prependLines } from './log-lines.mjs';

test('a replay after reconnect does not duplicate lines', () => {
  const shown = [{ seq: 1 }, { seq: 2 }];
  const replay = [{ seq: 2 }, { seq: 3 }];
  assert.deepEqual(appendLines(shown, replay, 100).map((l) => l.seq), [1, 2, 3]);
});

test('duplicates inside one batch are dropped', () => {
  assert.deepEqual(appendLines([], [{ seq: 4 }, { seq: 4 }], 10).map((l) => l.seq), [4]);
});

test('persisted rows and live rows have separate identities', () => {
  assert.notEqual(lineKey({ seq: 7, id: 7 }), lineKey({ seq: 7 }));
  const merged = appendLines([{ seq: 7, id: 7 }], [{ seq: 7, id: 7 }, { seq: 7 }], 10);
  assert.equal(merged.length, 2);
});

test('the newest lines are kept when over the limit', () => {
  const out = appendLines([{ seq: 1 }, { seq: 2 }], [{ seq: 3 }, { seq: 4 }], 3);
  assert.deepEqual(out.map((l) => l.seq), [2, 3, 4]);
});

test('unchanged input returns the same array', () => {
  const shown = [{ seq: 1 }];
  assert.equal(appendLines(shown, [{ seq: 1 }], 5), shown);
  assert.equal(appendLines(shown, [], 5), shown);
});

test('older history is prepended without duplicates', () => {
  const out = prependLines([{ seq: 5, id: 5 }], [{ seq: 4, id: 4 }, { seq: 5, id: 5 }], 10);
  assert.deepEqual(out.map((l) => l.id), [4, 5]);
});

test('resume point ignores persisted rows', () => {
  assert.equal(lastSeq([{ seq: 3 }, { seq: 90, id: 90 }, { seq: 5 }], 0), 5);
  assert.equal(lastSeq([], 12), 12);
});
