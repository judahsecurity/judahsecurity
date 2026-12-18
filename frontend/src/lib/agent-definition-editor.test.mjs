import { test } from 'node:test';
import assert from 'node:assert/strict';

import { editorMayWrite, requestSequence } from './agent-definition-editor.mjs';

test('a draft from another agent cannot be saved under the selected key', () => {
  // Switched from web_recon to sqli; the sqli read has not returned yet.
  assert.equal(editorMayWrite({ creating: false, selected: 'sqli', loadedKey: null,
    viewKey: 'web_recon', draftKey: 'web_recon' }), false);
  // A stale web_recon response landed after the switch.
  assert.equal(editorMayWrite({ creating: false, selected: 'sqli', loadedKey: 'web_recon',
    viewKey: 'web_recon', draftKey: 'web_recon' }), false);
  // The sqli read failed: nothing is loaded for it.
  assert.equal(editorMayWrite({ creating: false, selected: 'sqli', loadedKey: null,
    viewKey: null, draftKey: null }), false);
  assert.equal(editorMayWrite({ creating: false, selected: 'sqli', loadedKey: 'sqli',
    viewKey: 'sqli', draftKey: 'sqli' }), true);
});

test('creating needs only a draft', () => {
  assert.equal(editorMayWrite({ creating: true, selected: 'commander', loadedKey: null,
    viewKey: null, draftKey: '' }), true);
  assert.equal(editorMayWrite({ creating: true, selected: 'commander', loadedKey: null,
    viewKey: null, draftKey: null }), false);
});

test('a slow earlier read is dropped once a later one starts', () => {
  const seq = requestSequence();
  const first = seq.next();
  const second = seq.next();
  assert.equal(seq.isCurrent(first), false);
  assert.equal(seq.isCurrent(second), true);
  seq.cancel();
  assert.equal(seq.isCurrent(second), false);
});
