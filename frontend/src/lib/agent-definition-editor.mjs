// Pure guards for the agent definitions editor (q1). Kept framework-free so
// node --test can cover them.

/**
 * Save, delete, diff and restore may act on the selected agent only when its
 * own definition finished loading and the draft belongs to it. A draft left
 * over from another agent (a read still in flight, or a failed read) must
 * never be written under the selected key.
 */
export function editorMayWrite({ creating, selected, loadedKey, viewKey, draftKey }) {
  if (creating) return draftKey !== undefined && draftKey !== null;
  return Boolean(selected) && loadedKey === selected && viewKey === selected && draftKey === selected;
}

/**
 * A request sequence: `next()` starts a read and returns a token;
 * `isCurrent(token)` is false once a later read started (or `cancel()` ran),
 * so a slow earlier response is dropped.
 */
export function requestSequence() {
  let current = 0;
  return {
    next() {
      current += 1;
      return current;
    },
    cancel() {
      current += 1;
    },
    isCurrent(token) {
      return token === current;
    },
  };
}
