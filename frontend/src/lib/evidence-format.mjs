// Evidence text for display (q4). JSON evidence (an object or array, e.g. a
// PROWL-published finding) is pretty-printed; anything else is returned as it
// is. The result is plain text: the caller renders it escaped in a <pre>.

export const MAX_PRETTY_CHARS = 200000;

export function formatEvidence(value) {
  if (value === null || value === undefined) return '';
  if (typeof value !== 'string') {
    try {
      return JSON.stringify(value, null, 2) ?? String(value);
    } catch {
      return String(value);
    }
  }
  const trimmed = value.trim();
  if (trimmed.length > MAX_PRETTY_CHARS || !/^[[{]/.test(trimmed)) return value;
  try {
    const parsed = JSON.parse(trimmed);
    if (parsed === null || typeof parsed !== 'object') return value;
    return JSON.stringify(parsed, null, 2);
  } catch {
    return value;
  }
}

export function isJsonEvidence(value) {
  return typeof value === 'string' && formatEvidence(value) !== value;
}
