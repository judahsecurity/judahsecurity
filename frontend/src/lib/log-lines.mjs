// Pure helpers for the backend log page: merge live and historical lines
// without duplicates. Kept framework-free so node --test can cover them.

/** Identity of a log line: persisted rows by database id, live rows by ring seq. */
export function lineKey(line) {
  if (line && line.id !== undefined && line.id !== null) return `db:${line.id}`;
  return `mem:${line.seq}`;
}

/**
 * Append live lines to what is shown, skipping any already present.
 * A reconnect replays from Last-Event-ID, and a history reload can overlap the
 * tail, so the same record can arrive twice; it must appear once.
 * Keeps at most `limit` newest lines.
 */
export function appendLines(lines, incoming, limit) {
  if (!incoming || incoming.length === 0) return lines;
  const seen = new Set(lines.map(lineKey));
  const fresh = [];
  for (const line of incoming) {
    const key = lineKey(line);
    if (seen.has(key)) continue;
    seen.add(key);
    fresh.push(line);
  }
  if (fresh.length === 0) return lines;
  const merged = lines.concat(fresh);
  return merged.length > limit ? merged.slice(merged.length - limit) : merged;
}

/** Put older history rows before what is shown (no duplicates), capped at `limit`. */
export function prependLines(lines, older, limit) {
  if (!older || older.length === 0) return lines;
  const seen = new Set(lines.map(lineKey));
  const fresh = older.filter((line) => !seen.has(lineKey(line)));
  const merged = fresh.concat(lines);
  return merged.length > limit ? merged.slice(0, limit) : merged;
}

/** Highest live sequence among lines, used as the Last-Event-ID resume point. */
export function lastSeq(lines, fallback) {
  let best = fallback ?? 0;
  for (const line of lines) {
    if ((line.id === undefined || line.id === null) && line.seq > best) best = line.seq;
  }
  return best;
}
