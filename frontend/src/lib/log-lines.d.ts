export interface LogLineLike {
  seq: number;
  id?: number | null;
}

export function lineKey(line: LogLineLike): string;
export function appendLines<T extends LogLineLike>(lines: T[], incoming: T[], limit: number): T[];
export function prependLines<T extends LogLineLike>(lines: T[], older: T[], limit: number): T[];
export function lastSeq(lines: LogLineLike[], fallback?: number): number;
