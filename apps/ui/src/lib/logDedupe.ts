import type { LogLine } from "../types/generated/LogLine";

/** Where a repeated tail has to resume: the last line a log panel shows. */
export interface LogCursor {
  ts: number | null;
  text: string;
  /** Texts of every shown line at the cursor's very timestamp. */
  atTs: string[];
}

/** The cursor after `shown` (oldest first, non-empty). */
export function cursorOf(shown: LogLine[]): LogCursor | null {
  const last = shown.at(-1);
  if (!last) return null;
  const atTs: string[] = [];
  for (let i = shown.length - 1; i >= 0; i--) {
    const l = shown[i] as LogLine;
    if (l.ts_unix_ms !== last.ts_unix_ms) break;
    atTs.push(l.text);
  }
  return { ts: last.ts_unix_ms, text: last.text, atTs };
}

/**
 * Drop the lines of a new stream's tail that the panel already shows.
 *
 * A restarted stream (a new epoch: journalctl -n 200 -f again, a Docker
 * re-attach) and a hub replay repeat lines, oldest first:
 * - if the cursor line is in `lines`, keep only what follows its last copy;
 * - else drop lines older than the cursor (by timestamp) and lines at its
 *   very timestamp that are already shown, keep the rest.
 * `passed` is true once a line after the cursor was kept: the overlap is over
 * (until then the cursor may still come in a later batch of the tail).
 */
export function skipSeen(lines: LogLine[], cursor: LogCursor): { kept: LogLine[]; skipped: number; passed: boolean } {
  for (let i = lines.length - 1; i >= 0; i--) {
    const l = lines[i] as LogLine;
    if (l.ts_unix_ms === cursor.ts && l.text === cursor.text) {
      return { kept: lines.slice(i + 1), skipped: i + 1, passed: true };
    }
  }
  if (cursor.ts === null) {
    // No clock to compare by: keep everything rather than lose new lines.
    return { kept: lines, skipped: 0, passed: true };
  }
  const at = cursor.ts;
  const seen = new Set(cursor.atTs);
  const kept = lines.filter((l) => {
    if (l.ts_unix_ms === null) return true;
    if (l.ts_unix_ms < at) return false;
    return !(l.ts_unix_ms === at && seen.has(l.text));
  });
  return { kept, skipped: lines.length - kept.length, passed: kept.length > 0 };
}
