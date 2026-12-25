import type { LogLine } from "../types/generated/LogLine";

/** Where a repeated tail has to resume. Red: not implemented yet. */
export interface LogCursor {
  ts: number | null;
  text: string;
  atTs: string[];
}

export function cursorOf(shown: LogLine[]): LogCursor | null {
  void shown;
  return null;
}

export function skipSeen(lines: LogLine[], cursor: LogCursor): { kept: LogLine[]; skipped: number; passed: boolean } {
  void cursor;
  return { kept: lines, skipped: 0, passed: true };
}
