import { describe, expect, it } from "vitest";
import type { LogLine } from "../types/generated/LogLine";
import { cursorOf, skipSeen } from "./logDedupe";

const l = (ts: number | null, text: string): LogLine => ({ ts_unix_ms: ts, stream: "Journal", priority: 6, text, truncated: false });

describe("skipSeen", () => {
  it("keeps only what follows the last copy of the cursor line", () => {
    const lines = [l(1, "a"), l(2, "b"), l(3, "c"), l(4, "d")];
    expect(skipSeen(lines, { ts: 2, text: "b", atTs: ["b"] })).toEqual({ kept: [l(3, "c"), l(4, "d")], skipped: 2, passed: true });
  });

  it("tells lines at the same millisecond apart by text", () => {
    const lines = [l(5, "x"), l(5, "y"), l(5, "z"), l(6, "new")];
    expect(skipSeen(lines, { ts: 5, text: "y", atTs: ["y", "x"] }).kept).toEqual([l(5, "z"), l(6, "new")]);
  });

  it("drops a whole batch that is before the cursor and keeps waiting for it", () => {
    expect(skipSeen([l(1, "a"), l(2, "b")], { ts: 3, text: "c", atTs: ["c"] })).toEqual({ kept: [], skipped: 2, passed: false });
  });

  it("drops older lines and keeps newer ones when the cursor line fell out of the tail", () => {
    const lines = [l(1, "old"), l(9, "newer"), l(10, "newest")];
    expect(skipSeen(lines, { ts: 5, text: "gone", atTs: ["gone"] })).toEqual({ kept: [l(9, "newer"), l(10, "newest")], skipped: 1, passed: true });
  });

  it("keeps everything when there is no clock to compare by", () => {
    const lines = [l(null, "a"), l(null, "b")];
    expect(skipSeen(lines, { ts: null, text: "zzz", atTs: [] }).kept).toEqual(lines);
    expect(skipSeen(lines, { ts: null, text: "a", atTs: [] }).kept).toEqual([l(null, "b")]);
  });

  it("keeps a line at the cursor's millisecond that was never shown (it came after the cursor)", () => {
    const cursor = cursorOf([l(4, "w"), l(5, "x"), l(5, "y")]);
    expect(cursor).toEqual({ ts: 5, text: "y", atTs: ["y", "x"] });
    expect(skipSeen([l(5, "x"), l(5, "brand new")], cursor!)).toEqual({ kept: [l(5, "brand new")], skipped: 1, passed: true });
    expect(cursorOf([])).toBeNull();
  });
});
