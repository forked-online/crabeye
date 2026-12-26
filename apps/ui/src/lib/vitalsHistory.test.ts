import { describe, expect, it } from "vitest";
import type { HostVitals } from "../types/generated/HostVitals";
import type { VitalsSample } from "../types/generated/VitalsSample";
import { HISTORY_WINDOW_MS, MAX_IN_FLIGHT, REFETCH_EVERY_MS, sparkSeries, VitalsScheduler } from "./vitalsHistory";

const NOW = 1_798_247_000_000;
const sample = (ts: number, cpu: number, used = 4, total = 16): VitalsSample => ({
  ts_ms: ts,
  cpu_pct: cpu,
  load_1m: 0,
  mem_used_bytes: used * 1024 ** 3,
  mem_total_bytes: total * 1024 ** 3,
  swap_used_bytes: 0,
  uptime_secs: 1,
});
const live = (ts: number, cpu: number): HostVitals => ({
  ts_unix_ms: ts,
  cpu_pct: cpu,
  load_1m: 0,
  load_5m: 0,
  load_15m: 0,
  mem_used_bytes: 8 * 1024 ** 3,
  mem_total_bytes: 16 * 1024 ** 3,
  swap_used_bytes: 0,
  swap_total_bytes: 0,
  uptime_secs: 1,
});

describe("sparkSeries", () => {
  it("turns the last 15 minutes of rollups into CPU % and RAM % series", () => {
    const s = sparkSeries([sample(NOW - HISTORY_WINDOW_MS - 1, 99), sample(NOW - 20_000, 10), sample(NOW - 10_000, 30)], null, NOW);
    expect(s.cpu).toEqual([10, 30]);
    expect(s.ram).toEqual([25, 25]);
  });

  it("appends the live point when it is newer than the last rollup, and never twice", () => {
    const rows = [sample(NOW - 20_000, 10), sample(NOW - 10_000, 30)];
    expect(sparkSeries(rows, live(NOW - 2_000, 70), NOW).cpu).toEqual([10, 30, 70]);
    expect(sparkSeries(rows, live(NOW - 10_000, 70), NOW).cpu).toEqual([10, 30]);
    expect(sparkSeries([], live(NOW, 70), NOW).ram).toEqual([50]);
  });

  it("guards a zero memory total", () => {
    expect(sparkSeries([sample(NOW - 1_000, 5, 0, 0)], null, NOW).ram).toEqual([0]);
  });
});

describe("VitalsScheduler", () => {
  const nodes = (n: number, online = true) => Array.from({ length: n }, (_, i) => ({ id: `n-${i}`, online }));

  it("fetches at most MAX_IN_FLIGHT at a time and the rest as earlier ones finish (no request storm)", () => {
    const s = new VitalsScheduler();
    const first = s.due(nodes(10), NOW);
    expect(first).toHaveLength(MAX_IN_FLIGHT);
    expect(s.due(nodes(10), NOW)).toEqual([]);
    s.done(first[0]!, NOW + 100, true);
    expect(s.due(nodes(10), NOW + 100)).toEqual(["n-2"]);
  });

  it("refetches an online node every 30 s, an offline node only once, and all of them after a reconnect", () => {
    const s = new VitalsScheduler();
    const list = [{ id: "a", online: true }, { id: "b", online: false }];
    expect(s.due(list, NOW)).toEqual(["a", "b"]);
    s.done("a", NOW, true);
    s.done("b", NOW, true);
    expect(s.due(list, NOW + REFETCH_EVERY_MS - 1)).toEqual([]);
    expect(s.due(list, NOW + REFETCH_EVERY_MS)).toEqual(["a"]);
    s.done("a", NOW + REFETCH_EVERY_MS, true);
    s.invalidate();
    expect(s.due(list, NOW + REFETCH_EVERY_MS + 1)).toEqual(["a", "b"]);
  });

  it("retries a failed fetch after the same 30 s, never in a tight loop", () => {
    const s = new VitalsScheduler();
    expect(s.due([{ id: "a", online: true }], NOW)).toEqual(["a"]);
    s.done("a", NOW, false);
    expect(s.due([{ id: "a", online: true }], NOW + 1_000)).toEqual([]);
    expect(s.due([{ id: "a", online: true }], NOW + REFETCH_EVERY_MS)).toEqual(["a"]);
  });

  it("forgets nodes that left the fleet", () => {
    const s = new VitalsScheduler();
    s.due([{ id: "a", online: true }], NOW);
    s.done("a", NOW, true);
    s.forgetExcept(new Set());
    expect(s.due([{ id: "a", online: true }], NOW + 1)).toEqual(["a"]);
  });
});
