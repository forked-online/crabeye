import type { HostVitals } from "../types/generated/HostVitals";
import type { VitalsSample } from "../types/generated/VitalsSample";

/** The sidebar sparklines cover the last 15 minutes (the hub persists a 10 s rollup: at most ~90 rows). */
export const HISTORY_WINDOW_MS = 15 * 60_000;
/** An online node's history is fetched again this often (a failed fetch waits as long). */
export const REFETCH_EVERY_MS = 30_000;
/** At most this many history requests at once, whatever the fleet size. */
export const MAX_IN_FLIGHT = 2;

const ramPct = (used: number, total: number) => (total > 0 ? (used / total) * 100 : 0);

/**
 * CPU % and RAM % series from the persisted rollups inside the window, with
 * the live `latest_vitals` points seen since then appended when newer than
 * the last row (between fetches the line keeps moving every 2 s).
 */
export function sparkSeries(rows: VitalsSample[], live: HostVitals | HostVitals[] | null, now: number): { cpu: number[]; ram: number[] } {
  const from = now - HISTORY_WINDOW_MS;
  const kept = rows.filter((r) => r.ts_ms >= from);
  const cpu = kept.map((r) => r.cpu_pct);
  const ram = kept.map((r) => ramPct(r.mem_used_bytes, r.mem_total_bytes));
  let lastTs = kept.length ? kept[kept.length - 1]!.ts_ms : -Infinity;
  for (const l of live === null ? [] : Array.isArray(live) ? live : [live]) {
    if (l.ts_unix_ms <= lastTs || l.ts_unix_ms < from) continue;
    cpu.push(l.cpu_pct);
    ram.push(ramPct(l.mem_used_bytes, l.mem_total_bytes));
    lastTs = l.ts_unix_ms;
  }
  return { cpu, ram };
}

/**
 * Decides which nodes' histories to fetch: never more than
 * {@link MAX_IN_FLIGHT} at once, an online node again after
 * {@link REFETCH_EVERY_MS}, an offline node once (it has no new rows), a
 * failed fetch after the same wait, and every node again after
 * {@link invalidate} (a reconnect).
 */
export class VitalsScheduler {
  /** When each node's last fetch ended and whether it worked. */
  private last = new Map<string, { at: number; ok: boolean }>();
  private inFlight = new Set<string>();

  due(nodes: { id: string; online: boolean }[], now: number): string[] {
    const out: string[] = [];
    for (const n of nodes) {
      if (this.inFlight.size >= MAX_IN_FLIGHT) break;
      if (this.inFlight.has(n.id)) continue;
      const l = this.last.get(n.id);
      // An offline node read once has no new rows; anything else waits 30 s.
      if (l && ((!n.online && l.ok) || now - l.at < REFETCH_EVERY_MS)) continue;
      this.inFlight.add(n.id);
      out.push(n.id);
    }
    return out;
  }

  /** A fetch ended (`ok` false: it failed and is retried after the same wait). */
  done(id: string, now: number, ok: boolean): void {
    this.inFlight.delete(id);
    this.last.set(id, { at: now, ok });
  }

  /** Fetch every node again (after a reconnect). */
  invalidate(): void {
    this.last.clear();
  }

  forgetExcept(ids: Set<string>): void {
    for (const id of [...this.last.keys()]) if (!ids.has(id)) this.last.delete(id);
  }
}
