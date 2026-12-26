import type { HostVitals } from "../types/generated/HostVitals";
import type { VitalsSample } from "../types/generated/VitalsSample";

// Skeleton (P4 UI red): implemented in the green commit.
export const HISTORY_WINDOW_MS = 15 * 60_000;
export const REFETCH_EVERY_MS = 30_000;
export const MAX_IN_FLIGHT = 2;
export function sparkSeries(_rows: VitalsSample[], _live: HostVitals | null, _now: number): { cpu: number[]; ram: number[] } {
  throw new Error("not implemented");
}
export class VitalsScheduler {
  due(_nodes: { id: string; online: boolean }[], _now: number): string[] {
    return [];
  }
  done(_id: string, _now: number, _ok: boolean): void {}
  invalidate(): void {}
  forgetExcept(_ids: Set<string>): void {}
}
