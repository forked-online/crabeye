import type { DeviceChain } from "../types/generated/DeviceChain";
import type { DockerDiskUsage } from "../types/generated/DockerDiskUsage";
import type { DockerPruneTarget } from "../types/generated/DockerPruneTarget";
import type { ModuleState } from "../types/generated/ModuleState";
import type { NodeCapabilities } from "../types/generated/NodeCapabilities";
import type { SmartState } from "../types/generated/SmartState";
import type { StorageSnapshot } from "../types/generated/StorageSnapshot";

// Skeleton (P4 UI red): implemented in the green commit.
export const SMART_REFRESH_MIN_INTERVAL_MS = 60_000;
export type PillState = "on" | "partial" | "off";
export interface PhasePill {
  id: "P1" | "P2" | "P3" | "P4";
  label: string;
  state: PillState;
  members: { name: string; state: ModuleState }[];
  title: string;
  ariaLabel: string;
}
const todo = (): never => {
  throw new Error("not implemented");
};
export const phasePills = (_c: NodeCapabilities | null): PhasePill[] => todo();
export const usageLevel = (_pct: number): "ok" | "warn" | "crit" => todo();
export const smartBadge = (_s: SmartState): { word: string; cls: string } => todo();
export const checkNowState = (_s: StorageSnapshot, _receivedAt: number, _now: number): { enabled: boolean; reason: string | null; nextInMs: number } => todo();
export const prunePlan = (_d: DockerDiskUsage, _t: DockerPruneTarget[]): { will: string[]; willNot: string[]; notes: string[] } => todo();
export const formatRate = (_b: number): string => todo();
export const chainText = (_c: DeviceChain, _fstype: string): string => todo();
export const sparkPoints = (_v: number[], _w: number, _h: number, _max?: number): string => todo();
