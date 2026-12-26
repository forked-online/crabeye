import type { DeviceChain } from "../types/generated/DeviceChain";
import type { DockerDiskUsage } from "../types/generated/DockerDiskUsage";
import type { DockerPruneCandidate } from "../types/generated/DockerPruneCandidate";
import type { DockerPruneTarget } from "../types/generated/DockerPruneTarget";
import type { ModuleState } from "../types/generated/ModuleState";
import type { NodeCapabilities } from "../types/generated/NodeCapabilities";
import type { SmartState } from "../types/generated/SmartState";
import type { StorageSnapshot } from "../types/generated/StorageSnapshot";
import { formatBytes } from "./format";

/** Mirrors `crabeye_proto::SMART_REFRESH_MIN_INTERVAL_MS`: the agent re-reads a disk only when its result is this old. */
export const SMART_REFRESH_MIN_INTERVAL_MS = 60_000;
/** Mirrors `crabeye_proto::SMART_CACHE_TTL_MS`. */
export const SMART_CACHE_TTL_MS = 600_000;
/** Mirrors `crabeye_proto::MAX_PRUNE_CANDIDATES`. */
export const MAX_PRUNE_CANDIDATES = 200;

// ---- P1–P4 capability pills (plan D12, section 9.2) ---------------------------

export type PillState = "on" | "partial" | "off";

export interface PhasePill {
  id: "P1" | "P2" | "P3" | "P4";
  label: string;
  state: PillState;
  members: { name: string; state: ModuleState }[];
  /** Tooltip: every member's state. */
  title: string;
  /** Screen readers: the pill's state in words and every member's. */
  ariaLabel: string;
}

const PHASES: { id: PhasePill["id"]; label: string; members: { name: string; key: keyof NodeCapabilities }[] }[] = [
  { id: "P1", label: "P1 Proc", members: [{ name: "Processes", key: "processes" }] },
  {
    id: "P2",
    label: "P2 Svc",
    members: [
      { name: "Systemd (system)", key: "systemd_system" },
      { name: "Systemd (user)", key: "systemd_user" },
      { name: "Docker", key: "docker" },
    ],
  },
  {
    id: "P3",
    label: "P3 Sec",
    members: [
      { name: "Sec helper", key: "sec_helper" },
      { name: "Fail2ban", key: "fail2ban" },
      { name: "Firewall", key: "firewall" },
    ],
  },
  {
    id: "P4",
    label: "P4 Disk",
    members: [
      { name: "Storage", key: "storage" },
      { name: "SMART", key: "smart" },
    ],
  },
];

/**
 * One pill per phase: `partial` (amber) when any member is Restricted, `on`
 * (green) when at least one is Available, `off` (grey) when every member is
 * Unavailable or absent (older agents leave `sec_helper`/`smart` out).
 */
export function phasePills(caps: NodeCapabilities | null): PhasePill[] {
  return PHASES.map((p) => {
    const members = p.members.map((m) => ({ name: m.name, state: (caps?.[m.key] ?? "Unavailable") as ModuleState }));
    const state: PillState = members.some((m) => m.state === "Restricted")
      ? "partial"
      : members.some((m) => m.state === "Available")
        ? "on"
        : "off";
    return {
      id: p.id,
      label: p.label,
      state,
      members,
      title: `${p.label}: ${members.map((m) => `${m.name}: ${m.state}`).join(" · ")}`,
      ariaLabel: `${p.label} ${state}: ${members.map((m) => `${m.name} ${m.state}`).join(", ")}`,
    };
  });
}

// ---- Pools ------------------------------------------------------------------

/** Byte/inode bars: amber from 85 %, red from 95 %. */
export function usageLevel(pct: number): "ok" | "warn" | "crit" {
  if (pct >= 95) return "crit";
  if (pct >= 85) return "warn";
  return "ok";
}

function linkText(l: DeviceChain["links"][number]): string {
  const extra = [l.label && l.kind !== "Disk" ? l.label : null, l.dm_name].filter(Boolean).join(" ");
  return extra ? `${l.name} (${extra})` : l.name;
}

/** `nvme0n1 → nvme0n1p2 → dm-0 (LUKS2 root) → btrfs` (physical first; a disk's model is shown elsewhere). */
export function chainText(chain: DeviceChain, fstype: string): string {
  return [...chain.links.map(linkText), fstype].join(" → ");
}

// ---- SMART ------------------------------------------------------------------

const BADGES: Record<SmartState, { word: string; cls: string }> = {
  Healthy: { word: "HEALTHY", cls: "sm-healthy" },
  Warning: { word: "WARNING", cls: "sm-warning" },
  Failing: { word: "FAILING", cls: "sm-failing" },
  UnsupportedVirtual: { word: "VIRTUAL", cls: "sm-virtual" },
  Unavailable: { word: "UNAVAILABLE", cls: "sm-unavailable" },
  Standby: { word: "STANDBY", cls: "sm-standby" },
};

export function smartBadge(s: SmartState): { word: string; cls: string } {
  return BADGES[s] ?? { word: String(s).toUpperCase(), cls: "sm-unavailable" };
}

export interface CheckNow {
  enabled: boolean;
  /** Why the button is disabled (also its tooltip), or null. */
  reason: string | null;
  /** Until the oldest smartctl result reaches the 60 s floor (0 when enabled). */
  nextInMs: number;
}

/**
 * "Check now" (RefreshSmart): the agent re-reads only disks whose result is at
 * least 60 s old, so the button is enabled once one is. Ages use the agent's
 * clock (`ts_unix_ms - checked_at`) plus the browser time since the snapshot
 * arrived, so a skewed browser clock does not matter. Disks decided without
 * smartctl (virtual, refused names; `exit_status` null) are never re-read.
 */
export function checkNowState(snap: StorageSnapshot, receivedAt: number, now: number): CheckNow {
  if (snap.smart_state !== "Available") {
    return { enabled: false, reason: `SMART is ${snap.smart_state.toLowerCase()}: ${snap.smart_detail ?? "no helper"}`, nextInMs: 0 };
  }
  if (snap.disks.some((d) => d.smart === null)) {
    return { enabled: false, reason: "The first check of every disk is still running", nextInMs: 0 };
  }
  const read = snap.disks.flatMap((d) => (d.smart && d.smart.exit_status !== null ? [d.smart] : []));
  if (read.length === 0) return { enabled: false, reason: "No disk here has SMART to read (virtual or unsupported disks only)", nextInMs: 0 };
  const since = Math.max(0, now - receivedAt);
  const oldest = Math.max(...read.map((s) => Math.max(0, snap.ts_unix_ms - s.checked_at_unix_ms) + since));
  const left = SMART_REFRESH_MIN_INTERVAL_MS - oldest;
  if (left <= 0) return { enabled: true, reason: null, nextInMs: 0 };
  return {
    enabled: false,
    reason: `Checked ${Math.floor(oldest / 1000)} s ago; a new check is possible in ${Math.ceil(left / 1000)} s`,
    nextInMs: left,
  };
}

// ---- Docker reclaim -----------------------------------------------------------

function candidateText(c: DockerPruneCandidate): string {
  return c.size_rw_bytes === null ? c.name : `${c.name} (${formatBytes(c.size_rw_bytes)})`;
}

/** The short form of a protection reason ("crabeye-*", "label crabeye.protected=true"). */
export function protectedWhy(reason: string): string {
  const r = reason.replace(/^protected container:\s*/i, "");
  if (/matches crabeye-\*/.test(r)) return "crabeye-*";
  return r;
}

export interface PrunePlan {
  will: string[];
  willNot: string[];
  notes: string[];
}

/** What a prune with `targets` would remove, and what it never touches (shown in the confirm dialog). */
export function prunePlan(docker: DockerDiskUsage, targets: DockerPruneTarget[]): PrunePlan {
  const will: string[] = [];
  const willNot: string[] = [];
  const notes: string[] = [];
  const removable = docker.stopped_containers.filter((c) => !c.protected_reason);
  const kept = docker.stopped_containers.filter((c) => c.protected_reason);
  if (targets.includes("stopped_containers")) {
    will.push(
      removable.length
        ? `${removable.length} stopped container${removable.length === 1 ? "" : "s"}: ${removable.map(candidateText).join(", ")}`
        : "No unprotected stopped container to remove",
    );
  }
  if (targets.includes("dangling_images")) {
    will.push(
      docker.dangling_images
        ? `${docker.dangling_images} dangling image${docker.dangling_images === 1 ? "" : "s"} (${formatBytes(docker.dangling_images_bytes)})`
        : "No dangling image to delete",
    );
  }
  if (targets.includes("build_cache")) {
    will.push(docker.build_cache.reclaimable_bytes ? `Build cache not in use (up to ${formatBytes(docker.build_cache.reclaimable_bytes)})` : "Build cache not in use (nothing reclaimable now)");
  }
  willNot.push(`Volumes: never (${docker.volumes.count} volume${docker.volumes.count === 1 ? "" : "s"}, ${formatBytes(docker.volumes.size_bytes)})`);
  willNot.push("Running containers and the images they use");
  if (kept.length) willNot.push(`Protected stopped containers: ${kept.map((c) => `${c.name} (${protectedWhy(c.protected_reason!)})`).join(", ")}`);
  willNot.push("Tagged images, even unused ones");
  if (!targets.includes("stopped_containers")) willNot.push("Stopped containers (not selected)");
  if (!targets.includes("dangling_images")) willNot.push("Dangling images (not selected)");
  if (!targets.includes("build_cache")) willNot.push("Build cache (not selected)");
  if (docker.candidates_truncated) {
    notes.push(`More than ${MAX_PRUNE_CANDIDATES} stopped containers: the list is cut; the agent checks each one again before removing it.`);
  }
  return { will, willNot, notes };
}

// ---- Formatting -------------------------------------------------------------

/** Decimal MB/s like iostat: "43.0 MB/s", "0.25 MB/s", "0 MB/s". */
export function formatRate(bytesPerSec: number): string {
  if (!Number.isFinite(bytesPerSec) || bytesPerSec <= 0) return "0 MB/s";
  const mb = bytesPerSec / 1e6;
  return `${mb >= 1 ? mb.toFixed(1) : mb.toFixed(2)} MB/s`;
}

/** SVG polyline points for `values` in a `w` x `h` box (0 at the bottom, `max` at the top); "" below two points. */
export function sparkPoints(values: number[], w: number, h: number, max = 100): string {
  if (values.length < 2) return "";
  const step = w / (values.length - 1);
  const r = (n: number) => Math.round(n * 100) / 100;
  return values
    .map((v, i) => {
      const c = Math.max(0, Math.min(max, Number.isFinite(v) ? v : 0));
      return `${r(i * step)},${r(h - (c / max) * h)}`;
    })
    .join(" ");
}
