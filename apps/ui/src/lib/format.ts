import type { ActionRequest } from "../types/generated/ActionRequest";
import type { CgroupOwner } from "../types/generated/CgroupOwner";
import type { ProcessInfo } from "../types/generated/ProcessInfo";
import type { RiskTier } from "../types/generated/RiskTier";
import type { UnitScope } from "../types/generated/UnitScope";

/** Mirrors `crabeye_proto::HIGH_PRIVILEGE_CAPS` (highlighted chips). */
export const HIGH_PRIVILEGE_CAPS = new Set([
  "CAP_SYS_ADMIN",
  "CAP_NET_ADMIN",
  "CAP_SYS_PTRACE",
  "CAP_DAC_OVERRIDE",
  "CAP_DAC_READ_SEARCH",
  "CAP_SETUID",
  "CAP_SETGID",
  "CAP_SYS_RAWIO",
  "CAP_SYS_MODULE",
  "CAP_BPF",
]);

const HIGH_PRIVILEGE_ORDER = [...HIGH_PRIVILEGE_CAPS];

/** High-privilege caps first (in HIGH_PRIVILEGE_CAPS order), then the rest in their original (bit) order; duplicates dropped. */
export function orderCaps(caps: string[]): string[] {
  const unique = [...new Set(caps)];
  const hi = HIGH_PRIVILEGE_ORDER.filter((c) => unique.includes(c));
  return [...hi, ...unique.filter((c) => !HIGH_PRIVILEGE_CAPS.has(c))];
}

export const RISK_TIERS: RiskTier[] = ["PublicRoot", "Root", "ElevatedCaps", "PublicNonRoot", "Sandboxed", "Standard"];

export function tierRank(t: RiskTier): number {
  return RISK_TIERS.indexOf(t);
}

const pad = (n: number) => String(n).padStart(2, "0");

/** 18d 04h 22m */
export function formatUptime(secs: number): string {
  const d = Math.floor(secs / 86400);
  const h = Math.floor((secs % 86400) / 3600);
  const m = Math.floor((secs % 3600) / 60);
  return `${d}d ${pad(h)}h ${pad(m)}m`;
}

/** Bytes -> GiB with one decimal ("3.0"). */
export function gib(bytes: number): string {
  return (bytes / 1024 ** 3).toFixed(1);
}

export function formatRss(bytes: number): string {
  if (bytes >= 1024 ** 3) return `${(bytes / 1024 ** 3).toFixed(1)} GB`;
  return `${Math.round(bytes / 1024 ** 2)} MB`;
}

export function cgroupLabel(owner: CgroupOwner): string {
  switch (owner.kind) {
    case "Systemd":
      return `systemd:${owner.value}`;
    case "Docker":
      return `docker:${owner.value.slice(0, 12)}`;
    case "UserSession":
      return "user:session";
    case "Other":
      return owner.value ? `cgroup:${owner.value}` : "cgroup:?";
  }
}

export function commandLine(p: ProcessInfo): string {
  return p.cmdline.length ? p.cmdline.join(" ") : `[${p.name}]`;
}

export function hasPublicListener(p: ProcessInfo): boolean {
  return p.listening_ports.some((l) => l.exposure === "Public");
}

export function clockTime(ms: number): string {
  const d = new Date(ms);
  return `${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`;
}

/** One-line description of an action's target, for the audit log. */
export function describeTarget(t: ActionRequest): string {
  switch (t.kind) {
    case "SignalProcess":
      return `pid=${t.pid} (start_time_ticks=${t.start_time_ticks})`;
    case "SystemdUnit": {
      const scope = t.unit.scope.kind === "System" ? "system" : `user:${t.unit.scope.uid}`;
      return `unit=${t.unit.name} (${scope})`;
    }
    case "DockerContainer":
      return `container=${t.name} (${t.id.slice(0, 12)})`;
    case "DockerStackRestart":
      return `stack=${t.project}`;
  }
}

/** "system" or "user uid 1000". */
export function scopeLabel(scope: UnitScope): string {
  return scope.kind === "System" ? "system" : `user uid ${scope.uid}`;
}
