import type { ActionRequest } from "../types/generated/ActionRequest";
import type { CgroupOwner } from "../types/generated/CgroupOwner";
import type { DockerPruneTarget } from "../types/generated/DockerPruneTarget";
import type { FirewallChange } from "../types/generated/FirewallChange";
import type { FirewallRuleSpec } from "../types/generated/FirewallRuleSpec";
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
    case "UnbanIp":
    case "BanIp":
      return `ip=${t.ip} (jail ${t.jail})`;
    case "AddWhitelist":
    case "RemoveWhitelist":
      return `whitelist=${t.cidr} (${t.scope.kind === "Global" ? "all jails" : `jail ${t.scope.jail}`})`;
    case "FirewallChange":
      return `firewall: ${describeFirewallChange(t.change)}`;
    case "ConfirmFirewallChange":
    case "RollbackFirewallChange":
      return `firewall change=${t.change_id}`;
    case "DockerPrune":
      return `docker prune: ${describePruneTargets(t.targets)} (volumes never)`;
  }
}

const PRUNE_ORDER: DockerPruneTarget[] = ["stopped_containers", "dangling_images", "build_cache"];
const PRUNE_WORDS: Record<DockerPruneTarget, string> = {
  stopped_containers: "stopped containers",
  dangling_images: "dangling images",
  build_cache: "build cache",
};

/** Prune targets in the agent's run order (containers, then dangling images, then build cache). */
export function describePruneTargets(targets: DockerPruneTarget[]): string {
  return PRUNE_ORDER.filter((t) => targets.includes(t))
    .map((t) => PRUNE_WORDS[t])
    .join(", ");
}

/** UFW-style wording of a rule, e.g. `allow proto tcp from any to any port 443` (mirrors the Rust `Display`). */
export function describeRule(r: FirewallRuleSpec): string {
  const parts: string[] = [r.action];
  if (r.interface) parts.push(`in on ${r.interface}`);
  if (r.proto !== "any") parts.push(`proto ${r.proto}`);
  parts.push(r.source && !r.source.endsWith("/0") ? `from ${r.source}` : "from any");
  if (r.port) parts.push(`to any port ${r.port.start === r.port.end ? r.port.start : `${r.port.start}:${r.port.end}`}`);
  else parts.push("to any");
  return parts.join(" ");
}

export function describeFirewallChange(c: FirewallChange): string {
  switch (c.op) {
    case "AddRule":
      return `add '${describeRule(c.rule)}'`;
    case "DeleteRule":
      return `delete ${c.rule_id} '${describeRule(c.rule)}'`;
    case "SetDefaultIncoming":
      return `default incoming ${c.policy}`;
  }
}

/** "system" or "user uid 1000". */
export function scopeLabel(scope: UnitScope): string {
  return scope.kind === "System" ? "system" : `user uid ${scope.uid}`;
}

/** 0 B, 2.0 KiB, 5.0 MiB, 256 MiB, 1.0 GiB (one decimal below 100). */
export function formatBytes(n: number): string {
  const units = ["B", "KiB", "MiB", "GiB", "TiB"];
  let v = n;
  let i = 0;
  while (v >= 1024 && i < units.length - 1) {
    v /= 1024;
    i += 1;
  }
  if (i === 0) return `${Math.round(v)} B`;
  return `${v >= 100 ? Math.round(v) : v.toFixed(1)} ${units[i]}`;
}

/** "3h 12m ago" style age of a Unix ms timestamp. */
export function sinceLabel(ms: number, now: number = Date.now()): string {
  const s = Math.max(0, Math.floor((now - ms) / 1000));
  if (s < 60) return `${s}s ago`;
  const m = Math.floor(s / 60);
  if (m < 60) return `${m}m ago`;
  const h = Math.floor(m / 60);
  if (h < 48) return `${h}h ${m % 60}m ago`;
  return `${Math.floor(h / 24)}d ${h % 24}h ago`;
}

/** Local HH:MM:SS.mmm for a log line. */
export function logTime(ms: number): string {
  const d = new Date(ms);
  return `${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}.${String(d.getMilliseconds()).padStart(3, "0")}`;
}

/** Shown form of a host IP in a port binding ("::" -> "[::]"). */
export function hostAddr(ip: string): string {
  return ip.includes(":") ? `[${ip}]` : ip;
}
