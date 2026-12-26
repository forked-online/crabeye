/**
 * Phase 3 client-side mirrors of crabeye-proto's validators and lockout
 * guards (`security.rs`, `fail2ban.rs`, `firewall.rs`). They explain a refusal
 * before anything is sent; the hub, the agent and the helper enforce the same
 * rules server-side, so these are advisory and kept deliberately close to the
 * Rust wording.
 */
import type { ExposureClass } from "../types/generated/ExposureClass";
import type { FirewallChangeOutcome } from "../types/generated/FirewallChangeOutcome";
import type { FirewallPolicy } from "../types/generated/FirewallPolicy";
import type { FirewallRule } from "../types/generated/FirewallRule";
import type { FirewallRuleSpec } from "../types/generated/FirewallRuleSpec";
import type { FirewallStatus } from "../types/generated/FirewallStatus";
import type { PortRange } from "../types/generated/PortRange";

export type IpCheck = { ok: true; ip: string } | { ok: false; error: string };
export type CidrCheck = { ok: true; cidr: string } | { ok: false; error: string; canonical?: string };

/** An address as 4 or 16 bytes. */
interface Addr {
  v6: boolean;
  bytes: number[];
}

function parseV4(text: string): number[] | null {
  const parts = text.split(".");
  if (parts.length !== 4) return null;
  const out: number[] = [];
  for (const p of parts) {
    // Rust's parser: decimal only, no leading zeros, 0..=255.
    if (!/^\d{1,3}$/.test(p) || (p.length > 1 && p.startsWith("0"))) return null;
    const n = Number(p);
    if (n > 255) return null;
    out.push(n);
  }
  return out;
}

function parseV6(text: string): number[] | null {
  if (!/^[0-9A-Fa-f:.]+$/.test(text)) return null;
  const halves = text.split("::");
  if (halves.length > 2) return null;
  const groups = (s: string): number[] | null => {
    if (s === "") return [];
    const out: number[] = [];
    const items = s.split(":");
    for (let i = 0; i < items.length; i++) {
      const it = items[i]!;
      if (i === items.length - 1 && it.includes(".")) {
        const v4 = parseV4(it);
        if (!v4) return null;
        out.push((v4[0]! << 8) | v4[1]!, (v4[2]! << 8) | v4[3]!);
      } else {
        if (!/^[0-9A-Fa-f]{1,4}$/.test(it)) return null;
        out.push(parseInt(it, 16));
      }
    }
    return out;
  };
  const head = groups(halves[0]!);
  const tail = halves.length === 2 ? groups(halves[1]!) : [];
  if (!head || !tail) return null;
  let all: number[];
  if (halves.length === 2) {
    const missing = 8 - head.length - tail.length;
    if (missing < 1) return null;
    all = [...head, ...new Array<number>(missing).fill(0), ...tail];
  } else {
    if (head.length !== 8) return null;
    all = head;
  }
  return all.flatMap((g) => [g >> 8, g & 0xff]);
}

function parseAddr(text: string): Addr | null {
  if (text.includes(":")) {
    const b = parseV6(text);
    return b ? { v6: true, bytes: b } : null;
  }
  const b = parseV4(text);
  return b ? { v6: false, bytes: b } : null;
}

const isMapped = (a: Addr) => a.v6 && a.bytes.slice(0, 10).every((b) => b === 0) && a.bytes[10] === 0xff && a.bytes[11] === 0xff;

/** `IpAddr::to_canonical`: an IPv4-mapped IPv6 address becomes IPv4. */
function canonicalAddr(a: Addr): Addr {
  return isMapped(a) ? { v6: false, bytes: a.bytes.slice(12) } : a;
}

/** Rust's `Display` (RFC 5952: lower case, the longest run of two or more zero groups compressed, leftmost first). */
function formatAddr(a: Addr): string {
  if (!a.v6) return a.bytes.join(".");
  if (isMapped(a)) return `::ffff:${a.bytes.slice(12).join(".")}`;
  const g: number[] = [];
  for (let i = 0; i < 16; i += 2) g.push((a.bytes[i]! << 8) | a.bytes[i + 1]!);
  let best = -1;
  let bestLen = 0;
  for (let i = 0; i < 8; ) {
    if (g[i] !== 0) {
      i++;
      continue;
    }
    let j = i;
    while (j < 8 && g[j] === 0) j++;
    if (j - i > bestLen) {
      best = i;
      bestLen = j - i;
    }
    i = j;
  }
  const hex = (xs: number[]) => xs.map((x) => x.toString(16)).join(":");
  if (bestLen < 2) return hex(g);
  return `${hex(g.slice(0, best))}::${hex(g.slice(best + bestLen))}`;
}

/** The canonical text of an address, or null if it does not parse. */
export function canonicalIp(text: string): string | null {
  const a = parseAddr(text);
  return a ? formatAddr(canonicalAddr(a)) : null;
}

/** A host address as `IpAddr::from_str` takes it (surrounding spaces trimmed), canonical. */
export function validateIp(text: string): IpCheck {
  const t = text.trim();
  if (!t) return { ok: false, error: "enter an IPv4 or IPv6 address" };
  if (t.includes("/")) return { ok: false, error: "enter a single address, not a CIDR block" };
  const c = canonicalIp(t);
  return c ? { ok: true, ip: c } : { ok: false, error: `"${t}" is not an IP address` };
}

interface Net {
  addr: Addr;
  prefix: number;
}

function bitsOf(a: Addr) {
  return a.v6 ? 128 : 32;
}

function truncate(a: Addr, prefix: number): Addr {
  const bytes = a.bytes.map((b, i) => {
    const keep = Math.max(0, Math.min(8, prefix - i * 8));
    return keep === 8 ? b : b & ((0xff << (8 - keep)) & 0xff);
  });
  return { v6: a.v6, bytes };
}

function parseNet(text: string): Net | { error: string; canonical?: string } {
  if (text.length === 0) return { error: "value is empty" };
  if (text.length > 64) return { error: `value is ${text.length} characters, longer than 64` };
  const badChar = [...text].find((c) => !/[0-9A-Fa-f.:/]/.test(c));
  if (badChar !== undefined) return { error: `value contains the character ${JSON.stringify(badChar)}` };
  const bad = { error: `"${text}" is not an IP address or CIDR block` };
  const slash = text.split("/");
  if (slash.length > 2) return bad;
  const addr = parseAddr(slash[0]!);
  if (!addr) return bad;
  let prefix = bitsOf(addr);
  if (slash.length === 2) {
    if (!/^\d{1,3}$/.test(slash[1]!)) return bad;
    prefix = Number(slash[1]);
    if (prefix > bitsOf(addr)) return bad;
  }
  // An IPv4-mapped block of /96 or longer is that IPv4 block.
  let net: Net = { addr, prefix };
  if (isMapped(addr) && prefix >= 96) net = { addr: canonicalAddr(addr), prefix: prefix - 96 };
  const trunc = truncate(net.addr, net.prefix);
  if (trunc.bytes.some((b, i) => b !== net.addr.bytes[i])) {
    const canonical = `${formatAddr(trunc)}/${net.prefix}`;
    return { error: `the block has host bits set; did you mean ${canonical}?`, canonical };
  }
  return net;
}

const netText = (n: Net) => `${formatAddr(n.addr)}/${n.prefix}`;

/** `Cidr::parse`: a CIDR block or a bare address (a host block), canonical. */
export function validateCidr(text: string): CidrCheck {
  const n = parseNet(text);
  if ("error" in n) return { ok: false, ...n };
  return { ok: true, cidr: netText(n) };
}

function overlaps(a: Net, b: Net): boolean {
  if (a.addr.v6 !== b.addr.v6) return false;
  const p = Math.min(a.prefix, b.prefix);
  const x = truncate(a.addr, p);
  const y = truncate(b.addr, p);
  return x.bytes.every((v, i) => v === y.bytes[i]);
}

function netOf(text: string): Net | null {
  const n = parseNet(text);
  return "error" in n ? null : n;
}

/** Mirrors `PROTECTED_RANGES`. */
export const PROTECTED_RANGES: [string, string][] = [
  ["127.0.0.0/8", "loopback (127.0.0.0/8)"],
  ["::1/128", "IPv6 loopback (::1)"],
  ["100.64.0.0/10", "Tailscale (100.64.0.0/10)"],
  ["fd7a:115c:a1e0::/48", "Tailscale IPv6 (fd7a:115c:a1e0::/48)"],
];
export const TAILNET_RANGES = ["100.64.0.0/10", "fd7a:115c:a1e0::/48"];
/** The one-click whitelist entry (Tailscale's CGNAT block). */
export const TAILNET_CIDR = "100.64.0.0/10";

/**
 * Why an address may never be banned, as far as the UI can tell. The hub
 * also refuses its own address and every operator's (the address a UI
 * connects from), which only it knows.
 */
export function ipProtectionReason(ip: string): string | null {
  const a = parseAddr(ip);
  if (!a) return null;
  const c = canonicalAddr(a);
  const text = formatAddr(c);
  if (c.bytes.every((b) => b === 0)) return `${text} is the unspecified address, not a host`;
  const multicast = c.v6 ? c.bytes[0] === 0xff : (c.bytes[0]! & 0xf0) === 0xe0;
  const broadcast = !c.v6 && c.bytes.every((b) => b === 255);
  if (multicast || broadcast) return `${text} is not a unicast host address`;
  const host: Net = { addr: c, prefix: bitsOf(c) };
  for (const [range, label] of PROTECTED_RANGES) {
    const r = netOf(range)!;
    if (overlaps(r, host)) return `protected address: ${text} is ${label}`;
  }
  return null;
}

/** `cidr_protection_reason` without the hub/operator part (the hub checks those). */
export function cidrProtectionReason(cidr: string): string | null {
  const n = netOf(cidr);
  if (!n) return null;
  for (const [range, label] of PROTECTED_RANGES) {
    if (overlaps(netOf(range)!, n)) return `${netText(n)} overlaps ${label}`;
  }
  return null;
}

/** `whitelist_add_refusal`: wider than /8 (IPv4) or /32 (IPv6) would switch Fail2ban off for that block. */
export function whitelistAddRefusal(cidr: string): string | null {
  const n = netOf(cidr);
  if (!n) return null;
  const min = n.addr.v6 ? 32 : 8;
  if (n.prefix < min) {
    return `${netText(n)} is too broad to whitelist (narrowest allowed prefix is /${min}): Fail2ban would ignore that whole block`;
  }
  return null;
}

/** `whitelist_remove_refusal`. */
export function whitelistRemoveRefusal(cidr: string): string | null {
  const why = cidrProtectionReason(cidr);
  return why ? `removing this entry could let Fail2ban lock out a protected address: ${why}` : null;
}

/** "" = every port; "443"; "6000:6007" (or "6000-6007"). */
export function parsePortRange(text: string): { ok: true; range: PortRange | null } | { ok: false; error: string } {
  if (text === "") return { ok: true, range: null };
  const m = /^(\d{1,5})(?:[:-](\d{1,5}))?$/.exec(text);
  if (!m) return { ok: false, error: "a port is 1-65535, a range 6000:6007" };
  const start = Number(m[1]);
  const end = m[2] === undefined ? start : Number(m[2]);
  if (start < 1 || end > 65535 || start > end) return { ok: false, error: `port range ${start}:${end} is invalid (1..=65535, start <= end)` };
  return { ok: true, range: { start, end } };
}

/** `InterfaceName::parse`: [A-Za-z0-9_.-]{1,15}, no leading '-', not '.' or '..'. */
export function validateInterface(text: string): { ok: true; name: string } | { ok: false; error: string } {
  if (!text) return { ok: false, error: "value is empty" };
  if (text.length > 15) return { ok: false, error: `value is ${text.length} characters, longer than 15` };
  const bad = [...text].find((c) => !/[A-Za-z0-9_.-]/.test(c));
  if (bad !== undefined) return { ok: false, error: `value contains the character ${JSON.stringify(bad)}` };
  if (text.startsWith("-")) return { ok: false, error: "value must not start with '-'" };
  if (text === "." || text === "..") return { ok: false, error: "'.' and '..' are not valid names" };
  return { ok: true, name: text };
}

const blocks = (a: FirewallRuleSpec["action"]) => a === "deny" || a === "reject";
const coversTcpPort = (r: FirewallRuleSpec, port: number) => r.proto !== "udp" && (!r.port || (r.port.start <= port && port <= r.port.end));
const fromAnywhere = (r: FirewallRuleSpec) => !r.source || /\/0$/.test(r.source);
const sshOrDefault = (ports: number[]) => (ports.length ? ports : [22]);

/** `blocking_rule_refusal` (the hub and agent add the hub's and the operators' addresses). */
export function blockingRuleRefusal(rule: FirewallRuleSpec, sshPorts: number[]): string | null {
  if (!blocks(rule.action)) return null;
  for (const iface of ["lo", "tailscale0"]) if (rule.interface === iface) return `never deny traffic on ${iface}`;
  const p = sshOrDefault(sshPorts).find((port) => coversTcpPort(rule, port));
  if (p !== undefined) return `would deny SSH (port ${p}/tcp): use a Fail2ban ban for a single address`;
  if (rule.source && !fromAnywhere(rule)) {
    const why = cidrProtectionReason(rule.source);
    if (why) return `would deny a protected source: ${why}`;
  }
  return null;
}

/** `FirewallRuleSpec::validate` plus the blocking guard: why the add-rule form cannot be sent. */
export function addRuleRefusal(rule: FirewallRuleSpec, sshPorts: number[]): string | null {
  if (rule.proto === "any" && rule.port && rule.port.start !== rule.port.end) return "a port range needs proto tcp or udp";
  return blockingRuleRefusal(rule, sshPorts);
}

function isAccessRule(r: FirewallRuleSpec, sshPorts: number[]): boolean {
  if (blocks(r.action)) return false;
  const ssh = sshPorts.some((p) => coversTcpPort(r, p));
  const src = r.source ? netOf(r.source) : null;
  const tailnet = r.interface === "tailscale0" || (!!src && TAILNET_RANGES.some((t) => overlaps(netOf(t)!, src)));
  return ssh || tailnet;
}

/** The delete half of `firewall_change_refusal`, for a rule as shown. */
export function deleteRuleRefusal(rule: FirewallRule, sshPorts: number[]): string | null {
  if (!rule.managed) return "foreign rule: Crabeye deletes only rules it created (UFW comment crabeye:..., table inet crabeye_managed)";
  if (!rule.spec) return "this rule is not representable (shown as raw text only), so it cannot be deleted from here";
  if (rule.protected_reason) return `protected rule: ${rule.protected_reason}`;
  if (isAccessRule(rule.spec, sshOrDefault(sshPorts))) return "deleting it would remove SSH or tailnet access";
  return null;
}

/** The default-incoming half of `firewall_change_refusal` (plus "one pending change at a time"). */
export function defaultIncomingRefusal(policy: FirewallPolicy, status: FirewallStatus): string | null {
  if (status.pending) return `another firewall change (${status.pending.change_id}) is awaiting confirmation`;
  if (policy === "allow") return null;
  const specs = status.rules.flatMap((r) => (r.spec ? [r.spec] : []));
  // Which (family, protocol) pairs the matching allow rules reach from anywhere (P3-M5: 0.0.0.0/0 is IPv4 only).
  const covered = (pred: (s: FirewallRuleSpec) => boolean) => {
    const c = { v4: new Set<string>(), v6: new Set<string>() };
    for (const s of specs) {
      if (blocks(s.action) || !pred(s)) continue;
      const protos = s.proto === "any" ? ["tcp", "udp"] : [s.proto];
      const anySrc = !!s.source && /\/0$/.test(s.source);
      const v4 = !s.source || (anySrc && !s.source.includes(":"));
      const v6 = !s.source || (anySrc && s.source.includes(":"));
      for (const p of protos) {
        if (v4) c.v4.add(p);
        if (v6) c.v6.add(p);
      }
    }
    return c;
  };
  for (const p of sshOrDefault(status.ssh_ports)) {
    const c = covered((s) => coversTcpPort(s, p) && !s.interface);
    if (!c.v4.has("tcp") && !c.v6.has("tcp")) return `default deny incoming needs an allow rule for SSH (${p}/tcp from anywhere) first`;
    const family = !c.v4.has("tcp") ? "IPv4" : !c.v6.has("tcp") ? "IPv6" : null;
    if (family) return `default deny incoming needs SSH (${p}/tcp) allowed from anywhere over ${family} too (no source, or both 0.0.0.0/0 and ::/0)`;
  }
  const t = covered((s) => s.interface === "tailscale0" && !s.port);
  if (t.v4.size === 0 && t.v6.size === 0) return "default deny incoming needs an allow rule for all traffic on tailscale0 first";
  for (const [family, have] of [["IPv4", t.v4], ["IPv6", t.v6]] as const) {
    for (const p of ["tcp", "udp"]) {
      if (!have.has(p)) return `default deny incoming needs all traffic on tailscale0 allowed for TCP and UDP from both families first (${p.toUpperCase()} over ${family} is not)`;
    }
  }
  return null;
}

/** Time left of a pending change: its `remaining_ms` when the frame arrived, minus local time since. Clocks are never compared. */
export function remainingMs(pending: { remaining_ms: number }, receivedAt: number, now: number): number {
  return Math.max(0, pending.remaining_ms - Math.max(0, now - receivedAt));
}

/** 47 000 -> "0:47" (whole seconds rounded up, so 0:00 means the time is up). */
export function countdownLabel(ms: number): string {
  const s = Math.ceil(Math.max(0, ms) / 1000);
  return `${Math.floor(s / 60)}:${String(s % 60).padStart(2, "0")}`;
}

/** One plain sentence per outcome of the dead-man's switch. */
export function outcomeText(o: FirewallChangeOutcome): string {
  switch (o) {
    case "confirmed":
      return "Confirmed: the change stays.";
    case "rolled_back_timeout":
      return "Rolled back: no confirmation arrived in time, so the previous rules were restored.";
    case "rolled_back_by_operator":
      return "Rolled back on request: the previous rules were restored.";
    case "rolled_back_hub_lost":
      return "Rolled back: the agent lost the hub while the change was pending and restored the previous rules.";
    case "rolled_back_agent_restart":
      return "Rolled back: the agent restarted while the change was pending and restored the previous rules.";
    case "rolled_back_by_sweeper":
      return "Rolled back by the root sweeper timer: the agent did not finish the change in time.";
    case "apply_failed":
      return "The change could not be applied; the previous rules were restored.";
    case "rollback_failed":
      return "Rollback failed: the previous rules could not be restored. Check the node by hand.";
  }
}

/** The six Effective Exposure classes, most exposed first, with a label and a badge style each. */
export const EXPOSURE_CLASSES: { cls: ExposureClass; label: string; style: string; hint: string }[] = [
  { cls: "INTERNET_REACHABLE", label: "Internet", style: "ex-internet", hint: "reachable from the internet" },
  { cls: "DOCKER_BYPASSES_UFW", label: "Docker bypasses firewall", style: "ex-docker", hint: "Docker publishes it past the firewall's input rules" },
  { cls: "PRIVATE_NETWORK_ONLY", label: "Private network", style: "ex-private", hint: "reachable only from private networks" },
  { cls: "TAILNET_ONLY", label: "Tailnet only", style: "ex-tailnet", hint: "reachable only over Tailscale" },
  { cls: "FIREWALL_BLOCKED", label: "Firewall blocked", style: "ex-blocked", hint: "the firewall drops it" },
  { cls: "LOCALHOST_ONLY", label: "Localhost only", style: "ex-local", hint: "bound to loopback" },
];

export function exposureInfo(cls: ExposureClass) {
  return EXPOSURE_CLASSES.find((c) => c.cls === cls) ?? { cls, label: cls, style: "ex-unknown", hint: "" };
}
