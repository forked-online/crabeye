import { describe, expect, it } from "vitest";
import type { FirewallRule } from "../types/generated/FirewallRule";
import type { FirewallRuleSpec } from "../types/generated/FirewallRuleSpec";
import type { FirewallStatus } from "../types/generated/FirewallStatus";
import {
  addRuleRefusal,
  blockingRuleRefusal,
  canonicalIp,
  countdownLabel,
  defaultIncomingRefusal,
  deleteRuleRefusal,
  EXPOSURE_CLASSES,
  ipProtectionReason,
  outcomeText,
  parsePortRange,
  remainingMs,
  validateCidr,
  validateInterface,
  validateIp,
  whitelistAddRefusal,
  whitelistRemoveRefusal,
} from "./security";

const spec = (over: Partial<FirewallRuleSpec>): FirewallRuleSpec => ({ action: "allow", proto: "tcp", port: null, source: null, interface: null, ...over });
const rule = (id: string, s: FirewallRuleSpec | null, over: Partial<FirewallRule> = {}): FirewallRule => ({
  id,
  chain: "ufw",
  position: 1,
  spec: s,
  family: "Both",
  raw: "raw",
  managed: false,
  protected_reason: null,
  ...over,
});
const status = (rules: FirewallRule[], over: Partial<FirewallStatus> = {}): FirewallStatus => ({
  state: "Available",
  detail: null,
  backend: "Ufw",
  active: true,
  default_incoming: "allow",
  chains: [],
  rules,
  unparsed_rules: 0,
  ssh_ports: [22, 2222],
  ssh_port_source: "SshdT",
  nft_tables: [],
  docker_chains: false,
  pending: null,
  warnings: [],
  ...over,
});

describe("IP and CIDR validation (mirrors crabeye-proto)", () => {
  it("accepts IPv4 and IPv6 host addresses and folds IPv4-mapped IPv6", () => {
    expect(validateIp("203.0.113.7")).toEqual({ ok: true, ip: "203.0.113.7" });
    expect(validateIp(" 2001:DB8::7 ")).toEqual({ ok: true, ip: "2001:db8::7" });
    expect(validateIp("::ffff:127.0.0.1")).toEqual({ ok: true, ip: "127.0.0.1" });
    expect(canonicalIp("2001:0db8:0000:0000:0000:0000:0000:0001")).toBe("2001:db8::1");
    expect(canonicalIp("2001:db8:0:1:0:0:0:1")).toBe("2001:db8:0:1::1");
  });

  it("refuses CIDRs, host names, zone ids, injected text and leading zeros", () => {
    for (const bad of ["203.0.113.7/32", "evil.example", "fe80::1%eth0", "1.2.3.4; id", "1.2.3", "01.2.3.4", "256.1.1.1", "::::", ""]) {
      const r = validateIp(bad);
      expect(r.ok, bad).toBe(false);
    }
  });

  it("validates CIDR blocks: bare address is a host block, host bits get the canonical hint, prefix limits", () => {
    expect(validateCidr("198.51.100.0/24")).toEqual({ ok: true, cidr: "198.51.100.0/24" });
    expect(validateCidr("203.0.113.7")).toEqual({ ok: true, cidr: "203.0.113.7/32" });
    expect(validateCidr("2001:db8::1")).toEqual({ ok: true, cidr: "2001:db8::1/128" });
    expect(validateCidr("::ffff:10.0.0.0/104")).toEqual({ ok: true, cidr: "10.0.0.0/8" });
    const hb = validateCidr("10.1.2.3/24");
    expect(hb).toMatchObject({ ok: false, canonical: "10.1.2.0/24" });
    expect(hb.ok ? "" : hb.error).toMatch(/host bits set; did you mean 10\.1\.2\.0\/24\?/);
    expect(validateCidr("2001:db8::1/64")).toMatchObject({ ok: false, canonical: "2001:db8::/64" });
    for (const bad of ["1.2.3.4/33", "::/129", "1.2.3.4/", "/8", "1.2.3.4/8/8", "10.0.0.0/8 ", "1.2.3.4,5.6.7.8", "$(id)", "1".repeat(65)]) {
      expect(validateCidr(bad).ok, bad).toBe(false);
    }
    expect(validateCidr("1.2.3.4,5.6.7.8")).toMatchObject({ ok: false, error: expect.stringMatching(/","/) });
  });

  it("explains protected addresses the UI can know about (the hub also refuses its own and the operator's)", () => {
    expect(ipProtectionReason("127.9.9.9")).toMatch(/loopback/);
    expect(ipProtectionReason("::1")).toMatch(/IPv6 loopback/);
    expect(ipProtectionReason("100.64.0.1")).toMatch(/Tailscale/);
    expect(ipProtectionReason("100.127.255.254")).toMatch(/Tailscale/);
    expect(ipProtectionReason("fd7a:115c:a1e0::1")).toMatch(/Tailscale IPv6/);
    expect(ipProtectionReason("::ffff:100.100.100.100")).toMatch(/Tailscale/);
    expect(ipProtectionReason("0.0.0.0")).toMatch(/unspecified/);
    expect(ipProtectionReason("224.0.0.1")).toMatch(/not a unicast host/);
    expect(ipProtectionReason("255.255.255.255")).toMatch(/not a unicast host/);
    expect(ipProtectionReason("ff02::1")).toMatch(/not a unicast host/);
    expect(ipProtectionReason("100.128.0.1")).toBeNull();
    expect(ipProtectionReason("100.63.255.255")).toBeNull();
    expect(ipProtectionReason("203.0.113.7")).toBeNull();
  });

  it("whitelist guards: too broad to add, protecting entries cannot be removed", () => {
    expect(whitelistAddRefusal("10.0.0.0/7")).toMatch(/too broad.*\/8/);
    expect(whitelistAddRefusal("2001:db8::/31")).toMatch(/too broad.*\/32/);
    expect(whitelistAddRefusal("0.0.0.0/0")).toMatch(/too broad/);
    expect(whitelistAddRefusal("10.0.0.0/8")).toBeNull();
    expect(whitelistAddRefusal("100.64.0.0/10")).toBeNull();
    expect(whitelistRemoveRefusal("100.64.0.0/10")).toMatch(/lock out a protected address: 100\.64\.0\.0\/10 overlaps Tailscale/);
    expect(whitelistRemoveRefusal("127.0.0.1/32")).toMatch(/loopback/);
    expect(whitelistRemoveRefusal("198.51.100.0/24")).toBeNull();
  });
});

describe("firewall guards (client-side mirror of firewall_change_refusal)", () => {
  it("parses ports and ranges, refuses bad ones", () => {
    expect(parsePortRange("")).toEqual({ ok: true, range: null });
    expect(parsePortRange("443")).toEqual({ ok: true, range: { start: 443, end: 443 } });
    expect(parsePortRange("6000:6007")).toEqual({ ok: true, range: { start: 6000, end: 6007 } });
    expect(parsePortRange("6000-6007")).toEqual({ ok: true, range: { start: 6000, end: 6007 } });
    for (const bad of ["0", "65536", "7:6", "abc", "1:2:3", "22 "]) expect(parsePortRange(bad).ok, bad).toBe(false);
    expect(validateInterface("tailscale0")).toEqual({ ok: true, name: "tailscale0" });
    for (const bad of ["eth0;", "a b", "eth+", "x".repeat(16), "-eth0", ".."]) expect(validateInterface(bad).ok, bad).toBe(false);
  });

  it("never denies SSH, lo, tailscale0 or a protected source; allows the rest", () => {
    const ssh = [22, 2222];
    expect(blockingRuleRefusal(spec({ action: "deny", port: { start: 22, end: 22 } }), ssh)).toMatch(/would deny SSH \(port 22\/tcp\)/);
    expect(blockingRuleRefusal(spec({ action: "reject", port: { start: 2000, end: 3000 } }), ssh)).toMatch(/port 2222\/tcp/);
    expect(blockingRuleRefusal(spec({ action: "deny", proto: "any" }), ssh)).toMatch(/would deny SSH/);
    expect(blockingRuleRefusal(spec({ action: "deny", proto: "udp", port: { start: 22, end: 22 } }), ssh)).toBeNull();
    expect(blockingRuleRefusal(spec({ action: "deny", proto: "any", interface: "tailscale0", port: { start: 80, end: 80 } }), ssh)).toMatch(/never deny traffic on tailscale0/);
    expect(blockingRuleRefusal(spec({ action: "deny", interface: "lo", port: { start: 80, end: 80 } }), ssh)).toMatch(/never deny traffic on lo/);
    expect(blockingRuleRefusal(spec({ action: "deny", source: "100.0.0.0/8", port: { start: 80, end: 80 } }), ssh)).toMatch(/protected source: 100\.0\.0\.0\/8 overlaps Tailscale/);
    expect(blockingRuleRefusal(spec({ action: "deny", port: { start: 8080, end: 8080 } }), ssh)).toBeNull();
    expect(blockingRuleRefusal(spec({ action: "deny", source: "0.0.0.0/0", port: { start: 8080, end: 8080 } }), ssh)).toBeNull();
    expect(blockingRuleRefusal(spec({ action: "allow", port: { start: 22, end: 22 } }), ssh)).toBeNull();
    expect(blockingRuleRefusal(spec({ action: "deny", port: { start: 22, end: 22 } }), [])).toMatch(/port 22/);
    expect(addRuleRefusal(spec({ action: "allow", proto: "any", port: { start: 80, end: 81 } }), ssh)).toMatch(/needs proto tcp or udp/);
    expect(addRuleRefusal(spec({ action: "deny", port: { start: 22, end: 22 } }), ssh)).toMatch(/would deny SSH/);
    expect(addRuleRefusal(spec({ action: "allow", proto: "any", port: { start: 80, end: 80 } }), ssh)).toBeNull();
  });

  it("deletes only managed, unprotected, parsed rules that are not SSH/tailnet access", () => {
    expect(deleteRuleRefusal(rule("ufw:1", spec({ port: { start: 9187, end: 9187 } })), [22])).toMatch(/foreign rule/);
    expect(deleteRuleRefusal(rule("ufw:5", null, { managed: true }), [22])).toMatch(/not representable|raw/);
    expect(deleteRuleRefusal(rule("ufw:2", spec({ port: { start: 5432, end: 5432 } }), { managed: true, protected_reason: "keeps SSH reachable" }), [22])).toMatch(/protected rule: keeps SSH reachable/);
    expect(deleteRuleRefusal(rule("ufw:3", spec({ port: { start: 22, end: 22 } }), { managed: true }), [22])).toMatch(/SSH or tailnet access/);
    expect(deleteRuleRefusal(rule("ufw:4", spec({ source: "100.64.0.0/10", port: { start: 80, end: 80 } }), { managed: true }), [22])).toMatch(/SSH or tailnet access/);
    expect(deleteRuleRefusal(rule("ufw:6", spec({ port: { start: 5432, end: 5432 }, source: "10.0.0.0/8" }), { managed: true }), [22])).toBeNull();
  });

  it("default deny incoming needs SSH and tailscale0 allows first", () => {
    const sshAllow = (p: number) => rule(`ufw:${p}`, spec({ port: { start: p, end: p } }));
    const ts = rule("ufw:ts", spec({ proto: "any", interface: "tailscale0" }));
    expect(defaultIncomingRefusal("allow", status([]))).toBeNull();
    expect(defaultIncomingRefusal("deny", status([ts]))).toMatch(/needs an allow rule for SSH \(22\/tcp from anywhere\)/);
    expect(defaultIncomingRefusal("deny", status([sshAllow(22), ts]))).toMatch(/2222\/tcp/);
    expect(defaultIncomingRefusal("reject", status([sshAllow(22), sshAllow(2222)]))).toMatch(/all traffic on tailscale0/);
    expect(defaultIncomingRefusal("deny", status([sshAllow(22), sshAllow(2222), ts]))).toBeNull();
    expect(defaultIncomingRefusal("deny", status([sshAllow(22), sshAllow(2222), ts], { pending: { change_id: "c-9" } as never }))).toMatch(/c-9.*awaiting confirmation/);
  });
});

describe("default deny guard: both families, tailscale0 TCP and UDP (P3-M5)", () => {
  const ssh = (p: number, source: string | null = null) => rule(`ufw:${p}${source ?? ""}`, spec({ port: { start: p, end: p }, source }));
  const ts = (proto: "tcp" | "udp" | "any", source: string | null = null) => rule(`ufw:ts-${proto}`, spec({ proto, interface: "tailscale0", source }));
  it("an IPv4-only (0.0.0.0/0) or IPv6-only (::/0) SSH allow is not enough", () => {
    expect(defaultIncomingRefusal("deny", status([ssh(22, "0.0.0.0/0"), ssh(2222), ts("any")]))).toMatch(/22\/tcp.*IPv6/);
    expect(defaultIncomingRefusal("deny", status([ssh(22, "::/0"), ssh(2222), ts("any")]))).toMatch(/22\/tcp.*IPv4/);
    expect(defaultIncomingRefusal("deny", status([ssh(22, "0.0.0.0/0"), ssh(22, "::/0"), ssh(2222), ts("any")]))).toBeNull();
  });
  it("tailscale0 needs TCP and UDP, from both families", () => {
    expect(defaultIncomingRefusal("deny", status([ssh(22), ssh(2222), ts("tcp")]))).toMatch(/tailscale0.*UDP/);
    expect(defaultIncomingRefusal("deny", status([ssh(22), ssh(2222), ts("tcp"), ts("udp")]))).toBeNull();
    expect(defaultIncomingRefusal("deny", status([ssh(22), ssh(2222), ts("any", "100.64.0.0/10")]))).toMatch(/tailscale0/);
  });
});

describe("dead-man's switch helpers", () => {
  it("counts down from remaining_ms at arrival, never below zero", () => {
    expect(remainingMs({ remaining_ms: 47_000 }, 1_000, 1_000)).toBe(47_000);
    expect(remainingMs({ remaining_ms: 47_000 }, 1_000, 6_500)).toBe(41_500);
    expect(remainingMs({ remaining_ms: 3_000 }, 1_000, 9_000)).toBe(0);
    expect(countdownLabel(47_000)).toBe("0:47");
    expect(countdownLabel(60_000)).toBe("1:00");
    expect(countdownLabel(9_001)).toBe("0:10");
    expect(countdownLabel(0)).toBe("0:00");
  });

  it("words every outcome plainly", () => {
    expect(outcomeText("confirmed")).toMatch(/confirmed: the change stays/i);
    expect(outcomeText("rolled_back_timeout")).toMatch(/rolled back: no confirmation arrived in time/i);
    expect(outcomeText("rolled_back_by_operator")).toMatch(/rolled back on request/i);
    expect(outcomeText("rolled_back_hub_lost")).toMatch(/lost the hub/i);
    expect(outcomeText("rolled_back_agent_restart")).toMatch(/agent restarted/i);
    expect(outcomeText("rolled_back_by_sweeper")).toMatch(/sweeper/i);
    expect(outcomeText("apply_failed")).toMatch(/could not be applied/i);
    expect(outcomeText("rollback_failed")).toMatch(/rollback failed.*check the node by hand/i);
  });

  it("lists the six exposure classes with distinct labels and styles", () => {
    expect(EXPOSURE_CLASSES.map((c) => c.cls)).toEqual(["INTERNET_REACHABLE", "DOCKER_BYPASSES_UFW", "PRIVATE_NETWORK_ONLY", "TAILNET_ONLY", "FIREWALL_BLOCKED", "LOCALHOST_ONLY"]);
    expect(new Set(EXPOSURE_CLASSES.map((c) => c.label)).size).toBe(6);
    expect(new Set(EXPOSURE_CLASSES.map((c) => c.style)).size).toBe(6);
  });
});
