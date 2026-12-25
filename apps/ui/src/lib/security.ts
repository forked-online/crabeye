// Phase 3 client-side mirrors of crabeye-proto's validators and guards (skeleton).
import type { ExposureClass } from "../types/generated/ExposureClass";
import type { FirewallChangeOutcome } from "../types/generated/FirewallChangeOutcome";
import type { FirewallPolicy } from "../types/generated/FirewallPolicy";
import type { FirewallRule } from "../types/generated/FirewallRule";
import type { FirewallRuleSpec } from "../types/generated/FirewallRuleSpec";
import type { FirewallStatus } from "../types/generated/FirewallStatus";
import type { PortRange } from "../types/generated/PortRange";

export type IpCheck = { ok: true; ip: string } | { ok: false; error: string };
export type CidrCheck = { ok: true; cidr: string } | { ok: false; error: string; canonical?: string };

export function canonicalIp(_text: string): string | null {
  return null;
}
export function validateIp(_text: string): IpCheck {
  return { ok: false, error: "not implemented" };
}
export function validateCidr(_text: string): CidrCheck {
  return { ok: false, error: "not implemented" };
}
export function ipProtectionReason(_ip: string): string | null {
  return null;
}
export function cidrProtectionReason(_cidr: string): string | null {
  return null;
}
export function whitelistAddRefusal(_cidr: string): string | null {
  return null;
}
export function whitelistRemoveRefusal(_cidr: string): string | null {
  return null;
}
export function parsePortRange(_text: string): { ok: true; range: PortRange | null } | { ok: false; error: string } {
  return { ok: false, error: "not implemented" };
}
export function validateInterface(_text: string): { ok: true; name: string } | { ok: false; error: string } {
  return { ok: false, error: "not implemented" };
}
export function blockingRuleRefusal(_rule: FirewallRuleSpec, _sshPorts: number[]): string | null {
  return null;
}
export function addRuleRefusal(_rule: FirewallRuleSpec, _sshPorts: number[]): string | null {
  return null;
}
export function deleteRuleRefusal(_rule: FirewallRule, _sshPorts: number[]): string | null {
  return null;
}
export function defaultIncomingRefusal(_policy: FirewallPolicy, _status: FirewallStatus): string | null {
  return null;
}
export function remainingMs(_pending: { remaining_ms: number }, _receivedAt: number, _now: number): number {
  return 0;
}
export function countdownLabel(_ms: number): string {
  return "";
}
export function outcomeText(_o: FirewallChangeOutcome): string {
  return "";
}
export const EXPOSURE_CLASSES: { cls: ExposureClass; label: string; style: string; hint: string }[] = [];
