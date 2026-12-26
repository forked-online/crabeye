import { countdownLabel, outcomeText } from "../lib/security";
import { describeFirewallChange, describeRule } from "../lib/format";
import type { PendingView } from "../lib/useNow";
import type { BannedIp } from "../types/generated/BannedIp";
import type { FirewallPolicy } from "../types/generated/FirewallPolicy";
import type { FirewallRule } from "../types/generated/FirewallRule";
import type { FirewallRuleSpec } from "../types/generated/FirewallRuleSpec";
import type { WhitelistEntry } from "../types/generated/WhitelistEntry";
import type { WhitelistScope } from "../types/generated/WhitelistScope";
import type { ConfirmTarget } from "./ActionConfirmModal";

type SecurityTarget = Extract<ConfirmTarget, { kind: "security" }>;

export const scopeText = (s: WhitelistScope) => (s.kind === "Global" ? "all jails" : `jail ${s.jail}`);

export function banTarget(jail: string, ip: string): SecurityTarget {
  return {
    kind: "security",
    title: "Confirm Ban",
    request: { kind: "BanIp", jail, ip },
    meta: [`Jail: ${jail}`, `Address: ${ip}`, "Fail2ban: set <jail> banip <address>"],
    placeholder: `Why ban ${ip}?`,
  };
}

export function unbanTarget(jail: string, b: BannedIp): SecurityTarget {
  return {
    kind: "security",
    title: "Confirm Unban",
    request: { kind: "UnbanIp", jail, ip: b.ip },
    meta: [`Jail: ${jail}`, `Address: ${b.ip}`, b.permanent ? "Ban: permanent" : `Ban count: ${b.ban_count ?? "unknown"}`, ...(b.protected_reason ? [`Note: ${b.protected_reason}`] : [])],
    placeholder: `Why unban ${b.ip}?`,
  };
}

export function whitelistAddTarget(scope: WhitelistScope, cidr: string, tailnet = false): SecurityTarget {
  return {
    kind: "security",
    title: tailnet ? "Confirm Whitelist the Tailnet" : "Confirm Whitelist Entry",
    request: { kind: "AddWhitelist", scope, cidr },
    meta: [
      `Entry: ${cidr} (${scopeText(scope)})`,
      "File: /etc/fail2ban/jail.d/99-crabeye-whitelist.local (managed, atomic write)",
      "Live: fail2ban-client set <jail> addignoreip",
      ...(tailnet ? ["Effect: Fail2ban never bans a Tailscale peer"] : []),
    ],
    placeholder: tailnet ? "Why whitelist the tailnet?" : `Why whitelist ${cidr}?`,
  };
}

export function whitelistRemoveTarget(e: WhitelistEntry, blocked: string | null): SecurityTarget {
  return {
    kind: "security",
    title: "Confirm Whitelist Removal",
    request: { kind: "RemoveWhitelist", scope: e.scope, cidr: e.cidr },
    meta: [`Entry: ${e.cidr} (${scopeText(e.scope)})`, "Live: fail2ban-client set <jail> delignoreip"],
    blocked,
    placeholder: `Why remove ${e.cidr} from the whitelist?`,
  };
}

export function addRuleTarget(rule: FirewallRuleSpec, blocked: string | null): SecurityTarget {
  return {
    kind: "security",
    firewall: true,
    title: "Confirm Firewall Rule",
    request: { kind: "FirewallChange", change: { op: "AddRule", rule } },
    meta: [`Change: add '${describeRule(rule)}'`, "Rollback: automatic unless you confirm connectivity in time"],
    blocked,
    placeholder: `Why ${rule.action} ${rule.port ? `port ${rule.port.start === rule.port.end ? rule.port.start : `${rule.port.start}:${rule.port.end}`}` : "this traffic"}?`,
  };
}

export function deleteRuleTarget(rule: FirewallRule & { spec: FirewallRuleSpec }): SecurityTarget {
  return {
    kind: "security",
    firewall: true,
    title: "Confirm Firewall Rule Delete",
    request: { kind: "FirewallChange", change: { op: "DeleteRule", rule_id: rule.id, rule: rule.spec } },
    meta: [`Change: delete ${rule.id} '${describeRule(rule.spec)}'`, `As read: ${rule.raw}`, "Rollback: automatic unless you confirm connectivity in time"],
    placeholder: `Why delete ${rule.id}?`,
  };
}

export function defaultIncomingTarget(policy: FirewallPolicy, current: FirewallPolicy | null, blocked: string | null): SecurityTarget {
  return {
    kind: "security",
    firewall: true,
    title: "Confirm Default Incoming Policy",
    request: { kind: "FirewallChange", change: { op: "SetDefaultIncoming", policy } },
    meta: [`Change: default incoming ${current ?? "unknown"} -> ${policy}`, "Rollback: automatic unless you confirm connectivity in time"],
    blocked,
    placeholder: `Why set default incoming to ${policy}?`,
  };
}

/** Confirm connectivity: keeps the pending change (speed matters: the reason starts filled in). */
export function confirmChangeTarget(view: PendingView): SecurityTarget {
  return {
    kind: "security",
    title: "Confirm Connectivity",
    request: { kind: "ConfirmFirewallChange", change_id: view.pending.change_id },
    meta: [`Change: ${describeFirewallChange(view.pending.change)}`, `Change id: ${view.pending.change_id}`, `Window: ${countdownLabel(view.pending.timeout_ms)}`],
    placeholder: "Why keep this change?",
    prefillReason: "Connectivity verified: keep the change",
    countdown: view,
  };
}

/** Rollback now: restores the snapshot taken before the change. */
export function rollbackChangeTarget(view: PendingView): SecurityTarget {
  return {
    kind: "security",
    title: "Confirm Rollback",
    request: { kind: "RollbackFirewallChange", change_id: view.pending.change_id },
    meta: [`Change: ${describeFirewallChange(view.pending.change)}`, `Change id: ${view.pending.change_id}`, "Result: Rolls the change back now: the previous rules are restored"],
    placeholder: "Why roll it back?",
    prefillReason: "Rolling the change back from the Crabeye UI",
    countdown: view,
  };
}
