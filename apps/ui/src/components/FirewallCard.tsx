import { useState } from "react";
import { describeRule } from "../lib/format";
import { addRuleRefusal, defaultIncomingRefusal, deleteRuleRefusal, parsePortRange, validateCidr, validateInterface } from "../lib/security";
import type { FirewallPolicy } from "../types/generated/FirewallPolicy";
import type { FirewallRule } from "../types/generated/FirewallRule";
import type { FirewallRuleSpec } from "../types/generated/FirewallRuleSpec";
import type { FirewallStatus } from "../types/generated/FirewallStatus";
import type { PendingFirewallChange } from "../types/generated/PendingFirewallChange";
import type { RuleAction } from "../types/generated/RuleAction";
import type { RuleProto } from "../types/generated/RuleProto";
import type { ConfirmTarget } from "./ActionConfirmModal";
import { addRuleTarget, defaultIncomingTarget, deleteRuleTarget } from "./securityTargets";

interface Props {
  fw: FirewallStatus;
  /** The pending change for this node (from the countdown frames, or the snapshot's own). */
  pending: PendingFirewallChange | null;
  disabledReason: string | null;
  /** A rule id picked from the exposure table: highlighted here. */
  highlight: string | null;
  onAction(t: ConfirmTarget): void;
}

const BACKEND: Record<FirewallStatus["backend"], string> = { Ufw: "UFW", Nftables: "nftables (inet crabeye_managed)", None: "no firewall tool" };
const SSH_SOURCE: Record<FirewallStatus["ssh_port_source"], string> = { SshdT: "sshd -T", Config: "sshd_config", Default: "default" };

/** Short visible word for why Delete is disabled (the full reason is the button's accessible description). */
function shortWhy(rule: FirewallRule, refusal: string | null, pending: boolean, disabled: string | null): string | null {
  if (disabled) return null;
  if (refusal) {
    if (!rule.managed) return null;
    if (!rule.spec) return "raw only";
    if (rule.protected_reason) return "protected";
    return "keeps access";
  }
  return pending ? "change pending" : null;
}

type Parsed = { ok: true; rule: FirewallRuleSpec } | { ok: false; error: string };

function parseForm(action: RuleAction, proto: RuleProto, port: string, source: string, iface: string): Parsed {
  const p = parsePortRange(port.trim());
  if (!p.ok) return { ok: false, error: p.error };
  let src: string | null = null;
  if (source.trim()) {
    const c = validateCidr(source.trim());
    if (!c.ok) return { ok: false, error: `Source: ${c.error}` };
    src = c.cidr;
  }
  let ifc: string | null = null;
  if (iface.trim()) {
    const i = validateInterface(iface.trim());
    if (!i.ok) return { ok: false, error: `Interface: ${i.error}` };
    ifc = i.name;
  }
  if (!p.range && !src && !ifc) return { ok: false, error: "Name a port, a source or an interface (a rule for all traffic from anywhere is not offered here)." };
  return { ok: true, rule: { action, proto, port: p.range, source: src, interface: ifc } };
}

export function FirewallCard({ fw, pending, disabledReason, highlight, onAction }: Props) {
  const [action, setAction] = useState<RuleAction>("allow");
  const [proto, setProto] = useState<RuleProto>("tcp");
  const [port, setPort] = useState("");
  const [source, setSource] = useState("");
  const [iface, setIface] = useState("");
  const [policy, setPolicy] = useState<FirewallPolicy | null>(null);

  const available = fw.state === "Available";
  const pend = pending ?? fw.pending;
  const pendingWhy = pend ? `another firewall change (${pend.change_id}) is awaiting confirmation` : null;
  const ssh = fw.ssh_ports.length ? fw.ssh_ports : [22];
  const touched = port || source || iface;
  const parsed = touched ? parseForm(action, proto, port, source, iface) : null;
  const refusal = parsed?.ok ? addRuleRefusal(parsed.rule, ssh) : null;
  const canAdd = !!parsed?.ok && !refusal && !pend && !disabledReason;
  const chosen = policy ?? fw.default_incoming ?? "allow";
  const defRefusal = defaultIncomingRefusal(chosen, { ...fw, pending: pend });
  const canSetDefault = chosen !== fw.default_incoming && !defRefusal && !disabledReason;

  return (
    <section className="sec-card" aria-labelledby="fw-h" data-testid="fw-card">
      <div className="group-hdr">
        <h3 className="group-h" id="fw-h">
          Firewall
        </h3>
      </div>
      <div className="note-line" data-testid="fw-summary">
        {[
          BACKEND[fw.backend],
          available ? (fw.active ? "active" : "not filtering") : fw.state.toLowerCase(),
          fw.default_incoming ? `default incoming ${fw.default_incoming}` : null,
          `SSH ${ssh.join(", ")} (${SSH_SOURCE[fw.ssh_port_source]})`,
          fw.docker_chains ? "Docker chains present" : null,
          fw.nft_tables.length ? `nft tables: ${fw.nft_tables.join(", ")}` : null,
        ]
          .filter(Boolean)
          .join(" · ")}
      </div>
      {!available && (
        <div className={`restricted-alert ${fw.state === "Unavailable" ? "muted" : ""}`} role="status" data-testid="fw-banner">
          <span>
            {fw.state === "Unavailable" ? `No firewall tool is available to the helper${fw.detail ? `: ${fw.detail}` : ""}.` : `Firewall access is restricted${fw.detail ? `: ${fw.detail}` : ""}.`}
          </span>
        </div>
      )}
      {pend && (
        <div className="restricted-alert" role="status" data-testid="fw-pending-note">
          <span>A firewall change is awaiting confirmation (see the countdown above). New changes wait until it is confirmed or rolled back.</span>
        </div>
      )}
      {available && (
        <>
          <div className="tbl-wrap cards-sm">
            <table>
              <thead>
                <tr>
                  <th>#</th>
                  <th>Rule (evaluation order)</th>
                  <th>Owner</th>
                  <th>Delete</th>
                </tr>
              </thead>
              <tbody>
                {fw.rules.length === 0 && (
                  <tr>
                    <td colSpan={4}>
                      <span className="dim">No rules.</span>
                    </td>
                  </tr>
                )}
                {fw.rules.map((r) => {
                  const ref = deleteRuleRefusal(r, ssh);
                  const why = disabledReason ?? ref ?? pendingWhy;
                  const descId = `fw-why-${r.id}`;
                  const word = shortWhy(r, ref, !!pend, disabledReason);
                  return (
                    <tr key={r.id} id={`fwrule-${r.id}`} data-testid={`fw-rule-${r.id}`} className={highlight === r.id ? "hl" : undefined}>
                      <td className="mono dim" data-label="#">
                        {r.position}
                        {fw.backend === "Nftables" ? <div className="proc-cmd">{r.chain}</div> : null}
                      </td>
                      <td className="cell-main">
                        {r.spec ? (
                          <>
                            <span className="mono rule-text">{describeRule(r.spec)}</span>
                            {r.raw && r.raw !== describeRule(r.spec) && <div className="proc-cmd rule-raw">{r.raw}</div>}
                          </>
                        ) : (
                          <>
                            <span className="mono rule-text">{r.raw}</span> <span className="badge t-Root">RAW ONLY</span>
                            <div className="proc-cmd rule-raw">not representable: shown as read, never edited</div>
                          </>
                        )}
                        {r.family !== "Both" && <span className="badge t-Standard fam">{r.family === "V4" ? "IPv4" : "IPv6"}</span>}
                        {r.protected_reason && (
                          <div className="prot-reason">
                            <span className="prot-pill">🔒 Protected</span> {r.protected_reason}
                          </div>
                        )}
                      </td>
                      <td data-label="Owner" className="nowrap">
                        {r.managed ? <span className="badge t-Sandboxed">CRABEYE</span> : <span className="badge t-Standard">FOREIGN</span>}
                      </td>
                      <td className="cell-actions" data-label="Delete">
                        <span id={descId} className="sr-only">
                          {why ?? "Delete this Crabeye-managed rule (rolls back unless confirmed)"}
                        </span>
                        <button
                          type="button"
                          className="btn btn-sm btn-danger"
                          aria-label={`Delete rule ${r.id}`}
                          aria-describedby={descId}
                          disabled={!!why}
                          title={why ?? undefined}
                          onClick={() => r.spec && onAction(deleteRuleTarget({ ...r, spec: r.spec }))}
                        >
                          Delete
                        </button>
                        {word && <div className="why">{word}</div>}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
          {fw.unparsed_rules > 0 && <div className="dim">{fw.unparsed_rules} rule(s) could not be parsed; Effective Exposure marks its verdicts uncertain.</div>}

          <form
            className="sec-form"
            aria-labelledby="fw-add-h"
            onSubmit={(e) => {
              e.preventDefault();
              if (canAdd && parsed?.ok) onAction(addRuleTarget(parsed.rule, null));
            }}
          >
            <h4 id="fw-add-h">Add a rule</h4>
            <div className="form-row">
              <div className="field">
                <label htmlFor="fw-action">Action</label>
                <select id="fw-action" value={action} onChange={(e) => setAction(e.target.value as RuleAction)}>
                  <option value="allow">allow</option>
                  <option value="deny">deny</option>
                  <option value="reject">reject</option>
                  <option value="limit">limit</option>
                </select>
              </div>
              <div className="field">
                <label htmlFor="fw-proto">Protocol</label>
                <select id="fw-proto" value={proto} onChange={(e) => setProto(e.target.value as RuleProto)}>
                  <option value="tcp">tcp</option>
                  <option value="udp">udp</option>
                  <option value="any">any</option>
                </select>
              </div>
              <div className="field">
                <label htmlFor="fw-port">Port or range</label>
                <input id="fw-port" className="mono narrow" value={port} placeholder="443" autoComplete="off" aria-describedby="fw-add-hint" onChange={(e) => setPort(e.target.value)} />
              </div>
              <div className="field grow">
                <label htmlFor="fw-source">Source</label>
                <input id="fw-source" className="mono" value={source} placeholder="anywhere" autoComplete="off" spellCheck={false} aria-describedby="fw-add-hint" onChange={(e) => setSource(e.target.value)} />
              </div>
              <div className="field">
                <label htmlFor="fw-iface">Interface</label>
                <input id="fw-iface" className="mono narrow" value={iface} placeholder="any" autoComplete="off" spellCheck={false} onChange={(e) => setIface(e.target.value)} />
              </div>
              <button type="submit" className="btn btn-danger form-btn" disabled={!canAdd} title={disabledReason ?? pendingWhy ?? undefined}>
                Add rule
              </button>
            </div>
            <div id="fw-add-hint" className={`field-hint ${(parsed && !parsed.ok) || refusal ? "bad" : ""}`} data-testid="fw-add-hint" role="status">
              {parsed && !parsed.ok
                ? parsed.error
                : refusal
                  ? `Refused: ${refusal}`
                  : parsed?.ok
                    ? `Will apply: ${describeRule(parsed.rule)} (rolls back unless confirmed).`
                    : "A port (443) or a range (6000:6007). Every change runs under the dead-man's switch: confirm connectivity in time or it rolls back."}
            </div>
            <div className="field-hint" data-testid="fw-ssh-note">
              SSH ports {ssh.join(", ")} are never denied ({SSH_SOURCE[fw.ssh_port_source]}); neither are lo, tailscale0 and the tailnet.
            </div>
          </form>

          <form
            className="sec-form"
            aria-labelledby="fw-def-h"
            onSubmit={(e) => {
              e.preventDefault();
              if (canSetDefault) onAction(defaultIncomingTarget(chosen, fw.default_incoming, null));
            }}
          >
            <h4 id="fw-def-h">Incoming default</h4>
            <div className="form-row">
              <div className="field">
                <label htmlFor="fw-default">Default incoming policy</label>
                <select id="fw-default" value={chosen} onChange={(e) => setPolicy(e.target.value as FirewallPolicy)}>
                  <option value="allow">allow</option>
                  <option value="deny">deny</option>
                  <option value="reject">reject</option>
                </select>
              </div>
              <button type="submit" className="btn btn-danger form-btn" disabled={!canSetDefault} title={disabledReason ?? undefined}>
                Set default
              </button>
            </div>
            <div className={`field-hint ${defRefusal ? "bad" : ""}`} data-testid="fw-default-hint" role="status">
              {defRefusal
                ? `Refused: ${defRefusal}`
                : chosen === fw.default_incoming
                  ? `Currently ${fw.default_incoming}.`
                  : `Will set default incoming ${chosen} (rolls back unless confirmed).`}
            </div>
          </form>
        </>
      )}
    </section>
  );
}
