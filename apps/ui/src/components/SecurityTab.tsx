import { useState } from "react";
import { clockTime } from "../lib/format";
import type { StreamHub } from "../lib/streams";
import { useTopic } from "../lib/useTopic";
import type { ModuleState } from "../types/generated/ModuleState";
import type { PendingFirewallChange } from "../types/generated/PendingFirewallChange";
import type { SecuritySnapshot } from "../types/generated/SecuritySnapshot";
import type { ConfirmTarget } from "./ActionConfirmModal";
import { ExposureCard } from "./ExposureCard";
import { Fail2banCard } from "./Fail2banCard";
import { FirewallCard } from "./FirewallCard";

const SECURITY_TOPIC = { kind: "Security" } as const;
/** Shown by the red banner instead of the warnings list. */
const NO_FIREWALL = "no firewall filters incoming traffic";

interface Props {
  nodeId: string;
  nodeName: string;
  streams: StreamHub;
  /** Node offline or hub unreachable: every action is disabled. */
  actionsDisabledReason: string | null;
  /** Why no snapshot can come (node offline): shown instead of waiting. */
  unavailable?: string | null;
  /** This node's pending firewall change, from the countdown frames. */
  pending: PendingFirewallChange | null;
  onAction(target: ConfirmTarget): void;
  onPid(pid: number): void;
  onContainer(name: string): void;
}

function Chip({ label, state, detail, testid }: { label: string; state: ModuleState; detail?: string | null; testid: string }) {
  const cls = state === "Available" ? "t-Sandboxed" : state === "Restricted" ? "t-Root" : "t-Standard";
  return (
    <span className={`badge ${cls} sec-chip`} data-testid={testid} title={detail ?? undefined}>
      {label}: {state}
    </span>
  );
}

export function SecurityTab({ nodeId, nodeName, streams, actionsDisabledReason, unavailable = null, pending, onAction, onPid, onContainer }: Props) {
  const [snap, setSnap] = useState<{ snapshot: SecuritySnapshot; receivedAt: number } | null>(null);
  const [streamError, setStreamError] = useState<string | null>(null);
  const [highlight, setHighlight] = useState<string | null>(null);

  useTopic(streams, nodeId, SECURITY_TOPIC, (m) => {
    if (m.type === "SecuritySnapshot") {
      setSnap({ snapshot: m.data.snapshot, receivedAt: Date.now() });
      setStreamError(null);
    } else if (m.type === "StreamError") {
      setStreamError(m.data.message);
    }
  });

  const showRule = (id: string) => {
    setHighlight(id);
    document.getElementById(`fwrule-${id}`)?.scrollIntoView?.({ block: "center", behavior: "smooth" });
  };

  if (!snap) {
    return (
      <div className="tab-body">
        {streamError && (
          <div className="restricted-alert error" role="alert">
            Security stream error from the agent: {streamError}
          </div>
        )}
        <div className="empty" data-testid="security-waiting">
          {unavailable ?? "Waiting for the security snapshot from the agent… (agents older than Phase 3 send none)"}
        </div>
      </div>
    );
  }

  const s = snap.snapshot;
  const fw = s.firewall;
  const fwKnown = s.helper === "Available" && fw.state === "Available";
  const warnings = fw.warnings.filter((w) => w !== NO_FIREWALL);
  return (
    <div className="tab-body sec-tab">
      {streamError && (
        <div className="restricted-alert error" role="alert">
          Security stream error from the agent: {streamError}
        </div>
      )}
      {fw.state === "Available" && !fw.active && (
        <div className="sec-alarm" role="alert" data-testid="no-firewall-banner">
          <b>No firewall is filtering incoming traffic on {nodeName}.</b> Every socket bound to a public or wildcard address is reachable from the internet. Add
          allow rules for SSH and tailscale0, then set the default incoming policy to deny.
        </div>
      )}
      {s.helper !== "Available" && (
        <div className="restricted-alert" role="status" data-testid="helper-banner">
          <span>
            Firewall and Fail2ban state unknown: {s.helper_detail ?? `crabeye-sec-helper is ${s.helper.toLowerCase()}`}. Install the helper and{" "}
            <code>deploy/sudoers/crabeye-sec</code> (see <code>deploy/sudoers/README.md</code>); until then Effective Exposure treats the firewall as unknown.
          </span>
        </div>
      )}
      {warnings.length > 0 && (
        <div className="restricted-alert" role="status" data-testid="security-warnings">
          <ul className="warn-list">
            {warnings.map((w) => (
              <li key={w}>{w}</li>
            ))}
          </ul>
        </div>
      )}
      <div className="sec-chips">
        <Chip label="Helper" state={s.helper} detail={s.helper_detail} testid="helper-chip" />
        <Chip label="Fail2ban" state={s.fail2ban.state} detail={s.fail2ban.detail} testid="f2b-chip" />
        <Chip label="Firewall" state={fw.state} detail={fw.detail} testid="fw-chip" />
        <span className="note-line">updated {clockTime(snap.receivedAt)} · refreshes every 10 s</span>
      </div>
      <div className="sec-grid">
        <Fail2banCard f2b={s.fail2ban} receivedAt={snap.receivedAt} disabledReason={actionsDisabledReason} onAction={onAction} />
        <FirewallCard fw={fw} pending={pending} disabledReason={actionsDisabledReason} highlight={highlight} onAction={onAction} />
      </div>
      <ExposureCard entries={s.exposure} truncated={s.exposure_truncated} firewallUnknown={!fwKnown} onPid={onPid} onContainer={onContainer} onRule={showRule} />
    </div>
  );
}
