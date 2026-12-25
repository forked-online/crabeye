import { useRef } from "react";
import { describeFirewallChange } from "../lib/format";
import { countdownLabel, outcomeText } from "../lib/security";
import { useCountdown, type PendingView } from "../lib/useNow";
import type { FirewallChangeResolution } from "../types/generated/FirewallChangeResolution";

interface BarProps {
  nodeName: string;
  view: PendingView;
  /** The hub is unreachable or silent: the countdown is local only and Confirm cannot reach the agent. */
  staleReason: string | null;
  /** Why Confirm / Rollback cannot be sent (hub away, node offline). */
  disabledReason: string | null;
  onConfirm(): void;
  onRollback(): void;
}

/** What the screen reader hears: every 15 s, then every second of the last 10 s. */
function announcement(secs: number, nodeName: string): string | null {
  if (secs <= 0) return `Time is up: the agent is rolling the firewall change on ${nodeName} back`;
  if (secs <= 10 || secs % 15 === 0) return `${secs} second${secs === 1 ? "" : "s"} left to confirm the firewall change on ${nodeName}`;
  return null;
}

/** Keeps the last announcement until the next one (a live region must not change on every tick). */
function LastAnnouncement({ value }: { value: string | null }) {
  const last = useRef("");
  if (value !== null) last.current = value;
  return <>{last.current}</>;
}

/**
 * The dead-man's switch: a firewall change is applied and rolls back unless
 * confirmed. Counts down locally from the frame's `remaining_ms` (never from
 * clocks) and snaps to every re-sent frame; the bar is scaled by `timeout_ms`.
 */
export function FirewallCountdown({ nodeName, view, staleReason, disabledReason, onConfirm, onRollback }: BarProps) {
  const left = useCountdown(view);
  const secs = Math.ceil(left / 1000);
  const pct = view.pending.timeout_ms > 0 ? Math.max(0, Math.min(100, Math.round((left / view.pending.timeout_ms) * 100))) : 0;
  const over = left <= 0;
  const why = disabledReason ?? (over ? "the confirm window has closed" : null);
  return (
    <section className={`fw-countdown ${secs <= 10 ? "urgent" : ""} ${staleReason ? "stale" : ""}`} role="region" aria-label="Firewall change awaiting confirmation" data-testid="fw-countdown">
      <div className="fwc-top">
        <div className="fwc-text">
          <b>Firewall change on {nodeName}:</b> <code>{describeFirewallChange(view.pending.change)}</code>.{" "}
          {over ? "Time is up: the agent is rolling the change back. " : "Confirm connectivity within "}
          <span role="timer" aria-label="Time left to confirm" className="fwc-time mono">
            {countdownLabel(left)}
          </span>
        </div>
        <div className="fwc-actions">
          <span id="fw-actions-why" className="sr-only">
            {why ?? "Keeps the change, or restores the rules from before it"}
          </span>
          <button type="button" id="fw-confirm" className="btn btn-confirm" disabled={!!why} title={why ?? undefined} aria-describedby="fw-actions-why" onClick={onConfirm}>
            Confirm connectivity
          </button>
          <button type="button" className="btn btn-danger" disabled={!!why} title={why ?? undefined} aria-describedby="fw-actions-why" onClick={onRollback}>
            Rollback now
          </button>
        </div>
      </div>
      <div
        className="fwc-track"
        role="progressbar"
        aria-label="Time left to confirm"
        aria-valuemin={0}
        aria-valuemax={100}
        aria-valuenow={pct}
        aria-valuetext={`${secs} second${secs === 1 ? "" : "s"} left`}
      >
        <div className="fwc-fill" style={{ width: `${pct}%` }} />
      </div>
      {staleReason && (
        <div className="fwc-note">
          {staleReason}: this countdown is local and Confirm cannot reach the agent, but the agent rolls this change back on its own if it loses the hub, or
          when the time runs out.
        </div>
      )}
      <div className="sr-only" data-testid="fw-live" aria-live={secs <= 10 ? "assertive" : "polite"} aria-atomic="true">
        <LastAnnouncement value={announcement(secs, nodeName)} />
      </div>
    </section>
  );
}

/** The small counting chip on a fleet card. */
export function CountdownChip({ nodeName, view }: { nodeName: string; view: PendingView }) {
  const left = useCountdown(view);
  return (
    <span className={`fw-chip ${left <= 10_000 ? "urgent" : ""}`} role="timer" aria-label={`Firewall change pending on ${nodeName}`} title="Firewall change awaiting confirmation">
      ⏱ firewall {countdownLabel(left)}
    </span>
  );
}

/** After the switch resolved: the outcome in plain words. */
export function FirewallResolvedBanner({ nodeName, resolution, onDismiss }: { nodeName: string; resolution: FirewallChangeResolution; onDismiss(): void }) {
  const kind = resolution.outcome === "confirmed" ? "ok" : resolution.outcome.startsWith("rolled_back") ? "rolled" : "bad";
  return (
    <div className={`fw-resolved fw-${kind}`} role="status" data-testid="fw-resolved">
      <span>
        <b>Firewall change on {nodeName}:</b> {outcomeText(resolution.outcome)} <code>{describeFirewallChange(resolution.change)}</code>
      </span>
      <button type="button" className="btn btn-sm" onClick={onDismiss}>
        Dismiss
      </button>
    </div>
  );
}
