import { useEffect, useState } from "react";
import { remainingMs } from "./security";
import type { PendingFirewallChange } from "../types/generated/PendingFirewallChange";

/** `Date.now()`, refreshed every `everyMs` while `active` (for TTLs and countdowns). */
export function useNow(everyMs: number, active = true): number {
  const [now, setNow] = useState(() => Date.now());
  useEffect(() => {
    if (!active) return;
    setNow(Date.now());
    const t = setInterval(() => setNow(Date.now()), everyMs);
    return () => clearInterval(t);
  }, [everyMs, active]);
  return now;
}

/** A pending firewall change as received: the frame and the local time it arrived. */
export interface PendingView {
  pending: PendingFirewallChange;
  receivedAt: number;
}

/**
 * Milliseconds left on a pending change, counted down locally from
 * `remaining_ms` at arrival (a re-sent frame with a new `receivedAt` snaps it).
 */
export function useCountdown(view: PendingView | null | undefined): number {
  const now = useNow(250, !!view);
  return view ? remainingMs(view.pending, view.receivedAt, now) : 0;
}
