import type { PendingView } from "../lib/useNow";
import type { FirewallChangeResolution } from "../types/generated/FirewallChangeResolution";

interface BarProps {
  nodeName: string;
  view: PendingView;
  staleReason: string | null;
  disabledReason: string | null;
  onConfirm(): void;
  onRollback(): void;
}

/** Skeleton: the dead-man's switch bar arrives with the green commit. */
export function FirewallCountdown(_p: BarProps) {
  return null;
}

export function CountdownChip(_p: { nodeName: string; view: PendingView }) {
  return null;
}

export function FirewallResolvedBanner(_p: { nodeName: string; resolution: FirewallChangeResolution; onDismiss(): void }) {
  return null;
}
