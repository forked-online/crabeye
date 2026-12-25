import type { StreamHub } from "../lib/streams";
import type { PendingFirewallChange } from "../types/generated/PendingFirewallChange";
import type { ConfirmTarget } from "./ActionConfirmModal";

interface Props {
  nodeId: string;
  nodeName: string;
  streams: StreamHub;
  actionsDisabledReason: string | null;
  unavailable?: string | null;
  pending: PendingFirewallChange | null;
  onAction(target: ConfirmTarget): void;
  onPid(pid: number): void;
  onContainer(name: string): void;
}

/** Skeleton: the Security tab arrives with the green commit. */
export function SecurityTab(_props: Props) {
  return <div data-testid="security-waiting">Security: not built yet</div>;
}
