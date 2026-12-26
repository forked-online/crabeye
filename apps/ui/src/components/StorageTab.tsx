import type { StreamHub } from "../lib/streams";
import type { DockerDiskUsage } from "../types/generated/DockerDiskUsage";

interface Props {
  nodeId: string;
  streams: StreamHub;
  actionsDisabledReason: string | null;
  unavailable?: string | null;
  onPrune(docker: DockerDiskUsage): void;
}

/** Skeleton (P4 UI red). */
export function StorageTab(_props: Props) {
  return <div className="tab-body" />;
}
