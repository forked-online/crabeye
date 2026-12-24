import type { AuditEntry } from "../types/generated/AuditEntry";
import type { ActionSubmission } from "../types/generated/ActionSubmission";
import type { NodeSummary } from "../types/generated/NodeSummary";
import type { UiServerMessage } from "../types/generated/UiServerMessage";

export interface LiveHandlers {
  onMessage(msg: UiServerMessage): void;
  onOpen?(): void;
  onClose?(): void;
}

export interface LiveConnection {
  subscribe(nodeId: string): void;
  unsubscribe(nodeId: string): void;
  close(): void;
}

export interface HubApi {
  listNodes(): Promise<NodeSummary[]>;
  listAudit(): Promise<AuditEntry[]>;
  submitAction(nodeId: string, submission: ActionSubmission): Promise<AuditEntry>;
  connect(handlers: LiveHandlers): LiveConnection;
}

export function createHubApi(_baseUrl: string, _token: string): HubApi {
  throw new Error("M5 green: createHubApi");
}
