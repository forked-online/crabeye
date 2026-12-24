import type { ActionSubmission } from "../types/generated/ActionSubmission";
import type { AuditEntry } from "../types/generated/AuditEntry";
import type { NodeSummary } from "../types/generated/NodeSummary";
import type { UiClientMessage } from "../types/generated/UiClientMessage";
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

export class HubError extends Error {
  constructor(
    readonly status: number,
    message: string,
  ) {
    super(message);
  }
}

/** REST + reconnecting WebSocket client for one Hub. */
export function createHubApi(baseUrl: string, token: string): HubApi {
  const base = baseUrl.replace(/\/+$/, "");
  const auth = { Authorization: `Bearer ${token}` };

  async function json<T>(path: string, init?: RequestInit): Promise<T> {
    const res = await fetch(`${base}${path}`, { ...init, headers: { ...auth, ...(init?.headers ?? {}) } });
    if (!res.ok) {
      throw new HubError(res.status, res.status === 401 ? "The Hub rejected this UI token (401)." : `${res.status} ${await res.text()}`);
    }
    return (await res.json()) as T;
  }

  return {
    listNodes: () => json<NodeSummary[]>("/api/nodes"),
    listAudit: () => json<AuditEntry[]>("/api/audit?limit=200"),
    submitAction: (nodeId, submission) =>
      json<AuditEntry>(`/api/nodes/${encodeURIComponent(nodeId)}/actions`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(submission),
      }),
    connect(handlers) {
      const wanted = new Set<string>();
      let ws: WebSocket | null = null;
      let closed = false;
      let retry: ReturnType<typeof setTimeout> | null = null;
      const wsUrl = `${base.replace(/^http/, "ws")}/ws/ui?token=${encodeURIComponent(token)}`;

      const send = (msg: UiClientMessage) => {
        if (ws?.readyState === WebSocket.OPEN) ws.send(JSON.stringify(msg));
      };
      const open = () => {
        if (closed) return;
        const sock = new WebSocket(wsUrl);
        ws = sock;
        sock.onopen = () => {
          for (const id of wanted) send({ type: "SubscribeNode", data: { node_id: id } });
          handlers.onOpen?.();
        };
        sock.onmessage = (ev) => {
          try {
            handlers.onMessage(JSON.parse(String(ev.data)) as UiServerMessage);
          } catch {
            /* ignore malformed frames */
          }
        };
        sock.onclose = () => {
          handlers.onClose?.();
          if (!closed) retry = setTimeout(open, 2000);
        };
      };
      open();

      return {
        subscribe(id) {
          wanted.add(id);
          send({ type: "SubscribeNode", data: { node_id: id } });
        },
        unsubscribe(id) {
          wanted.delete(id);
          send({ type: "UnsubscribeNode", data: { node_id: id } });
        },
        close() {
          closed = true;
          if (retry) clearTimeout(retry);
          ws?.close();
        },
      };
    },
  };
}
