import type { ActionSubmission } from "../types/generated/ActionSubmission";
import type { AuditEntry } from "../types/generated/AuditEntry";
import type { NodeSummary } from "../types/generated/NodeSummary";
import type { UiClientMessage } from "../types/generated/UiClientMessage";
import type { UiServerMessage } from "../types/generated/UiServerMessage";
import type { WsTicket } from "../types/generated/WsTicket";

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

/**
 * Longest a REST call may take. Above the hub's 10 s action wait, so a slow
 * agent verdict is not cut off, but a half-open connection cannot hang the UI.
 */
export const REQUEST_TIMEOUT_MS = 15_000;

/**
 * A stack restart restarts containers one at a time; the hub waits up to 60 s
 * for its verdict, so the request may take that long.
 */
export const STACK_RESTART_TIMEOUT_MS = 65_000;

/**
 * A single container stop/restart: Docker waits up to 10 s before SIGKILL and
 * the hub waits 25 s for the verdict, so the request may take that long.
 */
export const CONTAINER_ACTION_TIMEOUT_MS = 30_000;

/** How long to wait for the hub's answer to an action. */
export function actionTimeoutMs(request: ActionSubmission["request"]): number {
  switch (request.kind) {
    case "DockerStackRestart":
      return STACK_RESTART_TIMEOUT_MS;
    case "DockerContainer":
      return CONTAINER_ACTION_TIMEOUT_MS;
    default:
      return REQUEST_TIMEOUT_MS;
  }
}

export class HubError extends Error {
  constructor(
    readonly status: number,
    message: string,
  ) {
    super(message);
  }
}

/** A short, plain message for a failed response: never a whole HTML error page. */
async function errorText(res: Response): Promise<string> {
  if (res.status === 401) return "The Hub rejected this UI token (401).";
  const label = `${res.status}${res.statusText ? ` ${res.statusText}` : ""}`;
  if ((res.headers.get("content-type") ?? "").includes("html")) return label === String(res.status) ? `${res.status} ${defaultStatusText(res.status)}` : label;
  const body = (await res.text()).trim().replace(/\s+/g, " ");
  if (!body) return label;
  return `${res.status} ${body.length > 160 ? `${body.slice(0, 160)}…` : body}`;
}

function defaultStatusText(status: number): string {
  return ({ 500: "Internal Server Error", 502: "Bad Gateway", 503: "Service Unavailable", 504: "Gateway Timeout" } as Record<number, string>)[status] ?? "error";
}

/** REST + reconnecting WebSocket client for one Hub. */
export function createHubApi(baseUrl: string, token: string): HubApi {
  const base = baseUrl.replace(/\/+$/, "");
  const auth = { Authorization: `Bearer ${token}` };

  async function json<T>(path: string, init?: RequestInit, timeoutMs = REQUEST_TIMEOUT_MS): Promise<T> {
    const ctl = new AbortController();
    const timer = setTimeout(() => ctl.abort(), timeoutMs);
    // The timer covers the whole exchange, body included: a stream that stalls
    // after the headers is aborted too (the signal also cancels the body).
    try {
      const res = await fetch(`${base}${path}`, { ...init, signal: ctl.signal, headers: { ...auth, ...(init?.headers ?? {}) } });
      if (!res.ok) throw new HubError(res.status, await errorText(res));
      return (await res.json()) as T;
    } catch (e) {
      // A plain Error with no HTTP status: callers treat it as "no reply from the hub".
      if (ctl.signal.aborted && !(e instanceof HubError)) throw new Error(`no answer within ${timeoutMs / 1000} s`);
      throw e;
    } finally {
      clearTimeout(timer);
    }
  }

  return {
    listNodes: () => json<NodeSummary[]>("/api/nodes"),
    listAudit: () => json<AuditEntry[]>("/api/audit?limit=200"),
    submitAction: (nodeId, submission) =>
      json<AuditEntry>(
        `/api/nodes/${encodeURIComponent(nodeId)}/actions`,
        {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify(submission),
        },
        actionTimeoutMs(submission.request),
      ),
    connect(handlers) {
      const wanted = new Set<string>();
      let ws: WebSocket | null = null;
      let closed = false;
      let retry: ReturnType<typeof setTimeout> | null = null;
      // The UI token never goes in the URL: every (re)connect fetches a
      // single-use, 30 s ticket with the bearer header and opens the socket with it.
      const wsBase = `${base.replace(/^http/, "ws")}/ws/ui`;

      const send = (msg: UiClientMessage) => {
        if (ws?.readyState === WebSocket.OPEN) ws.send(JSON.stringify(msg));
      };
      const reconnect = () => {
        if (!closed) retry = setTimeout(() => void open(), 2000);
      };
      const open = async () => {
        if (closed) return;
        let ticket: string;
        try {
          ticket = (await json<WsTicket>("/api/ws-ticket", { method: "POST" })).ticket;
        } catch {
          // Same path as a dropped socket: the app asks REST whether the token
          // still works (401 signs out) and we retry.
          handlers.onClose?.();
          reconnect();
          return;
        }
        if (closed) return;
        const sock = new WebSocket(`${wsBase}?ticket=${encodeURIComponent(ticket)}`);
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
          reconnect();
        };
      };
      void open();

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
