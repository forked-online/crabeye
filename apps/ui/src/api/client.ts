import type { ActionSubmission } from "../types/generated/ActionSubmission";
import type { AuditEntry } from "../types/generated/AuditEntry";
import type { NodeSummary } from "../types/generated/NodeSummary";
import type { StreamTopic } from "../types/generated/StreamTopic";
import type { UiClientMessage } from "../types/generated/UiClientMessage";
import type { UiServerMessage } from "../types/generated/UiServerMessage";
import type { VitalsSample } from "../types/generated/VitalsSample";
import type { WsTicket } from "../types/generated/WsTicket";
import { topicKey } from "../lib/streams";

export interface LiveHandlers {
  onMessage(msg: UiServerMessage): void;
  onOpen?(): void;
  onClose?(): void;
  /**
   * The open socket went quiet for {@link HUB_SILENT_AFTER_MS} (true) or a
   * frame arrived again (false). The hub sends a Fleet frame (or a Heartbeat
   * when the fleet cannot be read) every 2 s, so silence means a hung hub or a
   * half-open connection.
   */
  onSilence?(silent: boolean): void;
}

/** No frame for this long on an open socket: the hub is "not responding". */
export const HUB_SILENT_AFTER_MS = 8_000;
/** No frame for this long: drop the socket and reconnect. */
export const HUB_RECONNECT_AFTER_MS = 20_000;

export interface LiveConnection {
  /** Phase 1 process stream of one node. */
  subscribe(nodeId: string): void;
  unsubscribe(nodeId: string): void;
  /**
   * Phase 2 on-demand topics, refcounted per (node, topic): the hub hears
   * Subscribe on the first holder and Unsubscribe when the last one leaves.
   * Held topics are re-sent after every reconnect (the hub forgets a closed
   * socket's topics; it allows 64 per socket).
   */
  subscribeTopic(nodeId: string, topic: StreamTopic): void;
  unsubscribeTopic(nodeId: string, topic: StreamTopic): void;
  /** Phase 4 "Check now": ask the node's agent for fresh SMART results (the hub forwards it only for a held Storage topic). */
  refreshSmart(nodeId: string): void;
  close(): void;
}

export interface HubApi {
  listNodes(): Promise<NodeSummary[]>;
  listAudit(): Promise<AuditEntry[]>;
  /** Persisted 10 s vitals rollups of one node from `fromMs` (the sidebar sparklines). */
  nodeVitals(nodeId: string, fromMs: number): Promise<VitalsSample[]>;
  /** `stackMembers`: how many containers a stack restart will restart (scales the wait). */
  submitAction(nodeId: string, submission: ActionSubmission, opts?: { stackMembers?: number }): Promise<AuditEntry>;
  connect(handlers: LiveHandlers): LiveConnection;
}

/**
 * Longest a REST call may take. Above the hub's 10 s action wait, so a slow
 * agent verdict is not cut off, but a half-open connection cannot hang the UI.
 */
export const REQUEST_TIMEOUT_MS = 15_000;

/**
 * A stack restart restarts containers one at a time; when it does not know the
 * stack's size the hub waits 60 s for its verdict, so the request may take that long.
 */
export const STACK_RESTART_TIMEOUT_MS = 65_000;

/** The hub's stack wait (mirrors crabeye-hub `stack_action_timeout`): 25 s per container it restarts, 60 s at least, 300 s at most. */
export const HUB_STACK_WAIT_MIN_MS = 60_000;
export const HUB_STACK_WAIT_PER_MEMBER_MS = 25_000;
export const HUB_STACK_WAIT_MAX_MS = 300_000;

export function hubStackWaitMs(members: number): number {
  return Math.min(HUB_STACK_WAIT_MAX_MS, Math.max(HUB_STACK_WAIT_MIN_MS, HUB_STACK_WAIT_PER_MEMBER_MS * Math.max(0, members)));
}

/**
 * A single container stop/restart: Docker waits up to 10 s before SIGKILL and
 * the hub waits 25 s for the verdict, so the request may take that long.
 */
export const CONTAINER_ACTION_TIMEOUT_MS = 30_000;

/**
 * A firewall apply (snapshot, apply, verify), confirm or rollback: the hub
 * waits 70 s for the agent's verdict (two helper calls with their kill grace
 * and the read of the helper's records, P3-M1), so the request may take that long.
 */
export const FIREWALL_ACTION_TIMEOUT_MS = 75_000;

/**
 * A Docker prune (stopped containers one by one, then dangling images and
 * build cache): the hub waits 120 s for the agent's verdict
 * (`DOCKER_PRUNE_WAIT_MS`), so the request may take that long.
 */
export const DOCKER_PRUNE_TIMEOUT_MS = 125_000;

/**
 * A Fail2ban ban / unban / whitelist change: one helper call (up to 25 s plus
 * the 2 s kill grace), so the hub waits 30 s for the verdict (P3R2-M5).
 */
export const FAIL2BAN_ACTION_TIMEOUT_MS = 35_000;

/** How long to wait for the hub's answer to an action (5 s above the hub's own wait). */
export function actionTimeoutMs(request: ActionSubmission["request"], opts: { stackMembers?: number } = {}): number {
  switch (request.kind) {
    case "DockerStackRestart":
      return opts.stackMembers === undefined ? STACK_RESTART_TIMEOUT_MS : hubStackWaitMs(opts.stackMembers) + 5_000;
    case "DockerContainer":
      return CONTAINER_ACTION_TIMEOUT_MS;
    case "FirewallChange":
    case "ConfirmFirewallChange":
    case "RollbackFirewallChange":
      return FIREWALL_ACTION_TIMEOUT_MS;
    case "DockerPrune":
      return DOCKER_PRUNE_TIMEOUT_MS;
    case "BanIp":
    case "UnbanIp":
    case "AddWhitelist":
    case "RemoveWhitelist":
      return FAIL2BAN_ACTION_TIMEOUT_MS;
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
    nodeVitals: (nodeId, fromMs) => json<VitalsSample[]>(`/api/nodes/${encodeURIComponent(nodeId)}/vitals?from=${Math.floor(fromMs)}`),
    submitAction: (nodeId, submission, opts) =>
      json<AuditEntry>(
        `/api/nodes/${encodeURIComponent(nodeId)}/actions`,
        {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify(submission),
        },
        actionTimeoutMs(submission.request, opts),
      ),
    connect(handlers) {
      const wanted = new Set<string>();
      const topics = new Map<string, { nodeId: string; topic: StreamTopic; count: number }>();
      const keyOf = (nodeId: string, topic: StreamTopic) => `${nodeId}\u0000${topicKey(topic)}`;
      let ws: WebSocket | null = null;
      let closed = false;
      let retry: ReturnType<typeof setTimeout> | null = null;
      // The UI token never goes in the URL: every (re)connect fetches a
      // single-use, 30 s ticket with the bearer header and opens the socket with it.
      const wsBase = `${base.replace(/^http/, "ws")}/ws/ui`;

      const send = (msg: UiClientMessage) => {
        if (ws?.readyState === WebSocket.OPEN) ws.send(JSON.stringify(msg));
      };
      // Silence watchdog: any frame proves the hub is alive.
      let lastFrame = Date.now();
      let silent = false;
      const heard = () => {
        lastFrame = Date.now();
        if (silent) {
          silent = false;
          handlers.onSilence?.(false);
        }
      };
      // When the current socket was created (its connect deadline).
      let openedAt = Date.now();
      const drop = (sock: WebSocket) => {
        // A hung peer may never finish the close handshake: forget the
        // socket now and take the ordinary reconnect path.
        sock.onopen = sock.onmessage = sock.onclose = null;
        try {
          sock.close();
        } catch {
          /* already closing */
        }
        ws = null;
        if (silent) {
          silent = false;
          handlers.onSilence?.(false);
        }
        handlers.onClose?.();
        reconnect();
      };
      const watchdog = setInterval(() => {
        const sock = ws;
        if (closed || !sock) return;
        // A socket stuck connecting (a hung proxy or hub) gets the same
        // deadline as a silent one (round 3, G2A-L5).
        if (sock.readyState === 0) {
          if (Date.now() - openedAt >= HUB_RECONNECT_AFTER_MS) drop(sock);
          return;
        }
        if (sock.readyState !== WebSocket.OPEN) return;
        const quiet = Date.now() - lastFrame;
        if (!silent && quiet >= HUB_SILENT_AFTER_MS) {
          silent = true;
          handlers.onSilence?.(true);
        }
        if (quiet >= HUB_RECONNECT_AFTER_MS) drop(sock);
      }, 1000);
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
        openedAt = Date.now();
        sock.onopen = () => {
          heard();
          for (const id of wanted) send({ type: "SubscribeNode", data: { node_id: id } });
          for (const t of topics.values()) send({ type: "Subscribe", data: { node_id: t.nodeId, topic: t.topic } });
          handlers.onOpen?.();
        };
        sock.onmessage = (ev) => {
          heard();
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
        subscribeTopic(nodeId, topic) {
          const key = keyOf(nodeId, topic);
          const held = topics.get(key);
          if (held) {
            held.count += 1;
            return;
          }
          topics.set(key, { nodeId, topic, count: 1 });
          send({ type: "Subscribe", data: { node_id: nodeId, topic } });
        },
        unsubscribeTopic(nodeId, topic) {
          const key = keyOf(nodeId, topic);
          const held = topics.get(key);
          if (!held) return;
          held.count -= 1;
          if (held.count > 0) return;
          topics.delete(key);
          send({ type: "Unsubscribe", data: { node_id: nodeId, topic: held.topic } });
        },
        refreshSmart(nodeId) {
          // Not queued while the socket is down: the next snapshot after a
          // reconnect is fresh anyway, and a late check would surprise.
          send({ type: "RefreshSmart", data: { node_id: nodeId } });
        },
        close() {
          closed = true;
          if (retry) clearTimeout(retry);
          clearInterval(watchdog);
          ws?.close();
        },
      };
    },
  };
}
