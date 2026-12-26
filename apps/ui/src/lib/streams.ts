import type { LiveConnection } from "../api/client";
import type { StreamTopic } from "../types/generated/StreamTopic";
import type { UiServerMessage } from "../types/generated/UiServerMessage";

/** JSON with object keys sorted, so equal values always give the same string. */
function stableStringify(v: unknown): string {
  if (Array.isArray(v)) return `[${v.map(stableStringify).join(",")}]`;
  if (v && typeof v === "object") {
    const o = v as Record<string, unknown>;
    return `{${Object.keys(o)
      .sort()
      .filter((k) => o[k] !== undefined)
      .map((k) => `${JSON.stringify(k)}:${stableStringify(o[k])}`)
      .join(",")}}`;
  }
  return JSON.stringify(v);
}

/** Identity of a topic, independent of the key order of the object. */
export function topicKey(topic: StreamTopic): string {
  return stableStringify(topic);
}

/** The (node, topic) a hub frame belongs to, or null for non-stream frames. */
export function frameTopic(msg: UiServerMessage): { nodeId: string; topic: StreamTopic } | null {
  switch (msg.type) {
    case "SystemdUnits":
      return { nodeId: msg.data.node_id, topic: { kind: "SystemdUnits" } };
    case "DockerSnapshot":
      return { nodeId: msg.data.node_id, topic: { kind: "Docker" } };
    case "LogBatch":
      return { nodeId: msg.data.node_id, topic: { kind: "Logs", source: msg.data.batch.source } };
    case "ContainerStats":
      return { nodeId: msg.data.node_id, topic: { kind: "ContainerStats", id: msg.data.stats.id } };
    case "SecuritySnapshot":
      return { nodeId: msg.data.node_id, topic: { kind: "Security" } };
    case "StorageSnapshot":
    case "DiskIo":
      return { nodeId: msg.data.node_id, topic: { kind: "Storage" } };
    case "StreamError":
      return { nodeId: msg.data.node_id, topic: msg.data.topic };
    default:
      return null;
  }
}

export type StreamListener = (msg: UiServerMessage) => void;

interface Registration {
  nodeId: string;
  topic: StreamTopic;
  key: string;
  listener: StreamListener;
}

/**
 * Routes stream frames to the components that asked for them. Each
 * registration holds one reference on the live connection's refcounted topic
 * (the connection sends Subscribe/Unsubscribe and re-subscribes after a
 * reconnect); registrations made before the connection exists are applied
 * when it is attached.
 */
export class StreamHub {
  private conn: LiveConnection | null = null;
  private regs = new Map<number, Registration>();
  private next = 1;

  attach(conn: LiveConnection): void {
    this.conn = conn;
    for (const r of this.regs.values()) conn.subscribeTopic(r.nodeId, r.topic);
  }

  detach(conn: LiveConnection): void {
    if (this.conn === conn) this.conn = null;
  }

  subscribe(nodeId: string, topic: StreamTopic, listener: StreamListener): () => void {
    const id = this.next++;
    const reg: Registration = { nodeId, topic, key: `${nodeId}\u0000${topicKey(topic)}`, listener };
    this.regs.set(id, reg);
    this.conn?.subscribeTopic(nodeId, topic);
    return () => {
      if (!this.regs.delete(id)) return;
      this.conn?.unsubscribeTopic(nodeId, topic);
    };
  }

  /** Phase 4 "Check now" for a node (sent only on a live connection). */
  refreshSmart(nodeId: string): void {
    this.conn?.refreshSmart(nodeId);
  }

  dispatch(msg: UiServerMessage): boolean {
    const ft = frameTopic(msg);
    if (!ft) return false;
    const key = `${ft.nodeId}\u0000${topicKey(ft.topic)}`;
    for (const r of [...this.regs.values()]) if (r.key === key) r.listener(msg);
    return true;
  }
}
