import { act } from "@testing-library/react";
import { vi } from "vitest";
import type { HubApi, LiveHandlers } from "../api/client";
import { topicKey } from "../lib/streams";
import type { AuditEntry } from "../types/generated/AuditEntry";
import type { NodeSummary } from "../types/generated/NodeSummary";
import type { StreamTopic } from "../types/generated/StreamTopic";
import type { UiServerMessage } from "../types/generated/UiServerMessage";
import type { VitalsSample } from "../types/generated/VitalsSample";
import { audit, NODES } from "./fixtures";

/** In-memory HubApi: `subscribed` = process streams, `topics` = held "node topicKey" strings. */
export function fakeApi(nodes: NodeSummary[] = NODES) {
  let handlers: LiveHandlers | null = null;
  const log: AuditEntry[] = [audit({ id: "seed", created_at_ms: 1 })];
  const api: HubApi & {
    push(m: UiServerMessage): void;
    drop(): void;
    reopen(): void;
    silence(silent: boolean): void;
    subscribed: string[];
    topics: string[];
    refreshes: string[];
    holds(node: string, topic: StreamTopic): boolean;
  } = {
    subscribed: [],
    topics: [],
    refreshes: [],
    holds: (node, topic) => api.topics.includes(`${node} ${topicKey(topic)}`),
    listNodes: vi.fn(async () => nodes),
    listAudit: vi.fn(async () => [...log].sort((a, b) => b.created_at_ms - a.created_at_ms)),
    nodeVitals: vi.fn(async () => [] as VitalsSample[]),
    submitAction: vi.fn(async (nodeId, submission) => {
      const entry = audit({ id: `new-${log.length}`, created_at_ms: 5 + log.length, node_id: nodeId, status: "succeeded", target: submission.request, reason: submission.reason, result_message: "done" });
      log.push(entry);
      return entry;
    }),
    connect: vi.fn((h: LiveHandlers) => {
      handlers = h;
      h.onOpen?.();
      return {
        subscribe: (id: string) => api.subscribed.push(id),
        unsubscribe: (id: string) => {
          api.subscribed = api.subscribed.filter((s) => s !== id);
        },
        subscribeTopic: (id: string, topic: StreamTopic) => api.topics.push(`${id} ${topicKey(topic)}`),
        unsubscribeTopic: (id: string, topic: StreamTopic) => {
          const i = api.topics.indexOf(`${id} ${topicKey(topic)}`);
          if (i >= 0) api.topics.splice(i, 1);
        },
        refreshSmart: (id: string) => api.refreshes.push(id),
        close: () => {},
      };
    }),
    push: (m) => act(() => handlers?.onMessage(m)),
    drop: () => act(() => handlers?.onClose?.()),
    reopen: () => act(() => handlers?.onOpen?.()),
    silence: (silent) => act(() => handlers?.onSilence?.(silent)),
  };
  return api;
}
