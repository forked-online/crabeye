import type { LiveConnection } from "../api/client";
import type { StreamTopic } from "../types/generated/StreamTopic";
import type { UiServerMessage } from "../types/generated/UiServerMessage";

// Red-phase skeleton: the tests in streams.test.ts describe the behaviour.

export function topicKey(_topic: StreamTopic): string {
  return "";
}

export function frameTopic(_msg: UiServerMessage): { nodeId: string; topic: StreamTopic } | null {
  return null;
}

export type StreamListener = (msg: UiServerMessage) => void;

export class StreamHub {
  attach(_conn: LiveConnection): void {}
  detach(_conn: LiveConnection): void {}
  subscribe(_nodeId: string, _topic: StreamTopic, _listener: StreamListener): () => void {
    return () => {};
  }
  dispatch(_msg: UiServerMessage): boolean {
    return false;
  }
}
