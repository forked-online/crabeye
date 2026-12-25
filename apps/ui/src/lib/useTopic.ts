import { useEffect, useRef } from "react";
import type { StreamTopic } from "../types/generated/StreamTopic";
import { type StreamHub, type StreamListener, topicKey } from "./streams";

/**
 * Holds one reference on (nodeId, topic) while the calling component is
 * mounted (and both are set), delivering that topic's frames to `listener`.
 * Re-subscribes only when the node or the topic's value changes.
 */
export function useTopic(hub: StreamHub, nodeId: string | null, topic: StreamTopic | null, listener: StreamListener): void {
  const listenerRef = useRef(listener);
  listenerRef.current = listener;
  const topicRef = useRef(topic);
  topicRef.current = topic;
  const key = nodeId && topic ? `${nodeId}\u0000${topicKey(topic)}` : null;
  useEffect(() => {
    const t = topicRef.current;
    if (!nodeId || !t || !key) return;
    return hub.subscribe(nodeId, t, (m) => listenerRef.current(m));
  }, [hub, nodeId, key]);
}
