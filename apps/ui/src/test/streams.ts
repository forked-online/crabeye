import { act } from "@testing-library/react";
import { StreamHub, topicKey } from "../lib/streams";
import type { StreamTopic } from "../types/generated/StreamTopic";
import type { UiServerMessage } from "../types/generated/UiServerMessage";

/** A StreamHub on a fake connection: `held` lists the topics currently held ("node key"). */
export function testStreams() {
  const hub = new StreamHub();
  const held: string[] = [];
  const refreshes: string[] = [];
  hub.attach({
    subscribe: () => {},
    unsubscribe: () => {},
    subscribeTopic: (n, t) => held.push(`${n} ${topicKey(t)}`),
    unsubscribeTopic: (n, t) => {
      const i = held.indexOf(`${n} ${topicKey(t)}`);
      if (i >= 0) held.splice(i, 1);
    },
    refreshSmart: (n) => refreshes.push(n),
    close: () => {},
  });
  return {
    hub,
    held,
    refreshes,
    holds: (node: string, topic: StreamTopic) => held.includes(`${node} ${topicKey(topic)}`),
    push: (m: UiServerMessage) =>
      act(() => {
        hub.dispatch(m);
      }),
  };
}
