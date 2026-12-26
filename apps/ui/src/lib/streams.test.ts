import { describe, expect, it, vi } from "vitest";
import type { LiveConnection } from "../api/client";
import type { UiServerMessage } from "../types/generated/UiServerMessage";
import { frameTopic, StreamHub, topicKey } from "./streams";

const CID = "c".repeat(64);

function fakeConn() {
  const calls: string[] = [];
  const conn: LiveConnection = {
    subscribe: () => {},
    unsubscribe: () => {},
    subscribeTopic: (n, t) => calls.push(`+${n} ${topicKey(t)}`),
    unsubscribeTopic: (n, t) => calls.push(`-${n} ${topicKey(t)}`),
    refreshSmart: (n) => calls.push(`refresh ${n}`),
    close: () => {},
  };
  return { conn, calls };
}

describe("topicKey", () => {
  it("is the same for equal topics whatever the key order", () => {
    expect(topicKey({ kind: "Logs", source: { kind: "Unit", unit: { scope: { kind: "User", uid: 1000 }, name: "a.service" } } })).toBe(
      topicKey({ source: { unit: { name: "a.service", scope: { uid: 1000, kind: "User" } }, kind: "Unit" }, kind: "Logs" } as never),
    );
    expect(topicKey({ kind: "SystemdUnits" })).not.toBe(topicKey({ kind: "Docker" }));
    expect(topicKey({ kind: "ContainerStats", id: CID })).not.toBe(topicKey({ kind: "Logs", source: { kind: "Container", id: CID } }));
  });
});

describe("frameTopic", () => {
  it("maps every stream frame to its node and topic, and nothing else", () => {
    const snap = { ts_unix_ms: 1, scopes: [], units: [], skipped_invalid_names: 0, truncated: 0 };
    expect(frameTopic({ type: "SystemdUnits", data: { node_id: "n", snapshot: snap } })).toEqual({ nodeId: "n", topic: { kind: "SystemdUnits" } });
    expect(
      frameTopic({ type: "DockerSnapshot", data: { node_id: "n", snapshot: { ts_unix_ms: 1, state: "Available", detail: null, engine_version: null, containers: [], stacks: [] } } }),
    ).toEqual({ nodeId: "n", topic: { kind: "Docker" } });
    const source = { kind: "Container", id: CID } as const;
    expect(frameTopic({ type: "LogBatch", data: { node_id: "n", batch: { source, epoch: 1, seq: 0, lines: [], dropped_lines: 0, replay: false, notice: null } } })).toEqual({ nodeId: "n", topic: { kind: "Logs", source } });
    const stats = { id: CID, ts_unix_ms: 1, cpu_pct: 0, mem_used_bytes: 0, mem_limit_bytes: 0, net_rx_bytes: 0, net_tx_bytes: 0, blk_read_bytes: 0, blk_write_bytes: 0, pids: 0 };
    expect(frameTopic({ type: "ContainerStats", data: { node_id: "n", stats } })).toEqual({ nodeId: "n", topic: { kind: "ContainerStats", id: CID } });
    expect(frameTopic({ type: "StreamError", data: { node_id: "n", topic: { kind: "Docker" }, message: "x" } })).toEqual({ nodeId: "n", topic: { kind: "Docker" } });
    expect(frameTopic({ type: "SecuritySnapshot", data: { node_id: "n", snapshot: {} as never } })).toEqual({ nodeId: "n", topic: { kind: "Security" } });
    // Phase 4: both Storage frames belong to the Storage topic.
    expect(frameTopic({ type: "StorageSnapshot", data: { node_id: "n", snapshot: {} as never } })).toEqual({ nodeId: "n", topic: { kind: "Storage" } });
    expect(frameTopic({ type: "DiskIo", data: { node_id: "n", sample: { ts_unix_ms: 1, interval_ms: 2000, disks: [] } } })).toEqual({ nodeId: "n", topic: { kind: "Storage" } });
    // The dead-man's switch frames go to every socket, not to a topic.
    expect(frameTopic({ type: "FirewallPending", data: { node_id: "n", pending: {} as never } })).toBeNull();
    expect(frameTopic({ type: "FirewallResolved", data: { node_id: "n", resolution: {} as never } })).toBeNull();
    expect(frameTopic({ type: "Fleet", data: { nodes: [] } })).toBeNull();
  });
});

describe("StreamHub", () => {
  const unitsFrame = (node: string): UiServerMessage => ({
    type: "SystemdUnits",
    data: { node_id: node, snapshot: { ts_unix_ms: 1, scopes: [], units: [], skipped_invalid_names: 0, truncated: 0 } },
  });

  it("routes a frame only to listeners of that node and topic", () => {
    const hub = new StreamHub();
    const a = vi.fn();
    const b = vi.fn();
    hub.subscribe("n-1", { kind: "SystemdUnits" }, a);
    hub.subscribe("n-2", { kind: "SystemdUnits" }, b);
    expect(hub.dispatch(unitsFrame("n-1"))).toBe(true);
    expect(a).toHaveBeenCalledTimes(1);
    expect(b).not.toHaveBeenCalled();
    expect(hub.dispatch({ type: "Fleet", data: { nodes: [] } })).toBe(false);
  });

  it("subscribes on the live connection, including registrations made before it was attached, and releases on unsubscribe", () => {
    const hub = new StreamHub();
    const early = hub.subscribe("n-1", { kind: "Docker" }, () => {});
    const { conn, calls } = fakeConn();
    hub.attach(conn);
    const late = hub.subscribe("n-1", { kind: "SystemdUnits" }, () => {});
    expect(calls).toEqual([`+n-1 ${topicKey({ kind: "Docker" })}`, `+n-1 ${topicKey({ kind: "SystemdUnits" })}`]);
    early();
    late();
    late();
    expect(calls.slice(2)).toEqual([`-n-1 ${topicKey({ kind: "Docker" })}`, `-n-1 ${topicKey({ kind: "SystemdUnits" })}`]);
    const listener = vi.fn();
    hub.subscribe("n-1", { kind: "SystemdUnits" }, listener);
    hub.detach(conn);
    // Detached: nothing sent, frames still delivered if they arrive.
    hub.dispatch(unitsFrame("n-1"));
    expect(listener).toHaveBeenCalledTimes(1);
  });

  it("passes Check now (RefreshSmart) to the live connection, and drops it when detached", () => {
    const hub = new StreamHub();
    hub.refreshSmart("n-1");
    const { conn, calls } = fakeConn();
    hub.attach(conn);
    hub.refreshSmart("n-1");
    hub.detach(conn);
    hub.refreshSmart("n-1");
    expect(calls).toEqual(["refresh n-1"]);
  });
});
