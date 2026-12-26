import { afterEach, describe, expect, it, vi } from "vitest";
import {
  actionTimeoutMs,
  FAIL2BAN_ACTION_TIMEOUT_MS,
  CONTAINER_ACTION_TIMEOUT_MS,
  createHubApi,
  DOCKER_PRUNE_TIMEOUT_MS,
  FIREWALL_ACTION_TIMEOUT_MS,
  HUB_RECONNECT_AFTER_MS,
  HUB_SILENT_AFTER_MS,
  hubStackWaitMs,
  REQUEST_TIMEOUT_MS,
  STACK_RESTART_TIMEOUT_MS,
} from "./client";

describe("createHubApi", () => {
  afterEach(() => {
    vi.useRealTimers();
    vi.unstubAllGlobals();
  });

  it("gives up on a request that never answers, as a network error (no HTTP status)", async () => {
    vi.useFakeTimers();
    vi.stubGlobal(
      "fetch",
      vi.fn((_url: string, init?: RequestInit) => new Promise((_res, rej) => init?.signal?.addEventListener("abort", () => rej(new DOMException("aborted", "AbortError"))))),
    );
    const api = createHubApi("http://hub.test", "ce_ui_x");
    const p = api.submitAction("n-1", { request: { kind: "SignalProcess", pid: 5, start_time_ticks: 7, signal: "SIGTERM" }, reason: "r" });
    const outcome = p.then(
      () => "resolved",
      (e: unknown) => e,
    );
    await vi.advanceTimersByTimeAsync(REQUEST_TIMEOUT_MS + 10);
    const err = (await outcome) as Error & { status?: number };
    expect(err).toBeInstanceOf(Error);
    expect(err.status).toBeUndefined();
    expect(err.message).toMatch(/no answer within \d+ s/);
  });

  it("allows longer than the hub's 10 s action wait", () => {
    expect(REQUEST_TIMEOUT_MS).toBeGreaterThan(10_000);
  });

  it("clears its timer once the request and its body are done", async () => {
    vi.useFakeTimers();
    vi.stubGlobal("fetch", vi.fn(async () => new Response(JSON.stringify([]), { status: 200 })));
    const api = createHubApi("http://hub.test", "ce_ui_x");
    await expect(api.listNodes()).resolves.toEqual([]);
    expect(vi.getTimerCount()).toBe(0);
  });

  it("times out a response whose body never finishes", async () => {
    vi.useFakeTimers();
    vi.stubGlobal(
      "fetch",
      vi.fn(async (_url: string, init?: RequestInit) => {
        const body = new ReadableStream({
          start(ctl) {
            init?.signal?.addEventListener("abort", () => ctl.error(new DOMException("aborted", "AbortError")));
          },
        });
        return new Response(body, { status: 200 });
      }),
    );
    const api = createHubApi("http://hub.test", "ce_ui_x");
    const outcome = api.listNodes().then(
      () => "resolved",
      (e: unknown) => e,
    );
    await vi.advanceTimersByTimeAsync(REQUEST_TIMEOUT_MS + 10);
    expect(((await outcome) as Error).message).toMatch(/no answer within/);
  });

  it("keeps long or HTML error bodies out of the message", async () => {
    vi.stubGlobal("fetch", vi.fn(async () => new Response("<html><body>" + "x".repeat(5000) + "</body></html>", { status: 502, headers: { "content-type": "text/html" } })));
    const api = createHubApi("http://hub.test", "ce_ui_x");
    const err = (await api.listNodes().catch((e: unknown) => e)) as Error & { status?: number };
    expect(err.status).toBe(502);
    expect(err.message).toBe("502 Bad Gateway");
  });

  it("trims long plain-text error bodies and collapses whitespace", async () => {
    vi.stubGlobal("fetch", vi.fn(async () => new Response("  busy\n\n  " + "y".repeat(400), { status: 503, statusText: "Service Unavailable" })));
    const api = createHubApi("http://hub.test", "ce_ui_x");
    const err = (await api.listNodes().catch((e: unknown) => e)) as Error;
    expect(err.message.startsWith("503 busy yyy")).toBe(true);
    expect(err.message.length).toBeLessThanOrEqual(4 + 160 + 1);
    expect(err.message.endsWith("…")).toBe(true);
  });
});

describe("live connection (ws-ticket)", () => {
  class FakeWebSocket {
    static CONNECTING = 0;
    static OPEN = 1;
    static instances: FakeWebSocket[] = [];
    readyState = 0;
    sent: string[] = [];
    onopen: (() => void) | null = null;
    onmessage: ((ev: { data: string }) => void) | null = null;
    onclose: (() => void) | null = null;
    constructor(readonly url: string) {
      FakeWebSocket.instances.push(this);
    }
    send(data: string) {
      this.sent.push(data);
    }
    close() {
      this.readyState = 3;
    }
  }

  afterEach(() => {
    vi.useRealTimers();
    vi.unstubAllGlobals();
    FakeWebSocket.instances = [];
  });

  it("fetches a single-use ticket with the bearer header and never puts the token in the URL", async () => {
    const fetchMock = vi.fn(async () => new Response(JSON.stringify({ ticket: "ce_wst_abc", expires_in_ms: 30000 }), { status: 200 }));
    vi.stubGlobal("fetch", fetchMock);
    vi.stubGlobal("WebSocket", FakeWebSocket);
    const api = createHubApi("http://hub.test/", "ce_ui_secret");
    const conn = api.connect({ onMessage: () => {} });
    await vi.waitFor(() => expect(FakeWebSocket.instances).toHaveLength(1));
    const [url, init] = fetchMock.mock.calls[0] as unknown as [string, RequestInit];
    expect(url).toBe("http://hub.test/api/ws-ticket");
    expect(init.method).toBe("POST");
    expect((init.headers as Record<string, string>).Authorization).toBe("Bearer ce_ui_secret");
    const ws = FakeWebSocket.instances[0]!;
    expect(ws.url).toBe("ws://hub.test/ws/ui?ticket=ce_wst_abc");
    expect(ws.url).not.toContain("ce_ui_secret");
    expect(ws.url).not.toContain("token=");
    conn.close();
  });

  it("marks a quiet socket silent after 8 s, clears it on the next frame, and reconnects after 20 s of silence", async () => {
    vi.useFakeTimers();
    let n = 0;
    vi.stubGlobal("fetch", vi.fn(async () => new Response(JSON.stringify({ ticket: `ce_wst_${++n}`, expires_in_ms: 30000 }), { status: 200 })));
    vi.stubGlobal("WebSocket", FakeWebSocket);
    const api = createHubApi("http://hub.test", "ce_ui_x");
    const onSilence = vi.fn();
    const onClose = vi.fn();
    const onMessage = vi.fn();
    const conn = api.connect({ onMessage, onClose, onSilence });
    await vi.waitFor(() => expect(FakeWebSocket.instances).toHaveLength(1));
    const ws = FakeWebSocket.instances[0]!;
    ws.readyState = 1;
    ws.onopen?.();
    // Frames every 2 s: never silent.
    for (let i = 0; i < 5; i++) {
      await vi.advanceTimersByTimeAsync(2000);
      ws.onmessage?.({ data: JSON.stringify({ type: "Fleet", data: { nodes: [] } }) });
    }
    expect(onSilence).not.toHaveBeenCalled();
    // A hung hub (SIGSTOP): nothing for 8 s.
    await vi.advanceTimersByTimeAsync(HUB_SILENT_AFTER_MS + 1000);
    expect(onSilence).toHaveBeenLastCalledWith(true);
    expect(onClose).not.toHaveBeenCalled();
    // It wakes up: one frame clears the flag.
    ws.onmessage?.({ data: JSON.stringify({ type: "Heartbeat", data: { ts_unix_ms: 1 } }) });
    expect(onSilence).toHaveBeenLastCalledWith(false);
    expect(onMessage).toHaveBeenLastCalledWith({ type: "Heartbeat", data: { ts_unix_ms: 1 } });
    // Hung for good: after 20 s the socket is dropped and a new one opens.
    await vi.advanceTimersByTimeAsync(HUB_RECONNECT_AFTER_MS + 1000);
    expect(onClose).toHaveBeenCalledTimes(1);
    expect(ws.readyState).toBe(3);
    expect(ws.onmessage).toBeNull();
    await vi.advanceTimersByTimeAsync(2100);
    await vi.waitFor(() => expect(FakeWebSocket.instances).toHaveLength(2));
    conn.close();
    expect(vi.getTimerCount()).toBe(0);
  });

  it("gives up on a socket stuck connecting after 20 s and opens a new one", async () => {
    // G2A-L5 (round 3): the watchdog only watched OPEN sockets, so a socket
    // that never finished connecting (a hung proxy) waited forever.
    vi.useFakeTimers();
    let n = 0;
    vi.stubGlobal("fetch", vi.fn(async () => new Response(JSON.stringify({ ticket: `ce_wst_${++n}`, expires_in_ms: 30000 }), { status: 200 })));
    vi.stubGlobal("WebSocket", FakeWebSocket);
    const api = createHubApi("http://hub.test", "ce_ui_x");
    const onClose = vi.fn();
    const conn = api.connect({ onMessage: () => {}, onClose });
    await vi.waitFor(() => expect(FakeWebSocket.instances).toHaveLength(1));
    const ws = FakeWebSocket.instances[0]!;
    expect(ws.readyState).toBe(0);
    await vi.advanceTimersByTimeAsync(HUB_RECONNECT_AFTER_MS - 2000);
    expect(onClose).not.toHaveBeenCalled();
    await vi.advanceTimersByTimeAsync(3000);
    expect(onClose).toHaveBeenCalledTimes(1);
    expect(ws.readyState).toBe(3);
    expect(ws.onopen).toBeNull();
    await vi.advanceTimersByTimeAsync(2100);
    await vi.waitFor(() => expect(FakeWebSocket.instances).toHaveLength(2));
    expect(FakeWebSocket.instances[1]!.url).toBe("ws://hub.test/ws/ui?ticket=ce_wst_2");
    conn.close();
  });

  it("gets a fresh ticket for every reconnect", async () => {
    vi.useFakeTimers();
    let n = 0;
    vi.stubGlobal("fetch", vi.fn(async () => new Response(JSON.stringify({ ticket: `ce_wst_${++n}`, expires_in_ms: 30000 }), { status: 200 })));
    vi.stubGlobal("WebSocket", FakeWebSocket);
    const api = createHubApi("http://hub.test", "ce_ui_x");
    const onClose = vi.fn();
    const conn = api.connect({ onMessage: () => {}, onClose });
    await vi.waitFor(() => expect(FakeWebSocket.instances).toHaveLength(1));
    FakeWebSocket.instances[0]!.onclose?.();
    expect(onClose).toHaveBeenCalledTimes(1);
    await vi.advanceTimersByTimeAsync(2100);
    await vi.waitFor(() => expect(FakeWebSocket.instances).toHaveLength(2));
    expect(FakeWebSocket.instances[1]!.url).toBe("ws://hub.test/ws/ui?ticket=ce_wst_2");
    conn.close();
  });

  it("treats a refused ticket like a dropped socket (the app then checks the token) and opens nothing", async () => {
    vi.useFakeTimers();
    vi.stubGlobal("fetch", vi.fn(async () => new Response("unauthorized", { status: 401 })));
    vi.stubGlobal("WebSocket", FakeWebSocket);
    const api = createHubApi("http://hub.test", "ce_ui_revoked");
    const onClose = vi.fn();
    const conn = api.connect({ onMessage: () => {}, onClose });
    await vi.waitFor(() => expect(onClose).toHaveBeenCalledTimes(1));
    expect(FakeWebSocket.instances).toHaveLength(0);
    conn.close();
    await vi.advanceTimersByTimeAsync(5000);
    expect(FakeWebSocket.instances).toHaveLength(0);
  });

  it("gives a stack restart longer than the hub's 60 s stack wait", async () => {
    expect(STACK_RESTART_TIMEOUT_MS).toBeGreaterThan(60_000);
    vi.useFakeTimers();
    vi.stubGlobal(
      "fetch",
      vi.fn((_url: string, init?: RequestInit) => new Promise((_res, rej) => init?.signal?.addEventListener("abort", () => rej(new DOMException("aborted", "AbortError"))))),
    );
    const api = createHubApi("http://hub.test", "ce_ui_x");
    const outcome = api
      .submitAction("n-1", { request: { kind: "DockerStackRestart", project: "demo" }, reason: "r" })
      .then(
        () => "resolved",
        (e: unknown) => e,
      );
    let settled = false;
    void outcome.then(() => (settled = true));
    await vi.advanceTimersByTimeAsync(REQUEST_TIMEOUT_MS + 10);
    expect(settled).toBe(false);
    await vi.advanceTimersByTimeAsync(STACK_RESTART_TIMEOUT_MS);
    expect(((await outcome) as Error).message).toMatch(/no answer within 65 s/);
  });

  it("scales a stack restart's wait with the containers it restarts, like the hub (25 s each, 60 s to 300 s), plus 5 s", () => {
    const stack = { kind: "DockerStackRestart" as const, project: "demo" };
    expect(actionTimeoutMs(stack)).toBe(STACK_RESTART_TIMEOUT_MS);
    expect(actionTimeoutMs(stack, { stackMembers: 1 })).toBe(65_000);
    expect(actionTimeoutMs(stack, { stackMembers: 5 })).toBe(130_000);
    expect(actionTimeoutMs(stack, { stackMembers: 40 })).toBe(305_000);
    expect(hubStackWaitMs(0)).toBe(60_000);
    expect(actionTimeoutMs({ kind: "DockerContainer", id: "x", name: "web", action: "stop" } as never, { stackMembers: 9 })).toBe(CONTAINER_ACTION_TIMEOUT_MS);
  });

  it("waits for a large stack restart past the 65 s default", async () => {
    vi.useFakeTimers();
    vi.stubGlobal(
      "fetch",
      vi.fn((_url: string, init?: RequestInit) => new Promise((_res, rej) => init?.signal?.addEventListener("abort", () => rej(new DOMException("aborted", "AbortError"))))),
    );
    const api = createHubApi("http://hub.test", "ce_ui_x");
    const outcome = api
      .submitAction("n-1", { request: { kind: "DockerStackRestart", project: "demo" }, reason: "r" }, { stackMembers: 6 })
      .then(
        () => "resolved",
        (e: unknown) => e,
      );
    let settled = false;
    void outcome.then(() => (settled = true));
    await vi.advanceTimersByTimeAsync(STACK_RESTART_TIMEOUT_MS + 10);
    expect(settled).toBe(false);
    await vi.advanceTimersByTimeAsync(155_000);
    expect(((await outcome) as Error).message).toMatch(/no answer within 155 s/);
  });

  it("gives a single container action longer than the hub's 25 s container wait (Docker's 10 s grace)", async () => {
    expect(CONTAINER_ACTION_TIMEOUT_MS).toBeGreaterThan(25_000);
    expect(CONTAINER_ACTION_TIMEOUT_MS).toBeLessThan(STACK_RESTART_TIMEOUT_MS);
    vi.useFakeTimers();
    vi.stubGlobal(
      "fetch",
      vi.fn((_url: string, init?: RequestInit) => new Promise((_res, rej) => init?.signal?.addEventListener("abort", () => rej(new DOMException("aborted", "AbortError"))))),
    );
    const api = createHubApi("http://hub.test", "ce_ui_x");
    const outcome = api
      .submitAction("n-1", { request: { kind: "DockerContainer", id: "a".repeat(64), name: "web", action: "stop" }, reason: "r" })
      .then(
        () => "resolved",
        (e: unknown) => e,
      );
    let settled = false;
    void outcome.then(() => (settled = true));
    await vi.advanceTimersByTimeAsync(25_000);
    expect(settled).toBe(false);
    await vi.advanceTimersByTimeAsync(CONTAINER_ACTION_TIMEOUT_MS);
    expect(((await outcome) as Error).message).toMatch(new RegExp(`no answer within ${CONTAINER_ACTION_TIMEOUT_MS / 1000} s`));
  });

  it("waits 75 s for firewall applies, confirms and rollbacks (the hub waits 70 s, P3-M1); Fail2ban actions wait 35 s (the hub waits 30 s, P3R2-M5)", () => {
    expect(FIREWALL_ACTION_TIMEOUT_MS).toBe(75_000);
    const rule = { action: "allow", proto: "tcp", port: { start: 443, end: 443 }, source: null, interface: null } as const;
    expect(actionTimeoutMs({ kind: "FirewallChange", change: { op: "AddRule", rule } })).toBe(75_000);
    expect(actionTimeoutMs({ kind: "FirewallChange", change: { op: "SetDefaultIncoming", policy: "deny" } })).toBe(75_000);
    expect(actionTimeoutMs({ kind: "ConfirmFirewallChange", change_id: "c-1" })).toBe(75_000);
    expect(actionTimeoutMs({ kind: "RollbackFirewallChange", change_id: "c-1" })).toBe(75_000);
    // P3R2-M5: Fail2ban actions wait for the helper's whole path (the hub waits 30 s).
    expect(FAIL2BAN_ACTION_TIMEOUT_MS).toBe(35_000);
    for (const request of [
      { kind: "BanIp", jail: "sshd", ip: "203.0.113.7" },
      { kind: "UnbanIp", jail: "sshd", ip: "203.0.113.7" },
      { kind: "AddWhitelist", scope: { kind: "Global" }, cidr: "100.64.0.0/10" },
      { kind: "RemoveWhitelist", scope: { kind: "Global" }, cidr: "100.64.0.0/10" },
    ] as const) {
      expect(actionTimeoutMs(request as never)).toBe(35_000);
    }
  });

  it("returns the pending row of a 202 firewall apply", async () => {
    const pendingRow = { id: "chg-1", status: "pending", report: { kind: "FirewallPending", change_id: "chg-1", remaining_ms: 9_800 } };
    vi.stubGlobal(
      "fetch",
      vi.fn(async () => new Response(JSON.stringify(pendingRow), { status: 202, headers: { "content-type": "application/json" } })),
    );
    const api = createHubApi("http://hub.test", "ce_ui_x");
    const rule = { action: "allow", proto: "tcp", port: { start: 8443, end: 8443 }, source: null, interface: null } as const;
    const entry = await api.submitAction("n-1", { request: { kind: "FirewallChange", change: { op: "AddRule", rule } }, reason: "r" });
    expect(entry).toMatchObject({ id: "chg-1", status: "pending", report: { kind: "FirewallPending" } });
  });

  it("waits 125 s for a Docker prune (the hub waits 120 s for its verdict)", () => {
    expect(DOCKER_PRUNE_TIMEOUT_MS).toBe(125_000);
    expect(actionTimeoutMs({ kind: "DockerPrune", targets: ["stopped_containers", "dangling_images", "build_cache"] })).toBe(125_000);
  });

  it("reads a node's vitals history from the given time, URL-encoded, with the bearer header", async () => {
    const rows = [{ ts_ms: 1, cpu_pct: 2, load_1m: 0, mem_used_bytes: 1, mem_total_bytes: 2, swap_used_bytes: 0, uptime_secs: 3 }];
    const fetchMock = vi.fn(async () => new Response(JSON.stringify(rows), { status: 200 }));
    vi.stubGlobal("fetch", fetchMock);
    const api = createHubApi("http://hub.test", "ce_ui_x");
    expect(await api.nodeVitals("n 1/x", 1_798_000_000_000)).toEqual(rows);
    const [url, init] = fetchMock.mock.calls[0] as unknown as [string, RequestInit];
    expect(url).toBe("http://hub.test/api/nodes/n%201%2Fx/vitals?from=1798000000000");
    expect((init.headers as Record<string, string>).Authorization).toBe("Bearer ce_ui_x");
  });

  it("keeps the short timeout for unit actions", async () => {
    vi.useFakeTimers();
    vi.stubGlobal(
      "fetch",
      vi.fn((_url: string, init?: RequestInit) => new Promise((_res, rej) => init?.signal?.addEventListener("abort", () => rej(new DOMException("aborted", "AbortError"))))),
    );
    const api = createHubApi("http://hub.test", "ce_ui_x");
    const outcome = api
      .submitAction("n-1", { request: { kind: "SystemdUnit", unit: { scope: { kind: "System" }, name: "nginx.service" }, action: "restart" }, reason: "r" })
      .then(
        () => "resolved",
        (e: unknown) => e,
      );
    await vi.advanceTimersByTimeAsync(REQUEST_TIMEOUT_MS + 10);
    expect(((await outcome) as Error).message).toMatch(/no answer within 15 s/);
  });

  describe("topic subscriptions", () => {
    const units = { kind: "SystemdUnits" } as const;
    const nginxLogs = { kind: "Logs", source: { kind: "Unit", unit: { scope: { kind: "System" }, name: "nginx.service" } } } as const;
    const frames = (ws: FakeWebSocket) => ws.sent.map((f) => JSON.parse(f) as { type: string; data: unknown });

    async function openLive() {
      let n = 0;
      vi.stubGlobal("fetch", vi.fn(async () => new Response(JSON.stringify({ ticket: `ce_wst_${++n}`, expires_in_ms: 30000 }), { status: 200 })));
      vi.stubGlobal("WebSocket", FakeWebSocket);
      const api = createHubApi("http://hub.test", "ce_ui_x");
      const conn = api.connect({ onMessage: () => {} });
      await vi.waitFor(() => expect(FakeWebSocket.instances).toHaveLength(1));
      const ws = FakeWebSocket.instances[0]!;
      ws.readyState = FakeWebSocket.OPEN;
      ws.onopen?.();
      return { conn, ws };
    }

    it("sends Subscribe on the first holder of a topic and Unsubscribe when the last one leaves", async () => {
      const { conn, ws } = await openLive();
      conn.subscribeTopic("n-1", units);
      conn.subscribeTopic("n-1", units);
      expect(frames(ws)).toEqual([{ type: "Subscribe", data: { node_id: "n-1", topic: { kind: "SystemdUnits" } } }]);
      conn.unsubscribeTopic("n-1", units);
      expect(frames(ws)).toHaveLength(1);
      conn.unsubscribeTopic("n-1", units);
      expect(frames(ws)).toEqual([
        { type: "Subscribe", data: { node_id: "n-1", topic: { kind: "SystemdUnits" } } },
        { type: "Unsubscribe", data: { node_id: "n-1", topic: { kind: "SystemdUnits" } } },
      ]);
      // An extra release is ignored (never a negative count, never a second Unsubscribe).
      conn.unsubscribeTopic("n-1", units);
      expect(frames(ws)).toHaveLength(2);
      conn.close();
    });

    it("counts per node and per topic, whatever the key order of the topic object", async () => {
      const { conn, ws } = await openLive();
      conn.subscribeTopic("n-1", nginxLogs);
      conn.subscribeTopic("n-2", nginxLogs);
      conn.subscribeTopic("n-1", { source: { unit: { name: "nginx.service", scope: { kind: "System" } }, kind: "Unit" }, kind: "Logs" });
      expect(frames(ws).filter((f) => f.type === "Subscribe")).toHaveLength(2);
      conn.unsubscribeTopic("n-1", nginxLogs);
      expect(frames(ws).filter((f) => f.type === "Unsubscribe")).toHaveLength(0);
      conn.unsubscribeTopic("n-1", nginxLogs);
      expect(frames(ws).filter((f) => f.type === "Unsubscribe")).toEqual([{ type: "Unsubscribe", data: { node_id: "n-1", topic: nginxLogs } }]);
      conn.close();
    });

    it("sends topics held before the socket opened once it opens", async () => {
      vi.stubGlobal("fetch", vi.fn(async () => new Response(JSON.stringify({ ticket: "ce_wst_1", expires_in_ms: 30000 }), { status: 200 })));
      vi.stubGlobal("WebSocket", FakeWebSocket);
      const conn = createHubApi("http://hub.test", "ce_ui_x").connect({ onMessage: () => {} });
      conn.subscribeTopic("n-1", units);
      conn.subscribeTopic("n-1", { kind: "Docker" });
      conn.unsubscribeTopic("n-1", { kind: "Docker" });
      await vi.waitFor(() => expect(FakeWebSocket.instances).toHaveLength(1));
      const ws = FakeWebSocket.instances[0]!;
      expect(ws.sent).toHaveLength(0);
      ws.readyState = FakeWebSocket.OPEN;
      ws.onopen?.();
      expect(frames(ws)).toEqual([{ type: "Subscribe", data: { node_id: "n-1", topic: { kind: "SystemdUnits" } } }]);
      conn.close();
    });

    it("sends RefreshSmart for a node while the socket is open, and nothing while it is down", async () => {
      const { conn, ws } = await openLive();
      conn.refreshSmart("n-1");
      expect(frames(ws)).toEqual([{ type: "RefreshSmart", data: { node_id: "n-1" } }]);
      ws.readyState = 3;
      conn.refreshSmart("n-1");
      expect(frames(ws)).toHaveLength(1);
      conn.close();
    });

    it("re-sends every held topic and node after a reconnect (the hub forgets a closed socket's topics)", async () => {
      vi.useFakeTimers();
      const { conn, ws } = await openLive();
      conn.subscribe("n-1");
      conn.subscribeTopic("n-1", units);
      conn.subscribeTopic("n-1", nginxLogs);
      conn.subscribeTopic("n-1", { kind: "Docker" });
      conn.unsubscribeTopic("n-1", { kind: "Docker" });
      ws.readyState = 3;
      ws.onclose?.();
      // Released while the socket is down: not re-sent.
      conn.unsubscribeTopic("n-1", nginxLogs);
      await vi.advanceTimersByTimeAsync(2100);
      await vi.waitFor(() => expect(FakeWebSocket.instances).toHaveLength(2));
      const ws2 = FakeWebSocket.instances[1]!;
      ws2.readyState = FakeWebSocket.OPEN;
      ws2.onopen?.();
      expect(frames(ws2)).toEqual([
        { type: "SubscribeNode", data: { node_id: "n-1" } },
        { type: "Subscribe", data: { node_id: "n-1", topic: { kind: "SystemdUnits" } } },
      ]);
      conn.close();
    });
  });
});
