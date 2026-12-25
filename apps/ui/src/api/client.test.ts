import { afterEach, describe, expect, it, vi } from "vitest";
import { createHubApi, REQUEST_TIMEOUT_MS } from "./client";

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
