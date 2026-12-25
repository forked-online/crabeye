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
});
