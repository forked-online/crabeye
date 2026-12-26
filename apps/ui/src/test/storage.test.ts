import { describe, expect, it } from "vitest";

// Node 25+ ships its own global `localStorage` (Web Storage) that is unusable
// without `--localstorage-file` and shadows jsdom's. The test setup must leave
// a working Storage in place regardless of the Node version running Vitest.
describe("test environment storage", () => {
  it("provides a working localStorage", () => {
    localStorage.clear();
    localStorage.setItem("k", "v");
    expect(localStorage.getItem("k")).toBe("v");
    expect(window.localStorage.getItem("k")).toBe("v");
    expect(localStorage.length).toBe(1);
    expect(localStorage.key(0)).toBe("k");
    localStorage.removeItem("k");
    expect(localStorage.getItem("k")).toBeNull();
  });

  it("is the in-memory shim on every Node version, never Node's file-backed storage", () => {
    // Node's --localstorage-file storage persists across runs and is shared by
    // every Vitest worker, so tests must never see it.
    expect(localStorage.constructor.name).toBe("MemoryStorage");
    expect(sessionStorage.constructor.name).toBe("MemoryStorage");
    expect(localStorage).not.toBe(sessionStorage);
  });

  it("provides a working sessionStorage", () => {
    sessionStorage.setItem("s", "1");
    expect(sessionStorage.getItem("s")).toBe("1");
    sessionStorage.clear();
    expect(sessionStorage.length).toBe(0);
  });
});
