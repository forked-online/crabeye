import "@testing-library/jest-dom";

/**
 * Node 25+ defines its own global `localStorage`/`sessionStorage` (Web Storage).
 * Without `--localstorage-file` the getter returns `undefined` (Node 26) or
 * throws (Node 22 with `--experimental-webstorage`), and it shadows jsdom's
 * Storage inside Vitest. Install an in-memory Storage so tests behave the same
 * on every Node version.
 */
class MemoryStorage implements Storage {
  #data = new Map<string, string>();
  get length(): number {
    return this.#data.size;
  }
  clear(): void {
    this.#data.clear();
  }
  getItem(key: string): string | null {
    return this.#data.get(String(key)) ?? null;
  }
  key(index: number): string | null {
    return [...this.#data.keys()][index] ?? null;
  }
  removeItem(key: string): void {
    this.#data.delete(String(key));
  }
  setItem(key: string, value: string): void {
    this.#data.set(String(key), String(value));
  }
}

// Always use a fresh in-memory Storage per test file. Checking for a usable
// global is not enough: with `--localstorage-file`, Node's storage is usable
// but file-backed, shared by every worker and kept between runs.
for (const name of ["localStorage", "sessionStorage"] as const) {
  const storage = new MemoryStorage();
  for (const target of new Set<object>([globalThis, window])) {
    Object.defineProperty(target, name, { value: storage, configurable: true, writable: true });
  }
}
