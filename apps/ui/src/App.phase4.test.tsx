import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { App } from "./App";
import { audit } from "./test/fixtures";
import { fakeApi } from "./test/fakeApi";
import { pruneReport, storageSnapshot } from "./test/storageFixtures";
import type { VitalsSample } from "./types/generated/VitalsSample";

const STORAGE = { kind: "Storage" } as const;

async function boot(api = fakeApi()) {
  const r = render(<App api={api} />);
  await screen.findByTestId("node-card-n-1");
  await waitFor(() => expect(api.subscribed).toEqual(["n-1"]));
  return { api, ...r };
}

const tab = (name: string) => screen.getByRole("tab", { name });

/** A showcase snapshot whose SMART results are old enough for Check now. */
function oldResults() {
  const s = storageSnapshot({ ts_unix_ms: Date.now() });
  for (const d of s.disks) if (d.smart) d.smart.checked_at_unix_ms = Date.now() - 120_000;
  return s;
}

describe("App: Storage & SMART tab", () => {
  beforeEach(() => {
    localStorage.clear();
    window.location.hash = "";
  });
  afterEach(() => vi.restoreAllMocks());

  it("replaces the placeholder and holds the Storage topic only while the tab is visible", async () => {
    const { api } = await boot();
    expect(api.holds("n-1", STORAGE)).toBe(false);
    fireEvent.click(tab("Storage & SMART"));
    expect(api.holds("n-1", STORAGE)).toBe(true);
    expect(screen.queryByTestId("tab-empty-storage")).toBeNull();
    expect(screen.getByText(/Live while this tab is open/)).toBeInTheDocument();
    api.push({ type: "StorageSnapshot", data: { node_id: "n-1", snapshot: storageSnapshot() } });
    expect(screen.getAllByTestId(/^pool-/)).toHaveLength(5);
    fireEvent.click(tab("Processes & Permissions"));
    expect(api.holds("n-1", STORAGE)).toBe(false);
  });

  it("opens with the 5 key and focuses its filter with /", async () => {
    await boot();
    fireEvent.keyDown(document.body, { key: "5" });
    expect(tab("Storage & SMART")).toHaveAttribute("aria-selected", "true");
    fireEvent.keyDown(document.body, { key: "/" });
    expect(document.activeElement).toBe(screen.getByRole("searchbox", { name: "Filter pools and disks" }));
  });

  it("Check now sends RefreshSmart for the selected node", async () => {
    const { api } = await boot();
    fireEvent.click(tab("Storage & SMART"));
    api.push({ type: "StorageSnapshot", data: { node_id: "n-1", snapshot: oldResults() } });
    fireEvent.click(screen.getByRole("button", { name: "Check now" }));
    expect(api.refreshes).toEqual(["n-1"]);
  });

  it("prunes through the confirm dialog with a reason and shows the report in the outcome", async () => {
    const api = fakeApi();
    api.submitAction = vi.fn(async (nodeId, submission) =>
      audit({
        id: "prune-1",
        node_id: nodeId,
        status: "succeeded",
        action_type: "DockerPrune(stopped_containers+dangling_images+build_cache)",
        target: submission.request,
        reason: submission.reason,
        result_message: "removed 2 containers, 2 images, 2 build cache records",
        report: { kind: "DockerPrune", ...pruneReport() },
      }),
    );
    await boot(api);
    fireEvent.click(tab("Storage & SMART"));
    api.push({ type: "StorageSnapshot", data: { node_id: "n-1", snapshot: storageSnapshot() } });
    fireEvent.click(screen.getByRole("button", { name: "Prune…" }));
    const dialog = screen.getByRole("dialog");
    expect(dialog).toHaveAccessibleName("Confirm Docker Prune");
    fireEvent.change(within(dialog).getByLabelText(/Audit reason/), { target: { value: "reclaim space" } });
    fireEvent.click(within(dialog).getByRole("button", { name: "Confirm & Dispatch" }));
    await screen.findByTestId("modal-outcome");
    expect(api.submitAction).toHaveBeenCalledWith("n-1", { request: { kind: "DockerPrune", targets: ["stopped_containers", "dangling_images", "build_cache"] }, reason: "reclaim space" });
    expect(within(screen.getByTestId("modal-outcome")).getByTestId("prune-report")).toHaveTextContent(/old-migration/);
  });

  it("is unavailable on an offline node, and Prune is disabled while the hub is down", async () => {
    const { api } = await boot();
    fireEvent.click(screen.getByTestId("node-card-n-2"));
    fireEvent.click(tab("Storage & SMART"));
    expect(screen.getByTestId("storage-waiting")).toHaveTextContent(/offline/);
    fireEvent.click(screen.getByTestId("node-card-n-1"));
    api.push({ type: "StorageSnapshot", data: { node_id: "n-1", snapshot: storageSnapshot() } });
    api.drop();
    expect(screen.getByRole("button", { name: "Prune…" })).toBeDisabled();
  });
});

describe("App: fleet sidebar history", () => {
  beforeEach(() => {
    localStorage.clear();
    window.location.hash = "";
  });
  afterEach(() => vi.restoreAllMocks());

  it("reads each node's last 15 minutes of vitals, two requests at a time, and again after a reconnect", async () => {
    const many = Array.from({ length: 6 }, (_, i) => ({ ...NODES_TEMPLATE(i) }));
    const api = fakeApi(many);
    const pending: (() => void)[] = [];
    let inFlight = 0;
    let maxInFlight = 0;
    api.nodeVitals = vi.fn(
      () =>
        new Promise<VitalsSample[]>((resolve) => {
          inFlight += 1;
          maxInFlight = Math.max(maxInFlight, inFlight);
          pending.push(() => {
            inFlight -= 1;
            resolve([]);
          });
        }),
    );
    const before = Date.now();
    render(<App api={api} />);
    await screen.findByTestId("node-card-n-0");
    await waitFor(() => expect(api.nodeVitals).toHaveBeenCalledTimes(2));
    const [id, from] = (api.nodeVitals as ReturnType<typeof vi.fn>).mock.calls[0] as [string, number];
    expect(id).toBe("n-0");
    expect(from).toBeGreaterThanOrEqual(before - 15 * 60_000 - 1000);
    expect(from).toBeLessThanOrEqual(Date.now() - 15 * 60_000 + 1000);
    // Each answer lets the next node go; never more than two at once.
    while (pending.length) {
      pending.shift()!();
      await new Promise((r) => setTimeout(r, 0));
    }
    await waitFor(() => expect(api.nodeVitals).toHaveBeenCalledTimes(6));
    while (pending.length) {
      pending.shift()!();
      await new Promise((r) => setTimeout(r, 0));
    }
    expect(maxInFlight).toBe(2);
    api.drop();
    api.reopen();
    await waitFor(() => expect((api.nodeVitals as ReturnType<typeof vi.fn>).mock.calls.length).toBeGreaterThan(6));
    while (pending.length) pending.shift()!();
  });
});

function NODES_TEMPLATE(i: number) {
  return {
    id: `n-${i}`,
    name: `node-${i}`,
    online: true,
    last_seen_ms: 1,
    host_info: null,
    capabilities: null,
    latest_vitals: null,
  };
}
