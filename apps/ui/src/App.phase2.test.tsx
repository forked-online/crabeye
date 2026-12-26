import { act, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { App } from "./App";
import { CONTAINERS, dockerSnapshot, NODES, PROCESSES, proc, unitsSnapshot } from "./test/fixtures";
import { fakeApi } from "./test/fakeApi";

const TAB_NAMES = ["Processes & Permissions", "Services", "Docker Stacks", "Security", "Storage & SMART"];

async function boot(api = fakeApi()) {
  const r = render(<App api={api} />);
  await screen.findByTestId("node-card-n-1");
  await waitFor(() => expect(api.subscribed).toEqual(["n-1"]));
  return { api, ...r };
}

const tab = (name: string) => screen.getByRole("tab", { name });
const processes = () => ({ type: "ProcessSnapshot" as const, data: { node_id: "n-1", ts_unix_ms: 1, socket_visibility: "Full" as const, processes: PROCESSES } });

describe("App tab shell", () => {
  beforeEach(() => {
    localStorage.clear();
    window.location.hash = "";
  });
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it("shows five accessible tabs; Processes is selected first; Security and Storage are live", async () => {
    await boot();
    const list = screen.getByRole("tablist", { name: "Node views" });
    const tabs = within(list).getAllByRole("tab");
    expect(tabs.map((t) => t.getAttribute("aria-label") ?? t.textContent)).toEqual(TAB_NAMES);
    expect(tab("Processes & Permissions")).toHaveAttribute("aria-selected", "true");
    expect(tab("Services")).toHaveAttribute("aria-selected", "false");
    expect(tab("Processes & Permissions")).toHaveAttribute("tabindex", "0");
    expect(tab("Services")).toHaveAttribute("tabindex", "-1");
    const panel = screen.getByRole("tabpanel");
    expect(panel).toHaveAttribute("aria-labelledby", tab("Processes & Permissions").id);
    fireEvent.click(tab("Security"));
    expect(screen.getByRole("tabpanel")).toHaveTextContent(/Waiting for the security snapshot/);
    fireEvent.click(tab("Storage & SMART"));
    // Phase 4 replaced the placeholder with the Storage & SMART tab.
    expect(screen.getByRole("tabpanel")).toHaveTextContent(/Waiting for the storage snapshot/);
  });

  it("switches tabs with 1-5, ignores them while typing, with modifiers, or with the drawer open", async () => {
    const { api } = await boot();
    api.push(processes());
    fireEvent.keyDown(document.body, { key: "2" });
    expect(tab("Services")).toHaveAttribute("aria-selected", "true");
    fireEvent.keyDown(document.body, { key: "3" });
    expect(tab("Docker Stacks")).toHaveAttribute("aria-selected", "true");
    fireEvent.keyDown(document.body, { key: "1", ctrlKey: true });
    expect(tab("Docker Stacks")).toHaveAttribute("aria-selected", "true");
    // Typing a digit into a search box never switches.
    const search = screen.getByRole("searchbox", { name: "Search containers" });
    fireEvent.keyDown(search, { key: "1" });
    expect(tab("Docker Stacks")).toHaveAttribute("aria-selected", "true");
    fireEvent.click(screen.getByRole("button", { name: /Audit Log/ }));
    fireEvent.keyDown(document.body, { key: "1" });
    expect(tab("Docker Stacks")).toHaveAttribute("aria-selected", "true");
    fireEvent.keyDown(document, { key: "Escape" });
    fireEvent.keyDown(document.body, { key: "1" });
    expect(tab("Processes & Permissions")).toHaveAttribute("aria-selected", "true");
    fireEvent.keyDown(document.body, { key: "5" });
    expect(tab("Storage & SMART")).toHaveAttribute("aria-selected", "true");
  });

  it("ignores tab shortcuts while the confirm modal is open", async () => {
    const { api } = await boot();
    api.push(processes());
    fireEvent.click(within(await screen.findByTestId("proc-row-6819")).getByRole("button", { name: "Stop" }));
    fireEvent.keyDown(document.body, { key: "2" });
    expect(tab("Processes & Permissions")).toHaveAttribute("aria-selected", "true");
  });

  it("focuses the current tab's search with /", async () => {
    const { api } = await boot();
    api.push(processes());
    await screen.findByTestId("proc-row-6819");
    fireEvent.keyDown(document.body, { key: "/" });
    expect(document.activeElement).toBe(screen.getByRole("textbox", { name: "Search processes" }));
    fireEvent.keyDown(document.body, { key: "Escape" });
    (document.activeElement as HTMLElement).blur();
    fireEvent.keyDown(document.body, { key: "2" });
    api.push({ type: "SystemdUnits", data: { node_id: "n-1", snapshot: unitsSnapshot() } });
    fireEvent.keyDown(document.body, { key: "/" });
    expect(document.activeElement).toBe(screen.getByRole("searchbox", { name: "Search units" }));
  });

  it("moves between tabs with the arrow keys, Home and End", async () => {
    await boot();
    tab("Processes & Permissions").focus();
    fireEvent.keyDown(tab("Processes & Permissions"), { key: "ArrowRight" });
    expect(tab("Services")).toHaveAttribute("aria-selected", "true");
    expect(document.activeElement).toBe(tab("Services"));
    fireEvent.keyDown(tab("Services"), { key: "End" });
    expect(document.activeElement).toBe(tab("Storage & SMART"));
    fireEvent.keyDown(tab("Storage & SMART"), { key: "ArrowRight" });
    expect(document.activeElement).toBe(tab("Processes & Permissions"));
    fireEvent.keyDown(tab("Processes & Permissions"), { key: "ArrowLeft" });
    expect(tab("Storage & SMART")).toHaveAttribute("aria-selected", "true");
    fireEvent.keyDown(tab("Storage & SMART"), { key: "Home" });
    expect(tab("Processes & Permissions")).toHaveAttribute("aria-selected", "true");
  });

  it("keeps the selected tab in the URL hash across a reload, without disturbing the #token= hand-off", async () => {
    const first = await boot();
    fireEvent.click(tab("Docker Stacks"));
    // The selected node goes along (round 1, G3-L1).
    expect(window.location.hash).toBe("#tab=docker&node=n-1");
    first.unmount();
    await boot();
    expect(tab("Docker Stacks")).toHaveAttribute("aria-selected", "true");
  });

  it("takes a #token= hand-off as before and opens on Processes", async () => {
    window.location.hash = "#token=ce_ui_fromhash";
    render(<App api={fakeApi()} />);
    await screen.findByTestId("node-card-n-1");
    expect(localStorage.getItem("crabeye.uiToken")).toBe("ce_ui_fromhash");
    expect(window.location.hash).toBe("");
    expect(tab("Processes & Permissions")).toHaveAttribute("aria-selected", "true");
  });

  it("subscribes Services, Docker and Security only while their tab is visible and follows the selected node", async () => {
    const api = fakeApi(NODES.map((n) => ({ ...n, online: true })));
    await boot(api);
    expect(api.topics).toEqual([]);
    fireEvent.click(tab("Services"));
    expect(api.holds("n-1", { kind: "SystemdUnits" })).toBe(true);
    fireEvent.click(screen.getByTestId("node-card-n-2"));
    expect(api.holds("n-1", { kind: "SystemdUnits" })).toBe(false);
    expect(api.holds("n-2", { kind: "SystemdUnits" })).toBe(true);
    fireEvent.click(tab("Docker Stacks"));
    // Phase 3: the Docker tab also reads Effective Exposure (the "bypasses UFW" port badge).
    expect([...api.topics].sort()).toEqual([`n-2 {"kind":"Docker"}`, `n-2 {"kind":"Security"}`]);
    fireEvent.click(tab("Security"));
    expect(api.topics).toEqual([`n-2 {"kind":"Security"}`]);
    fireEvent.click(tab("Storage & SMART"));
    // Phase 4: the Storage tab holds its own topic.
    expect(api.topics).toEqual([`n-2 {"kind":"Storage"}`]);
  });

  it("acts on a unit through the confirm modal with a typed reason (protected Stop disabled with its reason)", async () => {
    const { api } = await boot();
    fireEvent.click(tab("Services"));
    api.push({ type: "SystemdUnits", data: { node_id: "n-1", snapshot: unitsSnapshot() } });
    const sshd = screen.getByTestId("unit-row-system-sshd.service");
    expect(within(sshd).getByRole("button", { name: "Restart sshd.service" })).toBeDisabled();
    fireEvent.click(within(screen.getByTestId("unit-row-system-nginx.service")).getByRole("button", { name: "Restart nginx.service" }));
    expect(screen.getByRole("dialog", { name: "Confirm Unit Restart" })).toBeInTheDocument();
    fireEvent.change(screen.getByLabelText(/Audit reason/), { target: { value: "config change" } });
    fireEvent.click(screen.getByRole("button", { name: "Confirm & Dispatch" }));
    await screen.findByTestId("modal-outcome");
    expect(api.submitAction).toHaveBeenCalledWith("n-1", {
      request: { kind: "SystemdUnit", unit: { scope: { kind: "System" }, name: "nginx.service" }, action: "restart" },
      reason: "config change",
    });
  });

  it("restarts a stack through the modal and shows the report", async () => {
    const api = fakeApi();
    api.submitAction = vi.fn(async (nodeId, submission) => ({
      id: "sr",
      created_at_ms: 9,
      finished_at_ms: 10,
      actor: "ui-token:demo-ui",
      node_id: nodeId,
      action_type: "DockerStackRestart",
      target: submission.request,
      reason: submission.reason,
      status: "succeeded" as const,
      result_message: "restarted 1, skipped 1 protected",
      report: {
        kind: "StackRestart" as const,
        project: "monitoring",
        restarted: [{ id: CONTAINERS[3]!.id, name: "monitoring-grafana-1" }],
        skipped_protected: [{ id: CONTAINERS[2]!.id, name: "monitoring-node-exporter-1" }],
        failed: [],
      },
    }));
    await boot(api);
    fireEvent.click(tab("Docker Stacks"));
    api.push({ type: "DockerSnapshot", data: { node_id: "n-1", snapshot: dockerSnapshot() } });
    fireEvent.click(screen.getByRole("button", { name: "Restart stack monitoring" }));
    expect(screen.getByRole("dialog", { name: "Confirm Stack Restart" })).toHaveTextContent("Skipped (protected): monitoring-node-exporter-1");
    fireEvent.change(screen.getByLabelText(/Audit reason/), { target: { value: "dashboards" } });
    fireEvent.click(screen.getByRole("button", { name: "Confirm & Dispatch" }));
    const outcome = await screen.findByTestId("modal-outcome");
    expect(within(outcome).getByTestId("stack-report")).toHaveTextContent("Skipped, protected (1)monitoring-node-exporter-1");
    // The wait scales with the members it restarts (protected ones are skipped).
    expect(api.submitAction).toHaveBeenCalledWith("n-1", { request: { kind: "DockerStackRestart", project: "monitoring" }, reason: "dashboards" }, { stackMembers: 1 });
  });

  it("opens a log panel from a unit, which holds the log topic until Escape closes it", async () => {
    const { api } = await boot();
    fireEvent.click(tab("Services"));
    api.push({ type: "SystemdUnits", data: { node_id: "n-1", snapshot: unitsSnapshot() } });
    fireEvent.click(within(screen.getByTestId("unit-row-system-nginx.service")).getByRole("button", { name: /^nginx\.service/ }));
    const topic = { kind: "Logs", source: { kind: "Unit", unit: { scope: { kind: "System" }, name: "nginx.service" } } } as const;
    expect(api.holds("n-1", topic)).toBe(true);
    expect(screen.getByRole("dialog", { name: /Logs: nginx\.service/ })).toBeInTheDocument();
    // Tab shortcuts wait while the panel is open.
    fireEvent.keyDown(document.body, { key: "1" });
    expect(tab("Services")).toHaveAttribute("aria-selected", "true");
    fireEvent.keyDown(document, { key: "Escape" });
    expect(screen.queryByRole("dialog", { name: /Logs:/ })).toBeNull();
    expect(api.holds("n-1", topic)).toBe(false);
  });

  it("opens container logs from the Docker tab", async () => {
    const { api } = await boot();
    fireEvent.click(tab("Docker Stacks"));
    api.push({ type: "DockerSnapshot", data: { node_id: "n-1", snapshot: dockerSnapshot() } });
    fireEvent.click(within(screen.getByTestId("container-row-blog-web-1")).getByRole("button", { name: /^blog-web-1/ }));
    expect(api.holds("n-1", { kind: "Logs", source: { kind: "Container", id: CONTAINERS[0]!.id } })).toBe(true);
  });
});

describe("PID deep-link", () => {
  beforeEach(() => {
    localStorage.clear();
    window.location.hash = "";
  });

  it("jumps from a MainPID to the Processes row, clearing a search that hid it, scrolling it into view and highlighting it", async () => {
    const scrolled = vi.fn();
    Element.prototype.scrollIntoView = scrolled;
    const { api } = await boot();
    api.push(processes());
    fireEvent.change(await screen.findByRole("textbox", { name: "Search processes" }), { target: { value: "sshd" } });
    expect(screen.queryByTestId("proc-row-2310")).toBeNull();
    fireEvent.click(tab("Services"));
    api.push({ type: "SystemdUnits", data: { node_id: "n-1", snapshot: unitsSnapshot() } });
    fireEvent.click(within(screen.getByTestId("unit-row-system-nginx.service")).getByRole("button", { name: "Show PID 2310 in Processes" }));
    expect(tab("Processes & Permissions")).toHaveAttribute("aria-selected", "true");
    const row = await screen.findByTestId("proc-row-2310");
    expect(row).toHaveAttribute("aria-current", "true");
    expect(row).toHaveClass("hl");
    expect(screen.getByRole("textbox", { name: "Search processes" })).toHaveValue("");
    await waitFor(() => expect(scrolled).toHaveBeenCalled());
    expect(scrolled.mock.contexts.at(-1)).toBe(row);
    // The highlight clears on the next interaction.
    await act(async () => new Promise((r) => setTimeout(r, 5)));
    fireEvent.pointerDown(document.body);
    expect(screen.getByTestId("proc-row-2310")).not.toHaveAttribute("aria-current");
    delete (Element.prototype as Partial<Element>).scrollIntoView;
  });

  it("jumps from a container PID too", async () => {
    const { api } = await boot();
    api.push(processes());
    fireEvent.click(tab("Docker Stacks"));
    api.push({ type: "DockerSnapshot", data: { node_id: "n-1", snapshot: dockerSnapshot() } });
    fireEvent.click(within(screen.getByTestId("container-row-blog-web-1")).getByRole("button", { name: "Show PID 4102 in Processes" }));
    expect(await screen.findByTestId("proc-row-4102")).toHaveAttribute("aria-current", "true");
  });

  it("says so when the PID is not in the process list, and highlights nothing", async () => {
    const { api } = await boot();
    api.push(processes());
    fireEvent.click(tab("Services"));
    api.push({ type: "SystemdUnits", data: { node_id: "n-1", snapshot: unitsSnapshot() } });
    fireEvent.click(within(screen.getByTestId("unit-row-user-1001-orca.service")).getByRole("button", { name: "Show PID 9999 in Processes" }));
    expect(tab("Processes & Permissions")).toHaveAttribute("aria-selected", "true");
    expect(screen.getByTestId("pid-notice")).toHaveTextContent("PID 9999 is not in the current process list");
    expect(document.querySelector("[aria-current='true']")).toBeNull();
    fireEvent.click(within(screen.getByTestId("pid-notice")).getByRole("button", { name: "Dismiss" }));
    expect(screen.queryByTestId("pid-notice")).toBeNull();
  });

  it("waits for the first process snapshot before deciding", async () => {
    const { api } = await boot();
    fireEvent.click(tab("Services"));
    api.push({ type: "SystemdUnits", data: { node_id: "n-1", snapshot: unitsSnapshot() } });
    fireEvent.click(within(screen.getByTestId("unit-row-system-nginx.service")).getByRole("button", { name: "Show PID 2310 in Processes" }));
    expect(screen.getByTestId("pid-notice")).toHaveTextContent("Looking for PID 2310");
    api.push({ type: "ProcessSnapshot", data: { node_id: "n-1", ts_unix_ms: 2, socket_visibility: "Full", processes: [...PROCESSES, proc({ pid: 77 })] } });
    expect(await screen.findByTestId("proc-row-2310")).toHaveAttribute("aria-current", "true");
    expect(screen.queryByTestId("pid-notice")).toBeNull();
  });

  // ---- round 1 (G3-M2, G2-L12, G3-L1, G3-L3, G3-L4, G3-L7) ----

  it("marks a silent hub as not responding: banners, pills and disabled actions, until a frame arrives", async () => {
    const api = fakeApi(NODES.map((n) => ({ ...n, online: true })));
    await boot(api);
    api.push(processes());
    expect(screen.getByTestId("hub-conn")).toHaveTextContent("Hub Connected");
    api.silence(true);
    expect(screen.getByTestId("hub-conn")).toHaveTextContent("Hub not responding");
    expect(screen.getByText(/Hub not responding: last known/)).toBeInTheDocument();
    expect(screen.getByText(/Hub not responding: showing the last snapshot/)).toBeInTheDocument();
    const stop = screen.getAllByRole("button", { name: "Stop" })[0]!;
    expect(stop).toBeDisabled();
    expect(stop).toHaveAttribute("title", "Hub not responding");
    api.silence(false);
    expect(screen.getByTestId("hub-conn")).toHaveTextContent("Hub Connected");
    expect(screen.queryByText(/Hub not responding/)).toBeNull();
  });

  it("restores the tab and the node from the hash on reload, and a node click writes both", async () => {
    window.location.hash = "#tab=services&node=n-2";
    const api = fakeApi(NODES.map((n) => ({ ...n, online: true })));
    render(<App api={api} />);
    await screen.findByTestId("node-card-n-1");
    await waitFor(() => expect(api.subscribed).toEqual(["n-2"]));
    expect(tab("Services")).toHaveAttribute("aria-selected", "true");
    expect(api.holds("n-2", { kind: "SystemdUnits" })).toBe(true);
    fireEvent.click(screen.getByTestId("node-card-n-1"));
    expect(window.location.hash).toBe("#tab=services&node=n-1");
  });

  it("falls back to the first online node when the hashed node is gone", async () => {
    window.location.hash = "#tab=docker&node=gone";
    const api = fakeApi();
    render(<App api={api} />);
    await waitFor(() => expect(api.subscribed).toEqual(["n-1"]));
    expect(tab("Docker Stacks")).toHaveAttribute("aria-selected", "true");
  });

  it("points aria-controls only at panels that are rendered", async () => {
    await boot();
    expect(tab("Processes & Permissions")).toHaveAttribute("aria-controls", "panel-processes");
    expect(document.getElementById("panel-processes")).not.toBeNull();
    for (const name of ["Services", "Docker Stacks", "Security", "Storage & SMART"]) {
      expect(tab(name)).not.toHaveAttribute("aria-controls");
    }
    fireEvent.click(tab("Services"));
    expect(tab("Services")).toHaveAttribute("aria-controls", "panel-services");
    expect(document.getElementById("panel-services")).not.toBeNull();
  });

  it("says why Services and Docker stay empty for an offline node or an agent without systemd/Docker instead of waiting forever", async () => {
    const api = fakeApi();
    await boot(api);
    fireEvent.click(tab("Services"));
    expect(screen.getByTestId("services-waiting")).toHaveTextContent(/systemd is not available to this node's agent/);
    fireEvent.click(tab("Docker Stacks"));
    expect(screen.getByTestId("docker-waiting")).toHaveTextContent(/Docker is not available to this node's agent/);
    fireEvent.click(screen.getByTestId("node-card-n-2"));
    expect(screen.getByTestId("docker-waiting")).toHaveTextContent(/This node is offline/);
    fireEvent.click(tab("Services"));
    expect(screen.getByTestId("services-waiting")).toHaveTextContent(/This node is offline/);
  });

  it("offers the unit's logs after a failed start, and opens them", async () => {
    const api = fakeApi(NODES.map((n) => ({ ...n, online: true })));
    api.submitAction = vi.fn(async (nodeId, submission) => ({
      id: "f1",
      created_at_ms: 9,
      finished_at_ms: 10,
      actor: "ui-token:demo-ui",
      node_id: nodeId,
      action_type: "SystemdUnit(start)",
      target: submission.request,
      reason: submission.reason,
      status: "failed" as const,
      result_message: "start system/certbot.service: job result 'failed'",
    }));
    await boot(api);
    fireEvent.click(tab("Services"));
    api.push({ type: "SystemdUnits", data: { node_id: "n-1", snapshot: unitsSnapshot() } });
    fireEvent.click(screen.getByRole("button", { name: "Start certbot.service" }));
    fireEvent.change(screen.getByLabelText(/Audit reason/), { target: { value: "renew" } });
    fireEvent.click(screen.getByRole("button", { name: "Confirm & Dispatch" }));
    const hint = await screen.findByTestId("outcome-logs-hint");
    expect(hint).toHaveTextContent("Open the unit's logs for details.");
    fireEvent.click(within(hint).getByRole("button", { name: "Open logs" }));
    expect(screen.queryByRole("dialog", { name: /Confirm/ })).toBeNull();
    expect(screen.getByRole("dialog", { name: "Logs: certbot.service" })).toBeInTheDocument();
    expect(api.holds("n-1", { kind: "Logs", source: { kind: "Unit", unit: { scope: { kind: "System" }, name: "certbot.service" } } })).toBe(true);
  });

  it("tells the open log panel when the hub is down or silent", async () => {
    const api = fakeApi(NODES.map((n) => ({ ...n, online: true })));
    await boot(api);
    fireEvent.click(tab("Services"));
    api.push({ type: "SystemdUnits", data: { node_id: "n-1", snapshot: unitsSnapshot() } });
    fireEvent.click(screen.getAllByRole("button", { name: /^nginx\.service/ })[0]!);
    expect(screen.queryByTestId("log-stale")).toBeNull();
    api.silence(true);
    expect(screen.getByTestId("log-stale")).toHaveTextContent(/Hub not responding: no new lines arrive/);
    api.silence(false);
    api.drop();
    expect(screen.getByTestId("log-stale")).toHaveTextContent(/Hub unreachable/);
  });

  it("on phones, a PID deep-link scrolls only to the highlighted row, never back to the tab strip", async () => {
    const mm = vi.fn((q: string) => ({ matches: q.includes("960px"), media: q, addEventListener() {}, removeEventListener() {} }));
    vi.stubGlobal("matchMedia", mm);
    const spy = vi.fn();
    const orig = Element.prototype.scrollIntoView;
    Element.prototype.scrollIntoView = spy;
    try {
      const { api } = await boot();
      api.push(processes());
      fireEvent.click(tab("Services"));
      api.push({ type: "SystemdUnits", data: { node_id: "n-1", snapshot: unitsSnapshot() } });
      spy.mockClear();
      fireEvent.click(within(screen.getByTestId("unit-row-system-nginx.service")).getByRole("button", { name: "Show PID 2310 in Processes" }));
      const row = await screen.findByTestId("proc-row-2310");
      await waitFor(() => expect(spy).toHaveBeenCalled());
      // The row's own scroll is the only one: a scroll of #node-views would race it and win.
      expect(spy.mock.contexts.every((el) => el === row)).toBe(true);
    } finally {
      Element.prototype.scrollIntoView = orig;
      vi.unstubAllGlobals();
    }
  });

  it("brings the 'Looking for PID' notice into view when no process list has arrived yet (R3-M4)", async () => {
    const spy = vi.fn();
    const orig = Element.prototype.scrollIntoView;
    Element.prototype.scrollIntoView = spy;
    try {
      const { api } = await boot();
      fireEvent.click(tab("Services"));
      api.push({ type: "SystemdUnits", data: { node_id: "n-1", snapshot: unitsSnapshot() } });
      spy.mockClear();
      fireEvent.click(within(screen.getByTestId("unit-row-system-nginx.service")).getByRole("button", { name: "Show PID 2310 in Processes" }));
      const notice = await screen.findByTestId("pid-notice");
      expect(notice).toHaveTextContent("Looking for PID 2310");
      await waitFor(() => expect(spy.mock.contexts).toContain(notice));
    } finally {
      Element.prototype.scrollIntoView = orig;
    }
  });

  it("on phones, brings the tab content into view after a tab or node change", async () => {
    const mm = vi.fn((q: string) => ({ matches: q.includes("960px"), media: q, addEventListener() {}, removeEventListener() {} }));
    vi.stubGlobal("matchMedia", mm);
    const spy = vi.fn();
    const orig = Element.prototype.scrollIntoView;
    Element.prototype.scrollIntoView = spy;
    try {
      await boot();
      expect(spy).not.toHaveBeenCalled(); // never on page load: the fleet list comes first
      fireEvent.click(tab("Services"));
      expect(spy).toHaveBeenCalled();
      expect((spy.mock.contexts[0] as Element).id).toBe("node-views");
      spy.mockClear();
      fireEvent.click(screen.getByTestId("node-card-n-2"));
      expect(spy).toHaveBeenCalledTimes(1);
    } finally {
      Element.prototype.scrollIntoView = orig;
      vi.unstubAllGlobals();
    }
  });
});
