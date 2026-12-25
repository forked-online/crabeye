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

  it("shows five accessible tabs; Processes is selected first; Security and Storage arrive in a later phase", async () => {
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
    expect(screen.getByRole("tabpanel")).toHaveTextContent(/arrives in a later phase/);
    expect(screen.getByRole("tabpanel")).toHaveTextContent(/Phase 3/);
    fireEvent.click(tab("Storage & SMART"));
    expect(screen.getByRole("tabpanel")).toHaveTextContent(/arrives in a later phase/);
    expect(screen.getByRole("tabpanel")).toHaveTextContent(/Phase 4/);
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
    expect(window.location.hash).toBe("#tab=docker");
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

  it("subscribes Services and Docker only while their tab is visible and follows the selected node", async () => {
    const api = fakeApi(NODES.map((n) => ({ ...n, online: true })));
    await boot(api);
    expect(api.topics).toEqual([]);
    fireEvent.click(tab("Services"));
    expect(api.holds("n-1", { kind: "SystemdUnits" })).toBe(true);
    fireEvent.click(screen.getByTestId("node-card-n-2"));
    expect(api.holds("n-1", { kind: "SystemdUnits" })).toBe(false);
    expect(api.holds("n-2", { kind: "SystemdUnits" })).toBe(true);
    fireEvent.click(tab("Docker Stacks"));
    expect(api.topics).toEqual([`n-2 {"kind":"Docker"}`]);
    fireEvent.click(tab("Security"));
    expect(api.topics).toEqual([]);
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
});
