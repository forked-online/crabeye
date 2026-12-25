import { fireEvent, render, screen, within } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import { unitInfo, unitsSnapshot, UNITS } from "../test/fixtures";
import { testStreams } from "../test/streams";
import { ServicesTab } from "./ServicesTab";

function setup(over: Partial<Parameters<typeof ServicesTab>[0]> = {}) {
  const s = testStreams();
  const props = {
    nodeId: "n-1",
    streams: s.hub,
    actionsDisabledReason: null,
    onAction: vi.fn(),
    onOpenLogs: vi.fn(),
    onPid: vi.fn(),
    ...over,
  };
  const r = render(<ServicesTab {...props} />);
  return { ...s, ...r, props };
}

const row = (scope: string, name: string) => screen.getByTestId(`unit-row-${scope}-${name}`);

describe("ServicesTab", () => {
  it("subscribes to the node's unit list while mounted and releases it on unmount", () => {
    const { holds, unmount } = setup();
    expect(holds("n-1", { kind: "SystemdUnits" })).toBe(true);
    unmount();
    expect(holds("n-1", { kind: "SystemdUnits" })).toBe(false);
  });

  it("waits for the first snapshot, then lists units grouped by scope with state, enabled state, MainPID and since", () => {
    const { push } = setup();
    expect(screen.getByText(/Waiting for the unit list/)).toBeInTheDocument();
    push({ type: "SystemdUnits", data: { node_id: "n-1", snapshot: unitsSnapshot() } });
    // Frames for another node are ignored.
    push({ type: "SystemdUnits", data: { node_id: "n-2", snapshot: unitsSnapshot({ units: [] }) } });
    expect(screen.getByRole("heading", { name: /System scope/ })).toBeInTheDocument();
    expect(screen.getByRole("heading", { name: /User scope \(uid 1000\)/ })).toBeInTheDocument();
    const nginx = row("system", "nginx.service");
    expect(nginx).toHaveTextContent("A high performance web server");
    expect(within(nginx).getByText("active · running")).toHaveClass("us-active");
    expect(nginx).toHaveTextContent("enabled");
    expect(within(nginx).getByRole("button", { name: "Show PID 2310 in Processes" })).toBeInTheDocument();
    expect(within(row("system", "certbot.service")).getByText("failed · failed")).toHaveClass("us-failed");
    expect(within(row("user-1000", "syncthing.service")).getByRole("button", { name: "Show PID 4102 in Processes" })).toBeInTheDocument();
  });

  it("shows a banner per scope that is not Available, with its detail", () => {
    const { push } = setup();
    push({
      type: "SystemdUnits",
      data: {
        node_id: "n-1",
        snapshot: unitsSnapshot({
          scopes: [
            { scope: { kind: "System" }, state: "Unavailable", detail: "no systemd on the bus (PID 1 is not systemd)" },
            { scope: { kind: "User", uid: 1000 }, state: "Restricted", detail: "uid 1000 bus rejects agent uid 998" },
            { scope: { kind: "User", uid: 1001 }, state: "Restricted", detail: "read-only: uid 1001 bus; actions need an agent running as uid 1001" },
          ],
          units: [],
        }),
      },
    });
    expect(screen.getByTestId("scope-banner-system")).toHaveTextContent(/systemd \(system\) is unavailable on this node: no systemd on the bus \(PID 1 is not systemd\)/);
    expect(screen.getByTestId("scope-banner-user-1000")).toHaveTextContent(/restricted: uid 1000 bus rejects agent uid 998/);
    expect(screen.getByTestId("scope-banner-user-1001")).toHaveTextContent(/read-only.*Actions are disabled; logs still work/);
    // No action buttons where nothing can be listed.
    expect(screen.queryByRole("button", { name: /^Stop/ })).toBeNull();
  });

  it("disables Stop and Restart on a protected unit, says why, and keeps Start and Reload", () => {
    const { push, props } = setup();
    push({ type: "SystemdUnits", data: { node_id: "n-1", snapshot: unitsSnapshot() } });
    const sshd = row("system", "sshd.service");
    expect(sshd).toHaveTextContent("remote access: stopping it could lock you out");
    const stop = within(sshd).getByRole("button", { name: "Stop sshd.service" });
    const restart = within(sshd).getByRole("button", { name: "Restart sshd.service" });
    expect(stop).toBeDisabled();
    expect(restart).toBeDisabled();
    expect(stop).toHaveAccessibleDescription(/remote access: stopping it could lock you out/);
    expect(within(sshd).getByRole("button", { name: "Start sshd.service" })).toBeEnabled();
    expect(within(sshd).getByRole("button", { name: "Reload sshd.service" })).toBeEnabled();
    fireEvent.click(within(row("system", "nginx.service")).getByRole("button", { name: "Restart nginx.service" }));
    expect(props.onAction).toHaveBeenCalledWith(UNITS[0], "restart", null);
  });

  it("disables every action on a read-only scope", () => {
    const { push } = setup();
    push({ type: "SystemdUnits", data: { node_id: "n-1", snapshot: unitsSnapshot() } });
    const orca = row("user-1001", "orca.service");
    for (const verb of ["Start", "Stop", "Restart", "Reload"]) expect(within(orca).getByRole("button", { name: `${verb} orca.service` })).toBeDisabled();
    expect(orca).toHaveTextContent(/read-only/);
  });

  it("disables every action while the node or hub is unavailable", () => {
    const { push } = setup({ actionsDisabledReason: "Node offline" });
    push({ type: "SystemdUnits", data: { node_id: "n-1", snapshot: unitsSnapshot() } });
    const nginx = row("system", "nginx.service");
    for (const verb of ["Start", "Stop", "Restart", "Reload"]) expect(within(nginx).getByRole("button", { name: `${verb} nginx.service` })).toBeDisabled();
  });

  it("filters by search text and by state", () => {
    const { push } = setup();
    push({ type: "SystemdUnits", data: { node_id: "n-1", snapshot: unitsSnapshot() } });
    fireEvent.change(screen.getByRole("searchbox", { name: "Search units" }), { target: { value: "web server" } });
    expect(screen.getByTestId("unit-row-system-nginx.service")).toBeInTheDocument();
    expect(screen.queryByTestId("unit-row-system-sshd.service")).toBeNull();
    fireEvent.change(screen.getByRole("searchbox", { name: "Search units" }), { target: { value: "" } });
    fireEvent.click(screen.getByRole("button", { name: "Failed" }));
    expect(screen.getByTestId("unit-row-system-certbot.service")).toBeInTheDocument();
    expect(screen.queryByTestId("unit-row-system-nginx.service")).toBeNull();
  });

  it("opens logs from the unit name and deep-links from the MainPID", () => {
    const { push, props } = setup();
    push({ type: "SystemdUnits", data: { node_id: "n-1", snapshot: unitsSnapshot() } });
    fireEvent.click(within(row("system", "nginx.service")).getByRole("button", { name: /^nginx\.service/ }));
    expect(props.onOpenLogs).toHaveBeenCalledWith(UNITS[0]);
    fireEvent.click(within(row("system", "nginx.service")).getByRole("button", { name: "Show PID 2310 in Processes" }));
    expect(props.onPid).toHaveBeenCalledWith(2310);
  });

  it("counts units left out of the snapshot and shows stream errors", () => {
    const { push } = setup();
    push({ type: "SystemdUnits", data: { node_id: "n-1", snapshot: unitsSnapshot({ skipped_invalid_names: 3, truncated: 2 }) } });
    expect(screen.getByText(/3 units hidden \(names outside the allowed set\)/)).toBeInTheDocument();
    expect(screen.getByText(/2 units left out past the 2000-unit cap/)).toBeInTheDocument();
    push({ type: "StreamError", data: { node_id: "n-1", topic: { kind: "SystemdUnits" }, message: "bus connection lost" } });
    expect(screen.getByRole("alert")).toHaveTextContent("bus connection lost");
  });

  it("disables every verb the agent blocks by name (a power/run-state unit refuses Start too), with the reason", () => {
    const { push } = setup();
    const reboot = unitInfo({
      name: "systemd-reboot.service",
      active_state: "inactive",
      sub_state: "dead",
      main_pid: null,
      protected_reason: "power/run-state unit: names starting with 'systemd-reboot' power off, reboot, suspend or switch the machine",
      blocked_actions: ["start", "stop", "restart", "reload"],
    });
    const nginx = unitInfo({});
    push({ type: "SystemdUnits", data: { node_id: "n-1", snapshot: unitsSnapshot({ units: [reboot, nginx] }) } });
    const r = row("system", "systemd-reboot.service");
    for (const verb of ["Start", "Stop", "Restart", "Reload"]) {
      const b = within(r).getByRole("button", { name: `${verb} systemd-reboot.service` });
      expect(b).toBeDisabled();
      expect(b).toHaveAttribute("title", expect.stringContaining("power/run-state"));
    }
    for (const verb of ["Start", "Stop", "Restart", "Reload"]) {
      expect(within(row("system", "nginx.service")).getByRole("button", { name: `${verb} nginx.service` })).toBeEnabled();
    }
  });

  it("still disables Stop/Restart of a protected unit whose row has no blocked list (an older agent)", () => {
    const { push } = setup();
    const sshd = unitInfo({ name: "sshd.service", protected_reason: "protected unit: 'sshd'", blocked_actions: [] });
    push({ type: "SystemdUnits", data: { node_id: "n-1", snapshot: unitsSnapshot({ units: [sshd] }) } });
    const r = row("system", "sshd.service");
    expect(within(r).getByRole("button", { name: "Stop sshd.service" })).toBeDisabled();
    expect(within(r).getByRole("button", { name: "Restart sshd.service" })).toBeDisabled();
    expect(within(r).getByRole("button", { name: "Start sshd.service" })).toBeEnabled();
  });

  // ---- round 1 (G3-L5, G3-L8, G2-L12) ----

  it("hides the filter chips and search when no scope is available and nothing is listed", () => {
    const { push } = setup({ unavailable: "systemd is not available to this node's agent" });
    expect(screen.getByTestId("services-waiting")).toHaveTextContent("systemd is not available to this node's agent");
    push({
      type: "SystemdUnits",
      data: {
        node_id: "n-1",
        snapshot: unitsSnapshot({ scopes: [{ scope: { kind: "System" }, state: "Unavailable", detail: "no /run/dbus/system_bus_socket" }], units: [] }),
      },
    });
    expect(screen.queryByRole("searchbox", { name: "Search units" })).toBeNull();
    expect(screen.queryByRole("button", { name: "Failed" })).toBeNull();
    push({ type: "SystemdUnits", data: { node_id: "n-1", snapshot: unitsSnapshot() } });
    expect(screen.getByRole("searchbox", { name: "Search units" })).toHaveAttribute("placeholder", "Filter units…");
    expect(screen.getByRole("button", { name: "Failed" })).toBeVisible();
  });
});

describe("ServicesTab layout (round 3, R3-M5)", () => {
  it("lays the table out in fixed columns with the four actions in a two-by-two grid", () => {
    const { push } = setup();
    push({ type: "SystemdUnits", data: { node_id: "n-1", snapshot: unitsSnapshot() } });
    const table = screen.getAllByRole("table")[0]!;
    expect(table).toHaveClass("tbl-fixed");
    expect(table.querySelector("colgroup col.col-actions")).not.toBeNull();
    expect(table.closest(".tbl-wrap")).toHaveClass("no-anchor");
    const actions = within(table).getAllByRole("button", { name: /^Reload / })[0]!.parentElement!;
    expect(actions).toHaveClass("row-actions-grid");
  });
});
