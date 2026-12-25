import { fireEvent, render, screen, within } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import { audit, cid } from "../test/fixtures";
import { AuditLogDrawer, statusClass } from "./AuditLogDrawer";

const ENTRIES = [
  audit({ id: "old", created_at_ms: 1000, status: "succeeded", result_message: "SIGTERM delivered", target: { kind: "SignalProcess", pid: 4910, start_time_ticks: 7, signal: "SIGTERM" } }),
  audit({ id: "new", created_at_ms: 3000, status: "denied" }),
  audit({ id: "mid", created_at_ms: 2000, status: "pending", finished_at_ms: null, result_message: null }),
  audit({ id: "fail", created_at_ms: 1500, status: "failed", result_message: "node not connected" }),
];

describe("AuditLogDrawer", () => {
  it("renders chronological entries (newest first) with status badges", () => {
    render(<AuditLogDrawer open entries={ENTRIES} nodeNames={{ "n-1": "local-demo" }} onClose={() => {}} />);
    const items = screen.getAllByTestId(/^audit-entry-/);
    expect(items.map((i) => i.getAttribute("data-testid"))).toEqual(["audit-entry-new", "audit-entry-mid", "audit-entry-fail", "audit-entry-old"]);
    expect(within(items[0]!).getByText("DENIED")).toHaveClass("badge", "st-denied");
    expect(within(items[1]!).getByText("PENDING")).toHaveClass("badge", "st-pending");
    expect(within(items[2]!).getByText("FAILED")).toHaveClass("badge", "st-failed");
    expect(within(items[3]!).getByText("SUCCEEDED")).toHaveClass("badge", "st-succeeded");
    expect(within(items[3]!).getByText("pid=4910 (start_time_ticks=7)")).toBeInTheDocument();
    expect(within(items[0]!).getByText(/local-demo/)).toBeInTheDocument();
    expect(within(items[0]!).getByText("Reason: Test guardrail enforcement")).toBeInTheDocument();
    expect(within(items[0]!).getByText(/protected remote-access daemon/)).toBeInTheDocument();
  });

  it("is hidden when closed and closes on request", () => {
    const onClose = vi.fn();
    const { rerender } = render(<AuditLogDrawer open={false} entries={ENTRIES} nodeNames={{}} onClose={onClose} />);
    expect(screen.getByTestId("audit-drawer")).not.toHaveClass("open");
    rerender(<AuditLogDrawer open entries={ENTRIES} nodeNames={{}} onClose={onClose} />);
    expect(screen.getByTestId("audit-drawer")).toHaveClass("open");
    screen.getByRole("button", { name: "Close" }).click();
    expect(onClose).toHaveBeenCalled();
  });

  it("shows an empty state", () => {
    render(<AuditLogDrawer open entries={[]} nodeNames={{}} onClose={() => {}} />);
    expect(screen.getByText(/No audited actions yet/)).toBeInTheDocument();
  });

  it("closes on Escape only while open, and is inert (out of the tab order) when closed", () => {
    const onClose = vi.fn();
    const { rerender } = render(<AuditLogDrawer open={false} entries={ENTRIES} nodeNames={{}} onClose={onClose} />);
    expect(screen.getByTestId("audit-drawer")).toHaveAttribute("inert");
    fireEvent.keyDown(document, { key: "Escape" });
    expect(onClose).not.toHaveBeenCalled();
    rerender(<AuditLogDrawer open entries={ENTRIES} nodeNames={{}} onClose={onClose} />);
    expect(screen.getByTestId("audit-drawer")).not.toHaveAttribute("inert");
    fireEvent.keyDown(document, { key: "Escape" });
    expect(onClose).toHaveBeenCalledTimes(1);
  });

  it("moves focus to Close on open, ignores an Escape another overlay handled, and restores focus on close", () => {
    const opener = document.createElement("button");
    document.body.appendChild(opener);
    opener.focus();
    const onClose = vi.fn();
    const { rerender } = render(<AuditLogDrawer open={false} entries={ENTRIES} nodeNames={{}} onClose={onClose} />);
    rerender(<AuditLogDrawer open entries={ENTRIES} nodeNames={{}} onClose={onClose} />);
    expect(document.activeElement).toBe(screen.getByRole("button", { name: "Close" }));
    expect(screen.getByTestId("audit-drawer")).toHaveAttribute("role", "dialog");
    const handled = new KeyboardEvent("keydown", { key: "Escape", bubbles: true, cancelable: true });
    handled.preventDefault();
    document.dispatchEvent(handled);
    expect(onClose).not.toHaveBeenCalled();
    rerender(<AuditLogDrawer open={false} entries={ENTRIES} nodeNames={{}} onClose={onClose} />);
    expect(document.activeElement).toBe(opener);
    opener.remove();
  });

  it("is inert while a modal is open on top of it", () => {
    render(<AuditLogDrawer open blocked entries={ENTRIES} nodeNames={{}} onClose={() => {}} />);
    expect(screen.getByTestId("audit-drawer")).toHaveAttribute("inert");
  });

  it("describes unit, container and stack targets", () => {
    const entries = [
      audit({ id: "u", action_type: "SystemdUnit(restart)", target: { kind: "SystemdUnit", unit: { scope: { kind: "System" }, name: "nginx.service" }, action: "restart" } }),
      audit({ id: "uu", action_type: "SystemdUnit(stop)", target: { kind: "SystemdUnit", unit: { scope: { kind: "User", uid: 1000 }, name: "syncthing.service" }, action: "stop" } }),
      audit({ id: "c", action_type: "DockerContainer(stop)", target: { kind: "DockerContainer", id: cid(1), name: "blog-web-1", action: "stop" } }),
      audit({ id: "s", action_type: "DockerStackRestart", target: { kind: "DockerStackRestart", project: "monitoring" } }),
    ];
    render(<AuditLogDrawer open entries={entries} nodeNames={{}} onClose={() => {}} />);
    expect(screen.getByTestId("audit-entry-u")).toHaveTextContent("SystemdUnit(restart) → unit=nginx.service (system)");
    expect(screen.getByTestId("audit-entry-uu")).toHaveTextContent("unit=syncthing.service (user:1000)");
    expect(screen.getByTestId("audit-entry-c")).toHaveTextContent(`container=blog-web-1 (${cid(1).slice(0, 12)})`);
    expect(screen.getByTestId("audit-entry-s")).toHaveTextContent("DockerStackRestart → stack=monitoring");
  });

  it("renders a stack restart report: restarted, skipped protected, failed with errors", () => {
    const entry = audit({
      id: "s",
      status: "failed",
      action_type: "DockerStackRestart",
      target: { kind: "DockerStackRestart", project: "monitoring" },
      result_message: "restarted 1, skipped 1 protected, 1 failed",
      report: {
        kind: "StackRestart",
        project: "monitoring",
        restarted: [{ id: cid(4), name: "monitoring-grafana-1" }],
        skipped_protected: [{ id: cid(3), name: "monitoring-node-exporter-1" }],
        failed: [{ id: cid(7), name: "monitoring-prometheus-1", error: "500 engine error" }],
      },
    });
    render(<AuditLogDrawer open entries={[entry]} nodeNames={{}} onClose={() => {}} />);
    const report = within(screen.getByTestId("audit-entry-s")).getByTestId("stack-report");
    expect(report).toHaveTextContent("Restarted (1)monitoring-grafana-1");
    expect(report).toHaveTextContent("Skipped, protected (1)monitoring-node-exporter-1");
    expect(report).toHaveTextContent("Failed (1)monitoring-prometheus-1: 500 engine error");
  });

  it("styles every audit state distinctly, ROLLED_BACK (Phase 3) included, and never crashes on an unknown one", () => {
    const states = ["pending", "succeeded", "denied", "failed", "rolled_back"] as const;
    const classes = states.map((s) => statusClass(s));
    expect(new Set(classes).size).toBe(states.length);
    for (const c of classes) expect(c).toMatch(/^st-/);
    expect(statusClass("something_new" as never)).toBe("st-unknown");
    render(<AuditLogDrawer open entries={[audit({ id: "rb", status: "rolled_back" as never, result_message: "rolled back after 60 s" })]} nodeNames={{}} onClose={() => {}} />);
    const badge = within(screen.getByTestId("audit-entry-rb")).getByText("ROLLED_BACK");
    expect(badge).toHaveClass("badge", "st-rolled_back");
  });
});
