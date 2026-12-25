import { fireEvent, render, screen, within } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import { audit } from "../test/fixtures";
import { AuditLogDrawer } from "./AuditLogDrawer";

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
    expect(within(items[0]!).getByText("DENIED")).toHaveClass("badge", "t-PublicRoot");
    expect(within(items[1]!).getByText("PENDING")).toHaveClass("badge", "t-Root");
    expect(within(items[2]!).getByText("FAILED")).toHaveClass("badge", "t-ElevatedCaps");
    expect(within(items[3]!).getByText("SUCCEEDED")).toHaveClass("badge", "t-Sandboxed");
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
});
