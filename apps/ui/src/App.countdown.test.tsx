import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { App } from "./App";
import { audit, NODES, pendingChange, securitySnapshot } from "./test/fixtures";
import { fakeApi } from "./test/fakeApi";

async function boot(api = fakeApi(NODES.map((n) => ({ ...n, online: true })))) {
  const r = render(<App api={api} />);
  await screen.findByTestId("node-card-n-1");
  await waitFor(() => expect(api.subscribed).toEqual(["n-1"]));
  return { api, ...r };
}

const tab = (name: string) => screen.getByRole("tab", { name });
const pendingFrame = (node_id = "n-1", over = {}) => ({ type: "FirewallPending" as const, data: { node_id, pending: pendingChange(over) } });
const P = pendingChange();
const resolved = (outcome: "confirmed" | "rolled_back_timeout") => ({
  type: "FirewallResolved" as const,
  data: { node_id: "n-1", resolution: { change_id: P.change_id, change: P.change, outcome, message: outcome, finished_at_ms: 2 } },
});

describe("App: dead-man's switch countdown (E78, E61)", () => {
  beforeEach(() => {
    localStorage.clear();
    window.location.hash = "";
  });
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it("shows the countdown bar for the selected node on every tab, and a chip on the node's fleet card", async () => {
    // Frozen clock: under CPU load the bar's elapsed time made aria-valuenow 39.
    vi.spyOn(Date, "now").mockReturnValue(1_800_000_000_000);
    const { api } = await boot();
    expect(screen.queryByTestId("fw-countdown")).toBeNull();
    api.push(pendingFrame("n-1", { remaining_ms: 4_000 }));
    const bar = screen.getByTestId("fw-countdown");
    expect(bar).toHaveTextContent("local-demo");
    expect(within(bar).getByRole("timer")).toHaveTextContent("0:04");
    expect(within(bar).getByRole("progressbar")).toHaveAttribute("aria-valuenow", "40");
    for (const t of ["Services", "Docker Stacks", "Security", "Storage & SMART"]) {
      fireEvent.click(tab(t));
      expect(screen.getByTestId("fw-countdown")).toBeInTheDocument();
    }
    expect(within(screen.getByTestId("node-card-n-1")).getByRole("timer", { name: "Firewall change pending on local-demo" })).toBeInTheDocument();
  });

  it("another node's pending change shows only on its fleet card", async () => {
    const { api } = await boot();
    api.push(pendingFrame("n-2"));
    expect(screen.queryByTestId("fw-countdown")).toBeNull();
    expect(within(screen.getByTestId("node-card-n-2")).getByRole("timer", { name: "Firewall change pending on edge-vps" })).toHaveTextContent("0:10");
    fireEvent.click(screen.getByTestId("node-card-n-2"));
    expect(screen.getByTestId("fw-countdown")).toHaveTextContent("edge-vps");
  });

  it("Confirm connectivity goes through the modal with a prefilled reason and the change id", async () => {
    const { api } = await boot();
    api.push(pendingFrame());
    fireEvent.click(screen.getByRole("button", { name: "Confirm connectivity" }));
    const dialog = screen.getByRole("dialog", { name: "Confirm Connectivity" });
    expect(within(dialog).getByLabelText(/Audit reason/)).not.toHaveValue("");
    expect(within(dialog).getByTestId("modal-countdown")).toHaveTextContent(/0:\d\d/);
    fireEvent.click(within(dialog).getByRole("button", { name: "Confirm & Dispatch" }));
    await waitFor(() => expect(api.submitAction).toHaveBeenCalled());
    expect(vi.mocked(api.submitAction).mock.calls[0]![1].request).toEqual({ kind: "ConfirmFirewallChange", change_id: P.change_id });
  });

  it("Rollback now sends RollbackFirewallChange", async () => {
    const { api } = await boot();
    api.push(pendingFrame());
    fireEvent.click(screen.getByRole("button", { name: "Rollback now" }));
    const dialog = screen.getByRole("dialog", { name: "Confirm Rollback" });
    fireEvent.click(within(dialog).getByRole("button", { name: "Confirm & Dispatch" }));
    await waitFor(() => expect(api.submitAction).toHaveBeenCalled());
    expect(vi.mocked(api.submitAction).mock.calls[0]![1].request).toEqual({ kind: "RollbackFirewallChange", change_id: P.change_id });
  });

  it("closes on FirewallResolved and says what happened in plain words", async () => {
    const { api } = await boot();
    api.push(pendingFrame());
    api.push(resolved("rolled_back_timeout"));
    expect(screen.queryByTestId("fw-countdown")).toBeNull();
    expect(screen.queryByRole("timer")).toBeNull();
    const b = screen.getByTestId("fw-resolved");
    expect(b).toHaveTextContent("local-demo");
    expect(b).toHaveTextContent(/Rolled back: no confirmation arrived in time/);
    api.push(pendingFrame());
    expect(screen.queryByTestId("fw-resolved")).toBeNull();
    api.push(resolved("confirmed"));
    expect(screen.getByTestId("fw-resolved")).toHaveTextContent(/Confirmed: the change stays/);
  });

  it("a 202 firewall apply closes the modal, starts the countdown and moves focus to Confirm connectivity", async () => {
    const api = fakeApi(NODES.map((n) => ({ ...n, online: true })));
    vi.mocked(api.submitAction).mockImplementationOnce(async (_n, sub) =>
      audit({ id: P.change_id, status: "pending", finished_at_ms: null, result_message: null, action_type: "Firewall(add-rule)", target: sub.request, reason: sub.reason, report: { kind: "FirewallPending", ...P } }),
    );
    await boot(api);
    fireEvent.click(tab("Security"));
    api.push({ type: "SecuritySnapshot", data: { node_id: "n-1", snapshot: securitySnapshot() } });
    fireEvent.change(screen.getByLabelText("Port or range"), { target: { value: "8443" } });
    fireEvent.click(screen.getByRole("button", { name: "Add rule" }));
    const dialog = screen.getByRole("dialog", { name: "Confirm Firewall Rule" });
    expect(dialog).toHaveTextContent(/rolls back automatically unless you confirm connectivity/);
    fireEvent.change(within(dialog).getByLabelText(/Audit reason/), { target: { value: "open 8443" } });
    fireEvent.click(within(dialog).getByRole("button", { name: "Confirm & Dispatch" }));
    await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());
    expect(screen.getByTestId("fw-countdown")).toBeInTheDocument();
    await waitFor(() => expect(screen.getByRole("button", { name: "Confirm connectivity" })).toHaveFocus());
    // The Security tab holds further changes while this one is pending.
    expect(screen.getByTestId("fw-pending-note")).toBeInTheDocument();
  });

  it("while the hub is silent, tells the operator the agent rolls back on its own", async () => {
    const { api } = await boot();
    api.push(pendingFrame());
    api.silence(true);
    expect(screen.getByTestId("fw-countdown")).toHaveTextContent(/rolls this change back on its own/);
    expect(screen.getByRole("button", { name: "Confirm connectivity" })).toBeDisabled();
    api.silence(false);
    expect(screen.getByRole("button", { name: "Confirm connectivity" })).toBeEnabled();
  });

  it("drops a pending change once the audit log shows its row finished (a missed FirewallResolved)", async () => {
    const api = fakeApi(NODES.map((n) => ({ ...n, online: true })));
    await boot(api);
    api.push(pendingFrame());
    const change = P.change;
    vi.mocked(api.listAudit).mockResolvedValue([
      audit({
        id: P.change_id,
        status: "rolled_back",
        target: { kind: "FirewallChange", change },
        report: { kind: "FirewallResolution", change_id: P.change_id, change, outcome: "rolled_back_hub_lost", message: "hub lost", finished_at_ms: 3 },
      }),
    ]);
    api.drop();
    api.reopen();
    await waitFor(() => expect(screen.queryByTestId("fw-countdown")).toBeNull());
    expect(screen.getByTestId("fw-resolved")).toHaveTextContent(/lost the hub/);
  });

  it("an open Confirm dialog turns unavailable, with the reason, once the change was rolled back (G3-L3)", async () => {
    const { api } = await boot();
    api.push(pendingFrame());
    fireEvent.click(screen.getByRole("button", { name: "Confirm connectivity" }));
    const dialog = screen.getByRole("dialog", { name: "Confirm Connectivity" });
    expect(within(dialog).getByRole("button", { name: "Confirm & Dispatch" })).toBeEnabled();
    api.push(resolved("rolled_back_timeout"));
    expect(within(dialog).getByRole("button", { name: "Confirm & Dispatch" })).toBeDisabled();
    expect(dialog).toHaveTextContent(/already ended.*Rolled back: no confirmation arrived in time/);
  });

  it("the Rollback dialog speaks in the future tense before anything is dispatched (G3-L2)", async () => {
    const { api } = await boot();
    api.push(pendingFrame());
    fireEvent.click(screen.getByRole("button", { name: "Rollback now" }));
    const dialog = screen.getByRole("dialog", { name: "Confirm Rollback" });
    expect(dialog).toHaveTextContent("Rolls the change back now: the previous rules are restored");
    expect(dialog).not.toHaveTextContent(/Rolled back/);
  });
});
