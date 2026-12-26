import { act, fireEvent, render, screen } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { pendingChange } from "../test/fixtures";
import { CountdownChip, FirewallCountdown, FirewallResolvedBanner } from "./FirewallCountdown";

const view = (remaining_ms: number, timeout_ms = 10_000) => ({ pending: pendingChange({ remaining_ms, timeout_ms }), receivedAt: Date.now() });

function bar(v = view(10_000), over: Partial<Parameters<typeof FirewallCountdown>[0]> = {}) {
  const onConfirm = vi.fn();
  const onRollback = vi.fn();
  const r = render(<FirewallCountdown nodeName="vps-showcase" view={v} staleReason={null} disabledReason={null} onConfirm={onConfirm} onRollback={onRollback} {...over} />);
  return { ...r, onConfirm, onRollback };
}

const tick = (ms: number) =>
  act(() => {
    vi.advanceTimersByTime(ms);
  });

describe("FirewallCountdown (E78)", () => {
  beforeEach(() => {
    vi.useFakeTimers({ toFake: ["Date", "setInterval", "clearInterval", "setTimeout", "clearTimeout"] });
    vi.setSystemTime(1_000_000);
  });
  afterEach(() => {
    vi.useRealTimers();
  });

  it("names the node and the change, and drains from remaining_ms scaled by timeout_ms", () => {
    bar();
    const region = screen.getByRole("region", { name: /Firewall change awaiting confirmation/ });
    expect(region).toHaveTextContent("vps-showcase");
    expect(region).toHaveTextContent("add 'allow proto tcp from any to any port 8443'");
    expect(screen.getByRole("timer")).toHaveTextContent("0:10");
    const pb = screen.getByRole("progressbar", { name: /Time left to confirm/ });
    expect(pb).toHaveAttribute("aria-valuenow", "100");
    tick(3_000);
    expect(screen.getByRole("timer")).toHaveTextContent("0:07");
    expect(pb).toHaveAttribute("aria-valuenow", "70");
    expect(pb).toHaveAttribute("aria-valuetext", "7 seconds left");
  });

  it("snaps to each re-sent frame instead of trusting its own clock", () => {
    const t = bar(view(10_000));
    tick(4_000);
    expect(screen.getByRole("timer")).toHaveTextContent("0:06");
    // The agent re-sends every 5 s; its remaining_ms wins (here the agent is 3 s behind us).
    t.rerender(<FirewallCountdown nodeName="vps-showcase" view={view(9_000)} staleReason={null} disabledReason={null} onConfirm={t.onConfirm} onRollback={t.onRollback} />);
    expect(screen.getByRole("timer")).toHaveTextContent("0:09");
    expect(screen.getByRole("progressbar")).toHaveAttribute("aria-valuenow", "90");
  });

  it("a late subscriber's rewritten remaining_ms shows the right time left (E61)", () => {
    bar(view(4_000, 10_000));
    expect(screen.getByRole("timer")).toHaveTextContent("0:04");
    expect(screen.getByRole("progressbar")).toHaveAttribute("aria-valuenow", "40");
  });

  it("announces every 15 s and each second of the last 10 s, assertively at the end", () => {
    bar(view(20_000, 60_000));
    const live = screen.getByTestId("fw-live");
    expect(live).toHaveAttribute("aria-live", "polite");
    tick(5_000);
    expect(live).toHaveTextContent("15 seconds left to confirm the firewall change on vps-showcase");
    tick(6_000);
    expect(live).toHaveAttribute("aria-live", "assertive");
    expect(live).toHaveTextContent("9 seconds left");
    tick(1_000);
    expect(live).toHaveTextContent("8 seconds left");
    tick(7_000);
    expect(live).toHaveTextContent(/^1 second left to confirm/);
  });

  it("confirms or rolls back on request; at zero it says the agent is rolling back", () => {
    const t = bar(view(2_000));
    fireEvent.click(screen.getByRole("button", { name: "Confirm connectivity" }));
    expect(t.onConfirm).toHaveBeenCalled();
    fireEvent.click(screen.getByRole("button", { name: "Rollback now" }));
    expect(t.onRollback).toHaveBeenCalled();
    tick(2_500);
    expect(screen.getByRole("timer")).toHaveTextContent("0:00");
    expect(screen.getByTestId("fw-countdown")).toHaveTextContent(/Time is up: the agent is rolling the change back/);
    expect(screen.getByRole("button", { name: "Confirm connectivity" })).toBeDisabled();
  });

  it("while the hub is silent, says the agent rolls back on its own and holds Confirm", () => {
    bar(view(8_000), { staleReason: "Hub not responding", disabledReason: "Hub not responding" });
    expect(screen.getByTestId("fw-countdown")).toHaveTextContent(/Hub not responding/);
    expect(screen.getByTestId("fw-countdown")).toHaveTextContent(/the agent rolls this change back on its own/);
    expect(screen.getByRole("button", { name: "Confirm connectivity" })).toBeDisabled();
    expect(screen.getByRole("button", { name: "Confirm connectivity" })).toHaveAccessibleDescription(/Hub not responding/);
  });
});

describe("CountdownChip and FirewallResolvedBanner", () => {
  beforeEach(() => {
    vi.useFakeTimers({ toFake: ["Date", "setInterval", "clearInterval", "setTimeout", "clearTimeout"] });
    vi.setSystemTime(1_000_000);
  });
  afterEach(() => {
    vi.useRealTimers();
  });

  it("the fleet chip counts down too", () => {
    render(<CountdownChip nodeName="edge-vps" view={view(5_000)} />);
    const chip = screen.getByRole("timer", { name: "Firewall change pending on edge-vps" });
    expect(chip).toHaveTextContent("0:05");
    tick(2_000);
    expect(chip).toHaveTextContent("0:03");
  });

  it("states the outcome in plain words and can be dismissed", () => {
    const onDismiss = vi.fn();
    const p = pendingChange();
    render(
      <FirewallResolvedBanner
        nodeName="vps-showcase"
        resolution={{ change_id: p.change_id, change: p.change, outcome: "rolled_back_timeout", message: "rolled back: no confirmation within 10 s", finished_at_ms: 1 }}
        onDismiss={onDismiss}
      />,
    );
    const b = screen.getByTestId("fw-resolved");
    expect(b).toHaveAttribute("role", "status");
    expect(b).toHaveTextContent("Firewall change on vps-showcase");
    expect(b).toHaveTextContent(/Rolled back: no confirmation arrived in time/);
    expect(b).toHaveTextContent("add 'allow proto tcp from any to any port 8443'");
    fireEvent.click(screen.getByRole("button", { name: "Dismiss" }));
    expect(onDismiss).toHaveBeenCalled();
  });
});
