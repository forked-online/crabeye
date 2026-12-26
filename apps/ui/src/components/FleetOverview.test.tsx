import { fireEvent, render, screen, within } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import { NODES } from "../test/fixtures";
import { FleetOverview } from "./FleetOverview";

describe("FleetOverview", () => {
  it("renders online and offline nodes with vitals, OS, kernel and Tailscale IP", () => {
    render(<FleetOverview nodes={NODES} selectedId="n-1" onSelect={() => {}} />);
    const demo = screen.getByTestId("node-card-n-1");
    expect(within(demo).getByText("local-demo")).toBeInTheDocument();
    expect(within(demo).getByText("ONLINE")).toBeInTheDocument();
    expect(within(demo).getByText("100.85.184.35")).toBeInTheDocument();
    expect(within(demo).getByText(/Omarchy Linux · kernel 7\.2\.5-3-omarchy/)).toBeInTheDocument();
    expect(within(demo).getByText(/up 18d 04h 22m/)).toBeInTheDocument();
    expect(within(demo).getByText("31%")).toBeInTheDocument();
    expect(within(demo).getByText("3.0/16.0G")).toBeInTheDocument();
    expect(within(demo).getByText(/load 0\.42 · 0\.38 · 0\.31/)).toBeInTheDocument();
    expect(demo).toHaveClass("sel");

    const vps = screen.getByTestId("node-card-n-2");
    expect(within(vps).getByText("OFFLINE")).toBeInTheDocument();
    expect(within(vps).getByText("no Tailscale IP")).toBeInTheDocument();
    expect(screen.getByText("2 nodes")).toBeInTheDocument();
  });

  it("shows P1–P4 pills per D12 (green / amber / grey) with an accessible label and a member tooltip", () => {
    render(<FleetOverview nodes={NODES} selectedId="n-1" onSelect={() => {}} />);
    const demo = screen.getByTestId("node-card-n-1");
    // n-1: processes Restricted -> P1 partial; every other module Unavailable -> off.
    const p1 = within(demo).getByText("P1 Proc");
    expect(p1).toHaveClass("phase-pill", "pp-partial");
    expect(p1).toHaveAttribute("title", "P1 Proc: Processes: Restricted");
    expect(p1).toHaveAccessibleName("P1 Proc partial: Processes Restricted");
    for (const off of ["P2 Svc", "P3 Sec", "P4 Disk"]) expect(within(demo).getByText(off)).toHaveClass("pp-off");
    expect(within(demo).getByText("P4 Disk")).toHaveAttribute("title", "P4 Disk: Storage: Unavailable · SMART: Unavailable");
    const full = { ...NODES[0]!, capabilities: { ...NODES[0]!.capabilities!, processes: "Available", docker: "Available", storage: "Available", smart: "Available" } as const };
    render(<FleetOverview nodes={[full]} selectedId={null} onSelect={() => {}} />);
    const cards = screen.getAllByTestId("node-card-n-1");
    expect(within(cards[1]!).getByText("P1 Proc")).toHaveClass("pp-on");
    expect(within(cards[1]!).getByText("P2 Svc")).toHaveClass("pp-on");
    expect(within(cards[1]!).getByText("P4 Disk")).toHaveClass("pp-on");
  });

  it("pulses while online and live, holds amber while the hub is unreachable, grey when offline", () => {
    const { rerender } = render(<FleetOverview nodes={NODES} selectedId="n-1" onSelect={() => {}} />);
    expect(within(screen.getByTestId("node-card-n-1")).getByRole("img", { name: "Online (live)" })).toHaveClass("pulse", "p-online");
    expect(within(screen.getByTestId("node-card-n-2")).getByRole("img", { name: "Offline" })).toHaveClass("p-offline");
    rerender(<FleetOverview nodes={NODES} selectedId="n-1" onSelect={() => {}} stale />);
    expect(within(screen.getByTestId("node-card-n-1")).getByRole("img", { name: /last known online/i })).toHaveClass("p-stale");
  });

  it("draws CPU and RAM sparklines from the history plus the live point, or says why there are none (E82)", () => {
    const t = NODES[0]!.latest_vitals!.ts_unix_ms;
    const row = (dt: number, cpu: number) => ({ ts_ms: t - dt, cpu_pct: cpu, load_1m: 0, mem_used_bytes: 4 * 1024 ** 3, mem_total_bytes: 16 * 1024 ** 3, swap_used_bytes: 0, uptime_secs: 1 });
    const history = { "n-1": { rows: [row(20_000, 10), row(10_000, 20)], error: null } };
    let { rerender, unmount } = render(<FleetOverview nodes={NODES} selectedId="n-1" onSelect={() => {}} history={history} now={t} />);
    let demo = screen.getByTestId("node-card-n-1");
    expect(within(demo).getByRole("img", { name: "local-demo CPU over the last 15 min (3 points), now 31 %" })).toBeInTheDocument();
    expect(within(demo).getByRole("img", { name: "local-demo RAM over the last 15 min (3 points), now 19 %" })).toBeInTheDocument();
    // A newer live point is appended between fetches.
    const moved = [{ ...NODES[0]!, latest_vitals: { ...NODES[0]!.latest_vitals!, ts_unix_ms: t + 2_000, cpu_pct: 55 } }, NODES[1]!];
    rerender(<FleetOverview nodes={moved} selectedId="n-1" onSelect={() => {}} history={history} now={t + 2_000} />);
    expect(within(demo).getByRole("img", { name: "local-demo CPU over the last 15 min (4 points), now 55 %" })).toBeInTheDocument();
    // Fewer than two points (a fresh sidebar: no live points kept yet): no sparkline, a note instead; a failed fetch says so.
    unmount();
    const fresh = render(<FleetOverview nodes={NODES} selectedId="n-1" onSelect={() => {}} history={{ "n-1": { rows: [], error: null } }} now={t} />);
    rerender = fresh.rerender;
    demo = screen.getByTestId("node-card-n-1");
    expect(within(demo).queryAllByRole("img", { name: /over the last 15 min/ })).toHaveLength(0);
    expect(within(demo).getByText("no history yet")).toBeInTheDocument();
    rerender(<FleetOverview nodes={NODES} selectedId="n-1" onSelect={() => {}} history={{ "n-1": { rows: [], error: "503 Service Unavailable" } }} now={t} />);
    expect(within(demo).getByText(/history unavailable/)).toHaveAttribute("title", "503 Service Unavailable");
  });

  it("clicks through to node detail", () => {
    const onSelect = vi.fn();
    render(<FleetOverview nodes={NODES} selectedId="n-1" onSelect={onSelect} />);
    fireEvent.click(screen.getByTestId("node-card-n-2"));
    expect(onSelect).toHaveBeenCalledWith("n-2");
  });

  it("renders an empty state", () => {
    render(<FleetOverview nodes={[]} selectedId={null} onSelect={() => {}} />);
    expect(screen.getByText(/No nodes enrolled yet/)).toBeInTheDocument();
  });

  it("says '1 node' (singular) for a one-node fleet", () => {
    render(<FleetOverview nodes={[NODES[0]!]} selectedId="n-1" onSelect={() => {}} />);
    expect(screen.getByText("1 node")).toBeInTheDocument();
  });

  it("marks node state as last known while the hub connection is down", () => {
    render(<FleetOverview nodes={NODES} selectedId="n-1" onSelect={() => {}} stale />);
    const demo = screen.getByTestId("node-card-n-1");
    expect(within(demo).queryByText("ONLINE")).toBeNull();
    expect(within(demo).getByText("UNKNOWN")).toBeInTheDocument();
    expect(demo).toHaveAttribute("title", expect.stringMatching(/last known: online/i));
  });

  it("explains a failed fleet load instead of suggesting enrolment", () => {
    render(<FleetOverview nodes={[]} selectedId={null} onSelect={() => {}} loadFailed />);
    expect(screen.getByText(/Could not load the fleet from the hub/)).toBeInTheDocument();
    expect(screen.queryByText(/No nodes enrolled yet/)).toBeNull();
  });
});
