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

  it("shows capability pills: Phase 1 active, Phases 2-4 as future slots", () => {
    render(<FleetOverview nodes={NODES} selectedId="n-1" onSelect={() => {}} />);
    const demo = screen.getByTestId("node-card-n-1");
    expect(within(demo).getByText("P1:Proc")).toHaveClass("active");
    for (const future of ["P2:Systemd", "P2:Docker", "P3:Fail2ban", "P4:Disks"]) {
      expect(within(demo).getByText(future)).not.toHaveClass("active");
    }
    expect(within(demo).getByText("P1:Proc")).toHaveAttribute("title", expect.stringContaining("Restricted"));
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
