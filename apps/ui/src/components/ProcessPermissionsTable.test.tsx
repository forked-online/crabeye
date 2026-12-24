import { fireEvent, render, screen, within } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import { PROCESSES } from "../test/fixtures";
import { ProcessPermissionsTable } from "./ProcessPermissionsTable";

function rows() {
  return screen.queryAllByTestId(/^proc-row-/).map((r) => r.getAttribute("data-testid"));
}

describe("ProcessPermissionsTable", () => {
  it("renders KPIs for the security posture", () => {
    render(<ProcessPermissionsTable processes={PROCESSES} visibility="Full" onStop={() => {}} />);
    expect(screen.getByTestId("kpi-public-root")).toHaveTextContent("1");
    expect(screen.getByTestId("kpi-privileged")).toHaveTextContent("3");
    expect(screen.getByTestId("kpi-public-listeners")).toHaveTextContent("2");
    expect(screen.getByTestId("kpi-sandboxed")).toHaveTextContent("1");
  });

  it("filters by risk tier pills", () => {
    render(<ProcessPermissionsTable processes={PROCESSES} visibility="Full" onStop={() => {}} />);
    expect(rows()).toHaveLength(6);
    fireEvent.click(screen.getByRole("button", { name: "PublicRoot" }));
    expect(rows()).toEqual(["proc-row-812"]);
    fireEvent.click(screen.getByRole("button", { name: "ElevatedCaps" }));
    expect(rows()).toEqual(["proc-row-1540"]);
    fireEvent.click(screen.getByRole("button", { name: "Public" }));
    expect(rows()).toEqual(["proc-row-812", "proc-row-2310"]);
    fireEvent.click(screen.getByRole("button", { name: "All" }));
    expect(rows()).toHaveLength(6);
  });

  it("searches PID, name, user, cmdline, cgroup, port and CAP_*", () => {
    render(<ProcessPermissionsTable processes={PROCESSES} visibility="Full" onStop={() => {}} />);
    const box = screen.getByPlaceholderText(/Filter PID, name/);
    const search = (q: string) => fireEvent.change(box, { target: { value: q } });
    search("cap_kill");
    expect(rows()).toEqual(["proc-row-1540"]);
    search("443");
    expect(rows()).toEqual(["proc-row-2310"]);
    search("sshd.service");
    expect(rows()).toEqual(["proc-row-812"]);
    search("postgres");
    expect(rows()).toEqual(["proc-row-4102"]);
    search("6819");
    expect(rows()).toEqual(["proc-row-6819"]);
    search("sleep 300");
    expect(rows()).toEqual(["proc-row-6819"]);
    search("nothing-matches-this");
    expect(rows()).toHaveLength(0);
    expect(screen.getByText(/No processes match/)).toBeInTheDocument();
  });

  it("shows CAP chips, sandbox indicators and color-coded exposure badges", () => {
    render(<ProcessPermissionsTable processes={PROCESSES} visibility="Full" onStop={() => {}} />);
    const sshd = screen.getByTestId("proc-row-812");
    expect(within(sshd).getByText("CAP_SETUID")).toHaveClass("cap", "hi");
    expect(within(sshd).getByText("CAP_SYS_CHROOT")).not.toHaveClass("hi");
    expect(within(sshd).getByText("0.0.0.0:22 · Public")).toHaveClass("port", "p-Public");
    expect(within(sshd).getByText("PublicRoot")).toHaveClass("badge", "t-PublicRoot");
    expect(within(sshd).getByText("systemd:sshd.service")).toBeInTheDocument();

    const pg = screen.getByTestId("proc-row-4102");
    expect(within(pg).getByText("Seccomp: Filter · NNP: on")).toHaveClass("sbx");
    expect(within(pg).getByText("Seccomp: Filter · NNP: on")).not.toHaveClass("off");
    expect(within(pg).getByText("100.85.184.35:5432 · Tailscale")).toHaveClass("p-Tailscale");
    expect(within(pg).getByText("docker:c4a91f8b2d3e")).toBeInTheDocument();

    const caddy = screen.getByTestId("proc-row-2310");
    expect(within(caddy).getByText("127.0.0.1:2019 · Loopback")).toHaveClass("p-Loopback");
    expect(within(screen.getByTestId("proc-row-6819")).getByText("Seccomp: Disabled · NNP: off")).toHaveClass("off");
  });

  it("shows a clear banner and per-row note when socket visibility is Restricted", () => {
    const restricted = PROCESSES.map((p) => (p.pid === 812 ? { ...p, socket_visibility: "Restricted" as const, listening_ports: [] } : p));
    render(<ProcessPermissionsTable processes={restricted} visibility="Restricted" onStop={() => {}} />);
    expect(screen.getByRole("alert")).toHaveTextContent("SocketVisibility::Restricted");
    expect(within(screen.getByTestId("proc-row-812")).getByText("Restricted (EACCES)")).toBeInTheDocument();
    expect(screen.queryByText(/SocketVisibility::Restricted/, { selector: "b" })).toBeInTheDocument();
  });

  it("disables protected processes and offers Stop on the rest", () => {
    const onStop = vi.fn();
    render(<ProcessPermissionsTable processes={PROCESSES} visibility="Full" onStop={onStop} />);
    for (const pid of [1, 812, 1540]) {
      const row = screen.getByTestId(`proc-row-${pid}`);
      expect(within(row).getByText("Protected")).toHaveClass("prot-pill");
      expect(within(row).queryByRole("button", { name: "Stop" })).toBeNull();
    }
    fireEvent.click(within(screen.getByTestId("proc-row-6819")).getByRole("button", { name: "Stop" }));
    expect(onStop).toHaveBeenCalledWith(expect.objectContaining({ pid: 6819, start_time_ticks: 244910 }));
  });
});
