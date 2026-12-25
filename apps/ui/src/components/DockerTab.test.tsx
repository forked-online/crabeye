import { fireEvent, render, screen, within } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import { cid, CONTAINERS, dockerSnapshot, securitySnapshot, STACKS } from "../test/fixtures";
import { testStreams } from "../test/streams";
import { DockerTab } from "./DockerTab";

function setup(over: Partial<Parameters<typeof DockerTab>[0]> = {}) {
  const s = testStreams();
  const props = {
    nodeId: "n-1",
    streams: s.hub,
    actionsDisabledReason: null,
    onAction: vi.fn(),
    onStackRestart: vi.fn(),
    onOpenLogs: vi.fn(),
    onPid: vi.fn(),
    ...over,
  };
  const r = render(<DockerTab {...props} />);
  return { ...s, ...r, props };
}

const crow = (name: string) => screen.getByTestId(`container-row-${name}`);

describe("DockerTab", () => {
  it("subscribes to the node's Docker snapshot while mounted", () => {
    const { holds, unmount } = setup();
    expect(holds("n-1", { kind: "Docker" })).toBe(true);
    unmount();
    expect(holds("n-1", { kind: "Docker" })).toBe(false);
  });

  it("shows the engine state when Docker is unavailable or restricted, with the agent's hint", () => {
    const { push } = setup();
    push({ type: "DockerSnapshot", data: { node_id: "n-1", snapshot: dockerSnapshot({ state: "Unavailable", detail: "no /var/run/docker.sock", containers: [], stacks: [] }) } });
    expect(screen.getByTestId("docker-banner")).toHaveTextContent("Docker is unavailable on this node: no /var/run/docker.sock");
    push({
      type: "DockerSnapshot",
      data: { node_id: "n-1", snapshot: dockerSnapshot({ state: "Restricted", detail: "EACCES on /var/run/docker.sock: add the agent to the docker group", containers: [], stacks: [] }) },
    });
    expect(screen.getByTestId("docker-banner")).toHaveTextContent(/restricted: EACCES on \/var\/run\/docker\.sock: add the agent to the docker group/);
    expect(screen.queryByRole("button", { name: /Restart stack/ })).toBeNull();
  });

  it("groups containers into Compose stacks with running/total and a standalone group", () => {
    const { push } = setup();
    push({ type: "DockerSnapshot", data: { node_id: "n-1", snapshot: dockerSnapshot() } });
    const blog = screen.getByTestId("stack-blog");
    expect(within(blog).getByRole("heading", { name: /blog/ })).toBeInTheDocument();
    expect(blog).toHaveTextContent("2/2 running");
    expect(within(blog).getByTestId("container-row-blog-web-1")).toBeInTheDocument();
    expect(within(blog).getByTestId("container-row-blog-db-1")).toBeInTheDocument();
    const monitoring = screen.getByTestId("stack-monitoring");
    expect(monitoring).toHaveTextContent("1 protected (skipped on restart)");
    const standalone = screen.getByTestId("stack-standalone");
    expect(within(standalone).getByTestId("container-row-crabeye-hub")).toBeInTheDocument();
    expect(within(standalone).getByTestId("container-row-restic-backup")).toBeInTheDocument();
    expect(within(standalone).queryByTestId("container-row-blog-web-1")).toBeNull();
  });

  it("shows image, state, health, status, ports with exposure badges and the PID link", () => {
    const { push, props } = setup();
    push({ type: "DockerSnapshot", data: { node_id: "n-1", snapshot: dockerSnapshot() } });
    const web = crow("blog-web-1");
    expect(web).toHaveTextContent("nginx:1.27");
    expect(within(web).getByText("running")).toHaveClass("cs-running");
    expect(within(web).getByText("healthy")).toBeInTheDocument();
    expect(web).toHaveTextContent("Up 3 hours (healthy)");
    expect(within(web).getByText("0.0.0.0:8080→80/tcp · Public")).toHaveClass("port", "p-Public");
    expect(within(web).getByText("6379/tcp")).toHaveClass("port", "p-none");
    expect(within(crow("blog-db-1")).getByText("127.0.0.1:5432→5432/tcp · Loopback")).toHaveClass("p-Loopback");
    expect(within(crow("monitoring-grafana-1")).getByText("100.88.12.34:3000→3000/tcp · Tailscale")).toHaveClass("p-Tailscale");
    fireEvent.click(within(web).getByRole("button", { name: "Show PID 4102 in Processes" }));
    expect(props.onPid).toHaveBeenCalledWith(4102);
    expect(within(crow("restic-backup")).getByText("exited")).toHaveClass("cs-exited");
  });

  it("disables Stop/Restart on protected containers with the reason, keeps Start, and sends actions with the row", () => {
    const { push, props } = setup();
    push({ type: "DockerSnapshot", data: { node_id: "n-1", snapshot: dockerSnapshot() } });
    const hub = crow("crabeye-hub");
    expect(hub).toHaveTextContent("crabeye-* containers are protected");
    expect(within(hub).getByRole("button", { name: "Stop crabeye-hub" })).toBeDisabled();
    expect(within(hub).getByRole("button", { name: "Restart crabeye-hub" })).toHaveAccessibleDescription(/crabeye-\* containers are protected/);
    expect(within(hub).getByRole("button", { name: "Start crabeye-hub" })).toBeEnabled();
    fireEvent.click(within(crow("blog-web-1")).getByRole("button", { name: "Stop blog-web-1" }));
    expect(props.onAction).toHaveBeenCalledWith(CONTAINERS[0], "stop");
  });

  it("restarts a stack with its members, and opens container logs from the name", () => {
    const { push, props } = setup();
    push({ type: "DockerSnapshot", data: { node_id: "n-1", snapshot: dockerSnapshot() } });
    fireEvent.click(screen.getByRole("button", { name: "Restart stack monitoring" }));
    const [stack, members] = (props.onStackRestart as ReturnType<typeof vi.fn>).mock.calls[0]!;
    expect(stack).toEqual(STACKS[1]);
    expect((members as { name: string }[]).map((m) => m.name).sort()).toEqual(["monitoring-grafana-1", "monitoring-node-exporter-1"]);
    fireEvent.click(within(crow("blog-web-1")).getByRole("button", { name: /^blog-web-1/ }));
    expect(props.onOpenLogs).toHaveBeenCalledWith(CONTAINERS[0]);
  });

  it("streams stats only while a row is expanded", () => {
    const { push, holds } = setup();
    push({ type: "DockerSnapshot", data: { node_id: "n-1", snapshot: dockerSnapshot() } });
    const toggle = within(crow("blog-web-1")).getByRole("button", { name: "Stats for blog-web-1" });
    expect(toggle).toHaveAttribute("aria-expanded", "false");
    expect(holds("n-1", { kind: "ContainerStats", id: cid(1) })).toBe(false);
    fireEvent.click(toggle);
    expect(toggle).toHaveAttribute("aria-expanded", "true");
    expect(holds("n-1", { kind: "ContainerStats", id: cid(1) })).toBe(true);
    const panel = screen.getByTestId(`stats-${cid(1)}`);
    expect(panel).toHaveTextContent(/Waiting for the first stats sample/);
    push({
      type: "ContainerStats",
      data: {
        node_id: "n-1",
        stats: { id: cid(1), ts_unix_ms: 1, cpu_pct: 12.345, mem_used_bytes: 256 * 1024 ** 2, mem_limit_bytes: 1024 ** 3, net_rx_bytes: 5 * 1024 ** 2, net_tx_bytes: 1024 ** 2, blk_read_bytes: 2048, blk_write_bytes: 0, pids: 7 },
      },
    });
    expect(panel).toHaveTextContent("CPU12.3%");
    expect(panel).toHaveTextContent("Memory256 MiB / 1.0 GiB (25%)");
    expect(panel).toHaveTextContent("Network↓ 5.0 MiB · ↑ 1.0 MiB");
    expect(panel).toHaveTextContent("Block I/Oread 2.0 KiB · write 0 B");
    expect(panel).toHaveTextContent("PIDs7");
    fireEvent.click(toggle);
    expect(holds("n-1", { kind: "ContainerStats", id: cid(1) })).toBe(false);
  });

  it("filters containers by search text", () => {
    const { push } = setup();
    push({ type: "DockerSnapshot", data: { node_id: "n-1", snapshot: dockerSnapshot() } });
    fireEvent.change(screen.getByRole("searchbox", { name: "Search containers" }), { target: { value: "grafana" } });
    expect(screen.getByTestId("container-row-monitoring-grafana-1")).toBeInTheDocument();
    expect(screen.queryByTestId("container-row-blog-web-1")).toBeNull();
    expect(screen.queryByTestId("stack-blog")).toBeNull();
  });

  // ---- round 1 (G3-M3, G3-L2, G3-L5, G3-L8) ----

  it("puts the image under the container name (no Image column) so the row fits", () => {
    const { push } = setup();
    push({ type: "DockerSnapshot", data: { node_id: "n-1", snapshot: dockerSnapshot() } });
    const headers = within(screen.getByTestId("stack-blog")).getAllByRole("columnheader").map((h) => h.textContent);
    expect(headers).toEqual(["Container", "State", "Ports", "PID", "Actions"]);
    const web = crow("blog-web-1");
    expect(web.querySelector("td.cell-main .ctr-image")).toHaveTextContent("nginx:1.27");
    expect(web.querySelector(".row-actions-grid")).not.toBeNull();
    fireEvent.click(within(web).getByRole("button", { name: "Stats for blog-web-1" }));
    expect(screen.getByTestId(`stats-${CONTAINERS[0]!.id}`).closest("td")).toHaveAttribute("colspan", "5");
  });

  it("says when no container matches the search", () => {
    const { push } = setup();
    push({ type: "DockerSnapshot", data: { node_id: "n-1", snapshot: dockerSnapshot() } });
    expect(screen.queryByTestId("docker-no-match")).toBeNull();
    fireEvent.change(screen.getByRole("searchbox", { name: "Search containers" }), { target: { value: "zzz-nothing" } });
    expect(screen.getByTestId("docker-no-match")).toHaveTextContent("No containers match “zzz-nothing”.");
    expect(screen.getByRole("searchbox", { name: "Search containers" })).toHaveAttribute("placeholder", "Filter containers…");
  });

  it("hides the search when Docker is unavailable and nothing is listed, and says why before any snapshot", () => {
    const { push } = setup({ unavailable: "Docker is not available to this node's agent" });
    expect(screen.getByTestId("docker-waiting")).toHaveTextContent("Docker is not available to this node's agent");
    push({ type: "DockerSnapshot", data: { node_id: "n-1", snapshot: dockerSnapshot({ state: "Unavailable", detail: "no /var/run/docker.sock", containers: [], stacks: [] }) } });
    expect(screen.queryByRole("searchbox", { name: "Search containers" })).toBeNull();
    push({ type: "DockerSnapshot", data: { node_id: "n-1", snapshot: dockerSnapshot() } });
    expect(screen.getByRole("searchbox", { name: "Search containers" })).toBeVisible();
  });

  it("marks a published port that bypasses UFW with the Effective Exposure badge (E80)", () => {
    const { push, holds } = setup();
    expect(holds("n-1", { kind: "Security" })).toBe(true);
    push({ type: "DockerSnapshot", data: { node_id: "n-1", snapshot: dockerSnapshot() } });
    expect(within(crow("blog-web-1")).queryByText("bypasses UFW")).toBeNull();
    push({ type: "SecuritySnapshot", data: { node_id: "n-1", snapshot: securitySnapshot() } });
    const badge = within(crow("blog-web-1")).getByText("bypasses UFW");
    expect(badge).toHaveClass("ex-docker");
    expect(badge).toHaveAttribute("title", expect.stringMatching(/Docker publishes 8080\/tcp/));
    expect(within(crow("blog-db-1")).queryByText("bypasses UFW")).toBeNull();
  });
});

describe("DockerTab layout (round 3, R3-M5)", () => {
  it("lays the table out in fixed columns so live status text never pushes Stop/Stats past the card", () => {
    const { push } = setup();
    const long = CONTAINERS.map((c) => (c.name === "blog-web-1" ? { ...c, status: "Up About a minute (healthy)", restart_count: 3 } : c));
    push({ type: "DockerSnapshot", data: { node_id: "n-1", snapshot: dockerSnapshot({ containers: long }) } });
    const table = within(screen.getByTestId("stack-blog")).getByRole("table");
    expect(table).toHaveClass("tbl-fixed");
    expect(table.querySelector("colgroup col.col-actions")).not.toBeNull();
    expect(table.closest(".tbl-wrap")).toHaveClass("no-anchor");
    // Status and meta lines ellipsize, with the full text as a tooltip.
    const status = within(crow("blog-web-1")).getByText("Up About a minute (healthy)");
    expect(status).toHaveClass("ellip");
    expect(status).toHaveAttribute("title", "Up About a minute (healthy)");
    const meta = within(crow("blog-web-1")).getByText(/3 restarts/);
    expect(meta).toHaveClass("ellip");
    expect(meta.getAttribute("title")).toMatch(/3 restarts/);
    // Stats and Hide stats take the same width.
    const stats = within(crow("blog-web-1")).getByRole("button", { name: "Stats for blog-web-1" });
    expect(stats).toHaveClass("btn-stats");
    fireEvent.click(stats);
    expect(within(crow("blog-web-1")).getByRole("button", { name: "Stats for blog-web-1" })).toHaveClass("btn-stats");
  });

  it("says '1 restart' for one restart (G3A-L2)", () => {
    const { push } = setup();
    const one = CONTAINERS.map((c) => (c.name === "blog-web-1" ? { ...c, restart_count: 1 } : c));
    push({ type: "DockerSnapshot", data: { node_id: "n-1", snapshot: dockerSnapshot({ containers: one }) } });
    expect(crow("blog-web-1")).toHaveTextContent("· 1 restart");
    expect(crow("blog-web-1")).not.toHaveTextContent("1 restarts");
  });
});
