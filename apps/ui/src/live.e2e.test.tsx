/**
 * Live UI end-to-end run against a real Hub + agent (scripts/demo.sh).
 * Skipped unless CRABEYE_LIVE_HUB / CRABEYE_LIVE_TOKEN / CRABEYE_LIVE_TARGET_PID are set:
 *
 *   CRABEYE_LIVE_HUB=http://127.0.0.1:7474 CRABEYE_LIVE_TOKEN=ce_ui_... \
 *   CRABEYE_LIVE_TARGET_PID=1234 pnpm vitest run src/live.e2e.test.tsx
 *
 * Renders the real <App/> with the real REST/WebSocket client, so every click
 * below travels UI -> Hub -> audit_log -> agent -> kill(2) on the host.
 * Set CRABEYE_LIVE_DOM_DIR to save the rendered DOM of each step.
 */
import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { writeFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { App } from "./App";

const HUB = process.env.CRABEYE_LIVE_HUB;
const TOKEN = process.env.CRABEYE_LIVE_TOKEN;
const TARGET = process.env.CRABEYE_LIVE_TARGET_PID;
const DOM_DIR = process.env.CRABEYE_LIVE_DOM_DIR;

function capture(name: string) {
  if (DOM_DIR) writeFileSync(`${DOM_DIR}/${name}.html`, document.body.innerHTML);
}

function alive(pid: number): boolean {
  try {
    process.kill(pid, 0);
    return true;
  } catch {
    return false;
  }
}

describe.skipIf(!HUB || !TOKEN || !TARGET)("live demo through the real UI", () => {
  it("shows real /proc data and stops the disposable target via the confirmation modal", { timeout: 60_000 }, async () => {
    const pid = Number(TARGET);
    localStorage.setItem("crabeye.uiToken", TOKEN!);
    localStorage.setItem("crabeye.hubUrl", HUB!);
    render(<App />);

    // Fleet Overview with live vitals.
    const card = await screen.findByText("ONLINE", {}, { timeout: 10_000 });
    const node = card.closest("[data-testid^='node-card-']") as HTMLElement;
    expect(within(node).getByText("local-demo")).toBeInTheDocument();
    expect(within(node).getByText(/%$/)).toBeInTheDocument();
    expect(screen.getByText(/1\/1 Nodes Online/)).toBeInTheDocument();

    // Process & Permissions Inspector populated from the host's /proc.
    const row = await screen.findByTestId(`proc-row-${pid}`, {}, { timeout: 10_000 });
    expect(within(row).getByText("sleep 300")).toBeInTheDocument();
    expect(screen.getAllByText("Protected").length).toBeGreaterThan(0);
    const agentRow = screen.getAllByTestId(/^proc-row-/).find((r) => within(r).queryByText(/^crabeye-agent/));
    expect(agentRow && within(agentRow).getByText("Protected")).toBeInTheDocument();
    if (process.getuid?.() !== 0) {
      expect(screen.getByRole("alert")).toHaveTextContent("SocketVisibility::Restricted");
    }
    // The search box narrows the live table (also keeps unrelated host processes out of captures).
    const search = screen.getByLabelText("Search processes");
    fireEvent.change(search, { target: { value: "crabeye" } });
    expect(screen.queryByTestId(`proc-row-${pid}`)).toBeNull();
    capture("01-fleet-and-inspector");
    fireEvent.change(search, { target: { value: "sleep 300" } });
    const target = screen.getByTestId(`proc-row-${pid}`);
    capture("02-target-row");

    // Stop -> confirmation modal -> SIGTERM through the hub.
    expect(alive(pid)).toBe(true);
    fireEvent.click(within(target).getByRole("button", { name: "Stop" }));
    const meta = screen.getByTestId("modal-meta");
    expect(meta).toHaveTextContent(`PID: ${pid} (start_time_ticks=`);
    expect(meta).toHaveTextContent("Cmd: sleep 300");
    capture("03-confirm-modal");
    fireEvent.change(screen.getByLabelText(/Audit reason/), { target: { value: "Demo: stop disposable worker process" } });
    fireEvent.click(screen.getByRole("button", { name: "Confirm & Dispatch" }));
    const outcome = await screen.findByTestId("modal-outcome", {}, { timeout: 15_000 });
    expect(outcome).toHaveTextContent("SUCCEEDED");
    expect(outcome).toHaveTextContent(`SIGTERM delivered to pid ${pid} (sleep)`);
    capture("04-modal-outcome");
    await waitFor(() => expect(alive(pid)).toBe(false), { timeout: 5_000 });

    // Row leaves the live table; the audit drawer shows the persisted entry.
    fireEvent.click(screen.getByRole("button", { name: "Close" }));
    await waitFor(() => expect(screen.queryByTestId(`proc-row-${pid}`)).toBeNull(), { timeout: 10_000 });
    fireEvent.click(screen.getByRole("button", { name: /^Audit Log/ }));
    const drawer = screen.getByTestId("audit-drawer");
    await waitFor(() => {
      const ok = within(drawer).getAllByText("SUCCEEDED");
      expect(ok.length).toBeGreaterThan(0);
    });
    expect(within(drawer).getByText(`pid=${pid} (start_time_ticks=${meta.textContent?.match(/start_time_ticks=(\d+)/)?.[1]})`)).toBeInTheDocument();
    capture("05-audit-drawer");
  });
});
