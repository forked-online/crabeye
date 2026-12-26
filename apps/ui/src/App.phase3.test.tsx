import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { App } from "./App";
import { audit, PROCESSES, proc, securitySnapshot } from "./test/fixtures";
import { fakeApi } from "./test/fakeApi";

const SEC = { kind: "Security" } as const;

async function boot(api = fakeApi()) {
  const r = render(<App api={api} />);
  await screen.findByTestId("node-card-n-1");
  await waitFor(() => expect(api.subscribed).toEqual(["n-1"]));
  return { api, ...r };
}

const tab = (name: string) => screen.getByRole("tab", { name });
const snapshot = () => ({ type: "SecuritySnapshot" as const, data: { node_id: "n-1", snapshot: securitySnapshot() } });

describe("App: Security tab", () => {
  beforeEach(() => {
    localStorage.clear();
    window.location.hash = "";
  });
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it("holds the Security topic only while the tab is visible, for the selected node", async () => {
    const { api } = await boot();
    expect(api.holds("n-1", SEC)).toBe(false);
    fireEvent.click(tab("Security"));
    expect(api.holds("n-1", SEC)).toBe(true);
    expect(screen.getByText(/Live while this tab is open/)).toBeInTheDocument();
    api.push(snapshot());
    expect(screen.getByTestId("jail-sshd")).toBeInTheDocument();
    fireEvent.click(tab("Processes & Permissions"));
    expect(api.holds("n-1", SEC)).toBe(false);
  });

  it("deep-links an exposure PID to Processes and a container to Docker Stacks", async () => {
    const { api } = await boot();
    api.push({ type: "ProcessSnapshot", data: { node_id: "n-1", ts_unix_ms: 1, socket_visibility: "Full", processes: [...PROCESSES, proc({ pid: 14467, name: "crabeye-sim" })] } });
    fireEvent.click(tab("Security"));
    api.push(snapshot());
    fireEvent.click(within(screen.getByTestId("exp-row-Tcp-0.0.0.0-2222")).getByRole("button", { name: "PID 14467" }));
    expect(tab("Processes & Permissions")).toHaveAttribute("aria-selected", "true");
    await waitFor(() => expect(screen.getByTestId("proc-row-14467")).toHaveClass("hl"));
    fireEvent.click(tab("Security"));
    api.push(snapshot());
    fireEvent.click(within(screen.getByTestId("exp-row-Tcp-100.88.12.34-3000")).getByRole("button", { name: "monitoring-grafana-1" }));
    expect(tab("Docker Stacks")).toHaveAttribute("aria-selected", "true");
  });

  it("sends a security action through the confirm modal with the operator's reason and shows the verdict", async () => {
    const api = fakeApi();
    vi.mocked(api.submitAction).mockImplementationOnce(async (_n, sub) =>
      audit({ id: "ban-1", status: "denied", action_type: "Fail2ban(ban)", target: sub.request, reason: sub.reason, result_message: "protected address: 100.85.184.35 is the hub's address" }),
    );
    await boot(api);
    fireEvent.click(tab("Security"));
    api.push(snapshot());
    fireEvent.change(screen.getByLabelText("Address to ban"), { target: { value: "100.85.184.35" } });
    // Tailnet: refused client-side already. Pick an address only the hub knows is protected.
    expect(screen.getByRole("button", { name: "Ban" })).toBeDisabled();
    fireEvent.change(screen.getByLabelText("Address to ban"), { target: { value: "198.51.100.20" } });
    fireEvent.click(screen.getByRole("button", { name: "Ban" }));
    const dialog = screen.getByRole("dialog");
    expect(dialog).toHaveAccessibleName("Confirm Ban");
    expect(within(dialog).getByRole("button", { name: "Confirm & Dispatch" })).toBeDisabled();
    fireEvent.change(within(dialog).getByLabelText(/Audit reason/), { target: { value: "brute force" } });
    fireEvent.click(within(dialog).getByRole("button", { name: "Confirm & Dispatch" }));
    await waitFor(() => expect(screen.getByTestId("modal-outcome")).toHaveTextContent("DENIED"));
    expect(api.submitAction).toHaveBeenCalledWith("n-1", { request: { kind: "BanIp", jail: "sshd", ip: "198.51.100.20" }, reason: "brute force" });
    expect(screen.getByTestId("modal-outcome")).toHaveTextContent("hub's address");
  });
});
