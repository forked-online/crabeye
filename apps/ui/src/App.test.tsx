import { act, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";
import type { HubApi, LiveHandlers } from "./api/client";
import { App } from "./App";
import { audit, NODES, PROCESSES } from "./test/fixtures";
import type { AuditEntry } from "./types/generated/AuditEntry";
import type { StreamTopic } from "./types/generated/StreamTopic";
import type { UiServerMessage } from "./types/generated/UiServerMessage";
import { topicKey } from "./lib/streams";

function fakeApi() {
  let handlers: LiveHandlers | null = null;
  const log: AuditEntry[] = [audit({ id: "seed", created_at_ms: 1 })];
  const api: HubApi & { push(m: UiServerMessage): void; drop(): void; reopen(): void; subscribed: string[]; topics: string[] } = {
    subscribed: [],
    topics: [],
    listNodes: vi.fn(async () => NODES),
    nodeVitals: vi.fn(async () => []),
    listAudit: vi.fn(async () => [...log].sort((a, b) => b.created_at_ms - a.created_at_ms)),
    submitAction: vi.fn(async (nodeId, submission) => {
      const entry = audit({
        id: "new",
        created_at_ms: 5,
        node_id: nodeId,
        status: "succeeded",
        target: submission.request,
        reason: submission.reason,
        result_message: "SIGTERM delivered to pid 6819 (sleep), start_time_ticks=244910 verified",
      });
      log.push(entry);
      return entry;
    }),
    connect: vi.fn((h: LiveHandlers) => {
      handlers = h;
      h.onOpen?.();
      return {
        subscribe: (id: string) => api.subscribed.push(id),
        unsubscribe: (id: string) => {
          api.subscribed = api.subscribed.filter((s) => s !== id);
        },
        subscribeTopic: (id: string, topic: StreamTopic) => api.topics.push(`${id} ${topicKey(topic)}`),
        unsubscribeTopic: (id: string, topic: StreamTopic) => {
          const i = api.topics.indexOf(`${id} ${topicKey(topic)}`);
          if (i >= 0) api.topics.splice(i, 1);
        },
        refreshSmart: () => {},
        close: () => {},
      };
    }),
    push: (m) => act(() => handlers?.onMessage(m)),
    drop: () => act(() => handlers?.onClose?.()),
    reopen: () => act(() => handlers?.onOpen?.()),
  };
  return api;
}

describe("App", () => {
  beforeEach(() => {
    localStorage.clear();
    window.location.hash = "";
  });

  it("asks for a Hub token when none is stored", () => {
    render(<App />);
    expect(screen.getByRole("heading", { name: "Crabeye" })).toBeInTheDocument();
    const input = screen.getByLabelText("UI bearer token");
    fireEvent.change(input, { target: { value: "ce_ui_abc" } });
    fireEvent.click(screen.getByRole("button", { name: "Connect" }));
    expect(localStorage.getItem("crabeye.uiToken")).toBe("ce_ui_abc");
  });

  it("picks the token up from the URL fragment and clears it from the address bar", () => {
    window.location.hash = "#token=ce_ui_fromhash";
    render(<App />);
    expect(localStorage.getItem("crabeye.uiToken")).toBe("ce_ui_fromhash");
    expect(window.location.hash).toBe("");
  });

  it("shows the fleet, streams processes for the selected node and stops a process end to end", async () => {
    const api = fakeApi();
    render(<App api={api} />);
    await screen.findByTestId("node-card-n-1");
    expect(screen.getByText("1/2 Nodes Online")).toBeInTheDocument();
    await waitFor(() => expect(api.subscribed).toEqual(["n-1"]));
    expect(screen.getByRole("heading", { level: 2 })).toHaveTextContent("local-demo — Process & Permissions Inspector");

    api.push({ type: "ProcessSnapshot", data: { node_id: "n-1", ts_unix_ms: 1, socket_visibility: "Restricted", processes: PROCESSES } });
    expect(await screen.findByTestId("proc-row-6819")).toBeInTheDocument();
    expect(screen.getByRole("alert")).toHaveTextContent("SocketVisibility::Restricted");

    // Snapshots for other nodes are ignored.
    api.push({ type: "ProcessSnapshot", data: { node_id: "n-2", ts_unix_ms: 2, socket_visibility: "Full", processes: [] } });
    expect(screen.getByTestId("proc-row-6819")).toBeInTheDocument();

    fireEvent.click(within(screen.getByTestId("proc-row-6819")).getByRole("button", { name: "Stop" }));
    expect(screen.getByTestId("modal-meta")).toHaveTextContent("PID: 6819 (start_time_ticks=244910)");
    // The reason starts empty (the old default is only a placeholder): Confirm waits for one.
    expect(screen.getByLabelText(/Audit reason/)).toHaveValue("");
    expect(screen.getByRole("button", { name: "Confirm & Dispatch" })).toBeDisabled();
    fireEvent.change(screen.getByLabelText(/Audit reason/), { target: { value: "Demo: stop disposable worker process" } });
    fireEvent.click(screen.getByRole("button", { name: "Confirm & Dispatch" }));
    await screen.findByTestId("modal-outcome");
    expect(api.submitAction).toHaveBeenCalledWith("n-1", {
      request: { kind: "SignalProcess", pid: 6819, start_time_ticks: 244910, signal: "SIGTERM" },
      reason: "Demo: stop disposable worker process",
    });
    expect(screen.getByTestId("modal-outcome")).toHaveTextContent("SUCCEEDED");

    fireEvent.click(screen.getByRole("button", { name: /Audit Log \(2\)/ }));
    expect(within(screen.getByTestId("audit-drawer")).getByTestId("audit-entry-new")).toHaveTextContent("SUCCEEDED");
  });

  it("keeps the hub connection state in its own status element (stays visible on phones)", async () => {
    const api = fakeApi();
    render(<App api={api} />);
    await screen.findByTestId("node-card-n-1");
    const conn = screen.getByTestId("hub-conn");
    expect(conn).toHaveAttribute("role", "status");
    expect(conn).toHaveTextContent("Hub Connected");
    // The tagline is separate, so phone CSS can hide it without hiding the status.
    expect(conn).not.toHaveClass("tagline");
    expect(conn.closest(".tagline")).toBeNull();
    api.drop();
    expect(screen.getByTestId("hub-conn")).toHaveTextContent("Hub Reconnecting…");
    expect(screen.getByTestId("hub-conn")).toHaveClass("warn");
    // Nothing claims to be live while the hub is unreachable.
    expect(screen.queryByText("1/2 Nodes Online")).toBeNull();
    expect(screen.getByText("Hub offline: last known 1/2 online")).toBeInTheDocument();
    expect(screen.queryByText(/On-demand stream active/)).toBeNull();
    expect(screen.getByText(/Hub disconnected: showing the last snapshot/)).toBeInTheDocument();
  });

  it("says Connecting before the hub socket has ever opened", async () => {
    const api = fakeApi();
    api.connect = vi.fn(() => ({ subscribe: () => {}, unsubscribe: () => {}, subscribeTopic: () => {}, unsubscribeTopic: () => {}, refreshSmart: () => {}, close: () => {} }));
    render(<App api={api} />);
    await screen.findByTestId("node-card-n-1");
    expect(screen.getByTestId("hub-conn")).toHaveTextContent("Connecting to hub…");
  });

  it("reloads the audit log and clears the stale state when the hub socket comes back", async () => {
    const api = fakeApi();
    render(<App api={api} />);
    await screen.findByTestId("node-card-n-1");
    const calls = (api.listAudit as ReturnType<typeof vi.fn>).mock.calls.length;
    api.drop();
    expect(screen.getByTestId("hub-conn")).toHaveTextContent("Hub Reconnecting…");
    api.reopen();
    expect(screen.getByTestId("hub-conn")).toHaveTextContent("Hub Connected");
    expect(screen.queryByText(/last known/)).toBeNull();
    await waitFor(() => expect((api.listAudit as ReturnType<typeof vi.fn>).mock.calls.length).toBeGreaterThan(calls));
  });

  it("does not claim a live stream before the hub socket has ever opened", async () => {
    const api = fakeApi();
    api.connect = vi.fn(() => ({ subscribe: () => {}, unsubscribe: () => {}, subscribeTopic: () => {}, unsubscribeTopic: () => {}, refreshSmart: () => {}, close: () => {} }));
    render(<App api={api} />);
    await screen.findByTestId("node-card-n-1");
    expect(screen.queryByText(/On-demand stream active/)).toBeNull();
    expect(screen.getByText(/Waiting for the live hub connection/)).toBeInTheDocument();
  });

  it("keeps a failed dispatch inside the modal and clears the page error once the hub answers again", async () => {
    const api = fakeApi();
    const ok = api.submitAction;
    api.submitAction = vi.fn(async () => {
      throw new TypeError("Failed to fetch");
    });
    render(<App api={api} />);
    await screen.findByTestId("node-card-n-1");
    // Wait for the subscribe effect: it clears the snapshot, so an earlier push would be wiped.
    await waitFor(() => expect(api.subscribed).toEqual(["n-1"]));
    api.push({ type: "ProcessSnapshot", data: { node_id: "n-1", ts_unix_ms: 1, socket_visibility: "Full", processes: PROCESSES } });
    fireEvent.click(within(await screen.findByTestId("proc-row-6819")).getByRole("button", { name: "Stop" }));
    fireEvent.change(screen.getByLabelText(/Audit reason/), { target: { value: "stop the demo target" } });
    const before = (api.listAudit as ReturnType<typeof vi.fn>).mock.calls.length;
    fireEvent.click(screen.getByRole("button", { name: "Confirm & Dispatch" }));
    expect(await within(screen.getByRole("dialog")).findByRole("alert")).toHaveTextContent("No reply from the hub (Failed to fetch). The signal may or may not have been sent; check the audit log before retrying.");
    // The audit log is re-read so the operator can see whether it went through.
    await waitFor(() => expect((api.listAudit as ReturnType<typeof vi.fn>).mock.calls.length).toBeGreaterThan(before));
    // Retry once the hub is back: the dialog error and any page banner go away.
    api.submitAction = ok;
    fireEvent.click(screen.getByRole("button", { name: "Confirm & Dispatch" }));
    await screen.findByTestId("modal-outcome");
    expect(within(screen.getByRole("dialog")).queryByRole("alert")).toBeNull();
    expect(screen.queryByText("Failed to fetch")).toBeNull();
  });

  it("keeps focus where the user put it while the drawer is open and snapshots stream in", async () => {
    const api = fakeApi();
    render(<App api={api} />);
    await screen.findByTestId("node-card-n-1");
    // Wait for the subscribe effect: it clears the snapshot, so an earlier push would be wiped.
    await waitFor(() => expect(api.subscribed).toEqual(["n-1"]));
    api.push({ type: "ProcessSnapshot", data: { node_id: "n-1", ts_unix_ms: 1, socket_visibility: "Full", processes: PROCESSES } });
    fireEvent.click(screen.getByRole("button", { name: /Audit Log/ }));
    const search = screen.getByPlaceholderText(/Filter PID, name/);
    search.focus();
    api.push({ type: "ProcessSnapshot", data: { node_id: "n-1", ts_unix_ms: 2, socket_visibility: "Full", processes: PROCESSES } });
    api.push({ type: "ProcessSnapshot", data: { node_id: "n-1", ts_unix_ms: 3, socket_visibility: "Full", processes: PROCESSES } });
    expect(document.activeElement).toBe(search);
  });

  it("shows hub HTTP errors from a dispatch inside the modal", async () => {
    const api = fakeApi();
    api.submitAction = vi.fn(async () => {
      throw Object.assign(new Error("HTTP 500: audit finalize failed"), { status: 500 });
    });
    render(<App api={api} />);
    await screen.findByTestId("node-card-n-1");
    // Wait for the subscribe effect: it clears the snapshot, so an earlier push would be wiped.
    await waitFor(() => expect(api.subscribed).toEqual(["n-1"]));
    api.push({ type: "ProcessSnapshot", data: { node_id: "n-1", ts_unix_ms: 1, socket_visibility: "Full", processes: PROCESSES } });
    fireEvent.click(within(await screen.findByTestId("proc-row-6819")).getByRole("button", { name: "Stop" }));
    fireEvent.change(screen.getByLabelText(/Audit reason/), { target: { value: "stop it" } });
    fireEvent.click(screen.getByRole("button", { name: "Confirm & Dispatch" }));
    expect(await within(screen.getByRole("dialog")).findByRole("alert")).toHaveTextContent("The hub answered with an error (HTTP 500: audit finalize failed). Check the audit log before retrying.");
  });

  it("clears a failed audit load once the audit log loads again, but not a node-list error", async () => {
    const api = fakeApi();
    const realAudit = api.listAudit;
    api.listAudit = vi.fn(async () => {
      throw new Error("audit down");
    });
    api.listNodes = vi.fn(async () => {
      throw new Error("nodes down");
    });
    render(<App api={api} />);
    expect(await screen.findByText(/audit down/)).toBeInTheDocument();
    expect(screen.getByText(/nodes down/)).toBeInTheDocument();
    api.listAudit = realAudit;
    api.push({ type: "Audit", data: audit({ id: "x", created_at_ms: 9 }) } as UiServerMessage);
    await waitFor(() => expect(screen.queryByText(/audit down/)).toBeNull());
    expect(screen.getByText(/nodes down/)).toBeInTheDocument();
  });

  it("returns to the connect screen when the hub starts rejecting the token while the socket is down", async () => {
    const api = fakeApi();
    localStorage.setItem("crabeye.uiToken", "ce_ui_old");
    render(<App api={api} />);
    await screen.findByTestId("node-card-n-1");
    api.listNodes = vi.fn(async () => {
      throw Object.assign(new Error("HTTP 401"), { status: 401 });
    });
    api.drop();
    // With an injected API the app cannot swap to the connect screen, so check the
    // sign-out itself: the rejected token is dropped from storage.
    await waitFor(() => expect(localStorage.getItem("crabeye.uiToken")).toBeNull());
    expect(api.listNodes).toHaveBeenCalled();
  });

  it("clears a failed initial node load once the live Fleet arrives", async () => {
    const api = fakeApi();
    api.listNodes = vi.fn(async () => {
      throw new TypeError("Failed to fetch");
    });
    render(<App api={api} />);
    expect(await screen.findByText("Failed to fetch")).toBeInTheDocument();
    api.push({ type: "Fleet", data: { nodes: NODES } });
    await waitFor(() => expect(screen.queryByText("Failed to fetch")).toBeNull());
  });

  it("shows one banner per distinct message, without duplicate keys", async () => {
    const api = fakeApi();
    api.listNodes = vi.fn(async () => {
      throw new TypeError("Failed to fetch");
    });
    api.listAudit = vi.fn(async () => {
      throw new TypeError("Failed to fetch");
    });
    const err = vi.spyOn(console, "error").mockImplementation(() => {});
    render(<App api={api} />);
    await screen.findAllByText("Failed to fetch");
    expect(screen.getAllByText("Failed to fetch")).toHaveLength(1);
    expect(err.mock.calls.some((c) => String(c[0]).includes("same key"))).toBe(false);
    err.mockRestore();
  });

  it("hides page error banners while the hub is unreachable (the header already says so)", async () => {
    const api = fakeApi();
    render(<App api={api} />);
    await screen.findByTestId("node-card-n-1");
    api.drop();
    api.listAudit = vi.fn(async () => {
      throw new TypeError("Failed to fetch");
    });
    api.push({ type: "Audit", data: audit({ id: "y", created_at_ms: 9 }) } as UiServerMessage);
    await waitFor(() => expect(api.listAudit).toHaveBeenCalled());
    expect(screen.queryByText("Failed to fetch")).toBeNull();
  });

  it("disables Stop and marks the table as the last snapshot when the node is offline", async () => {
    const api = fakeApi();
    render(<App api={api} />);
    await screen.findByTestId("node-card-n-1");
    // Wait for the subscribe effect: it clears the snapshot, so an earlier push would be wiped.
    await waitFor(() => expect(api.subscribed).toEqual(["n-1"]));
    api.push({ type: "ProcessSnapshot", data: { node_id: "n-1", ts_unix_ms: 1, socket_visibility: "Full", processes: PROCESSES } });
    await screen.findByTestId("proc-row-6819");
    api.push({ type: "Fleet", data: { nodes: NODES.map((n) => ({ ...n, online: false })) } });
    const stop = within(await screen.findByTestId("proc-row-6819")).getByRole("button", { name: "Stop" });
    await waitFor(() => expect(stop).toBeDisabled());
    expect(screen.getByText(/last snapshot before the node went offline/)).toBeInTheDocument();
  });

  it("still shows hub HTTP errors (not network failures) while the socket is down", async () => {
    const api = fakeApi();
    render(<App api={api} />);
    await screen.findByTestId("node-card-n-1");
    api.listNodes = vi.fn(async () => {
      throw Object.assign(new Error("503 token store unavailable"), { status: 503 });
    });
    api.drop();
    expect(await screen.findByText("503 token store unavailable")).toBeInTheDocument();
  });

  it("disables Confirm in an open modal when the node goes offline", async () => {
    const api = fakeApi();
    render(<App api={api} />);
    await screen.findByTestId("node-card-n-1");
    await waitFor(() => expect(api.subscribed).toEqual(["n-1"]));
    api.push({ type: "ProcessSnapshot", data: { node_id: "n-1", ts_unix_ms: 1, socket_visibility: "Full", processes: PROCESSES } });
    fireEvent.click(within(await screen.findByTestId("proc-row-6819")).getByRole("button", { name: "Stop" }));
    api.push({ type: "Fleet", data: { nodes: NODES.map((n) => ({ ...n, online: false })) } });
    await waitFor(() => expect(screen.getByRole("button", { name: "Confirm & Dispatch" })).toBeDisabled());
  });

  it("disables Stop while the hub is unreachable", async () => {
    const api = fakeApi();
    render(<App api={api} />);
    await screen.findByTestId("node-card-n-1");
    await waitFor(() => expect(api.subscribed).toEqual(["n-1"]));
    api.push({ type: "ProcessSnapshot", data: { node_id: "n-1", ts_unix_ms: 1, socket_visibility: "Full", processes: PROCESSES } });
    const stop = within(await screen.findByTestId("proc-row-6819")).getByRole("button", { name: "Stop" });
    expect(stop).toBeEnabled();
    api.drop();
    await waitFor(() => expect(stop).toBeDisabled());
  });

  it("makes the page behind the modal inert and ignores a second Stop while one is in flight", async () => {
    const api = fakeApi();
    let release: (e: AuditEntry) => void = () => {};
    api.submitAction = vi.fn(() => new Promise<AuditEntry>((r) => (release = r)));
    render(<App api={api} />);
    await screen.findByTestId("node-card-n-1");
    await waitFor(() => expect(api.subscribed).toEqual(["n-1"]));
    api.push({ type: "ProcessSnapshot", data: { node_id: "n-1", ts_unix_ms: 1, socket_visibility: "Full", processes: PROCESSES } });
    fireEvent.click(within(await screen.findByTestId("proc-row-6819")).getByRole("button", { name: "Stop" }));
    expect(document.querySelector(".shell")).toHaveAttribute("inert");
    expect(document.querySelector("header.topbar")).toHaveAttribute("inert");
    fireEvent.change(screen.getByLabelText(/Audit reason/), { target: { value: "stop it" } });
    fireEvent.click(screen.getByRole("button", { name: "Confirm & Dispatch" }));
    // A click that still reaches another row's Stop must not re-target the open modal.
    const other = PROCESSES.find((p) => p.pid !== 6819 && !p.protected)!;
    fireEvent.click(within(screen.getByTestId(`proc-row-${other.pid}`)).getByRole("button", { name: "Stop" }));
    expect(screen.getByTestId("modal-meta")).toHaveTextContent("PID: 6819");
    await act(async () => release(audit({ id: "z", status: "succeeded", created_at_ms: 7 })));
    expect(screen.getByTestId("modal-meta")).toHaveTextContent("PID: 6819");
    fireEvent.click(screen.getByRole("button", { name: "Close" }));
    expect(document.querySelector(".shell")).not.toHaveAttribute("inert");
  });

  it("does not show a banner for a network failure seen by the socket-close probe", async () => {
    const api = fakeApi();
    render(<App api={api} />);
    await screen.findByTestId("node-card-n-1");
    api.listNodes = vi.fn(async () => {
      throw new TypeError("Failed to fetch");
    });
    api.drop();
    await waitFor(() => expect(api.listNodes).toHaveBeenCalled());
    api.reopen();
    expect(screen.queryByText("Failed to fetch")).toBeNull();
  });

  it("does not re-target an open modal before anything is sent", async () => {
    const api = fakeApi();
    render(<App api={api} />);
    await screen.findByTestId("node-card-n-1");
    await waitFor(() => expect(api.subscribed).toEqual(["n-1"]));
    api.push({ type: "ProcessSnapshot", data: { node_id: "n-1", ts_unix_ms: 1, socket_visibility: "Full", processes: PROCESSES } });
    fireEvent.click(within(await screen.findByTestId("proc-row-6819")).getByRole("button", { name: "Stop" }));
    const other = PROCESSES.find((p) => p.pid !== 6819 && !p.protected)!;
    fireEvent.click(within(screen.getByTestId(`proc-row-${other.pid}`)).getByRole("button", { name: "Stop" }));
    expect(screen.getByTestId("modal-meta")).toHaveTextContent("PID: 6819");
  });

  it("keeps the modal usable (never a locked page) when its node disappears from the fleet", async () => {
    const api = fakeApi();
    render(<App api={api} />);
    await screen.findByTestId("node-card-n-1");
    await waitFor(() => expect(api.subscribed).toEqual(["n-1"]));
    api.push({ type: "ProcessSnapshot", data: { node_id: "n-1", ts_unix_ms: 1, socket_visibility: "Full", processes: PROCESSES } });
    fireEvent.click(within(await screen.findByTestId("proc-row-6819")).getByRole("button", { name: "Stop" }));
    api.push({ type: "Fleet", data: { nodes: NODES.filter((n) => n.id !== "n-1") } });
    // Still the same modal, Confirm locked with a reason, and Cancel gets the page back.
    expect(screen.getByTestId("modal-meta")).toHaveTextContent("PID: 6819");
    expect(screen.getByTestId("modal-meta")).toHaveTextContent("Node: local-demo");
    expect(screen.getByRole("button", { name: "Confirm & Dispatch" })).toBeDisabled();
    expect(within(screen.getByRole("dialog")).getByText(/Node removed from the fleet/)).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Cancel" }));
    expect(screen.queryByRole("dialog")).toBeNull();
    expect(document.querySelector(".shell")).not.toHaveAttribute("inert");
    expect(document.querySelector("header.topbar")).not.toHaveAttribute("inert");
  });

  it("makes the audit drawer inert while the modal is open", async () => {
    const api = fakeApi();
    render(<App api={api} />);
    await screen.findByTestId("node-card-n-1");
    await waitFor(() => expect(api.subscribed).toEqual(["n-1"]));
    api.push({ type: "ProcessSnapshot", data: { node_id: "n-1", ts_unix_ms: 1, socket_visibility: "Full", processes: PROCESSES } });
    fireEvent.click(screen.getByRole("button", { name: /Audit Log/ }));
    fireEvent.click(within(await screen.findByTestId("proc-row-6819")).getByRole("button", { name: "Stop" }));
    expect(screen.getByTestId("audit-drawer")).toHaveAttribute("inert");
  });

  it("locks Confirm in an open modal when the hub socket drops", async () => {
    const api = fakeApi();
    render(<App api={api} />);
    await screen.findByTestId("node-card-n-1");
    await waitFor(() => expect(api.subscribed).toEqual(["n-1"]));
    api.push({ type: "ProcessSnapshot", data: { node_id: "n-1", ts_unix_ms: 1, socket_visibility: "Full", processes: PROCESSES } });
    fireEvent.click(within(await screen.findByTestId("proc-row-6819")).getByRole("button", { name: "Stop" }));
    fireEvent.change(screen.getByLabelText(/Audit reason/), { target: { value: "stop it" } });
    expect(screen.getByRole("button", { name: "Confirm & Dispatch" })).toBeEnabled();
    api.drop();
    expect(screen.getByRole("button", { name: "Confirm & Dispatch" })).toBeDisabled();
    expect(within(screen.getByRole("dialog")).getByText(/Hub unreachable: nothing can be sent right now/)).toBeInTheDocument();
  });

  it("says the fleet could not be loaded (not 'no nodes enrolled') when the node list fails", async () => {
    const api = fakeApi();
    api.listNodes = vi.fn(async () => {
      throw Object.assign(new Error("500 could not read the fleet"), { status: 500 });
    });
    api.connect = vi.fn(() => ({ subscribe: () => {}, unsubscribe: () => {}, subscribeTopic: () => {}, unsubscribeTopic: () => {}, refreshSmart: () => {}, close: () => {} }));
    render(<App api={api} />);
    expect(await screen.findByText(/Could not load the fleet from the hub/)).toBeInTheDocument();
    expect(screen.queryByText(/No nodes enrolled yet/)).toBeNull();
  });

  it("re-subscribes when another node is selected", async () => {
    const api = fakeApi();
    render(<App api={api} />);
    await screen.findByTestId("node-card-n-2");
    await waitFor(() => expect(api.subscribed).toEqual(["n-1"]));
    fireEvent.click(screen.getByTestId("node-card-n-2"));
    await waitFor(() => expect(api.subscribed).toEqual(["n-2"]));
  });

  it("refreshes the audit list when the hub pushes an audit event", async () => {
    const api = fakeApi();
    render(<App api={api} />);
    await screen.findByTestId("node-card-n-1");
    const calls = vi.mocked(api.listAudit).mock.calls.length;
    api.push({ type: "Audit", data: audit({ id: "pushed", created_at_ms: 9, status: "pending" }) });
    await waitFor(() => expect(vi.mocked(api.listAudit).mock.calls.length).toBeGreaterThan(calls));
  });
});
