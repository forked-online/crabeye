import { fireEvent, render, screen, within } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import { audit, cid, CONTAINERS, pendingChange, PROCESSES, STACKS, UNITS } from "../test/fixtures";
import { ActionConfirmModal, type ConfirmTarget } from "./ActionConfirmModal";

const sleep = PROCESSES.find((p) => p.pid === 6819)!;
const sshd = PROCESSES.find((p) => p.pid === 812)!;
const P_SLEEP: ConfirmTarget = { kind: "process", process: sleep };
const P_SSHD: ConfirmTarget = { kind: "process", process: sshd };

/** The operator types an audit reason (the field starts empty). */
function fillReason(text = "demo: stop the disposable sleep") {
  fireEvent.change(screen.getByLabelText(/Audit reason/), { target: { value: text } });
}

describe("ActionConfirmModal", () => {
  it("shows node, PID, start_time_ticks, user and command before anything is sent", () => {
    render(<ActionConfirmModal nodeName="local-demo" target={P_SLEEP} busy={false} outcome={null} onConfirm={() => {}} onClose={() => {}} />);
    const meta = screen.getByTestId("modal-meta");
    expect(meta).toHaveTextContent("Node: local-demo");
    expect(meta).toHaveTextContent("PID: 6819 (start_time_ticks=244910)");
    expect(meta).toHaveTextContent("User: demo");
    expect(meta).toHaveTextContent("Cmd: sleep 300");
    expect(screen.getByRole("dialog")).toHaveAccessibleName("Confirm Process Signal");
  });

  it("dispatches the chosen signal and audit reason only on explicit confirmation", () => {
    const onConfirm = vi.fn();
    render(<ActionConfirmModal nodeName="local-demo" target={P_SLEEP} busy={false} outcome={null} onConfirm={onConfirm} onClose={() => {}} />);
    fireEvent.change(screen.getByLabelText("Signal"), { target: { value: "SIGKILL" } });
    fireEvent.change(screen.getByLabelText(/Audit reason/), { target: { value: "  stop the demo target  " } });
    expect(onConfirm).not.toHaveBeenCalled();
    fireEvent.click(screen.getByRole("button", { name: "Confirm & Dispatch" }));
    expect(onConfirm).toHaveBeenCalledWith({
      request: { kind: "SignalProcess", pid: 6819, start_time_ticks: 244910, signal: "SIGKILL" },
      reason: "stop the demo target",
    });
  });

  it("starts with an empty reason, shows the old default as a placeholder, and requires a reason", () => {
    render(<ActionConfirmModal nodeName="n" target={P_SLEEP} busy={false} outcome={null} onConfirm={() => {}} onClose={() => {}} />);
    const input = screen.getByLabelText(/Audit reason/);
    expect(input).toHaveValue("");
    expect(input).toHaveAttribute("placeholder", "Demo: stop disposable worker process");
    expect(input).toBeRequired();
    expect(screen.getByRole("button", { name: "Confirm & Dispatch" })).toBeDisabled();
    fireEvent.change(input, { target: { value: "   " } });
    expect(screen.getByRole("button", { name: "Confirm & Dispatch" })).toBeDisabled();
    fireEvent.change(input, { target: { value: "x" } });
    expect(screen.getByRole("button", { name: "Confirm & Dispatch" })).toBeEnabled();
  });

  it("disables dispatch for protected processes", () => {
    render(<ActionConfirmModal nodeName="n" target={P_SSHD} busy={false} outcome={null} onConfirm={() => {}} onClose={() => {}} />);
    expect(screen.getByRole("button", { name: "Confirm & Dispatch" })).toBeDisabled();
    expect(screen.getByText(/protected/i, { selector: ".prot-note" })).toBeInTheDocument();
  });

  it("disables while busy and shows the audited outcome", () => {
    const { rerender } = render(<ActionConfirmModal nodeName="n" target={P_SLEEP} busy outcome={null} onConfirm={() => {}} onClose={() => {}} />);
    expect(screen.getByRole("button", { name: /Dispatching/ })).toBeDisabled();
    rerender(
      <ActionConfirmModal
        nodeName="n"
        target={P_SLEEP}
        busy={false}
        outcome={audit({ status: "succeeded", result_message: "SIGTERM delivered to pid 6819 (sleep)" })}
        onConfirm={() => {}}
        onClose={() => {}}
      />,
    );
    expect(screen.getByTestId("modal-outcome")).toHaveTextContent("SUCCEEDED");
    expect(screen.getByTestId("modal-outcome")).toHaveTextContent("SIGTERM delivered to pid 6819 (sleep)");
  });

  it("cancels without dispatching", () => {
    const onClose = vi.fn();
    const onConfirm = vi.fn();
    render(<ActionConfirmModal nodeName="n" target={P_SLEEP} busy={false} outcome={null} onConfirm={onConfirm} onClose={onClose} />);
    fireEvent.click(screen.getByRole("button", { name: "Cancel" }));
    expect(onClose).toHaveBeenCalled();
    expect(onConfirm).not.toHaveBeenCalled();
  });

  it("closes on Escape and on a backdrop click, but not while dispatching", () => {
    const onClose = vi.fn();
    const { rerender } = render(<ActionConfirmModal nodeName="n" target={P_SLEEP} busy={false} outcome={null} onConfirm={() => {}} onClose={onClose} />);
    fireEvent.keyDown(document, { key: "Escape" });
    expect(onClose).toHaveBeenCalledTimes(1);
    // A real backdrop click is a press and release on the backdrop.
    fireEvent.mouseDown(screen.getByTestId("modal-backdrop"));
    fireEvent.mouseUp(screen.getByTestId("modal-backdrop"));
    fireEvent.click(screen.getByTestId("modal-backdrop"));
    expect(onClose).toHaveBeenCalledTimes(2);
    // A click inside the dialog is not a backdrop click.
    fireEvent.click(screen.getByRole("dialog"));
    expect(onClose).toHaveBeenCalledTimes(2);
    rerender(<ActionConfirmModal nodeName="n" target={P_SLEEP} busy outcome={null} onConfirm={() => {}} onClose={onClose} />);
    fireEvent.keyDown(document, { key: "Escape" });
    fireEvent.mouseDown(screen.getByTestId("modal-backdrop"));
    fireEvent.mouseUp(screen.getByTestId("modal-backdrop"));
    fireEvent.click(screen.getByTestId("modal-backdrop"));
    expect(onClose).toHaveBeenCalledTimes(2);
  });

  it("moves focus into the dialog when it opens", () => {
    render(<ActionConfirmModal nodeName="n" target={P_SLEEP} busy={false} outcome={null} onConfirm={() => {}} onClose={() => {}} />);
    expect(screen.getByRole("dialog")).toContainElement(document.activeElement as HTMLElement);
  });

  it("swallows Escape so an open drawer underneath stays open, even while dispatching", () => {
    const drawerEsc = vi.fn();
    const onDocKey = (e: KeyboardEvent) => {
      if (e.key === "Escape" && !e.defaultPrevented) drawerEsc();
    };
    document.addEventListener("keydown", onDocKey);
    const onClose = vi.fn();
    const { rerender } = render(<ActionConfirmModal nodeName="n" target={P_SLEEP} busy={false} outcome={null} onConfirm={() => {}} onClose={onClose} />);
    fireEvent.keyDown(document, { key: "Escape" });
    expect(onClose).toHaveBeenCalledTimes(1);
    rerender(<ActionConfirmModal nodeName="n" target={P_SLEEP} busy outcome={null} onConfirm={() => {}} onClose={onClose} />);
    fireEvent.keyDown(document, { key: "Escape" });
    expect(onClose).toHaveBeenCalledTimes(1);
    expect(drawerEsc).not.toHaveBeenCalled();
    document.removeEventListener("keydown", onDocKey);
  });

  it("does not close when a text selection drag ends on the backdrop", () => {
    const onClose = vi.fn();
    render(<ActionConfirmModal nodeName="n" target={P_SLEEP} busy={false} outcome={null} onConfirm={() => {}} onClose={onClose} />);
    const backdrop = screen.getByTestId("modal-backdrop");
    fireEvent.mouseDown(screen.getByLabelText(/Audit reason/));
    fireEvent.mouseUp(backdrop);
    fireEvent.click(backdrop);
    expect(onClose).not.toHaveBeenCalled();
    fireEvent.mouseDown(backdrop);
    fireEvent.mouseUp(backdrop);
    fireEvent.click(backdrop);
    expect(onClose).toHaveBeenCalledTimes(1);
  });

  it("traps Tab inside the dialog and returns focus to the opener on close", () => {
    const opener = document.createElement("button");
    opener.textContent = "Stop";
    document.body.appendChild(opener);
    opener.focus();
    const { unmount } = render(<ActionConfirmModal nodeName="n" target={P_SLEEP} busy={false} outcome={null} onConfirm={() => {}} onClose={() => {}} />);
    fillReason();
    const dialog = screen.getByRole("dialog");
    const confirm = screen.getByRole("button", { name: "Confirm & Dispatch" });
    confirm.focus();
    fireEvent.keyDown(document, { key: "Tab" });
    expect(dialog).toContainElement(document.activeElement as HTMLElement);
    expect(document.activeElement).toBe(screen.getByLabelText("Signal"));
    fireEvent.keyDown(document, { key: "Tab", shiftKey: true });
    expect(document.activeElement).toBe(confirm);
    unmount();
    expect(document.activeElement).toBe(opener);
    opener.remove();
  });

  it("shows the dispatch error it is given inside the dialog and lets the operator retry", () => {
    render(<ActionConfirmModal nodeName="n" target={P_SLEEP} busy={false} outcome={null} error="No reply from the hub (Failed to fetch)." onConfirm={() => {}} onClose={() => {}} />);
    fillReason();
    expect(within(screen.getByRole("dialog")).getByRole("alert")).toHaveTextContent("No reply from the hub (Failed to fetch).");
    expect(screen.getByRole("button", { name: "Confirm & Dispatch" })).toBeEnabled();
  });

  it("does not close when a press starts on the backdrop but is released inside the dialog", () => {
    const onClose = vi.fn();
    render(<ActionConfirmModal nodeName="n" target={P_SLEEP} busy={false} outcome={null} onConfirm={() => {}} onClose={onClose} />);
    const backdrop = screen.getByTestId("modal-backdrop");
    fireEvent.mouseDown(backdrop);
    fireEvent.mouseUp(screen.getByRole("dialog"));
    fireEvent.click(backdrop);
    expect(onClose).not.toHaveBeenCalled();
  });

  it("ignores Escape that is part of IME composition", () => {
    const onClose = vi.fn();
    render(<ActionConfirmModal nodeName="n" target={P_SLEEP} busy={false} outcome={null} onConfirm={() => {}} onClose={onClose} />);
    fireEvent.keyDown(document, { key: "Escape", isComposing: true });
    expect(onClose).not.toHaveBeenCalled();
  });

  it("moves focus to Close when the outcome arrives and announces it", () => {
    const { rerender } = render(<ActionConfirmModal nodeName="n" target={P_SLEEP} busy outcome={null} onConfirm={() => {}} onClose={() => {}} />);
    rerender(<ActionConfirmModal nodeName="n" target={P_SLEEP} busy={false} outcome={audit({ status: "succeeded", result_message: "SIGTERM delivered" })} onConfirm={() => {}} onClose={() => {}} />);
    expect(document.activeElement).toBe(screen.getByRole("button", { name: "Close" }));
    expect(screen.getByTestId("modal-outcome")).toHaveAttribute("role", "status");
  });

  it("puts focus back on Confirm after a failed dispatch so the operator can retry", () => {
    const { rerender } = render(<ActionConfirmModal nodeName="n" target={P_SLEEP} busy={false} outcome={null} onConfirm={() => {}} onClose={() => {}} />);
    fillReason();
    rerender(<ActionConfirmModal nodeName="n" target={P_SLEEP} busy outcome={null} onConfirm={() => {}} onClose={() => {}} />);
    (document.activeElement as HTMLElement | null)?.blur();
    rerender(<ActionConfirmModal nodeName="n" target={P_SLEEP} busy={false} outcome={null} error="No reply" onConfirm={() => {}} onClose={() => {}} />);
    expect(document.activeElement).toBe(screen.getByRole("button", { name: "Confirm & Dispatch" }));
  });

  it("falls back to the given element when the opener is gone after close", () => {
    const opener = document.createElement("button");
    const fallback = document.createElement("input");
    document.body.append(opener, fallback);
    opener.focus();
    const { unmount } = render(<ActionConfirmModal nodeName="n" target={P_SLEEP} busy={false} outcome={null} focusFallback={() => fallback} onConfirm={() => {}} onClose={() => {}} />);
    opener.remove(); // the stopped process's row (and its Stop button) left the table
    unmount();
    expect(document.activeElement).toBe(fallback);
    fallback.remove();
  });

  it("disables Cancel while a dispatch is in flight (it could not abort it)", () => {
    render(<ActionConfirmModal nodeName="n" target={P_SLEEP} busy outcome={null} onConfirm={() => {}} onClose={() => {}} />);
    expect(screen.getByRole("button", { name: "Cancel" })).toBeDisabled();
  });

  it("disables Confirm with a note when the node or hub became unavailable while the modal was open", () => {
    render(<ActionConfirmModal nodeName="n" target={P_SLEEP} busy={false} outcome={null} unavailableReason="Node offline" onConfirm={() => {}} onClose={() => {}} />);
    expect(screen.getByRole("button", { name: "Confirm & Dispatch" })).toBeDisabled();
    expect(within(screen.getByRole("dialog")).getByText(/Node offline: nothing can be sent right now/)).toBeInTheDocument();
  });

  it("wraps Shift+Tab to the last control even when focus is parked on the dialog itself", () => {
    render(<ActionConfirmModal nodeName="n" target={P_SLEEP} busy={false} outcome={null} onConfirm={() => {}} onClose={() => {}} />);
    fillReason();
    const dialog = screen.getByRole("dialog");
    dialog.focus();
    expect(document.activeElement).toBe(dialog);
    fireEvent.keyDown(document, { key: "Tab", shiftKey: true });
    expect(document.activeElement).toBe(screen.getByRole("button", { name: "Confirm & Dispatch" }));
    dialog.focus();
    fireEvent.keyDown(document, { key: "Tab" });
    expect(document.activeElement).toBe(screen.getByLabelText("Signal"));
  });

  it("locks the form while a dispatch is in flight", () => {
    render(<ActionConfirmModal nodeName="n" target={P_SLEEP} busy outcome={null} onConfirm={() => {}} onClose={() => {}} />);
    expect(screen.getByLabelText("Signal")).toBeDisabled();
    expect(screen.getByLabelText(/Audit reason/)).toBeDisabled();
    expect(screen.getByRole("dialog")).toHaveAttribute("aria-busy", "true");
  });

  it("moves focus from the parked dialog back to Confirm after a failed dispatch", () => {
    const { rerender } = render(<ActionConfirmModal nodeName="n" target={P_SLEEP} busy={false} outcome={null} onConfirm={() => {}} onClose={() => {}} />);
    fillReason();
    rerender(<ActionConfirmModal nodeName="n" target={P_SLEEP} busy outcome={null} onConfirm={() => {}} onClose={() => {}} />);
    screen.getByRole("dialog").focus();
    rerender(<ActionConfirmModal nodeName="n" target={P_SLEEP} busy={false} outcome={null} error="No reply" onConfirm={() => {}} onClose={() => {}} />);
    expect(document.activeElement).toBe(screen.getByRole("button", { name: "Confirm & Dispatch" }));
  });

  it("moves focus to Cancel when Confirm is disabled because the node went away", () => {
    const { rerender } = render(<ActionConfirmModal nodeName="n" target={P_SLEEP} busy={false} outcome={null} onConfirm={() => {}} onClose={() => {}} />);
    fillReason();
    screen.getByRole("button", { name: "Confirm & Dispatch" }).focus();
    rerender(<ActionConfirmModal nodeName="n" target={P_SLEEP} busy={false} outcome={null} unavailableReason="Node offline" onConfirm={() => {}} onClose={() => {}} />);
    expect(document.activeElement).toBe(screen.getByRole("button", { name: "Cancel" }));
  });

  it("falls back when the opener still exists but is disabled", () => {
    const opener = document.createElement("button");
    const fallback = document.createElement("input");
    document.body.append(opener, fallback);
    opener.focus();
    const { unmount } = render(<ActionConfirmModal nodeName="n" target={P_SLEEP} busy={false} outcome={null} focusFallback={() => fallback} onConfirm={() => {}} onClose={() => {}} />);
    opener.disabled = true; // e.g. Stop disabled because the node went offline
    unmount();
    expect(document.activeElement).toBe(fallback);
    opener.remove();
    fallback.remove();
  });

  it("keeps Tab and Shift+Tab on the dialog while every control is locked for a dispatch", () => {
    render(<ActionConfirmModal nodeName="n" target={P_SLEEP} busy outcome={null} onConfirm={() => {}} onClose={() => {}} />);
    const dialog = screen.getByRole("dialog");
    expect(document.activeElement).toBe(dialog);
    expect(fireEvent.keyDown(document, { key: "Tab" })).toBe(false); // default prevented
    expect(document.activeElement).toBe(dialog);
    expect(fireEvent.keyDown(document, { key: "Tab", shiftKey: true })).toBe(false);
    expect(document.activeElement).toBe(dialog);
  });

  it("puts focus back on the dialog when Tab is pressed after focus was lost while dispatching", () => {
    render(<ActionConfirmModal nodeName="n" target={P_SLEEP} busy outcome={null} onConfirm={() => {}} onClose={() => {}} />);
    (document.activeElement as HTMLElement | null)?.blur();
    expect(document.activeElement).toBe(document.body);
    fireEvent.keyDown(document, { key: "Tab" });
    expect(document.activeElement).toBe(screen.getByRole("dialog"));
  });

  it("keeps focus where it is on a backdrop press while dispatching", () => {
    render(<ActionConfirmModal nodeName="n" target={P_SLEEP} busy outcome={null} onConfirm={() => {}} onClose={() => {}} />);
    expect(fireEvent.mouseDown(screen.getByTestId("modal-backdrop"))).toBe(false); // default prevented
  });

});

describe("ActionConfirmModal for Phase 2 targets", () => {
  const nginx = UNITS.find((u) => u.name === "nginx.service")!;
  const sshdUnit = UNITS.find((u) => u.name === "sshd.service")!;
  const orca = UNITS.find((u) => u.name === "orca.service")!;
  const web = CONTAINERS.find((c) => c.name === "blog-web-1")!;
  const hub = CONTAINERS.find((c) => c.name === "crabeye-hub")!;
  const monitoring = STACKS.find((s) => s.project === "monitoring")!;
  const monitoringMembers = CONTAINERS.filter((c) => c.compose_project === "monitoring");

  it("confirms a unit action with an empty reason field, a placeholder, and no signal choice", () => {
    const onConfirm = vi.fn();
    render(<ActionConfirmModal nodeName="vps-showcase" target={{ kind: "unit", unit: nginx, action: "restart" }} busy={false} outcome={null} onConfirm={onConfirm} onClose={() => {}} />);
    expect(screen.getByRole("dialog")).toHaveAccessibleName("Confirm Unit Restart");
    expect(screen.queryByLabelText("Signal")).toBeNull();
    const meta = screen.getByTestId("modal-meta");
    expect(meta).toHaveTextContent("Node: vps-showcase");
    expect(meta).toHaveTextContent("Unit: nginx.service (system)");
    expect(meta).toHaveTextContent("State: active (running)");
    const input = screen.getByLabelText(/Audit reason/);
    expect(input).toHaveValue("");
    expect(input.getAttribute("placeholder")).toMatch(/restart nginx\.service/);
    expect(screen.getByRole("button", { name: "Confirm & Dispatch" })).toBeDisabled();
    fireEvent.change(input, { target: { value: " reload config " } });
    fireEvent.click(screen.getByRole("button", { name: "Confirm & Dispatch" }));
    expect(onConfirm).toHaveBeenCalledWith({
      request: { kind: "SystemdUnit", unit: { scope: { kind: "System" }, name: "nginx.service" }, action: "restart" },
      reason: "reload config",
    });
  });

  it("refuses Stop and Restart of a protected unit with its reason, but allows Start", () => {
    const { unmount } = render(<ActionConfirmModal nodeName="n" target={{ kind: "unit", unit: sshdUnit, action: "stop" }} busy={false} outcome={null} onConfirm={() => {}} onClose={() => {}} />);
    fillReason();
    expect(screen.getByRole("button", { name: "Confirm & Dispatch" })).toBeDisabled();
    expect(screen.getByText(/remote access: stopping it could lock you out/, { selector: ".prot-note" })).toBeInTheDocument();
    unmount();
    render(<ActionConfirmModal nodeName="n" target={{ kind: "unit", unit: sshdUnit, action: "start" }} busy={false} outcome={null} onConfirm={() => {}} onClose={() => {}} />);
    fillReason();
    expect(screen.getByRole("button", { name: "Confirm & Dispatch" })).toBeEnabled();
  });

  it("refuses every action on a read-only scope", () => {
    render(
      <ActionConfirmModal nodeName="n" target={{ kind: "unit", unit: orca, action: "start", readOnly: "read-only: uid 1001 bus" }} busy={false} outcome={null} onConfirm={() => {}} onClose={() => {}} />,
    );
    fillReason();
    expect(screen.getByRole("button", { name: "Confirm & Dispatch" })).toBeDisabled();
    expect(screen.getByText(/read-only: uid 1001 bus/, { selector: ".prot-note" })).toBeInTheDocument();
    expect(screen.getByTestId("modal-meta")).toHaveTextContent("Unit: orca.service (user uid 1001)");
  });

  it("confirms a container action with the full id and the name the operator saw", () => {
    const onConfirm = vi.fn();
    render(<ActionConfirmModal nodeName="n" target={{ kind: "container", container: web, action: "stop" }} busy={false} outcome={null} onConfirm={onConfirm} onClose={() => {}} />);
    expect(screen.getByRole("dialog")).toHaveAccessibleName("Confirm Container Stop");
    expect(screen.getByTestId("modal-meta")).toHaveTextContent(`Container: blog-web-1 (${cid(1).slice(0, 12)})`);
    expect(screen.getByTestId("modal-meta")).toHaveTextContent("Image: nginx:1.27");
    fillReason("rotate");
    fireEvent.click(screen.getByRole("button", { name: "Confirm & Dispatch" }));
    expect(onConfirm).toHaveBeenCalledWith({ request: { kind: "DockerContainer", id: cid(1), name: "blog-web-1", action: "stop" }, reason: "rotate" });
  });

  it("refuses Stop/Restart of a protected container and allows Start", () => {
    const { unmount } = render(<ActionConfirmModal nodeName="n" target={{ kind: "container", container: hub, action: "restart" }} busy={false} outcome={null} onConfirm={() => {}} onClose={() => {}} />);
    fillReason();
    expect(screen.getByRole("button", { name: "Confirm & Dispatch" })).toBeDisabled();
    expect(screen.getByText(/crabeye-\* containers are protected/, { selector: ".prot-note" })).toBeInTheDocument();
    unmount();
    render(<ActionConfirmModal nodeName="n" target={{ kind: "container", container: hub, action: "start" }} busy={false} outcome={null} onConfirm={() => {}} onClose={() => {}} />);
    fillReason();
    expect(screen.getByRole("button", { name: "Confirm & Dispatch" })).toBeEnabled();
  });

  it("confirms a stack restart, naming the members that restart and the protected ones that are skipped", () => {
    const onConfirm = vi.fn();
    render(
      <ActionConfirmModal nodeName="n" target={{ kind: "stack", stack: monitoring, members: monitoringMembers }} busy={false} outcome={null} onConfirm={onConfirm} onClose={() => {}} />,
    );
    expect(screen.getByRole("dialog")).toHaveAccessibleName("Confirm Stack Restart");
    const meta = screen.getByTestId("modal-meta");
    expect(meta).toHaveTextContent("Stack: monitoring");
    expect(meta).toHaveTextContent("Restarts one at a time: monitoring-grafana-1");
    expect(meta).toHaveTextContent("Skipped (protected): monitoring-node-exporter-1");
    expect(screen.getByText(/1 protected container will be skipped/)).toBeInTheDocument();
    fillReason("new dashboards");
    fireEvent.click(screen.getByRole("button", { name: "Confirm & Dispatch" }));
    expect(onConfirm).toHaveBeenCalledWith({ request: { kind: "DockerStackRestart", project: "monitoring" }, reason: "new dashboards" });
  });

  it("refuses a stack whose members are all protected", () => {
    const guard = CONTAINERS.find((c) => c.name === "monitoring-node-exporter-1")!;
    render(
      <ActionConfirmModal
        nodeName="n"
        target={{ kind: "stack", stack: { ...monitoring, container_ids: [guard.id], total: 1, running: 1 }, members: [guard] }}
        busy={false}
        outcome={null}
        onConfirm={() => {}}
        onClose={() => {}}
      />,
    );
    fillReason();
    expect(screen.getByRole("button", { name: "Confirm & Dispatch" })).toBeDisabled();
    expect(screen.getByText(/every member is protected/i, { selector: ".prot-note" })).toBeInTheDocument();
  });

  it("shows a stack restart report in the outcome", () => {
    render(
      <ActionConfirmModal
        nodeName="n"
        target={{ kind: "stack", stack: monitoring, members: monitoringMembers }}
        busy={false}
        outcome={audit({
          status: "failed",
          result_message: "restarted 1, skipped 1 protected, 1 failed",
          target: { kind: "DockerStackRestart", project: "monitoring" },
          report: {
            kind: "StackRestart",
            project: "monitoring",
            restarted: [{ id: cid(4), name: "monitoring-grafana-1" }],
            skipped_protected: [{ id: cid(3), name: "monitoring-node-exporter-1" }],
            failed: [{ id: cid(7), name: "monitoring-prometheus-1", error: "404 no such container" }],
          },
        })}
        onConfirm={() => {}}
        onClose={() => {}}
      />,
    );
    const report = within(screen.getByTestId("modal-outcome")).getByTestId("stack-report");
    expect(report).toHaveTextContent("Restarted (1)");
    expect(report).toHaveTextContent("monitoring-grafana-1");
    expect(report).toHaveTextContent("Skipped, protected (1)");
    expect(report).toHaveTextContent("monitoring-node-exporter-1");
    expect(report).toHaveTextContent("Failed (1)");
    expect(report).toHaveTextContent("monitoring-prometheus-1: 404 no such container");
  });

  // ---- round 1 (G3-L3, G3-L5) ----

  it("after a failed unit action, offers the unit's logs", () => {
    const onOpenLogs = vi.fn();
    const target: ConfirmTarget = { kind: "unit", unit: UNITS.find((u) => u.name === "certbot.service")!, action: "start" };
    const failed = audit({ id: "f", status: "failed", result_message: "start system/certbot.service: job result 'failed'", target: { kind: "SystemdUnit", unit: { scope: { kind: "System" }, name: "certbot.service" }, action: "start" } });
    const { rerender } = render(<ActionConfirmModal nodeName="vps" target={target} busy={false} outcome={failed} onOpenLogs={onOpenLogs} onConfirm={() => {}} onClose={() => {}} />);
    const hint = screen.getByTestId("outcome-logs-hint");
    expect(hint).toHaveTextContent("Open the unit's logs for details.");
    fireEvent.click(within(hint).getByRole("button", { name: "Open logs" }));
    expect(onOpenLogs).toHaveBeenCalledTimes(1);
    // Not on success, and not for a process.
    rerender(<ActionConfirmModal nodeName="vps" target={target} busy={false} outcome={{ ...failed, status: "succeeded" }} onOpenLogs={onOpenLogs} onConfirm={() => {}} onClose={() => {}} />);
    expect(screen.queryByTestId("outcome-logs-hint")).toBeNull();
    rerender(<ActionConfirmModal nodeName="vps" target={P_SLEEP} busy={false} outcome={failed} onOpenLogs={onOpenLogs} onConfirm={() => {}} onClose={() => {}} />);
    expect(screen.queryByTestId("outcome-logs-hint")).toBeNull();
  });

  it("keeps unit, container and stack reason placeholders short enough for a phone", () => {
    const unit: ConfirmTarget = { kind: "unit", unit: UNITS[0]!, action: "restart" };
    const { rerender } = render(<ActionConfirmModal nodeName="vps" target={unit} busy={false} outcome={null} onConfirm={() => {}} onClose={() => {}} />);
    const ph = () => screen.getByLabelText(/Audit reason/).getAttribute("placeholder") ?? "";
    expect(ph()).toBe("Why restart nginx.service?");
    rerender(<ActionConfirmModal nodeName="vps" target={{ kind: "container", container: CONTAINERS[0]!, action: "stop" }} busy={false} outcome={null} onConfirm={() => {}} onClose={() => {}} />);
    expect(ph().length).toBeLessThanOrEqual(36);
    rerender(<ActionConfirmModal nodeName="vps" target={{ kind: "stack", stack: STACKS[0]!, members: [] }} busy={false} outcome={null} onConfirm={() => {}} onClose={() => {}} />);
    expect(ph()).toMatch(/^Why restart the \S+ stack\?$/);
  });

  it("confirms a security action from its own target: meta, required reason, the request as given", () => {
    const onConfirm = vi.fn();
    const t: ConfirmTarget = {
      kind: "security",
      title: "Confirm Ban",
      request: { kind: "BanIp", jail: "sshd", ip: "203.0.113.9" },
      meta: ["Jail: sshd", "Address: 203.0.113.9"],
      placeholder: "Why ban 203.0.113.9?",
    };
    render(<ActionConfirmModal nodeName="vps-showcase" target={t} busy={false} outcome={null} onConfirm={onConfirm} onClose={() => {}} />);
    expect(screen.getByRole("dialog")).toHaveAccessibleName("Confirm Ban");
    expect(screen.getByTestId("modal-meta")).toHaveTextContent("Node: vps-showcase");
    expect(screen.getByTestId("modal-meta")).toHaveTextContent("Address: 203.0.113.9");
    expect(screen.getByRole("button", { name: "Confirm & Dispatch" })).toBeDisabled();
    fillReason("brute force from this address");
    fireEvent.click(screen.getByRole("button", { name: "Confirm & Dispatch" }));
    expect(onConfirm).toHaveBeenCalledWith({ request: { kind: "BanIp", jail: "sshd", ip: "203.0.113.9" }, reason: "brute force from this address" });
  });

  it("warns that a firewall change rolls back unless confirmed, and refuses a blocked one", () => {
    const t: ConfirmTarget = {
      kind: "security",
      firewall: true,
      title: "Confirm Firewall Change",
      request: { kind: "FirewallChange", change: { op: "SetDefaultIncoming", policy: "deny" } },
      meta: ["Change: default incoming deny"],
      placeholder: "Why?",
      blocked: "default deny incoming needs an allow rule for SSH (22/tcp from anywhere) first",
    };
    render(<ActionConfirmModal nodeName="vps-showcase" target={t} busy={false} outcome={null} onConfirm={() => {}} onClose={() => {}} />);
    expect(screen.getByRole("dialog")).toHaveTextContent(/rolls back automatically unless you confirm connectivity/);
    expect(screen.getByRole("dialog")).toHaveTextContent(/needs an allow rule for SSH/);
    fillReason("tighten");
    expect(screen.getByRole("button", { name: "Confirm & Dispatch" })).toBeDisabled();
  });

  it("prefills the reason for Confirm connectivity, focuses Confirm, and shows the time left live", () => {
    const onConfirm = vi.fn();
    const pending = pendingChange({ remaining_ms: 7_000 });
    const t: ConfirmTarget = {
      kind: "security",
      title: "Confirm Connectivity",
      request: { kind: "ConfirmFirewallChange", change_id: pending.change_id },
      meta: ["Change: add 'allow proto tcp from any to any port 8443'"],
      placeholder: "Why keep it?",
      prefillReason: "Connectivity verified from the Crabeye UI",
      countdown: { pending, receivedAt: Date.now() },
    };
    render(<ActionConfirmModal nodeName="vps-showcase" target={t} busy={false} outcome={null} onConfirm={onConfirm} onClose={() => {}} />);
    expect(screen.getByLabelText(/Audit reason/)).toHaveValue("Connectivity verified from the Crabeye UI");
    // Confirm/Rollback explain the switch itself, not the protected-address guards.
    expect(screen.getByRole("dialog")).toHaveTextContent(/If neither reaches the agent in time, the agent rolls back on its own/);
    expect(screen.getByRole("dialog")).not.toHaveTextContent(/protected addresses/);
    expect(screen.getByRole("button", { name: "Confirm & Dispatch" })).toHaveFocus();
    expect(screen.getByTestId("modal-countdown")).toHaveTextContent("0:07");
    fireEvent.click(screen.getByRole("button", { name: "Confirm & Dispatch" }));
    expect(onConfirm).toHaveBeenCalledWith({ request: { kind: "ConfirmFirewallChange", change_id: pending.change_id }, reason: "Connectivity verified from the Crabeye UI" });
  });

  it("renders a firewall resolution report in the outcome", () => {
    const change = { op: "AddRule" as const, rule: { action: "allow" as const, proto: "tcp" as const, port: { start: 8443, end: 8443 }, source: null, interface: null } };
    const t: ConfirmTarget = { kind: "security", title: "Confirm Rollback", request: { kind: "RollbackFirewallChange", change_id: "c" }, meta: [], placeholder: "" };
    render(
      <ActionConfirmModal
        nodeName="n"
        target={t}
        busy={false}
        outcome={audit({ status: "failed", result_message: "too late: the change was already confirmed", report: { kind: "FirewallResolution", change_id: "c", change, outcome: "confirmed", message: "confirmed", finished_at_ms: 1 } })}
        onConfirm={() => {}}
        onClose={() => {}}
      />,
    );
    expect(screen.getByTestId("modal-outcome")).toHaveTextContent("too late: the change was already confirmed");
    expect(screen.getByTestId("fw-report")).toHaveTextContent(/Confirmed: the change stays/);
  });
});
