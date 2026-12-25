import { fireEvent, render, screen, within } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import { audit, PROCESSES } from "../test/fixtures";
import { ActionConfirmModal } from "./ActionConfirmModal";

const sleep = PROCESSES.find((p) => p.pid === 6819)!;
const sshd = PROCESSES.find((p) => p.pid === 812)!;

describe("ActionConfirmModal", () => {
  it("shows node, PID, start_time_ticks, user and command before anything is sent", () => {
    render(<ActionConfirmModal nodeName="local-demo" process={sleep} busy={false} outcome={null} onConfirm={() => {}} onClose={() => {}} />);
    const meta = screen.getByTestId("modal-meta");
    expect(meta).toHaveTextContent("Node: local-demo");
    expect(meta).toHaveTextContent("PID: 6819 (start_time_ticks=244910)");
    expect(meta).toHaveTextContent("User: demo");
    expect(meta).toHaveTextContent("Cmd: sleep 300");
    expect(screen.getByRole("dialog")).toHaveAccessibleName("Confirm Process Signal");
  });

  it("dispatches the chosen signal and audit reason only on explicit confirmation", () => {
    const onConfirm = vi.fn();
    render(<ActionConfirmModal nodeName="local-demo" process={sleep} busy={false} outcome={null} onConfirm={onConfirm} onClose={() => {}} />);
    fireEvent.change(screen.getByLabelText("Signal"), { target: { value: "SIGKILL" } });
    fireEvent.change(screen.getByLabelText(/Audit reason/), { target: { value: "  stop the demo target  " } });
    expect(onConfirm).not.toHaveBeenCalled();
    fireEvent.click(screen.getByRole("button", { name: "Confirm & Dispatch" }));
    expect(onConfirm).toHaveBeenCalledWith({ signal: "SIGKILL", reason: "stop the demo target" });
  });

  it("requires a reason", () => {
    render(<ActionConfirmModal nodeName="n" process={sleep} busy={false} outcome={null} onConfirm={() => {}} onClose={() => {}} />);
    fireEvent.change(screen.getByLabelText(/Audit reason/), { target: { value: "   " } });
    expect(screen.getByRole("button", { name: "Confirm & Dispatch" })).toBeDisabled();
  });

  it("disables dispatch for protected processes", () => {
    render(<ActionConfirmModal nodeName="n" process={sshd} busy={false} outcome={null} onConfirm={() => {}} onClose={() => {}} />);
    expect(screen.getByRole("button", { name: "Confirm & Dispatch" })).toBeDisabled();
    expect(screen.getByText(/protected/i, { selector: ".prot-note" })).toBeInTheDocument();
  });

  it("disables while busy and shows the audited outcome", () => {
    const { rerender } = render(<ActionConfirmModal nodeName="n" process={sleep} busy outcome={null} onConfirm={() => {}} onClose={() => {}} />);
    expect(screen.getByRole("button", { name: /Dispatching/ })).toBeDisabled();
    rerender(
      <ActionConfirmModal
        nodeName="n"
        process={sleep}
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
    render(<ActionConfirmModal nodeName="n" process={sleep} busy={false} outcome={null} onConfirm={onConfirm} onClose={onClose} />);
    fireEvent.click(screen.getByRole("button", { name: "Cancel" }));
    expect(onClose).toHaveBeenCalled();
    expect(onConfirm).not.toHaveBeenCalled();
  });

  it("closes on Escape and on a backdrop click, but not while dispatching", () => {
    const onClose = vi.fn();
    const { rerender } = render(<ActionConfirmModal nodeName="n" process={sleep} busy={false} outcome={null} onConfirm={() => {}} onClose={onClose} />);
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
    rerender(<ActionConfirmModal nodeName="n" process={sleep} busy outcome={null} onConfirm={() => {}} onClose={onClose} />);
    fireEvent.keyDown(document, { key: "Escape" });
    fireEvent.mouseDown(screen.getByTestId("modal-backdrop"));
    fireEvent.mouseUp(screen.getByTestId("modal-backdrop"));
    fireEvent.click(screen.getByTestId("modal-backdrop"));
    expect(onClose).toHaveBeenCalledTimes(2);
  });

  it("moves focus into the dialog when it opens", () => {
    render(<ActionConfirmModal nodeName="n" process={sleep} busy={false} outcome={null} onConfirm={() => {}} onClose={() => {}} />);
    expect(screen.getByRole("dialog")).toContainElement(document.activeElement as HTMLElement);
  });

  it("swallows Escape so an open drawer underneath stays open, even while dispatching", () => {
    const drawerEsc = vi.fn();
    const onDocKey = (e: KeyboardEvent) => {
      if (e.key === "Escape" && !e.defaultPrevented) drawerEsc();
    };
    document.addEventListener("keydown", onDocKey);
    const onClose = vi.fn();
    const { rerender } = render(<ActionConfirmModal nodeName="n" process={sleep} busy={false} outcome={null} onConfirm={() => {}} onClose={onClose} />);
    fireEvent.keyDown(document, { key: "Escape" });
    expect(onClose).toHaveBeenCalledTimes(1);
    rerender(<ActionConfirmModal nodeName="n" process={sleep} busy outcome={null} onConfirm={() => {}} onClose={onClose} />);
    fireEvent.keyDown(document, { key: "Escape" });
    expect(onClose).toHaveBeenCalledTimes(1);
    expect(drawerEsc).not.toHaveBeenCalled();
    document.removeEventListener("keydown", onDocKey);
  });

  it("does not close when a text selection drag ends on the backdrop", () => {
    const onClose = vi.fn();
    render(<ActionConfirmModal nodeName="n" process={sleep} busy={false} outcome={null} onConfirm={() => {}} onClose={onClose} />);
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
    const { unmount } = render(<ActionConfirmModal nodeName="n" process={sleep} busy={false} outcome={null} onConfirm={() => {}} onClose={() => {}} />);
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
    render(<ActionConfirmModal nodeName="n" process={sleep} busy={false} outcome={null} error="No reply from the hub (Failed to fetch)." onConfirm={() => {}} onClose={() => {}} />);
    expect(within(screen.getByRole("dialog")).getByRole("alert")).toHaveTextContent("No reply from the hub (Failed to fetch).");
    expect(screen.getByRole("button", { name: "Confirm & Dispatch" })).toBeEnabled();
  });

  it("does not close when a press starts on the backdrop but is released inside the dialog", () => {
    const onClose = vi.fn();
    render(<ActionConfirmModal nodeName="n" process={sleep} busy={false} outcome={null} onConfirm={() => {}} onClose={onClose} />);
    const backdrop = screen.getByTestId("modal-backdrop");
    fireEvent.mouseDown(backdrop);
    fireEvent.mouseUp(screen.getByRole("dialog"));
    fireEvent.click(backdrop);
    expect(onClose).not.toHaveBeenCalled();
  });

  it("ignores Escape that is part of IME composition", () => {
    const onClose = vi.fn();
    render(<ActionConfirmModal nodeName="n" process={sleep} busy={false} outcome={null} onConfirm={() => {}} onClose={onClose} />);
    fireEvent.keyDown(document, { key: "Escape", isComposing: true });
    expect(onClose).not.toHaveBeenCalled();
  });

  it("moves focus to Close when the outcome arrives and announces it", () => {
    const { rerender } = render(<ActionConfirmModal nodeName="n" process={sleep} busy outcome={null} onConfirm={() => {}} onClose={() => {}} />);
    rerender(<ActionConfirmModal nodeName="n" process={sleep} busy={false} outcome={audit({ status: "succeeded", result_message: "SIGTERM delivered" })} onConfirm={() => {}} onClose={() => {}} />);
    expect(document.activeElement).toBe(screen.getByRole("button", { name: "Close" }));
    expect(screen.getByTestId("modal-outcome")).toHaveAttribute("role", "status");
  });

  it("puts focus back on Confirm after a failed dispatch so the operator can retry", () => {
    const { rerender } = render(<ActionConfirmModal nodeName="n" process={sleep} busy outcome={null} onConfirm={() => {}} onClose={() => {}} />);
    (document.activeElement as HTMLElement | null)?.blur();
    rerender(<ActionConfirmModal nodeName="n" process={sleep} busy={false} outcome={null} error="No reply" onConfirm={() => {}} onClose={() => {}} />);
    expect(document.activeElement).toBe(screen.getByRole("button", { name: "Confirm & Dispatch" }));
  });

  it("falls back to the given element when the opener is gone after close", () => {
    const opener = document.createElement("button");
    const fallback = document.createElement("input");
    document.body.append(opener, fallback);
    opener.focus();
    const { unmount } = render(<ActionConfirmModal nodeName="n" process={sleep} busy={false} outcome={null} focusFallback={() => fallback} onConfirm={() => {}} onClose={() => {}} />);
    opener.remove(); // the stopped process's row (and its Stop button) left the table
    unmount();
    expect(document.activeElement).toBe(fallback);
    fallback.remove();
  });

  it("disables Cancel while a dispatch is in flight (it could not abort it)", () => {
    render(<ActionConfirmModal nodeName="n" process={sleep} busy outcome={null} onConfirm={() => {}} onClose={() => {}} />);
    expect(screen.getByRole("button", { name: "Cancel" })).toBeDisabled();
  });

  it("disables Confirm with a note when the node or hub became unavailable while the modal was open", () => {
    render(<ActionConfirmModal nodeName="n" process={sleep} busy={false} outcome={null} unavailableReason="Node offline" onConfirm={() => {}} onClose={() => {}} />);
    expect(screen.getByRole("button", { name: "Confirm & Dispatch" })).toBeDisabled();
    expect(within(screen.getByRole("dialog")).getByText(/Node offline: nothing can be sent right now/)).toBeInTheDocument();
  });

  it("wraps Shift+Tab to the last control even when focus is parked on the dialog itself", () => {
    render(<ActionConfirmModal nodeName="n" process={sleep} busy={false} outcome={null} onConfirm={() => {}} onClose={() => {}} />);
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
    render(<ActionConfirmModal nodeName="n" process={sleep} busy outcome={null} onConfirm={() => {}} onClose={() => {}} />);
    expect(screen.getByLabelText("Signal")).toBeDisabled();
    expect(screen.getByLabelText(/Audit reason/)).toBeDisabled();
    expect(screen.getByRole("dialog")).toHaveAttribute("aria-busy", "true");
  });

  it("moves focus from the parked dialog back to Confirm after a failed dispatch", () => {
    const { rerender } = render(<ActionConfirmModal nodeName="n" process={sleep} busy outcome={null} onConfirm={() => {}} onClose={() => {}} />);
    screen.getByRole("dialog").focus();
    rerender(<ActionConfirmModal nodeName="n" process={sleep} busy={false} outcome={null} error="No reply" onConfirm={() => {}} onClose={() => {}} />);
    expect(document.activeElement).toBe(screen.getByRole("button", { name: "Confirm & Dispatch" }));
  });

  it("moves focus to Cancel when Confirm is disabled because the node went away", () => {
    const { rerender } = render(<ActionConfirmModal nodeName="n" process={sleep} busy={false} outcome={null} onConfirm={() => {}} onClose={() => {}} />);
    screen.getByRole("button", { name: "Confirm & Dispatch" }).focus();
    rerender(<ActionConfirmModal nodeName="n" process={sleep} busy={false} outcome={null} unavailableReason="Node offline" onConfirm={() => {}} onClose={() => {}} />);
    expect(document.activeElement).toBe(screen.getByRole("button", { name: "Cancel" }));
  });

  it("falls back when the opener still exists but is disabled", () => {
    const opener = document.createElement("button");
    const fallback = document.createElement("input");
    document.body.append(opener, fallback);
    opener.focus();
    const { unmount } = render(<ActionConfirmModal nodeName="n" process={sleep} busy={false} outcome={null} focusFallback={() => fallback} onConfirm={() => {}} onClose={() => {}} />);
    opener.disabled = true; // e.g. Stop disabled because the node went offline
    unmount();
    expect(document.activeElement).toBe(fallback);
    opener.remove();
    fallback.remove();
  });

  it("keeps Tab and Shift+Tab on the dialog while every control is locked for a dispatch", () => {
    render(<ActionConfirmModal nodeName="n" process={sleep} busy outcome={null} onConfirm={() => {}} onClose={() => {}} />);
    const dialog = screen.getByRole("dialog");
    expect(document.activeElement).toBe(dialog);
    expect(fireEvent.keyDown(document, { key: "Tab" })).toBe(false); // default prevented
    expect(document.activeElement).toBe(dialog);
    expect(fireEvent.keyDown(document, { key: "Tab", shiftKey: true })).toBe(false);
    expect(document.activeElement).toBe(dialog);
  });

  it("puts focus back on the dialog when Tab is pressed after focus was lost while dispatching", () => {
    render(<ActionConfirmModal nodeName="n" process={sleep} busy outcome={null} onConfirm={() => {}} onClose={() => {}} />);
    (document.activeElement as HTMLElement | null)?.blur();
    expect(document.activeElement).toBe(document.body);
    fireEvent.keyDown(document, { key: "Tab" });
    expect(document.activeElement).toBe(screen.getByRole("dialog"));
  });

  it("keeps focus where it is on a backdrop press while dispatching", () => {
    render(<ActionConfirmModal nodeName="n" process={sleep} busy outcome={null} onConfirm={() => {}} onClose={() => {}} />);
    expect(fireEvent.mouseDown(screen.getByTestId("modal-backdrop"))).toBe(false); // default prevented
  });
});
