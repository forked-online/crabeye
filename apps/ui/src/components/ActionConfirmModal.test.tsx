import { fireEvent, render, screen } from "@testing-library/react";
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
    fireEvent.click(screen.getByTestId("modal-backdrop"));
    expect(onClose).toHaveBeenCalledTimes(2);
    // A click inside the dialog is not a backdrop click.
    fireEvent.click(screen.getByRole("dialog"));
    expect(onClose).toHaveBeenCalledTimes(2);
    rerender(<ActionConfirmModal nodeName="n" process={sleep} busy outcome={null} onConfirm={() => {}} onClose={onClose} />);
    fireEvent.keyDown(document, { key: "Escape" });
    fireEvent.click(screen.getByTestId("modal-backdrop"));
    expect(onClose).toHaveBeenCalledTimes(2);
  });

  it("moves focus into the dialog when it opens", () => {
    render(<ActionConfirmModal nodeName="n" process={sleep} busy={false} outcome={null} onConfirm={() => {}} onClose={() => {}} />);
    expect(screen.getByRole("dialog")).toContainElement(document.activeElement as HTMLElement);
  });
});
