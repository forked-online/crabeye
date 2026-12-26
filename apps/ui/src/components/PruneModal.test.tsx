import { fireEvent, render, screen, within } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import { audit } from "../test/fixtures";
import { pruneReport, storageSnapshot } from "../test/storageFixtures";
import { ActionConfirmModal, type ConfirmTarget } from "./ActionConfirmModal";

const docker = storageSnapshot().docker!;
const PRUNE: ConfirmTarget = { kind: "prune", docker };

function open(over: Partial<Parameters<typeof ActionConfirmModal>[0]> = {}) {
  const onConfirm = vi.fn();
  render(<ActionConfirmModal nodeName="vps-showcase" target={PRUNE} busy={false} outcome={null} onConfirm={onConfirm} onClose={() => {}} {...over} />);
  return onConfirm;
}

describe("ActionConfirmModal: Docker prune (E80)", () => {
  it("offers the three targets (all checked), lists what will and will NOT be removed, and names the 120 s wait", () => {
    open();
    expect(screen.getByRole("dialog")).toHaveAccessibleName("Confirm Docker Prune");
    const boxes = screen.getAllByRole("checkbox");
    expect(boxes.map((b) => b.getAttribute("aria-label") ?? (b.closest("label")?.textContent ?? ""))).toEqual([
      expect.stringMatching(/Stopped containers/),
      expect.stringMatching(/Dangling images/),
      expect.stringMatching(/Build cache/),
    ]);
    for (const b of boxes) expect(b).toBeChecked();
    const will = screen.getByRole("list", { name: "Will remove" });
    expect(within(will).getAllByRole("listitem").map((li) => li.textContent)).toEqual([
      "2 stopped containers: old-migration (184 MiB), restic-backup (12.0 MiB)",
      "2 dangling images (615 MiB)",
      "Build cache not in use (up to 412 MiB)",
    ]);
    const keep = screen.getByRole("list", { name: "Will NOT remove" });
    expect(keep).toHaveTextContent("Volumes: never (3 volumes, 4.7 GiB)");
    expect(keep).toHaveTextContent("Running containers and the images they use");
    expect(keep).toHaveTextContent("crabeye-backup (crabeye-*)");
    expect(keep).toHaveTextContent("db-snapshot (label crabeye.protected=true)");
    expect(keep).toHaveTextContent("Tagged images, even unused ones");
    expect(screen.getByRole("dialog")).toHaveTextContent(/120 s/);
  });

  it("requires a reason and at least one target, and sends the chosen targets in run order", () => {
    const onConfirm = open();
    const confirm = screen.getByRole("button", { name: "Confirm & Dispatch" });
    expect(confirm).toBeDisabled();
    fireEvent.change(screen.getByLabelText(/Audit reason/), { target: { value: "  reclaim disk on vps  " } });
    expect(confirm).toBeEnabled();
    for (const b of screen.getAllByRole("checkbox")) fireEvent.click(b);
    expect(confirm).toBeDisabled();
    expect(screen.getByText(/Pick at least one target/)).toBeInTheDocument();
    fireEvent.click(screen.getByRole("checkbox", { name: /Build cache/ }));
    fireEvent.click(screen.getByRole("checkbox", { name: /Stopped containers/ }));
    // Unchosen targets move to the will-not list.
    expect(screen.getByRole("list", { name: "Will NOT remove" })).toHaveTextContent("Dangling images (not selected)");
    fireEvent.click(confirm);
    expect(onConfirm).toHaveBeenCalledWith({ request: { kind: "DockerPrune", targets: ["stopped_containers", "build_cache"] }, reason: "reclaim disk on vps" });
  });

  it("renders the prune report in the outcome, and locks the targets once there is a verdict", () => {
    const entry = audit({
      id: "p-1",
      status: "succeeded",
      action_type: "DockerPrune(stopped_containers+dangling_images+build_cache)",
      target: { kind: "DockerPrune", targets: ["stopped_containers", "dangling_images", "build_cache"] },
      result_message: "removed 2 containers, 2 images, 2 build cache records; reclaimed 1.2 GiB",
      report: { kind: "DockerPrune", ...pruneReport() },
    });
    open({ outcome: entry });
    const report = screen.getByTestId("prune-report");
    expect(report).toHaveTextContent(/Removed containers \(2\).*old-migration, restic-backup/);
    expect(report).toHaveTextContent(/Kept, protected \(2\).*crabeye-backup, db-snapshot/);
    expect(report).toHaveTextContent(/Images deleted.*2.*615 MiB/);
    expect(report).toHaveTextContent(/Build cache records.*2.*412 MiB/);
    expect(report).toHaveTextContent(/Reclaimed in all.*1\.2 GiB/);
    expect(report).toHaveTextContent(/Volumes.*never touched/);
    for (const b of screen.getAllByRole("checkbox")) expect(b).toBeDisabled();
  });

  it("shows failures and target errors in the report", () => {
    const entry = audit({
      status: "failed",
      target: { kind: "DockerPrune", targets: ["stopped_containers", "build_cache"] },
      report: {
        kind: "DockerPrune",
        ...pruneReport({
          targets: ["stopped_containers", "build_cache"],
          failed: [{ id: "a".repeat(64), name: "stuck", error: "500 driver busy" }],
          skipped_not_stopped: [{ id: "b".repeat(64), name: "came-back" }],
          target_errors: [{ target: "build_cache", error: "builder unavailable" }],
        }),
      },
    });
    open({ outcome: entry });
    const report = screen.getByTestId("prune-report");
    expect(report).toHaveTextContent("stuck: 500 driver busy");
    expect(report).toHaveTextContent(/Kept, started meanwhile \(1\).*came-back/);
    expect(report).toHaveTextContent("build cache: builder unavailable");
  });
});
