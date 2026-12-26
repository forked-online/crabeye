import { act, fireEvent, render, screen, within } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { STORAGE_NOW, diskIo, storageSnapshot } from "../test/storageFixtures";
import { testStreams } from "../test/streams";
import type { StorageSnapshot } from "../types/generated/StorageSnapshot";
import { StorageTab } from "./StorageTab";

const TOPIC = { kind: "Storage" } as const;

function setup(props: Partial<Parameters<typeof StorageTab>[0]> = {}) {
  const s = testStreams();
  const onPrune = vi.fn();
  const r = render(<StorageTab nodeId="n-1" streams={s.hub} actionsDisabledReason={null} onPrune={onPrune} {...props} />);
  const snap = (snapshot: StorageSnapshot = storageSnapshot()) => s.push({ type: "StorageSnapshot", data: { node_id: "n-1", snapshot } });
  const io = (ts: number, util = 38) => {
    const sample = diskIo({ ts_unix_ms: ts });
    sample.disks[0]!.util_pct = util;
    s.push({ type: "DiskIo", data: { node_id: "n-1", sample } });
  };
  return { ...s, ...r, onPrune, snap, io };
}

describe("StorageTab", () => {
  afterEach(() => vi.useRealTimers());

  it("holds the Storage topic while mounted, waits, shows stream errors, and releases on unmount", () => {
    const { holds, unmount, push } = setup();
    expect(holds("n-1", TOPIC)).toBe(true);
    expect(screen.getByTestId("storage-waiting")).toHaveTextContent(/Waiting for the storage snapshot/);
    push({ type: "StreamError", data: { node_id: "n-1", topic: TOPIC, message: "agent too old" } });
    expect(screen.getByRole("alert")).toHaveTextContent("agent too old");
    unmount();
    expect(holds("n-1", TOPIC)).toBe(false);
  });

  it("says why no snapshot comes (node offline)", () => {
    setup({ unavailable: "This node is offline; no live storage snapshot." });
    expect(screen.getByTestId("storage-waiting")).toHaveTextContent("This node is offline");
  });

  it("shows a Btrfs-on-LUKS pool once, with its 4 subvolumes nested, the bind mount, the chain and inodes N/A (E9, E25)", () => {
    const { snap } = setup();
    snap();
    const pools = screen.getAllByTestId(/^pool-/);
    expect(pools).toHaveLength(5);
    const btrfs = screen.getByTestId("pool-btrfs:6b1d8f3e-2c4a-4e57-9a10-5c3f7e2d9b41");
    expect(within(btrfs).getByText("btrfs")).toBeInTheDocument();
    const subs = within(btrfs).getByRole("list", { name: "Subvolumes" });
    expect(within(subs).getAllByRole("listitem").map((li) => li.textContent)).toEqual([
      expect.stringMatching(/^\/@.*→ \/$/),
      expect.stringMatching(/^\/@home.*→ \/home$/),
      expect.stringMatching(/^\/@log.*→ \/var\/log$/),
      expect.stringMatching(/^\/@pkg.*→ \/var\/cache\/pacman\/pkg$/),
    ]);
    expect(within(btrfs).getByTestId("bind-mounts")).toHaveTextContent("/srv/my data ← /@home/me/data (subvolume /@home)");
    expect(within(btrfs).getByTestId("chain-0")).toHaveTextContent("nvme0n1 → nvme0n1p2 → dm-0 (LUKS2 root) → btrfs");
    expect(within(btrfs).getByTestId("inodes")).toHaveTextContent("Inodes: N/A — Btrfs allocates inodes dynamically");
    // Bytes are counted once for the whole pool.
    expect(within(btrfs).getAllByRole("meter")).toHaveLength(1);
    expect(screen.getByTestId("hidden-mounts")).toHaveTextContent("7 pseudo mounts hidden");
  });

  it("colours usage bars amber from 85 % and red from 95 %, with byte and inode meters", () => {
    const { snap } = setup();
    snap();
    const data = screen.getByTestId("pool-uuid:1c9e1b5a-8d0e-4f62-9b0a-3e7d4c2b1a90");
    const [bytes, inodes] = within(data).getAllByRole("meter");
    expect(bytes).toHaveAttribute("aria-valuenow", "87");
    expect(bytes).toHaveClass("lvl-warn");
    expect(inodes).toHaveAttribute("aria-valuenow", "93");
    expect(inodes).toHaveClass("lvl-warn");
    expect(within(data).getByTestId("bytes")).toHaveTextContent(/87 % used/);
  });

  it("marks read-only pools, usage that was not read, truncation and a restricted snapshot", () => {
    const s = storageSnapshot({ state: "Restricted", detail: "permission denied on 1 mount", pools_truncated: true });
    s.pools[1]!.read_only = true;
    s.pools[2]!.bytes = null;
    s.pools[2]!.usage_detail = "not read: network filesystem";
    s.pools[3]!.mounts_truncated = true;
    const { snap } = setup();
    snap(s);
    expect(screen.getByTestId("storage-banner")).toHaveTextContent("permission denied on 1 mount");
    expect(within(screen.getByTestId(`pool-${s.pools[1]!.id}`)).getByText("READ-ONLY")).toBeInTheDocument();
    expect(within(screen.getByTestId(`pool-${s.pools[2]!.id}`)).getByTestId("bytes")).toHaveTextContent("not read: network filesystem");
    expect(within(screen.getByTestId(`pool-${s.pools[3]!.id}`)).getByText(/more mounts not listed/)).toBeInTheDocument();
    expect(screen.getByText(/More than 256 filesystems/)).toBeInTheDocument();
  });

  it("shows live disk I/O per disk with a util sparkline once two samples arrived, and marks virtual disks", () => {
    const { snap, io } = setup();
    snap();
    const nvme = screen.getByTestId("disk-nvme0n1");
    expect(nvme).toHaveTextContent(/waiting for the first interval/i);
    io(STORAGE_NOW + 2_000, 20);
    expect(within(nvme).getByTestId("io-read")).toHaveTextContent("43.0 MB/s");
    expect(within(nvme).getByTestId("io-write")).toHaveTextContent("14.7 MB/s");
    expect(within(nvme).getByTestId("io-iops")).toHaveTextContent("504 / 216");
    expect(within(nvme).queryByRole("img")).toBeNull();
    io(STORAGE_NOW + 4_000, 60);
    expect(within(nvme).getByRole("img", { name: /nvme0n1 utilisation, last 2 samples: now 60 %/ })).toBeInTheDocument();
    expect(within(screen.getByTestId("disk-vda")).getByText("VIRTUAL")).toBeInTheDocument();
  });

  it("lists SMART per disk with six distinct states, key attributes, reasons, and the serial only in the details", () => {
    const { snap } = setup();
    snap();
    const row = (d: string) => screen.getByTestId(`smart-${d}`);
    expect(within(row("nvme0n1")).getByText("HEALTHY")).toHaveClass("sm-healthy");
    expect(within(row("sda")).getByText("WARNING")).toHaveClass("sm-warning");
    expect(within(row("sdb")).getByText("FAILING")).toHaveClass("sm-failing");
    expect(within(row("sdc")).getByText("STANDBY")).toHaveClass("sm-standby");
    expect(within(row("vda")).getByText("VIRTUAL")).toHaveClass("sm-virtual");
    expect(row("nvme0n1")).toHaveTextContent("41 °C");
    expect(row("nvme0n1")).toHaveTextContent("5,321 h");
    expect(row("nvme0n1")).toHaveTextContent("wear 3 %");
    expect(row("nvme0n1")).toHaveTextContent("media errors 0");
    expect(row("sdb")).toHaveTextContent("reallocated 2,896");
    expect(row("sdb")).toHaveTextContent("pending 44");
    expect(row("sdb")).toHaveTextContent("2896 reallocated sectors");
    expect(row("sdc")).toHaveTextContent("drive is asleep; not woken");
    expect(row("vda")).toHaveTextContent("virtio disk: no SMART passthrough");
    // The serial is behind a disclosure, not in the visible row text.
    const details = within(row("nvme0n1")).getByTestId("smart-details");
    expect(details.tagName).toBe("DETAILS");
    expect(details).toHaveTextContent("S5GXNX0T123456");
    expect(details).not.toHaveAttribute("open");
  });

  it("Check now: disabled with the time left and the cache explained, enabled at 60 s, sends RefreshSmart once (E81)", () => {
    vi.useFakeTimers();
    vi.setSystemTime(STORAGE_NOW);
    const { snap, refreshes } = setup();
    snap();
    const btn = screen.getByRole("button", { name: "Check now" });
    expect(btn).toBeDisabled();
    expect(screen.getByTestId("check-now-note")).toHaveTextContent(/possible in 60 s/);
    expect(btn).toHaveAttribute("title", expect.stringMatching(/kept for 10 minutes.*sleeping drives are not woken/i));
    act(() => vi.advanceTimersByTime(61_000));
    expect(btn).toBeEnabled();
    fireEvent.click(btn);
    expect(refreshes).toEqual(["n-1"]);
    expect(btn).toBeDisabled();
    expect(screen.getByTestId("check-now-note")).toHaveTextContent(/Check requested/);
    // The answer is the next snapshot.
    const fresh = storageSnapshot({ ts_unix_ms: STORAGE_NOW + 61_000 });
    for (const d of fresh.disks) if (d.smart) d.smart.checked_at_unix_ms = STORAGE_NOW + 61_000;
    snap(fresh);
    expect(screen.getByTestId("check-now-note")).toHaveTextContent(/possible in 60 s/);
  });

  it("Check now says why when SMART is unavailable, and the SMART banner gives the helper hint", () => {
    const { snap } = setup();
    snap(storageSnapshot({ smart_state: "Restricted", smart_detail: "crabeye-sec-helper is not running as root (install deploy/sudoers/crabeye-sec)" }));
    expect(screen.getByRole("button", { name: "Check now" })).toBeDisabled();
    expect(screen.getByTestId("smart-banner")).toHaveTextContent(/not running as root/);
    expect(screen.getByTestId("smart-banner")).toHaveTextContent(/deploy\/sudoers/);
  });

  it("shows the Docker df breakdown, protected stopped containers, and opens the prune dialog", () => {
    const { snap, onPrune } = setup();
    snap();
    const card = screen.getByTestId("docker-reclaim");
    expect(within(card).getByTestId("df-volumes")).toHaveTextContent(/shown only, never pruned/);
    expect(within(card).getByTestId("df-images")).toHaveTextContent("13");
    expect(within(card).getByTestId("df-images")).toHaveTextContent("615 MiB");
    expect(within(card).getByTestId("dangling")).toHaveTextContent("2 dangling images (615 MiB)");
    const kept = within(card).getByTestId("stopped-crabeye-backup");
    expect(within(kept).getByText("PROTECTED")).toBeInTheDocument();
    expect(kept).toHaveTextContent("crabeye-*");
    expect(within(card).getByTestId("stopped-old-migration")).toHaveTextContent("184 MiB");
    fireEvent.click(within(card).getByRole("button", { name: "Prune…" }));
    expect(onPrune).toHaveBeenCalledWith(expect.objectContaining({ dangling_images: 2 }));
  });

  it("disables Prune with the reason (node offline / hub down) and says when Docker is not configured", () => {
    const a = setup({ actionsDisabledReason: "Node offline" });
    a.snap();
    expect(screen.getByRole("button", { name: "Prune…" })).toBeDisabled();
    expect(screen.getByRole("button", { name: "Prune…" })).toHaveAttribute("title", "Node offline");
    a.unmount();
    const b = setup();
    b.snap(storageSnapshot({ docker: null }));
    expect(screen.getByTestId("docker-reclaim")).toHaveTextContent(/Docker is not configured/);
    expect(screen.queryByRole("button", { name: "Prune…" })).toBeNull();
  });

  it("filters pools and disks with its search box", () => {
    const { snap } = setup();
    snap();
    fireEvent.change(screen.getByRole("searchbox", { name: "Filter pools and disks" }), { target: { value: "sdb" } });
    expect(screen.getAllByTestId(/^pool-/).map((p) => p.getAttribute("data-testid"))).toEqual(["pool-uuid:a7f3c2e1-5b4d-4c6e-8f9a-0b1c2d3e4f50"]);
    expect(screen.getAllByTestId(/^disk-/).map((p) => p.getAttribute("data-testid"))).toEqual(["disk-sdb"]);
    fireEvent.change(screen.getByRole("searchbox", { name: "Filter pools and disks" }), { target: { value: "zzz" } });
    expect(screen.getByTestId("storage-no-match")).toHaveTextContent("zzz");
  });
});
