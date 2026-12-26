import { describe, expect, it } from "vitest";
import { STORAGE_NOW, storageSnapshot } from "../test/storageFixtures";
import type { NodeCapabilities } from "../types/generated/NodeCapabilities";
import {
  checkNowState,
  chainText,
  formatRate,
  phasePills,
  prunePlan,
  smartBadge,
  SMART_REFRESH_MIN_INTERVAL_MS,
  sparkPoints,
  usageLevel,
} from "./storage";

const caps = (over: Partial<NodeCapabilities> = {}): NodeCapabilities => ({
  processes: "Available",
  systemd_system: "Available",
  systemd_user: "Available",
  docker: "Available",
  fail2ban: "Available",
  firewall: "Available",
  storage: "Available",
  sec_helper: "Available",
  smart: "Available",
  ...over,
});

describe("phasePills (D12)", () => {
  it("aggregates the modules per phase: P1 Proc, P2 Svc, P3 Sec, P4 Disk", () => {
    const pills = phasePills(caps());
    expect(pills.map((p) => [p.id, p.label, p.state])).toEqual([
      ["P1", "P1 Proc", "on"],
      ["P2", "P2 Svc", "on"],
      ["P3", "P3 Sec", "on"],
      ["P4", "P4 Disk", "on"],
    ]);
    expect(pills[1]!.members.map((m) => m.name)).toEqual(["Systemd (system)", "Systemd (user)", "Docker"]);
    expect(pills[2]!.members.map((m) => m.name)).toEqual(["Sec helper", "Fail2ban", "Firewall"]);
    expect(pills[3]!.members.map((m) => m.name)).toEqual(["Storage", "SMART"]);
  });

  it("is on with one member Available and the rest Unavailable, partial with any Restricted, off when nothing is Available", () => {
    const p = phasePills(caps({ systemd_user: "Unavailable", docker: "Unavailable", fail2ban: "Restricted", storage: "Unavailable", smart: "Unavailable", processes: "Restricted" }));
    expect(p.map((x) => x.state)).toEqual(["partial", "on", "partial", "off"]);
  });

  it("reads absent sec_helper / smart (older agents) as Unavailable and null capabilities as all off", () => {
    const { sec_helper: _s, smart: _m, ...old } = caps({ fail2ban: "Unavailable", firewall: "Unavailable" });
    const p = phasePills(old as NodeCapabilities);
    expect(p[2]!.state).toBe("off");
    expect(p[3]!.members).toEqual([
      { name: "Storage", state: "Available" },
      { name: "SMART", state: "Unavailable" },
    ]);
    expect(phasePills(null).map((x) => x.state)).toEqual(["off", "off", "off", "off"]);
  });

  it("titles list every member's state, and the accessible label says the pill state in words", () => {
    const p = phasePills(caps({ systemd_user: "Unavailable" }))[1]!;
    expect(p.title).toBe("P2 Svc: Systemd (system): Available · Systemd (user): Unavailable · Docker: Available");
    expect(p.ariaLabel).toBe("P2 Svc on: Systemd (system) Available, Systemd (user) Unavailable, Docker Available");
  });
});

describe("usage bars", () => {
  it("is amber from 85 % and red from 95 %", () => {
    expect(usageLevel(84.9)).toBe("ok");
    expect(usageLevel(85)).toBe("warn");
    expect(usageLevel(94.99)).toBe("warn");
    expect(usageLevel(95)).toBe("crit");
    expect(usageLevel(100)).toBe("crit");
  });
});

describe("SMART badges", () => {
  it("gives six distinct words and classes", () => {
    const states = ["Healthy", "Warning", "Failing", "UnsupportedVirtual", "Unavailable", "Standby"] as const;
    const b = states.map(smartBadge);
    expect(b.map((x) => x.word)).toEqual(["HEALTHY", "WARNING", "FAILING", "VIRTUAL", "UNAVAILABLE", "STANDBY"]);
    expect(new Set(b.map((x) => x.cls)).size).toBe(6);
  });
});

describe("checkNowState", () => {
  const snap = storageSnapshot();
  // The showcase snapshot: nvme0n1/sda/sdb/sdc read by smartctl just before ts_unix_ms; vda decided without it.
  it("is disabled with the time left while every result smartctl gave is younger than 60 s (agent clock, skew-safe)", () => {
    const s = checkNowState(snap, STORAGE_NOW + 5_000 /* receivedAt in browser time */, STORAGE_NOW + 5_000 + 20_000);
    expect(s.enabled).toBe(false);
    // The youngest result is ~0 s old at the snapshot; 20 s passed since it arrived: ~40 s left.
    expect(s.nextInMs).toBeGreaterThan(38_000);
    expect(s.nextInMs).toBeLessThanOrEqual(40_000);
    expect(s.reason).toMatch(/possible in 4\d s/);
  });

  it("enables once the oldest smartctl result is 60 s old, ignoring disks decided without smartctl (vda)", () => {
    const s = checkNowState(snap, STORAGE_NOW, STORAGE_NOW + SMART_REFRESH_MIN_INTERVAL_MS + 1_000);
    expect(s.enabled).toBe(true);
    expect(s.reason).toBeNull();
  });

  it("is disabled with the helper's detail when SMART is not Available, and when no disk can be checked", () => {
    const off = checkNowState(storageSnapshot({ smart_state: "Unavailable", smart_detail: "crabeye-sec-helper is not installed" }), STORAGE_NOW, STORAGE_NOW + 600_000);
    expect(off.enabled).toBe(false);
    expect(off.reason).toMatch(/crabeye-sec-helper is not installed/);
    const onlyVirtual = storageSnapshot();
    onlyVirtual.disks = onlyVirtual.disks.filter((d) => d.name === "vda");
    const v = checkNowState(onlyVirtual, STORAGE_NOW, STORAGE_NOW + 600_000);
    expect(v.enabled).toBe(false);
    expect(v.reason).toMatch(/no disk here has SMART/i);
  });

  it("waits while a disk is still being checked for the first time", () => {
    const s = storageSnapshot();
    s.disks[0]!.smart = null;
    expect(checkNowState(s, STORAGE_NOW, STORAGE_NOW + 600_000)).toMatchObject({ enabled: false, reason: expect.stringMatching(/first check/i) });
  });
});

describe("prunePlan", () => {
  const docker = storageSnapshot().docker!;

  it("lists what will and will not be removed for the chosen targets", () => {
    const p = prunePlan(docker, ["stopped_containers", "dangling_images", "build_cache"]);
    expect(p.will).toEqual([
      "2 stopped containers: old-migration (184 MiB), restic-backup (12.0 MiB)",
      "2 dangling images (615 MiB)",
      "Build cache not in use (up to 412 MiB)",
    ]);
    expect(p.willNot).toEqual([
      "Volumes: never (3 volumes, 4.7 GiB)",
      "Running containers and the images they use",
      "Protected stopped containers: crabeye-backup (crabeye-*), db-snapshot (label crabeye.protected=true)",
      "Tagged images, even unused ones",
    ]);
  });

  it("moves unchosen targets to the will-not list", () => {
    const p = prunePlan(docker, ["dangling_images"]);
    expect(p.will).toEqual(["2 dangling images (615 MiB)"]);
    expect(p.willNot).toContain("Stopped containers (not selected)");
    expect(p.willNot).toContain("Build cache (not selected)");
  });

  it("says when a target has nothing to do and when the candidate list was cut", () => {
    const empty = { ...docker, dangling_images: 0, dangling_images_bytes: 0, stopped_containers: docker.stopped_containers.filter((c) => c.protected_reason), candidates_truncated: true };
    const p = prunePlan(empty, ["stopped_containers", "dangling_images"]);
    expect(p.will).toEqual(["No unprotected stopped container to remove", "No dangling image to delete"]);
    expect(p.notes).toContain("More than 200 stopped containers: the list is cut; the agent checks each one again before removing it.");
  });
});

describe("formatting", () => {
  it("formats rates in decimal MB/s and a device chain physical first", () => {
    expect(formatRate(42_986_506.7)).toBe("43.0 MB/s");
    expect(formatRate(245_637)).toBe("0.25 MB/s");
    expect(formatRate(0)).toBe("0 MB/s");
    const pool = storageSnapshot().pools[0]!;
    expect(chainText(pool.chains[0]!, pool.fstype)).toBe("nvme0n1 → nvme0n1p2 → dm-0 (LUKS2 root) → btrfs");
  });

  it("maps a series to SVG points inside the box, empty below two points", () => {
    expect(sparkPoints([5], 100, 20)).toBe("");
    expect(sparkPoints([0, 50, 100], 100, 20)).toBe("0,20 50,10 100,0");
    // Values outside 0..max are clamped.
    expect(sparkPoints([-5, 150], 10, 10)).toBe("0,10 10,0");
  });
});
