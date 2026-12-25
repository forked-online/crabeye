import { describe, expect, it } from "vitest";
import { describeTarget } from "./format";

const ID = "4f1c2b3a4d5e6f708192a3b4c5d6e7f8091a2b3c4d5e6f708192a3b4c5d6e7f8";

describe("describeTarget", () => {
  it("keeps the Phase 1 process wording", () => {
    expect(describeTarget({ kind: "SignalProcess", pid: 944, start_time_ticks: 1120, signal: "SIGTERM" })).toBe("pid=944 (start_time_ticks=1120)");
  });

  it("names units with their scope", () => {
    expect(describeTarget({ kind: "SystemdUnit", unit: { scope: { kind: "System" }, name: "nginx.service" }, action: "restart" })).toBe("unit=nginx.service (system)");
    expect(describeTarget({ kind: "SystemdUnit", unit: { scope: { kind: "User", uid: 1000 }, name: "orca.service" }, action: "stop" })).toBe("unit=orca.service (user:1000)");
  });

  it("names containers by name and short id, and stacks by project", () => {
    expect(describeTarget({ kind: "DockerContainer", id: ID, name: "demo-web-1", action: "stop" })).toBe("container=demo-web-1 (4f1c2b3a4d5e)");
    expect(describeTarget({ kind: "DockerStackRestart", project: "demo" })).toBe("stack=demo");
  });
});
