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

  it("names Phase 3 Fail2ban and firewall targets", () => {
    expect(describeTarget({ kind: "BanIp", jail: "sshd", ip: "203.0.113.7" })).toBe("ip=203.0.113.7 (jail sshd)");
    expect(describeTarget({ kind: "UnbanIp", jail: "sshd", ip: "2001:db8::7" })).toBe("ip=2001:db8::7 (jail sshd)");
    expect(describeTarget({ kind: "AddWhitelist", scope: { kind: "Global" }, cidr: "198.51.100.0/24" })).toBe("whitelist=198.51.100.0/24 (all jails)");
    expect(describeTarget({ kind: "RemoveWhitelist", scope: { kind: "Jail", jail: "sshd" }, cidr: "198.51.100.0/24" })).toBe("whitelist=198.51.100.0/24 (jail sshd)");
    const rule = { action: "allow", proto: "tcp", port: { start: 443, end: 443 }, source: null, interface: null } as const;
    expect(describeTarget({ kind: "FirewallChange", change: { op: "AddRule", rule } })).toBe("firewall: add 'allow proto tcp from any to any port 443'");
    expect(describeTarget({ kind: "FirewallChange", change: { op: "DeleteRule", rule_id: "ufw:3", rule: { ...rule, action: "deny", port: { start: 6000, end: 6007 }, source: "10.0.0.0/8" } } })).toBe("firewall: delete ufw:3 'deny proto tcp from 10.0.0.0/8 to any port 6000:6007'");
    expect(describeTarget({ kind: "FirewallChange", change: { op: "SetDefaultIncoming", policy: "deny" } })).toBe("firewall: default incoming deny");
    expect(describeTarget({ kind: "FirewallChange", change: { op: "AddRule", rule: { action: "allow", proto: "any", port: null, source: null, interface: "tailscale0" } } })).toBe("firewall: add 'allow in on tailscale0 from any to any'");
    expect(describeTarget({ kind: "ConfirmFirewallChange", change_id: "c-1" })).toBe("firewall change=c-1");
    expect(describeTarget({ kind: "RollbackFirewallChange", change_id: "c-1" })).toBe("firewall change=c-1");
  });

  it("names a Phase 4 Docker prune by its targets in run order, and says volumes are kept", () => {
    expect(describeTarget({ kind: "DockerPrune", targets: ["build_cache", "stopped_containers", "dangling_images"] })).toBe(
      "docker prune: stopped containers, dangling images, build cache (volumes never)",
    );
    expect(describeTarget({ kind: "DockerPrune", targets: ["dangling_images"] })).toBe("docker prune: dangling images (volumes never)");
  });
});
