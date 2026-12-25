import type { AuditEntry } from "../types/generated/AuditEntry";
import type { NodeSummary } from "../types/generated/NodeSummary";
import type { ProcessInfo } from "../types/generated/ProcessInfo";

export function proc(over: Partial<ProcessInfo>): ProcessInfo {
  return {
    pid: 100,
    ppid: 1,
    start_time_ticks: 1000,
    name: "worker",
    cmdline: ["/usr/bin/worker", "--flag"],
    state: "S",
    ruid: 1000,
    euid: 1000,
    rgid: 1000,
    egid: 1000,
    user: "vixyz",
    group: "vixyz",
    cgroup_owner: { kind: "UserSession" },
    cpu_percent: 1.5,
    rss_bytes: 4 * 1024 * 1024,
    threads: 1,
    cap_eff_mask: 0,
    cap_prm_mask: 0,
    cap_eff: [],
    no_new_privs: false,
    seccomp: "Disabled",
    socket_visibility: "Full",
    listening_ports: [],
    risk_tier: "Standard",
    protected: false,
    ...over,
  };
}

export const PROCESSES: ProcessInfo[] = [
  proc({ pid: 1, name: "systemd", cmdline: ["/sbin/init"], user: "root", euid: 0, ruid: 0, risk_tier: "Root", protected: true, cap_eff: ["CAP_SYS_ADMIN", "CAP_NET_ADMIN"], cgroup_owner: { kind: "Systemd", value: "init.scope" } }),
  proc({
    pid: 812,
    name: "sshd",
    cmdline: ["sshd: /usr/sbin/sshd -D"],
    user: "root",
    euid: 0,
    risk_tier: "PublicRoot",
    protected: true,
    seccomp: "Filter",
    cap_eff: ["CAP_SETUID", "CAP_SETGID", "CAP_SYS_CHROOT"],
    cgroup_owner: { kind: "Systemd", value: "sshd.service" },
    listening_ports: [{ proto: "Tcp", bind_addr: "0.0.0.0", port: 22, exposure: "Public" }],
  }),
  proc({
    pid: 2310,
    name: "caddy",
    cmdline: ["/usr/bin/caddy", "run"],
    user: "caddy",
    euid: 997,
    risk_tier: "PublicNonRoot",
    no_new_privs: true,
    seccomp: "Filter",
    cap_eff: ["CAP_NET_BIND_SERVICE"],
    cgroup_owner: { kind: "Systemd", value: "caddy.service" },
    listening_ports: [
      { proto: "Tcp", bind_addr: "0.0.0.0", port: 443, exposure: "Public" },
      { proto: "Tcp", bind_addr: "127.0.0.1", port: 2019, exposure: "Loopback" },
    ],
  }),
  proc({
    pid: 4102,
    name: "postgres",
    user: "postgres",
    euid: 999,
    risk_tier: "Sandboxed",
    no_new_privs: true,
    seccomp: "Filter",
    cgroup_owner: { kind: "Docker", value: "c4a91f8b2d3e5f60" },
    listening_ports: [{ proto: "Tcp", bind_addr: "100.85.184.35", port: 5432, exposure: "Tailscale" }],
  }),
  proc({ pid: 1540, name: "crabeye-agent", user: "crabeye", euid: 998, risk_tier: "ElevatedCaps", protected: true, cap_eff: ["CAP_DAC_READ_SEARCH", "CAP_SYS_PTRACE", "CAP_KILL"] }),
  proc({ pid: 6819, start_time_ticks: 244910, name: "sleep", cmdline: ["sleep", "300"], user: "demo", cpu_percent: 0 }),
];

export const NODES: NodeSummary[] = [
  {
    id: "n-1",
    name: "local-demo",
    online: true,
    last_seen_ms: 1,
    host_info: { hostname: "agent-hub", os_name: "Omarchy Linux", kernel: "7.2.5-3-omarchy", arch: "x86_64", tailscale_ip: "100.85.184.35", cpu_count: 8 },
    capabilities: { processes: "Restricted", systemd_system: "Unavailable", systemd_user: "Unavailable", docker: "Unavailable", fail2ban: "Unavailable", firewall: "Unavailable", storage: "Unavailable" },
    latest_vitals: {
      ts_unix_ms: 1,
      cpu_pct: 31.4,
      load_1m: 0.42,
      load_5m: 0.38,
      load_15m: 0.31,
      mem_used_bytes: 3 * 1024 ** 3,
      mem_total_bytes: 16 * 1024 ** 3,
      swap_used_bytes: 0,
      swap_total_bytes: 0,
      uptime_secs: 18 * 86400 + 4 * 3600 + 22 * 60,
    },
  },
  {
    id: "n-2",
    name: "edge-vps",
    online: false,
    last_seen_ms: 1,
    host_info: { hostname: "vmi3115148", os_name: "Ubuntu 24.04 LTS", kernel: "6.8.0", arch: "x86_64", tailscale_ip: null, cpu_count: 4 },
    capabilities: null,
    latest_vitals: null,
  },
];

export function audit(over: Partial<AuditEntry>): AuditEntry {
  return {
    id: "a-1",
    created_at_ms: Date.UTC(2026, 11, 25, 4, 12, 8),
    finished_at_ms: Date.UTC(2026, 11, 25, 4, 12, 9),
    actor: "ui-token:demo-ui",
    node_id: "n-1",
    action_type: "SignalProcess(SIGTERM)",
    target: { kind: "SignalProcess", pid: 944, start_time_ticks: 1120, signal: "SIGTERM" },
    reason: "Test guardrail enforcement",
    status: "denied",
    result_message: "blocked: protected remote-access daemon 'tailscaled' (pid 944)",
    ...over,
  };
}
