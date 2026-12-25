import type { AuditEntry } from "../types/generated/AuditEntry";
import type { NodeSummary } from "../types/generated/NodeSummary";
import type { ComposeStack } from "../types/generated/ComposeStack";
import type { DockerContainerInfo } from "../types/generated/DockerContainerInfo";
import type { DockerSnapshot } from "../types/generated/DockerSnapshot";
import type { ProcessInfo } from "../types/generated/ProcessInfo";
import type { SystemdUnitInfo } from "../types/generated/SystemdUnitInfo";
import type { SystemdUnitsSnapshot } from "../types/generated/SystemdUnitsSnapshot";
import type { BannedIp } from "../types/generated/BannedIp";
import type { ExposureEntry } from "../types/generated/ExposureEntry";
import type { FirewallRule } from "../types/generated/FirewallRule";
import type { FirewallStatus } from "../types/generated/FirewallStatus";
import type { PendingFirewallChange } from "../types/generated/PendingFirewallChange";
import type { SecuritySnapshot } from "../types/generated/SecuritySnapshot";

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

// ---- Phase 2 fixtures (shapes follow the showcase node) ----------------------

/** A full 64-hex container id built from one byte. */
export function cid(n: number): string {
  return n.toString(16).padStart(2, "0").repeat(32);
}

export function unitInfo(over: Partial<SystemdUnitInfo>): SystemdUnitInfo {
  return {
    scope: { kind: "System" },
    name: "nginx.service",
    description: "A high performance web server",
    load_state: "loaded",
    active_state: "active",
    sub_state: "running",
    unit_file_state: "enabled",
    main_pid: 2310,
    active_enter_unix_ms: Date.UTC(2026, 11, 25, 3, 0, 0),
    protected_reason: null,
    blocked_actions: [],
    ...over,
  };
}

export const UNITS: SystemdUnitInfo[] = [
  unitInfo({}),
  unitInfo({ name: "sshd.service", description: "OpenBSD Secure Shell server", main_pid: 812, protected_reason: "remote access: stopping it could lock you out" }),
  unitInfo({ name: "certbot.service", description: "Certbot", active_state: "failed", sub_state: "failed", unit_file_state: "static", main_pid: null, active_enter_unix_ms: null }),
  unitInfo({ name: "apache2.service", description: "The Apache HTTP Server", active_state: "inactive", sub_state: "dead", unit_file_state: "disabled", main_pid: null, active_enter_unix_ms: null }),
  unitInfo({ scope: { kind: "User", uid: 1000 }, name: "syncthing.service", description: "Syncthing", main_pid: 4102 }),
  unitInfo({ scope: { kind: "User", uid: 1001 }, name: "orca.service", description: "Orca worker", main_pid: 9999 }),
];

export function unitsSnapshot(over: Partial<SystemdUnitsSnapshot> = {}): SystemdUnitsSnapshot {
  return {
    ts_unix_ms: 1,
    scopes: [
      { scope: { kind: "System" }, state: "Available", detail: null },
      { scope: { kind: "User", uid: 1000 }, state: "Available", detail: null },
      { scope: { kind: "User", uid: 1001 }, state: "Restricted", detail: "read-only: uid 1001 bus; actions need an agent running as uid 1001" },
    ],
    units: UNITS,
    skipped_invalid_names: 0,
    truncated: 0,
    ...over,
  };
}

export function container(over: Partial<DockerContainerInfo>): DockerContainerInfo {
  return {
    id: cid(1),
    name: "blog-web-1",
    image: "nginx:1.27",
    state: "running",
    status: "Up 3 hours (healthy)",
    health: "healthy",
    created_unix_ms: 1,
    pid: 4102,
    restart_count: 0,
    compose_project: "blog",
    compose_service: "web",
    ports: [
      { proto: "Tcp", container_port: 80, host_ip: "0.0.0.0", host_port: 8080, exposure: "Public" },
      { proto: "Tcp", container_port: 6379, host_ip: null, host_port: null, exposure: null },
    ],
    protected_reason: null,
    ...over,
  };
}

export const CONTAINERS: DockerContainerInfo[] = [
  container({}),
  container({ id: cid(2), name: "blog-db-1", image: "postgres:16", compose_service: "db", pid: 2310, ports: [{ proto: "Tcp", container_port: 5432, host_ip: "127.0.0.1", host_port: 5432, exposure: "Loopback" }] }),
  container({ id: cid(3), name: "monitoring-node-exporter-1", image: "prom/node-exporter", compose_project: "monitoring", compose_service: "node-exporter", health: null, status: "Up 3 hours", pid: 6819, ports: [], protected_reason: "label crabeye.protected=true" }),
  container({ id: cid(4), name: "monitoring-grafana-1", image: "grafana/grafana", compose_project: "monitoring", compose_service: "grafana", pid: 1540, ports: [{ proto: "Tcp", container_port: 3000, host_ip: "100.88.12.34", host_port: 3000, exposure: "Tailscale" }] }),
  container({ id: cid(5), name: "crabeye-hub", image: "crabeye/hub", compose_project: null, compose_service: null, health: null, status: "Up 3 hours", pid: 1, ports: [], protected_reason: "crabeye-* containers are protected" }),
  container({ id: cid(6), name: "restic-backup", image: "restic/restic", compose_project: null, compose_service: null, state: "exited", status: "Exited (0) 2 hours ago", health: null, pid: null, ports: [] }),
];

export const STACKS: ComposeStack[] = [
  { project: "blog", services: ["db", "web"], container_ids: [cid(2), cid(1)], running: 2, total: 2, protected_count: 0 },
  { project: "monitoring", services: ["grafana", "node-exporter"], container_ids: [cid(4), cid(3)], running: 2, total: 2, protected_count: 1 },
];

export function dockerSnapshot(over: Partial<DockerSnapshot> = {}): DockerSnapshot {
  return { ts_unix_ms: 1, state: "Available", detail: null, engine_version: "27.3.1", containers: CONTAINERS, stacks: STACKS, ...over };
}

/* ---- Phase 3: a Security snapshot shaped like the showcase node ---- */

export const SEC_NOW = 1_798_229_400_000;

export function banned(over: Partial<BannedIp>): BannedIp {
  return {
    ip: "203.0.113.7",
    banned_at_unix_ms: SEC_NOW - 60_000,
    ban_secs: 600,
    expires_at_unix_ms: SEC_NOW + 540_000,
    remaining_secs: 540,
    permanent: false,
    ban_count: 3,
    protected_reason: null,
    ...over,
  };
}

export function fwRule(id: string, over: Partial<FirewallRule>): FirewallRule {
  return { id, chain: "ufw", position: Number(id.split(":")[1] ?? 0), spec: null, family: "Both", raw: "", managed: false, protected_reason: null, ...over };
}

export const FW_RULES: FirewallRule[] = [
  fwRule("ufw:1", { spec: { action: "deny", proto: "tcp", port: { start: 9187, end: 9187 }, source: null, interface: null }, raw: "deny 9187/tcp" }),
  fwRule("ufw:2", { spec: { action: "allow", proto: "tcp", port: { start: 22, end: 22 }, source: null, interface: null }, raw: "allow 22/tcp", protected_reason: "keeps SSH reachable (port 22/tcp)" }),
  fwRule("ufw:3", { spec: { action: "allow", proto: "tcp", port: { start: 2222, end: 2222 }, source: null, interface: null }, raw: "allow 2222/tcp", protected_reason: "keeps SSH reachable (port 2222/tcp)" }),
  fwRule("ufw:4", { spec: { action: "allow", proto: "any", port: null, source: null, interface: "tailscale0" }, raw: "allow in on tailscale0", protected_reason: "keeps tailnet access (tailscale0)" }),
  fwRule("ufw:5", { spec: null, raw: "allow 80,443/tcp" }),
  fwRule("ufw:6", {
    spec: { action: "allow", proto: "tcp", port: { start: 5432, end: 5432 }, source: "10.0.0.0/8", interface: null },
    family: "V4",
    raw: "allow proto tcp from 10.0.0.0/8 to any port 5432 comment 'crabeye:earlier-session'",
    managed: true,
  }),
];

export function firewallStatus(over: Partial<FirewallStatus> = {}): FirewallStatus {
  return {
    state: "Available",
    detail: null,
    backend: "Ufw",
    active: true,
    default_incoming: "deny",
    chains: [{ id: "ufw", policy: "deny", managed: false }],
    rules: FW_RULES,
    unparsed_rules: 1,
    ssh_ports: [22, 2222],
    ssh_port_source: "SshdT",
    nft_tables: ["ip filter", "ip nat"],
    docker_chains: true,
    pending: null,
    warnings: ["Docker-published ports go through Docker's own iptables rules (DNAT, FORWARD), past the input rules"],
    ...over,
  };
}

export const EXPOSURE: ExposureEntry[] = [
  { subject: { kind: "Process", pid: 14467, start_time_ticks: 3581064, name: "crabeye-sim" }, proto: "Tcp", bind_addr: "0.0.0.0", port: 2222, class: "INTERNET_REACHABLE", reason: "2222/tcp: allowed from anywhere by 'allow 2222/tcp'", certain: false, rule_ids: ["ufw:3"] },
  { subject: { kind: "Container", id: cid(4), name: "monitoring-grafana-1", container_port: 3000 }, proto: "Tcp", bind_addr: "100.88.12.34", port: 3000, class: "TAILNET_ONLY", reason: "3000/tcp is bound to a tailnet address", certain: true, rule_ids: [] },
  { subject: { kind: "Container", id: cid(2), name: "blog-db-1", container_port: 5432 }, proto: "Tcp", bind_addr: "127.0.0.1", port: 5432, class: "LOCALHOST_ONLY", reason: "5432/tcp is bound to loopback", certain: true, rule_ids: [] },
  { subject: { kind: "Container", id: cid(1), name: "blog-web-1", container_port: 80 }, proto: "Tcp", bind_addr: "0.0.0.0", port: 8080, class: "DOCKER_BYPASSES_UFW", reason: "Docker publishes 8080/tcp through its own iptables rules (DNAT, FORWARD), past UFW", certain: false, rule_ids: ["ufw:4"] },
  { subject: { kind: "Container", id: cid(7), name: "monitoring-prometheus-1", container_port: 9090 }, proto: "Tcp", bind_addr: "10.0.0.5", port: 9090, class: "PRIVATE_NETWORK_ONLY", reason: "9090/tcp is bound to a private address", certain: true, rule_ids: [] },
  { subject: { kind: "Process", pid: 14467, start_time_ticks: 3581064, name: "crabeye-sim" }, proto: "Tcp", bind_addr: "0.0.0.0", port: 9187, class: "FIREWALL_BLOCKED", reason: "9187/tcp: blocked by 'deny 9187/tcp'", certain: false, rule_ids: ["ufw:1"] },
];

export function securitySnapshot(over: Partial<SecuritySnapshot> = {}): SecuritySnapshot {
  return {
    ts_unix_ms: SEC_NOW,
    helper: "Available",
    helper_detail: null,
    fail2ban: {
      state: "Available",
      detail: null,
      version: "Fail2Ban v1.0.2",
      ban_times: "Bips",
      jails: [
        {
          name: "sshd",
          currently_failed: 4,
          total_failed: 231,
          currently_banned: 3,
          total_banned: 42,
          bantime_secs: 600,
          findtime_secs: 600,
          maxretry: 5,
          banned: [
            banned({}),
            banned({ ip: "2001:db8::bad", ban_count: 1, remaining_secs: 0 }),
            banned({ ip: "100.101.102.103", ban_count: 1, protected_reason: "protected address: 100.101.102.103 is Tailscale (100.64.0.0/10)" }),
          ],
          banned_truncated: 0,
          ignore_ips: ["127.0.0.1/8", "::1"],
        },
        {
          name: "recidive",
          currently_failed: 0,
          total_failed: 6,
          currently_banned: 1,
          total_banned: 1,
          bantime_secs: 604800,
          findtime_secs: 86400,
          maxretry: 5,
          banned: [banned({ ip: "198.51.100.66", ban_secs: null, expires_at_unix_ms: null, remaining_secs: null, permanent: true, ban_count: 5 })],
          banned_truncated: 0,
          ignore_ips: ["127.0.0.1/8", "::1"],
        },
      ],
      jails_truncated: 0,
      whitelist: [
        { scope: { kind: "Global" }, cidr: "198.51.100.0/24" },
        { scope: { kind: "Jail", jail: "sshd" }, cidr: "127.0.0.1/32" },
      ],
    },
    firewall: firewallStatus(),
    exposure: EXPOSURE,
    exposure_truncated: 0,
    ...over,
  };
}

export function pendingChange(over: Partial<PendingFirewallChange> = {}): PendingFirewallChange {
  return {
    change_id: "0b1c3f9e-2a44-4c2e-9d6a-1f2e3d4c5b6a",
    change: { op: "AddRule", rule: { action: "allow", proto: "tcp", port: { start: 8443, end: 8443 }, source: null, interface: null } },
    backend: "Ufw",
    applied_at_unix_ms: SEC_NOW,
    deadline_unix_ms: SEC_NOW + 10_000,
    timeout_ms: 10_000,
    remaining_ms: 10_000,
    ...over,
  };
}
