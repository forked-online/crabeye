import type { ModuleState } from "../types/generated/ModuleState";
import type { NodeCapabilities } from "../types/generated/NodeCapabilities";
import type { NodeSummary } from "../types/generated/NodeSummary";
import type { VitalsSample } from "../types/generated/VitalsSample";
import { formatUptime, gib } from "../lib/format";
import type { PendingView } from "../lib/useNow";
import { CountdownChip } from "./FirewallCountdown";

interface Props {
  nodes: NodeSummary[];
  selectedId: string | null;
  onSelect(id: string): void;
  /** The hub socket is down: node state is last known, not live. */
  stale?: boolean;
  /** The node list could not be read from the hub. */
  loadFailed?: boolean;
  /** Phase 3: pending firewall changes per node (a counting chip on the card). */
  pending?: Record<string, PendingView>;
  /** Phase 4: persisted vitals per node (sidebar sparklines). Skeleton (P4 UI red). */
  history?: Record<string, { rows: VitalsSample[]; error: string | null }>;
  /** The time the sparkline window ends at (tests); default now. */
  now?: number;
}

const MODULES: { label: string; key: keyof NodeCapabilities; name: string }[] = [
  { label: "P1:Proc", key: "processes", name: "Processes" },
  { label: "P2:Systemd", key: "systemd_system", name: "Systemd" },
  { label: "P2:Docker", key: "docker", name: "Docker" },
  { label: "P3:Fail2ban", key: "fail2ban", name: "Fail2ban" },
  { label: "P4:Disks", key: "storage", name: "Storage" },
];

function Bar({ label, pct, text }: { label: string; pct: number; text: string }) {
  const clamped = Math.max(0, Math.min(100, pct));
  return (
    <div className="bar-row">
      <span>{label}</span>
      <div className="track">
        <div className={`fill ${clamped > 75 ? "warn" : ""}`} style={{ width: `${clamped}%` }} />
      </div>
      <span>{text}</span>
    </div>
  );
}

export function FleetOverview({ nodes, selectedId, onSelect, stale = false, loadFailed = false, pending = {} }: Props) {
  return (
    <aside className="fleet" aria-label="Tailscale fleet">
      <div className="sec-lbl">
        <span>Tailscale Fleet</span>
        <span>{nodes.length === 1 ? "1 node" : `${nodes.length} nodes`}</span>
      </div>
      {nodes.length === 0 &&
        (loadFailed ? (
          <div className="empty">Could not load the fleet from the hub. The reason is shown with the page errors.</div>
        ) : (
          <div className="empty">No nodes enrolled yet. Run `crabeye-hub token create` and start an agent.</div>
        ))}
      {nodes.map((n) => {
        const info = n.host_info;
        const v = n.latest_vitals;
        const ramPct = v && v.mem_total_bytes > 0 ? (v.mem_used_bytes / v.mem_total_bytes) * 100 : 0;
        return (
          <div
            key={n.id}
            data-testid={`node-card-${n.id}`}
            className={`node-card ${n.id === selectedId ? "sel" : ""} ${n.online ? "" : "offline"}`}
            role="button"
            tabIndex={0}
            onClick={() => onSelect(n.id)}
            onKeyDown={(e) => (e.key === "Enter" || e.key === " ") && onSelect(n.id)}
            title={stale ? `Hub unreachable; last known: ${n.online ? "online" : "offline"}` : undefined}
          >
            <div className="node-top">
              <div>
                <div className="node-name">{n.name}</div>
                <div className="node-ip">{info?.tailscale_ip ?? "no Tailscale IP"}</div>
              </div>
              {stale ? (
                <span className="badge t-Root">UNKNOWN</span>
              ) : (
                <span className={`badge ${n.online ? "t-Sandboxed" : "t-Standard"}`}>{n.online ? "ONLINE" : "OFFLINE"}</span>
              )}
            </div>
            {pending[n.id] && <CountdownChip nodeName={n.name} view={pending[n.id]!} />}
            <div className="node-meta">
              {info ? `${info.os_name} · kernel ${info.kernel}` : "awaiting first Hello"}
              {v ? ` · up ${formatUptime(v.uptime_secs)}` : ""}
            </div>
            {v ? (
              <>
                <Bar label="CPU" pct={v.cpu_pct} text={`${Math.round(v.cpu_pct)}%`} />
                <Bar label="RAM" pct={ramPct} text={`${gib(v.mem_used_bytes)}/${gib(v.mem_total_bytes)}G`} />
                <div className="node-meta mono">
                  load {v.load_1m.toFixed(2)} · {v.load_5m.toFixed(2)} · {v.load_15m.toFixed(2)}
                </div>
              </>
            ) : (
              <div className="node-meta">no vitals yet</div>
            )}
            <div className="caps-row">
              {MODULES.map((m) => {
                const state: ModuleState = n.capabilities?.[m.key] ?? "Unavailable";
                const active = state !== "Unavailable";
                return (
                  <span key={m.label} className={`mod-pill ${active ? "active" : ""}`} title={`${m.name}: ${state}`}>
                    {m.label}
                  </span>
                );
              })}
            </div>
          </div>
        );
      })}
    </aside>
  );
}
