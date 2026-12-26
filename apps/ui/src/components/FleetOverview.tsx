import { useRef } from "react";
import type { HostVitals } from "../types/generated/HostVitals";
import type { NodeSummary } from "../types/generated/NodeSummary";
import type { VitalsSample } from "../types/generated/VitalsSample";
import { formatUptime, gib } from "../lib/format";
import type { PendingView } from "../lib/useNow";
import { CountdownChip } from "./FirewallCountdown";
import { phasePills } from "../lib/storage";
import { sparkSeries } from "../lib/vitalsHistory";
import { Sparkline } from "./Sparkline";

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
  /** Phase 4: persisted vitals per node (sidebar sparklines). */
  history?: Record<string, { rows: VitalsSample[]; error: string | null }>;
  /** The time the sparkline window ends at (tests); default now. */
  now?: number;
}

function Pulse({ online, stale }: { online: boolean; stale: boolean }) {
  const [cls, label] = stale
    ? ["p-stale", `Last known ${online ? "online" : "offline"} (hub unreachable)`]
    : online
      ? ["p-online", "Online (live)"]
      : ["p-offline", "Offline"];
  return <span className={`pulse ${cls}`} role="img" aria-label={label} title={label} />;
}

function SparkRow({ label, values, name, text }: { label: string; values: number[]; name: string; text: string }) {
  const now = Math.round(values[values.length - 1] ?? 0);
  return (
    <div className="spark-row">
      <span>{label}</span>
      <Sparkline
        values={values}
        width={160}
        height={22}
        className={label === "CPU" ? "spark-cpu" : "spark-ram"}
        label={`${name} ${label} over the last 15 min (${values.length} points), now ${now} %`}
      />
      <span>{text}</span>
    </div>
  );
}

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

/** Live points kept per node between history fetches (2 s each: the whole window). */
const MAX_LIVE_POINTS = 450;

export function FleetOverview({ nodes, selectedId, onSelect, stale = false, loadFailed = false, pending = {}, history = {}, now }: Props) {
  // Live vitals seen per node, so the sparkline moves between fetches.
  const liveRef = useRef(new Map<string, HostVitals[]>());
  for (const n of nodes) {
    const v = n.latest_vitals;
    if (!v) continue;
    const buf = liveRef.current.get(n.id) ?? [];
    if (!buf.length || v.ts_unix_ms > buf[buf.length - 1]!.ts_unix_ms) liveRef.current.set(n.id, [...buf, v].slice(-MAX_LIVE_POINTS));
  }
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
        const h = history[n.id];
        const series = sparkSeries(h?.rows ?? [], liveRef.current.get(n.id) ?? null, now ?? Math.max(Date.now(), v?.ts_unix_ms ?? 0));
        const hasSpark = series.cpu.length >= 2;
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
                <div className="node-name-row">
                  <Pulse online={n.online} stale={stale} />
                  <div className="node-name">{n.name}</div>
                </div>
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
                {hasSpark ? (
                  <>
                    <SparkRow label="CPU" values={series.cpu} name={n.name} text={`${Math.round(v.cpu_pct)}%`} />
                    <SparkRow label="RAM" values={series.ram} name={n.name} text={`${gib(v.mem_used_bytes)}/${gib(v.mem_total_bytes)}G`} />
                  </>
                ) : (
                  <>
                    <Bar label="CPU" pct={v.cpu_pct} text={`${Math.round(v.cpu_pct)}%`} />
                    <Bar label="RAM" pct={ramPct} text={`${gib(v.mem_used_bytes)}/${gib(v.mem_total_bytes)}G`} />
                    {h?.error ? (
                      <div className="node-meta small" title={h.error}>
                        history unavailable
                      </div>
                    ) : (
                      <div className="node-meta small">no history yet</div>
                    )}
                  </>
                )}
                <div className="node-meta mono">
                  load {v.load_1m.toFixed(2)} · {v.load_5m.toFixed(2)} · {v.load_15m.toFixed(2)}
                </div>
              </>
            ) : (
              <div className="node-meta">no vitals yet</div>
            )}
            <div className="caps-row">
              {phasePills(n.capabilities).map((p) => (
                <span key={p.id} className={`phase-pill pp-${p.state}`} title={p.title} aria-label={p.ariaLabel} role="img">
                  {p.label}
                </span>
              ))}
            </div>
          </div>
        );
      })}
    </aside>
  );
}
