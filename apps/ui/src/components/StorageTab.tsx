import { useEffect, useState } from "react";
import { clockTime, formatBytes, sinceLabel } from "../lib/format";
import { chainText, checkNowState, formatRate, protectedWhy, smartBadge, usageLevel } from "../lib/storage";
import type { StreamHub } from "../lib/streams";
import { useNow } from "../lib/useNow";
import { useTopic } from "../lib/useTopic";
import type { DiskInfo } from "../types/generated/DiskInfo";
import type { DiskIoRates } from "../types/generated/DiskIoRates";
import type { DockerDfCategory } from "../types/generated/DockerDfCategory";
import type { DockerDiskUsage } from "../types/generated/DockerDiskUsage";
import type { SmartDiskHealth } from "../types/generated/SmartDiskHealth";
import type { StoragePool } from "../types/generated/StoragePool";
import type { StorageSnapshot } from "../types/generated/StorageSnapshot";
import { Sparkline } from "./Sparkline";

const STORAGE_TOPIC = { kind: "Storage" } as const;
/** Util samples kept per disk for the sparkline (2 s each: two minutes). */
const IO_HISTORY = 60;
/** Without an answer (a snapshot) after this long, Check now is offered again. */
const CHECK_REQUEST_HOLD_MS = 15_000;
const CHECK_NOW_TITLE =
  "Results are kept for 10 minutes; Check now re-reads every disk whose result is at least 60 s old (the agent's floor) and the answer is the next snapshot. Sleeping drives are not woken (smartctl -n standby).";

interface Props {
  nodeId: string;
  streams: StreamHub;
  /** Node offline or hub unreachable: Prune is disabled. */
  actionsDisabledReason: string | null;
  /** Why no snapshot can come (node offline): shown instead of waiting. */
  unavailable?: string | null;
  onPrune(docker: DockerDiskUsage): void;
}

const num = (n: number) => n.toLocaleString("en-US");

/** The page is in the background: SMART reads and df only run while someone looks. */
function usePageVisible(): boolean {
  const [visible, setVisible] = useState(() => typeof document === "undefined" || document.visibilityState !== "hidden");
  useEffect(() => {
    const on = () => setVisible(document.visibilityState !== "hidden");
    document.addEventListener("visibilitychange", on);
    return () => document.removeEventListener("visibilitychange", on);
  }, []);
  return visible;
}

export function StorageTab({ nodeId, streams, actionsDisabledReason, unavailable = null, onPrune }: Props) {
  const [snap, setSnap] = useState<{ snapshot: StorageSnapshot; receivedAt: number } | null>(null);
  const [io, setIo] = useState<{ latest: Map<string, DiskIoRates>; util: Map<string, number[]>; ts: number } | null>(null);
  const [streamError, setStreamError] = useState<string | null>(null);
  const [query, setQuery] = useState("");
  const [requestedAt, setRequestedAt] = useState<number | null>(null);
  const visible = usePageVisible();

  useTopic(streams, nodeId, visible ? STORAGE_TOPIC : null, (m) => {
    if (m.type === "StorageSnapshot") {
      setSnap({ snapshot: m.data.snapshot, receivedAt: Date.now() });
      setStreamError(null);
      setRequestedAt(null);
    } else if (m.type === "DiskIo") {
      const sample = m.data.sample;
      // The first sample after the topic starts only primes the counters.
      if (sample.disks.length === 0) return;
      setIo((cur) => {
        const util = new Map(cur?.util ?? []);
        for (const d of sample.disks) util.set(d.name, [...(util.get(d.name) ?? []), d.util_pct].slice(-IO_HISTORY));
        return { latest: new Map(sample.disks.map((d) => [d.name, d])), util, ts: sample.ts_unix_ms };
      });
      setStreamError(null);
    } else if (m.type === "StreamError") {
      setStreamError(m.data.message);
    }
  });

  const now = useNow(1000, !!snap);
  const search = (
    <input
      id="storage-search"
      type="search"
      className="search"
      placeholder="Filter pools and disks…"
      aria-label="Filter pools and disks"
      value={query}
      onChange={(e) => setQuery(e.target.value)}
    />
  );

  if (!snap) {
    return (
      <div className="tab-body">
        <div className="toolbar">
          <div className="note-line" />
          {search}
        </div>
        {streamError && (
          <div className="restricted-alert error" role="alert">
            Storage stream error from the agent: {streamError}
          </div>
        )}
        <div className="empty" data-testid="storage-waiting">
          {unavailable ?? "Waiting for the storage snapshot from the agent… (agents older than Phase 4 send none)"}
        </div>
      </div>
    );
  }

  const s = snap.snapshot;
  const q = query.trim().toLowerCase();
  const poolText = (p: StoragePool) =>
    [p.id, p.fstype, p.source, p.label ?? "", ...p.mount_points, ...p.subvolumes.map((v) => v.path), ...p.bind_mounts.map((b) => b.mount_point), ...p.chains.flatMap((c) => c.links.map((l) => l.name))]
      .join(" ")
      .toLowerCase();
  const diskText = (d: DiskInfo) => [d.name, d.model ?? "", d.vendor ?? "", d.transport, ...d.pools].join(" ").toLowerCase();
  const pools = s.pools.filter((p) => !q || poolText(p).includes(q));
  const disks = s.disks.filter((d) => !q || diskText(d).includes(q));
  const check = checkNowState(s, snap.receivedAt, now);
  const requested = requestedAt !== null && now - requestedAt < CHECK_REQUEST_HOLD_MS;
  // A result's age on the agent's clock, plus the time since the snapshot arrived.
  const ageMs = (h: SmartDiskHealth) => Math.max(0, s.ts_unix_ms - h.checked_at_unix_ms) + Math.max(0, now - snap.receivedAt);

  return (
    <div className="tab-body storage-tab">
      {streamError && (
        <div className="restricted-alert error" role="alert">
          Storage stream error from the agent: {streamError}
        </div>
      )}
      {s.state !== "Available" && (
        <div className={`restricted-alert ${s.state === "Unavailable" ? "muted" : ""}`} role="status" data-testid="storage-banner">
          <span>
            {s.state === "Unavailable"
              ? `Storage is unavailable on this node${s.detail ? `: ${s.detail}` : ""}.`
              : `Some storage could not be read${s.detail ? `: ${s.detail}` : ""}. The pools below show what could.`}
          </span>
        </div>
      )}
      {s.smart_state !== "Available" && (
        <div className={`restricted-alert ${s.smart_state === "Unavailable" ? "muted" : ""}`} role="status" data-testid="smart-banner">
          <span>
            SMART health is {s.smart_state.toLowerCase()}: {s.smart_detail ?? "no detail"}.{" "}
            {s.smart_state === "Restricted" ? (
              <>
                Install <code>deploy/sudoers/crabeye-sec</code> so the helper runs as root (see <code>deploy/sudoers/README.md</code>).
              </>
            ) : (
              <>
                SMART needs <code>crabeye-sec-helper</code> and smartctl (package <code>smartmontools</code>).
              </>
            )}
          </span>
        </div>
      )}
      <div className="toolbar">
        <div className="note-line">
          {s.pools.length} filesystems · {s.disks.length} disks · updated {clockTime(snap.receivedAt)} · refreshes every 10 s, I/O every 2 s
        </div>
        {search}
      </div>

      <section className="group" aria-labelledby="pools-h">
        <h3 className="group-h" id="pools-h">
          Storage pools
          <span className="group-meta" data-testid="hidden-mounts">
            {s.hidden_mounts} pseudo mount{s.hidden_mounts === 1 ? "" : "s"} hidden (proc, sysfs, tmpfs, cgroup, overlay…)
          </span>
        </h3>
        {s.pools_truncated && <div className="restricted-alert muted">More than 256 filesystems: the rest are not listed.</div>}
        <div className="pool-grid">
          {pools.map((p) => (
            <PoolCard key={p.id} pool={p} />
          ))}
        </div>
      </section>

      {q && pools.length === 0 && disks.length === 0 && (
        <div className="empty" data-testid="storage-no-match">
          No pools or disks match “{query.trim()}”.
        </div>
      )}

      <section className="group" aria-labelledby="disks-h">
        <h3 className="group-h" id="disks-h">
          Disks and live I/O
          <span className="group-meta">whole disks only (no partitions, dm, loop or ram devices)</span>
        </h3>
        <div className="tbl-wrap cards-sm">
          <table className="tbl-storage">
            <thead>
              <tr>
                <th>Disk</th>
                <th>Read</th>
                <th>Write</th>
                <th>IOPS r / w</th>
                <th>Util</th>
                <th>In flight</th>
                <th>Last 2 min</th>
              </tr>
            </thead>
            <tbody>
              {disks.map((d) => (
                <DiskRow key={d.name} disk={d} rates={io?.latest.get(d.name) ?? null} util={io?.util.get(d.name) ?? []} />
              ))}
            </tbody>
          </table>
        </div>
      </section>

      <section className="group" aria-labelledby="smart-h">
        <div className="group-hdr">
          <h3 className="group-h" id="smart-h">
            SMART health
            <span className="group-meta">cached 10 min on the agent · sleeping drives are not woken</span>
          </h3>
          <div className="check-now">
            <span className="note-line" data-testid="check-now-note">
              {requested ? "Check requested; the answer is the next snapshot…" : (check.reason ?? "Ready to re-check disks whose result is at least 60 s old")}
            </span>
            <button
              type="button"
              className="btn btn-sm"
              disabled={!check.enabled || requested}
              title={CHECK_NOW_TITLE}
              onClick={() => {
                streams.refreshSmart(nodeId);
                setRequestedAt(Date.now());
              }}
            >
              Check now
            </button>
          </div>
        </div>
        <div className="tbl-wrap cards-sm">
          <table className="tbl-storage tbl-smart">
            <thead>
              <tr>
                <th>Disk</th>
                <th>State</th>
                <th>Temp</th>
                <th>Power-on</th>
                <th>Wear / sectors</th>
                <th>Why</th>
                <th>Checked</th>
              </tr>
            </thead>
            <tbody>
              {disks.map((d) => (
                <SmartRow key={d.name} disk={d} age={d.smart ? ageMs(d.smart) : null} now={now} />
              ))}
            </tbody>
          </table>
        </div>
      </section>

      <DockerReclaim docker={s.docker} disabledReason={actionsDisabledReason} onPrune={onPrune} />
    </div>
  );
}

function Meter({ label, pct, testid, children }: { label: string; pct: number; testid: string; children: React.ReactNode }) {
  const v = Math.max(0, Math.min(100, pct));
  return (
    <div className="usage" data-testid={testid}>
      <div className="usage-txt">{children}</div>
      <div className={`track lvl-${usageLevel(v)}`} role="meter" aria-label={label} aria-valuemin={0} aria-valuemax={100} aria-valuenow={Math.round(v)}>
        <div className="fill" style={{ width: `${v}%` }} />
      </div>
    </div>
  );
}

function PoolCard({ pool: p }: { pool: StoragePool }) {
  const others = p.fstype === "btrfs" ? [] : p.mount_points.filter((m) => m !== p.mount_point);
  return (
    <article className="pool-card" data-testid={`pool-${p.id}`} aria-label={`${p.mount_point} (${p.fstype})`}>
      <div className="pool-top">
        <h4 className="pool-mp mono">{p.mount_point}</h4>
        <span className="badge t-Standard">{p.fstype}</span>
        {p.class !== "Block" && <span className="badge t-Root">{p.class}</span>}
        {p.read_only && <span className="badge t-Root">READ-ONLY</span>}
      </div>
      <div className="pool-src mono dim" title={p.id}>
        {p.source}
        {p.label ? ` · ${p.label}` : ""}
      </div>
      {p.bytes ? (
        <Meter label={`${p.mount_point} space used`} pct={p.bytes.used_pct} testid="bytes">
          {Math.round(p.bytes.used_pct)} % used · {formatBytes(p.bytes.used_bytes)} of {formatBytes(p.bytes.total_bytes)} · {formatBytes(p.bytes.available_bytes)} free
        </Meter>
      ) : (
        <div className="usage dim" data-testid="bytes">
          Usage: {p.usage_detail ?? "not read"}
        </div>
      )}
      {p.inodes.kind === "Known" ? (
        <Meter label={`${p.mount_point} inodes used`} pct={p.inodes.used_pct} testid="inodes">
          Inodes {Math.round(p.inodes.used_pct)} % · {num(p.inodes.used)} of {num(p.inodes.total)}
        </Meter>
      ) : (
        <div className="usage dim" data-testid="inodes">
          {p.inodes.kind === "NotApplicable" ? `Inodes: N/A — ${p.inodes.reason}` : "Inodes: unknown"}
        </div>
      )}
      {p.chains.map((c, i) => (
        <div key={i} className="chain mono" data-testid={`chain-${i}`} title="Device chain, physical disk first">
          {chainText(c, p.fstype)}
        </div>
      ))}
      {p.subvolumes.length > 0 && (
        <ul className="subvols" aria-label="Subvolumes">
          {p.subvolumes.map((v) => (
            <li key={v.path} className="mono">
              <span className="dim">{v.path}</span>
              {v.id !== null && <span className="dim"> (id {v.id})</span>} → {v.mount_points.join(", ")}
            </li>
          ))}
        </ul>
      )}
      {p.bind_mounts.length > 0 && (
        <div className="binds mono" data-testid="bind-mounts">
          {p.bind_mounts.map((b) => (
            <div key={b.mount_point}>
              {b.mount_point} ← {b.root}
              {b.subvolume ? ` (subvolume ${b.subvolume})` : ""}
            </div>
          ))}
        </div>
      )}
      {others.length > 0 && <div className="note-line">Also mounted at {others.join(", ")}</div>}
      {p.mounts_truncated && <div className="note-line">More than 256 mounts: more mounts not listed.</div>}
    </article>
  );
}

function diskLabel(d: DiskInfo): string {
  return [d.model, d.transport === "Unknown" ? null : d.transport, d.size_bytes !== null ? formatBytes(d.size_bytes) : null, d.rotational === true ? "HDD" : d.rotational === false ? "SSD" : null]
    .filter(Boolean)
    .join(" · ");
}

function DiskRow({ disk: d, rates, util }: { disk: DiskInfo; rates: DiskIoRates | null; util: number[] }) {
  return (
    <tr data-testid={`disk-${d.name}`}>
      <td data-label="Disk" className="cell-main">
        <b className="mono">{d.name}</b> {d.virtual_disk && <span className="badge sm-virtual">VIRTUAL</span>}
        <div className="dim small">{diskLabel(d)}</div>
      </td>
      {rates ? (
        <>
          <td data-label="Read" className="mono" data-testid="io-read">
            {formatRate(rates.read_bytes_per_sec)}
          </td>
          <td data-label="Write" className="mono" data-testid="io-write">
            {formatRate(rates.write_bytes_per_sec)}
          </td>
          <td data-label="IOPS r / w" className="mono" data-testid="io-iops">
            {Math.round(rates.read_iops)} / {Math.round(rates.write_iops)}
          </td>
          <td data-label="Util" className="mono">
            <div className={`track util lvl-${usageLevel(rates.util_pct)}`} role="meter" aria-label={`${d.name} utilisation`} aria-valuemin={0} aria-valuemax={100} aria-valuenow={Math.round(rates.util_pct)}>
              <div className="fill" style={{ width: `${Math.max(0, Math.min(100, rates.util_pct))}%` }} />
            </div>
            {Math.round(rates.util_pct)} %
          </td>
          <td data-label="In flight" className="mono">
            {rates.in_flight}
          </td>
          <td data-label="Last 2 min" className="cell-spark">
            <Sparkline values={util} label={`${d.name} utilisation, last ${util.length} samples: now ${Math.round(util[util.length - 1] ?? 0)} %`} />
          </td>
        </>
      ) : (
        <td colSpan={6} className="dim">
          Waiting for the first interval (I/O rates need two readings, 2 s apart)…
        </td>
      )}
    </tr>
  );
}

function wearText(h: SmartDiskHealth): string[] {
  const a = h.attributes;
  const out: string[] = [];
  if (a.nvme_percentage_used !== null) out.push(`wear ${a.nvme_percentage_used} %`);
  if (a.nvme_available_spare_pct !== null) out.push(`spare ${a.nvme_available_spare_pct} %${a.nvme_available_spare_threshold_pct !== null ? ` (min ${a.nvme_available_spare_threshold_pct} %)` : ""}`);
  if (a.nvme_media_errors !== null) out.push(`media errors ${num(a.nvme_media_errors)}`);
  if (a.nvme_critical_warning !== null && a.nvme_critical_warning !== 0) out.push(`critical warning 0x${a.nvme_critical_warning.toString(16).padStart(2, "0")}`);
  if (a.reallocated_sectors !== null) out.push(`reallocated ${num(a.reallocated_sectors)}`);
  if (a.pending_sectors !== null) out.push(`pending ${num(a.pending_sectors)}`);
  if (a.offline_uncorrectable !== null) out.push(`uncorrectable ${num(a.offline_uncorrectable)}`);
  if (a.scsi_grown_defects !== null) out.push(`grown defects ${num(a.scsi_grown_defects)}`);
  return out;
}

function SmartRow({ disk: d, age, now }: { disk: DiskInfo; age: number | null; now: number }) {
  const h = d.smart;
  if (!h) {
    return (
      <tr data-testid={`smart-${d.name}`}>
        <td data-label="Disk" className="cell-main mono">
          <b>{d.name}</b>
        </td>
        <td colSpan={6} className="dim">
          checking…
        </td>
      </tr>
    );
  }
  const b = smartBadge(h.state);
  const a = h.attributes;
  const why = h.reasons.length ? h.reasons : h.detail ? [h.detail] : [];
  return (
    <tr data-testid={`smart-${d.name}`} className={`smart-row sm-row-${h.state}`}>
      <td data-label="Disk" className="cell-main">
        <b className="mono">{d.name}</b> <span className="dim small">{h.model ?? d.model ?? ""}</span>
        <details className="smart-details" data-testid="smart-details">
          <summary>Details</summary>
          <dl>
            <dt>Protocol</dt>
            <dd>{h.protocol}</dd>
            <dt>Serial</dt>
            <dd className="mono">{h.serial ?? "—"}</dd>
            <dt>Firmware</dt>
            <dd className="mono">{h.firmware ?? "—"}</dd>
            {h.capacity_bytes !== null && (
              <>
                <dt>Capacity</dt>
                <dd>{formatBytes(h.capacity_bytes)}</dd>
              </>
            )}
            {a.power_cycles !== null && (
              <>
                <dt>Power cycles</dt>
                <dd>{num(a.power_cycles)}</dd>
              </>
            )}
            {a.nvme_unsafe_shutdowns !== null && (
              <>
                <dt>Unsafe shutdowns</dt>
                <dd>{num(a.nvme_unsafe_shutdowns)}</dd>
              </>
            )}
            <dt>Self-assessment</dt>
            <dd>{h.smart_passed === null ? "—" : h.smart_passed ? "PASSED" : "FAILED"}</dd>
            <dt>smartctl exit</dt>
            <dd className="mono">{h.exit_status ?? "not run"}</dd>
          </dl>
        </details>
      </td>
      <td data-label="State">
        <span className={`badge ${b.cls}`}>{b.word}</span>
        <div className="dim small">{h.protocol === "Unknown" ? "" : h.protocol.toUpperCase()}</div>
      </td>
      <td data-label="Temp" className="mono nowrap">
        {a.temperature_c !== null ? `${a.temperature_c} °C` : "—"}
      </td>
      <td data-label="Power-on" className="mono nowrap">
        {a.power_on_hours !== null ? `${num(a.power_on_hours)} h` : "—"}
      </td>
      <td data-label="Wear / sectors" className="mono small">
        {wearText(h).join(" · ") || "—"}
      </td>
      <td data-label="Why" className="cell-why">
        {why.length ? (
          <ul className="reasons">
            {why.map((r) => (
              <li key={r}>{r}</li>
            ))}
          </ul>
        ) : (
          <span className="dim">—</span>
        )}
      </td>
      <td data-label="Checked" className="small nowrap" title={new Date(now - (age ?? 0)).toLocaleString()}>
        {age !== null ? sinceLabel(now - age, now) : "—"}
      </td>
    </tr>
  );
}

const CATS: { key: "images" | "containers" | "volumes" | "build_cache"; label: string }[] = [
  { key: "images", label: "Images" },
  { key: "containers", label: "Containers" },
  { key: "volumes", label: "Volumes" },
  { key: "build_cache", label: "Build cache" },
];

function DockerReclaim({ docker, disabledReason, onPrune }: { docker: DockerDiskUsage | null; disabledReason: string | null; onPrune(d: DockerDiskUsage): void }) {
  if (!docker) {
    return (
      <section className="group" data-testid="docker-reclaim" aria-labelledby="reclaim-h">
        <h3 className="group-h" id="reclaim-h">
          Docker disk usage
        </h3>
        <div className="empty">Docker is not configured on this node&apos;s agent: no disk usage to show or reclaim.</div>
      </section>
    );
  }
  const unusable = docker.state !== "Available";
  const reason = disabledReason ?? (unusable ? `Docker is ${docker.state.toLowerCase()}` : null);
  const cat = (c: DockerDfCategory) => `${c.count} (${c.active} in use)`;
  return (
    <section className="group" data-testid="docker-reclaim" aria-labelledby="reclaim-h">
      <div className="group-hdr">
        <h3 className="group-h" id="reclaim-h">
          Docker disk usage
          <span className="group-meta">read {clockTime(docker.ts_unix_ms)} · re-read every 60 s and after a prune</span>
        </h3>
        <button type="button" className="btn btn-sm btn-danger" disabled={!!reason} title={reason ?? "Choose what to prune; volumes are never pruned"} onClick={() => onPrune(docker)}>
          Prune…
        </button>
      </div>
      {unusable && (
        <div className="restricted-alert muted" role="status">
          Docker is {docker.state.toLowerCase()}
          {docker.detail ? `: ${docker.detail}` : ""}.
        </div>
      )}
      <div className="tbl-wrap cards-sm">
        <table className="tbl-storage tbl-df">
          <thead>
            <tr>
              <th>Category</th>
              <th>Count</th>
              <th>Size</th>
              <th>Reclaimable</th>
            </tr>
          </thead>
          <tbody>
            {CATS.map(({ key, label }) => {
              const c = docker[key];
              return (
                <tr key={key} data-testid={`df-${key === "build_cache" ? "build-cache" : key}`}>
                  <td data-label="Category" className="cell-main">
                    <b>{label}</b>
                    {key === "volumes" && <span className="dim small"> · shown only, never pruned</span>}
                  </td>
                  <td data-label="Count" className="mono">
                    {cat(c)}
                  </td>
                  <td data-label="Size" className="mono">
                    {formatBytes(c.size_bytes)}
                  </td>
                  <td data-label="Reclaimable" className="mono">
                    {formatBytes(c.reclaimable_bytes)}
                  </td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </div>
      <div className="note-line" data-testid="dangling">
        {docker.dangling_images} dangling image{docker.dangling_images === 1 ? "" : "s"} ({formatBytes(docker.dangling_images_bytes)}) · tagged images are never pruned
      </div>
      <h4 className="sub-h">Stopped containers ({docker.stopped_containers.length})</h4>
      {docker.stopped_containers.length === 0 ? (
        <div className="empty">No stopped containers.</div>
      ) : (
        <ul className="stopped-list">
          {docker.stopped_containers.map((c) => (
            <li key={c.id} data-testid={`stopped-${c.name}`} className={c.protected_reason ? "kept" : ""}>
              <span className="mono">{c.name}</span>
              <span className="dim small ellip-wrap">{c.image}</span>
              <span className="mono small">{c.size_rw_bytes !== null ? formatBytes(c.size_rw_bytes) : "—"}</span>
              {c.protected_reason ? (
                <span className="badge t-Root" title={c.protected_reason}>
                  PROTECTED
                </span>
              ) : (
                <span className="badge t-Standard">{c.state}</span>
              )}
              {c.protected_reason && <span className="dim small">kept: {protectedWhy(c.protected_reason)}</span>}
            </li>
          ))}
        </ul>
      )}
      {docker.candidates_truncated && <div className="note-line">More than 200 stopped containers: the list is cut.</div>}
    </section>
  );
}
