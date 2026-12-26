import { Fragment, useState } from "react";
import { formatBytes, hostAddr } from "../lib/format";
import type { StreamHub } from "../lib/streams";
import { useTopic } from "../lib/useTopic";
import type { ComposeStack } from "../types/generated/ComposeStack";
import type { ContainerPort } from "../types/generated/ContainerPort";
import type { ContainerStats } from "../types/generated/ContainerStats";
import type { DockerContainerAction } from "../types/generated/DockerContainerAction";
import type { DockerContainerInfo } from "../types/generated/DockerContainerInfo";
import type { DockerSnapshot } from "../types/generated/DockerSnapshot";
import type { ExposureEntry } from "../types/generated/ExposureEntry";

const DOCKER_TOPIC = { kind: "Docker" } as const;
const SECURITY_TOPIC = { kind: "Security" } as const;

/** Effective Exposure entries that bypass UFW, by `container id/host port`. */
type Bypass = Map<string, ExposureEntry>;
const bypassKey = (id: string, hostPort: number) => `${id}/${hostPort}`;
const VERBS: DockerContainerAction[] = ["start", "stop", "restart"];
const cap = (s: string) => s.charAt(0).toUpperCase() + s.slice(1);

interface Props {
  nodeId: string;
  streams: StreamHub;
  /** Node offline or hub unreachable: every action is disabled. */
  actionsDisabledReason: string | null;
  /** Why no Docker snapshot can come (node offline, Docker unavailable or an older agent): shown instead of waiting. */
  unavailable?: string | null;
  onAction(container: DockerContainerInfo, action: DockerContainerAction): void;
  onStackRestart(stack: ComposeStack, members: DockerContainerInfo[]): void;
  onOpenLogs(container: DockerContainerInfo): void;
  onPid(pid: number): void;
}

function portLabel(p: ContainerPort): string {
  const proto = p.proto.toLowerCase();
  if (p.host_port == null) return `${p.container_port}/${proto}`;
  return `${hostAddr(p.host_ip ?? "0.0.0.0")}:${p.host_port}→${p.container_port}/${proto} · ${p.exposure ?? "Public"}`;
}

export function DockerTab({ nodeId, streams, actionsDisabledReason, unavailable = null, onAction, onStackRestart, onOpenLogs, onPid }: Props) {
  const [snap, setSnap] = useState<DockerSnapshot | null>(null);
  const [streamError, setStreamError] = useState<string | null>(null);
  const [query, setQuery] = useState("");
  const [expanded, setExpanded] = useState<Set<string>>(() => new Set());
  const [bypass, setBypass] = useState<Bypass>(() => new Map());

  useTopic(streams, nodeId, DOCKER_TOPIC, (m) => {
    if (m.type === "DockerSnapshot") {
      setSnap(m.data.snapshot);
      setStreamError(null);
    } else if (m.type === "StreamError") {
      setStreamError(m.data.message);
    }
  });

  // Phase 3: Effective Exposure marks Docker-published ports that go past UFW.
  useTopic(streams, nodeId, SECURITY_TOPIC, (m) => {
    if (m.type !== "SecuritySnapshot") return;
    const next: Bypass = new Map();
    for (const e of m.data.snapshot.exposure) {
      if (e.class === "DOCKER_BYPASSES_UFW" && e.subject.kind === "Container") next.set(bypassKey(e.subject.id, e.port), e);
    }
    setBypass(next);
  });

  const toggle = (id: string) =>
    setExpanded((cur) => {
      const next = new Set(cur);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });

  const q = query.trim().toLowerCase();
  const matches = (c: DockerContainerInfo) => !q || [c.name, c.image, c.compose_project ?? "", c.compose_service ?? "", c.status].join(" ").toLowerCase().includes(q);
  const byId = new Map((snap?.containers ?? []).map((c) => [c.id, c]));
  const inStack = new Set((snap?.stacks ?? []).flatMap((s) => s.container_ids));
  const standalone = (snap?.containers ?? []).filter((c) => !inStack.has(c.id)).sort((a, b) => a.name.localeCompare(b.name));

  const table = (containers: DockerContainerInfo[]) => (
    <div className="tbl-wrap cards-sm no-anchor">
      {/* Fixed columns (R3-M5): live status text ("Up About a minute (healthy)")
          ellipsizes instead of pushing Stop/Stats past the card at 1280 px. */}
      <table className="tbl-fixed tbl-docker">
        <colgroup>
          <col className="col-main" />
          <col className="col-state" />
          <col className="col-ports" />
          <col className="col-pid" />
          <col className="col-actions" />
        </colgroup>
        <thead>
          <tr>
            <th>Container</th>
            <th>State</th>
            <th>Ports</th>
            <th>PID</th>
            <th>Actions</th>
          </tr>
        </thead>
        <tbody>
          {containers.map((c) => (
            <Fragment key={c.id}>
              <ContainerRow
                c={c}
                open={expanded.has(c.id)}
                disabledReason={actionsDisabledReason}
                bypass={bypass}
                onToggle={() => toggle(c.id)}
                onAction={onAction}
                onOpenLogs={onOpenLogs}
                onPid={onPid}
              />
              {expanded.has(c.id) && (
                <tr className="stats-row">
                  <td colSpan={5}>
                    <StatsPanel nodeId={nodeId} streams={streams} id={c.id} />
                  </td>
                </tr>
              )}
            </Fragment>
          ))}
        </tbody>
      </table>
    </div>
  );

  return (
    <div className="tab-body">
      {streamError && (
        <div className="restricted-alert error" role="alert">
          Docker stream error from the agent: {streamError}
        </div>
      )}
      <div className="toolbar" hidden={!!snap && snap.state !== "Available" && snap.containers.length === 0}>
        <div className="note-line">
          {snap?.state === "Available"
            ? `Docker Engine ${snap.engine_version ?? "(version unknown)"} · ${snap.containers.length} containers · ${snap.stacks.length} Compose stacks`
            : null}
        </div>
        <input
          id="container-search"
          type="search"
          className="search"
          placeholder="Filter containers…"
          aria-label="Search containers"
          value={query}
          onChange={(e) => setQuery(e.target.value)}
        />
      </div>

      {!snap ? (
        <div className="empty" data-testid="docker-waiting">
          {unavailable ?? "Waiting for the Docker snapshot from the agent…"}
        </div>
      ) : (
        <>
          {snap.state !== "Available" && (
            <div className={`restricted-alert ${snap.state === "Unavailable" ? "muted" : ""}`} role="status" data-testid="docker-banner">
              <span>
                {snap.state === "Unavailable"
                  ? `Docker is unavailable on this node${snap.detail ? `: ${snap.detail}` : ""}. No containers can be listed or managed here.`
                  : `Docker socket access is restricted${snap.detail ? `: ${snap.detail}` : ""}.`}
              </span>
            </div>
          )}
          {snap.stacks.map((stack) => {
            const members = stack.container_ids.map((id) => byId.get(id)).filter((c): c is DockerContainerInfo => !!c);
            const shown = members.filter(matches);
            if (q && shown.length === 0) return null;
            const allProtected = members.length > 0 && members.every((m) => m.protected_reason);
            return (
              <section key={stack.project} className="group stack-card" data-testid={`stack-${stack.project}`} aria-labelledby={`stack-h-${stack.project}`}>
                <div className="group-hdr">
                  <h3 className="group-h" id={`stack-h-${stack.project}`}>
                    <span className="stack-icon" aria-hidden="true">
                      ▤
                    </span>
                    {stack.project}
                    <span className="group-meta">
                      {stack.running}/{stack.total} running · {stack.services.join(", ")}
                      {stack.protected_count > 0 ? ` · ${stack.protected_count} protected (skipped on restart)` : ""}
                    </span>
                  </h3>
                  <button
                    type="button"
                    className="btn btn-sm btn-danger"
                    aria-label={`Restart stack ${stack.project}`}
                    disabled={!!actionsDisabledReason || allProtected}
                    title={actionsDisabledReason ?? (allProtected ? "every member is protected" : undefined)}
                    onClick={() => onStackRestart(stack, members)}
                  >
                    Restart stack
                  </button>
                </div>
                {table(shown)}
              </section>
            );
          })}
          {standalone.filter(matches).length > 0 && (
            <section className="group" data-testid="stack-standalone" aria-labelledby="stack-h-standalone">
              <h3 className="group-h" id="stack-h-standalone">
                Standalone containers
                <span className="group-meta">{standalone.length} not in a Compose stack</span>
              </h3>
              {table(standalone.filter(matches))}
            </section>
          )}
          {snap.state === "Available" && snap.containers.length === 0 && <div className="empty">No containers on this node.</div>}
          {q && snap.containers.length > 0 && !snap.containers.some(matches) && (
            <div className="empty" data-testid="docker-no-match">
              No containers match “{query.trim()}”.
            </div>
          )}
        </>
      )}
    </div>
  );
}

function ContainerRow({
  c,
  open,
  disabledReason,
  bypass,
  onToggle,
  onAction,
  onOpenLogs,
  onPid,
}: {
  c: DockerContainerInfo;
  open: boolean;
  disabledReason: string | null;
  bypass: Bypass;
  onToggle(): void;
  onAction: Props["onAction"];
  onOpenLogs: Props["onOpenLogs"];
  onPid: Props["onPid"];
}) {
  const protId = `cprot-${c.id}`;
  return (
    <tr data-testid={`container-row-${c.name}`}>
      <td className="cell-main">
        <button type="button" className="link-btn proc-name" title="Open logs" onClick={() => onOpenLogs(c)}>
          {c.name}
          <span className="sr-only"> (open logs)</span>
        </button>
        {/* The image sits under the name (no column of its own) so the row fits at 1280 px. */}
        <div className="ctr-image mono" title={c.image}>
          {c.image}
        </div>
        {(() => {
          const meta = `${c.compose_service ? `service ${c.compose_service} · ` : ""}${c.id.slice(0, 12)}${
            c.restart_count > 0 ? ` · ${c.restart_count} ${c.restart_count === 1 ? "restart" : "restarts"}` : ""
          }`;
          return (
            <div className="proc-cmd ellip" title={meta}>
              {meta}
            </div>
          );
        })()}
        {c.protected_reason && (
          <div className="prot-reason" id={protId}>
            <span className="prot-pill">Protected</span> {c.protected_reason}
          </div>
        )}
      </td>
      <td data-label="State">
        <div className="state-cell">
          <span className={`badge cs-${c.state}`}>{c.state}</span>
          {c.health && <span className={`badge hs-${c.health}`}>{c.health}</span>}
        </div>
        <div className="proc-cmd ellip" title={c.status}>
          {c.status}
        </div>
      </td>
      <td data-label="Ports" className="cell-ports">
        {c.ports.length ? (
          c.ports.map((p) => {
            const by = p.host_port == null ? undefined : bypass.get(bypassKey(c.id, p.host_port));
            return (
              <span
                key={`${p.proto}-${p.container_port}-${p.host_ip}-${p.host_port}`}
                className={`port ${p.host_port == null ? "p-none" : `p-${p.exposure ?? "Public"}`}`}
                title={portLabel(p)}
              >
                {portLabel(p)}
                {by && (
                  <span className="badge ex-docker port-flag" title={by.reason}>
                    bypasses UFW
                  </span>
                )}
              </span>
            );
          })
        ) : (
          <span className="dim">none</span>
        )}
      </td>
      <td className="mono" data-label="PID">
        {c.pid ? (
          <button type="button" className="pid-link" aria-label={`Show PID ${c.pid} in Processes`} onClick={() => onPid(c.pid!)}>
            #{c.pid}
          </button>
        ) : (
          <span className="dim">—</span>
        )}
      </td>
      <td className="cell-actions">
        <div className="row-actions row-actions-grid">
          {VERBS.map((verb) => {
            const isProtected = !!c.protected_reason && verb !== "start";
            const why = disabledReason ?? (isProtected ? c.protected_reason : null);
            return (
              <button
                key={verb}
                type="button"
                className={`btn btn-sm ${verb === "start" ? "" : "btn-danger"}`}
                aria-label={`${cap(verb)} ${c.name}`}
                aria-describedby={isProtected ? protId : undefined}
                disabled={!!why}
                title={why ?? undefined}
                onClick={() => onAction(c, verb)}
              >
                {cap(verb)}
              </button>
            );
          })}
          <button type="button" className="btn btn-sm btn-stats" aria-expanded={open} aria-label={`Stats for ${c.name}`} onClick={onToggle}>
            {open ? "Hide stats" : "Stats"}
          </button>
        </div>
      </td>
    </tr>
  );
}

function StatsPanel({ nodeId, streams, id }: { nodeId: string; streams: StreamHub; id: string }) {
  const [stats, setStats] = useState<ContainerStats | null>(null);
  const [error, setError] = useState<string | null>(null);
  useTopic(streams, nodeId, { kind: "ContainerStats", id }, (m) => {
    if (m.type === "ContainerStats") {
      setStats(m.data.stats);
      setError(null);
    } else if (m.type === "StreamError") setError(m.data.message);
  });
  return (
    <div className="stats-panel" data-testid={`stats-${id}`}>
      {error && <div className="prot-note">Stats stream error: {error}</div>}
      {!stats ? (
        <span className="dim">Waiting for the first stats sample…</span>
      ) : (
        <dl className="stats-grid">
          <div>
            <dt>CPU</dt>
            <dd>{stats.cpu_pct.toFixed(1)}%</dd>
          </div>
          <div>
            <dt>Memory</dt>
            <dd>
              {formatBytes(stats.mem_used_bytes)} / {formatBytes(stats.mem_limit_bytes)}
              {stats.mem_limit_bytes > 0 ? ` (${Math.round((stats.mem_used_bytes / stats.mem_limit_bytes) * 100)}%)` : ""}
            </dd>
          </div>
          <div>
            <dt>Network</dt>
            <dd>
              ↓ {formatBytes(stats.net_rx_bytes)} · ↑ {formatBytes(stats.net_tx_bytes)}
            </dd>
          </div>
          <div>
            <dt>Block I/O</dt>
            <dd>
              read {formatBytes(stats.blk_read_bytes)} · write {formatBytes(stats.blk_write_bytes)}
            </dd>
          </div>
          <div>
            <dt>PIDs</dt>
            <dd>{stats.pids}</dd>
          </div>
        </dl>
      )}
    </div>
  );
}
