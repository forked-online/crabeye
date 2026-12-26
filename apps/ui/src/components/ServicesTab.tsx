import { useState } from "react";
import { scopeLabel, sinceLabel } from "../lib/format";
import type { StreamHub } from "../lib/streams";
import { useTopic } from "../lib/useTopic";
import type { SystemdScopeStatus } from "../types/generated/SystemdScopeStatus";
import type { SystemdUnitAction } from "../types/generated/SystemdUnitAction";
import type { SystemdUnitInfo } from "../types/generated/SystemdUnitInfo";
import type { SystemdUnitsSnapshot } from "../types/generated/SystemdUnitsSnapshot";
import type { UnitScope } from "../types/generated/UnitScope";

const UNITS_TOPIC = { kind: "SystemdUnits" } as const;
const VERBS: SystemdUnitAction[] = ["start", "stop", "restart", "reload"];

type StateFilter = "All" | "Active" | "Failed" | "Inactive";
const STATE_FILTERS: StateFilter[] = ["All", "Active", "Failed", "Inactive"];

interface Props {
  nodeId: string;
  streams: StreamHub;
  /** Node offline or hub unreachable: every action is disabled. */
  actionsDisabledReason: string | null;
  /** Why no unit list can come (node offline, systemd unavailable or an older agent): shown instead of waiting. */
  unavailable?: string | null;
  onAction(unit: SystemdUnitInfo, action: SystemdUnitAction, readOnly: string | null): void;
  onOpenLogs(unit: SystemdUnitInfo): void;
  onPid(pid: number): void;
}

/** Stable DOM-safe id part for a scope: "system" or "user-1000". */
export function scopeId(scope: UnitScope): string {
  return scope.kind === "System" ? "system" : `user-${scope.uid}`;
}

/** The detail of a read-only scope (another uid's user bus), else null. */
export function readOnlyDetail(status: SystemdScopeStatus | undefined): string | null {
  return status?.state === "Restricted" && status.detail?.startsWith("read-only:") ? status.detail : null;
}

const cap = (s: string) => s.charAt(0).toUpperCase() + s.slice(1);

function matchesState(u: SystemdUnitInfo, f: StateFilter): boolean {
  switch (f) {
    case "All":
      return true;
    case "Active":
      return u.active_state === "active" || u.active_state === "reloading" || u.active_state === "activating";
    case "Failed":
      return u.active_state === "failed";
    case "Inactive":
      return u.active_state === "inactive" || u.active_state === "deactivating";
  }
}

function ScopeBanner({ status }: { status: SystemdScopeStatus }) {
  if (status.state === "Available") return null;
  const label = `systemd (${scopeLabel(status.scope)})`;
  const ro = readOnlyDetail(status);
  const text =
    status.state === "Unavailable"
      ? `${label} is unavailable on this node${status.detail ? `: ${status.detail}` : ""}. No units can be listed or managed here.`
      : ro
        ? `${label} is read-only for the agent: ${ro}. Actions are disabled; logs still work.`
        : `${label} is restricted${status.detail ? `: ${status.detail}` : ""}. The agent cannot list or manage these units.`;
  return (
    <div className={`restricted-alert ${status.state === "Unavailable" ? "muted" : ""}`} role="status" data-testid={`scope-banner-${scopeId(status.scope)}`}>
      <span>{text}</span>
    </div>
  );
}

export function ServicesTab({ nodeId, streams, actionsDisabledReason, unavailable = null, onAction, onOpenLogs, onPid }: Props) {
  const [snap, setSnap] = useState<SystemdUnitsSnapshot | null>(null);
  const [streamError, setStreamError] = useState<string | null>(null);
  const [query, setQuery] = useState("");
  const [stateFilter, setStateFilter] = useState<StateFilter>("All");

  useTopic(streams, nodeId, UNITS_TOPIC, (m) => {
    if (m.type === "SystemdUnits") {
      setSnap(m.data.snapshot);
      setStreamError(null);
    } else if (m.type === "StreamError") {
      setStreamError(m.data.message);
    }
  });

  const q = query.trim().toLowerCase();
  const visible = (snap?.units ?? []).filter((u) => matchesState(u, stateFilter) && (!q || `${u.name} ${u.description}`.toLowerCase().includes(q)));

  // Scopes in snapshot order, plus any scope a unit names that the list lacks.
  const scopes: SystemdScopeStatus[] = [...(snap?.scopes ?? [])];
  for (const u of snap?.units ?? []) {
    if (!scopes.some((s) => scopeId(s.scope) === scopeId(u.scope))) scopes.push({ scope: u.scope, state: "Available", detail: null });
  }

  // Nothing to filter on a node where systemd cannot be used at all.
  const nothingToFilter = !!snap && snap.units.length === 0 && snap.scopes.every((s) => s.state !== "Available");

  return (
    <div className="tab-body">
      {streamError && (
        <div className="restricted-alert error" role="alert">
          Unit stream error from the agent: {streamError}
        </div>
      )}
      <div className="toolbar" hidden={nothingToFilter}>
        <div className="filters">
          {STATE_FILTERS.map((f) => (
            <button key={f} type="button" className={`chip ${stateFilter === f ? "on" : ""}`} aria-pressed={stateFilter === f} onClick={() => setStateFilter(f)}>
              {f}
            </button>
          ))}
        </div>
        <input
          id="unit-search"
          type="search"
          className="search"
          placeholder="Filter units…"
          aria-label="Search units"
          value={query}
          onChange={(e) => setQuery(e.target.value)}
        />
      </div>

      {!snap ? (
        <div className="empty" data-testid="services-waiting">
          {unavailable ?? "Waiting for the unit list from the agent…"}
        </div>
      ) : (
        <>
          {(snap.skipped_invalid_names > 0 || snap.truncated > 0) && (
            <div className="note-line">
              {snap.skipped_invalid_names > 0 && <span>{snap.skipped_invalid_names} units hidden (names outside the allowed set). </span>}
              {snap.truncated > 0 && <span>{snap.truncated} units left out past the 2000-unit cap.</span>}
            </div>
          )}
          {scopes.map((status) => {
            const sid = scopeId(status.scope);
            const units = visible.filter((u) => scopeId(u.scope) === sid);
            const total = snap.units.filter((u) => scopeId(u.scope) === sid).length;
            const ro = readOnlyDetail(status);
            return (
              <section key={sid} className="group" aria-labelledby={`scope-h-${sid}`}>
                <h3 className="group-h" id={`scope-h-${sid}`}>
                  {status.scope.kind === "System" ? "System scope" : `User scope (uid ${status.scope.uid})`}
                  <span className="group-meta">
                    {total} unit{total === 1 ? "" : "s"}
                    {ro ? " · read-only" : ""}
                  </span>
                </h3>
                <ScopeBanner status={status} />
                {total > 0 && (
                  <div className="tbl-wrap cards-sm no-anchor">
                    {/* Fixed columns (R3-M5): the four actions never clip at 1280 px. */}
                    <table className="tbl-fixed tbl-units">
                      <colgroup>
                        <col className="col-main" />
                        <col className="col-state" />
                        <col className="col-enabled" />
                        <col className="col-pid" />
                        <col className="col-since" />
                        <col className="col-actions" />
                      </colgroup>
                      <thead>
                        <tr>
                          <th>Unit</th>
                          <th>State</th>
                          <th>Enabled</th>
                          <th>MainPID</th>
                          <th>Since</th>
                          <th>Actions</th>
                        </tr>
                      </thead>
                      <tbody>
                        {units.map((u) => (
                          <UnitRow key={u.name} unit={u} readOnly={ro} disabledReason={actionsDisabledReason} onAction={onAction} onOpenLogs={onOpenLogs} onPid={onPid} />
                        ))}
                      </tbody>
                    </table>
                    {units.length === 0 && <div className="empty sticky-left">No units in this scope match the filter.</div>}
                  </div>
                )}
              </section>
            );
          })}
        </>
      )}
    </div>
  );
}

function UnitRow({
  unit: u,
  readOnly,
  disabledReason,
  onAction,
  onOpenLogs,
  onPid,
}: {
  unit: SystemdUnitInfo;
  readOnly: string | null;
  disabledReason: string | null;
  onAction: Props["onAction"];
  onOpenLogs: Props["onOpenLogs"];
  onPid: Props["onPid"];
}) {
  const sid = scopeId(u.scope);
  const protId = `uprot-${sid}-${u.name}`;
  const roId = `uro-${sid}-${u.name}`;
  return (
    <tr data-testid={`unit-row-${sid}-${u.name}`}>
      <td className="cell-main">
        <button type="button" className="link-btn proc-name" title="Open logs" onClick={() => onOpenLogs(u)}>
          {u.name}
          <span className="sr-only"> (open logs)</span>
        </button>
        <div className="proc-cmd" title={u.description}>
          {u.description}
        </div>
        {u.protected_reason && (
          <div className="prot-reason" id={protId}>
            <span className="prot-pill">Protected</span> {u.protected_reason}
          </div>
        )}
        {readOnly && (
          <div className="prot-reason" id={roId}>
            <span className="prot-pill">read-only</span> scope not managed by this agent
          </div>
        )}
      </td>
      <td data-label="State">
        <span className={`badge us-${u.active_state}`}>{`${u.active_state} · ${u.sub_state}`}</span>
      </td>
      <td className="mono" data-label="Enabled">{u.unit_file_state ?? <span className="dim">—</span>}</td>
      <td className="mono" data-label="MainPID">
        {u.main_pid ? (
          <button type="button" className="pid-link" aria-label={`Show PID ${u.main_pid} in Processes`} onClick={() => onPid(u.main_pid!)}>
            #{u.main_pid}
          </button>
        ) : (
          <span className="dim">—</span>
        )}
      </td>
      <td className="mono nowrap" data-label="Since" title={u.active_enter_unix_ms ? new Date(u.active_enter_unix_ms).toLocaleString() : undefined}>
        {u.active_enter_unix_ms ? sinceLabel(u.active_enter_unix_ms) : <span className="dim">—</span>}
      </td>
      <td className="cell-actions">
        <div className="row-actions row-actions-grid">
          {VERBS.map((verb) => {
            // The agent's per-verb list (power/run-state units refuse Start too);
            // a protected row from an older agent has no list: Stop/Restart stay off.
            const isProtected =
              (u.blocked_actions ?? []).includes(verb) ||
              (!!u.protected_reason && (verb === "stop" || verb === "restart"));
            const why = disabledReason ?? (readOnly ? "read-only scope" : isProtected ? u.protected_reason : null);
            return (
              <button
                key={verb}
                type="button"
                className={`btn btn-sm ${verb === "stop" || verb === "restart" ? "btn-danger" : ""}`}
                aria-label={`${cap(verb)} ${u.name}`}
                aria-describedby={readOnly ? roId : isProtected ? protId : undefined}
                disabled={!!why}
                title={why ?? undefined}
                onClick={() => onAction(u, verb, readOnly)}
              >
                {cap(verb)}
              </button>
            );
          })}
        </div>
      </td>
    </tr>
  );
}
