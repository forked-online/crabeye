import { useEffect, useRef, useState, type ReactNode } from "react";
import type { ActionRequest } from "../types/generated/ActionRequest";
import type { AuditEntry } from "../types/generated/AuditEntry";
import type { ComposeStack } from "../types/generated/ComposeStack";
import type { DockerContainerAction } from "../types/generated/DockerContainerAction";
import type { DockerContainerInfo } from "../types/generated/DockerContainerInfo";
import type { DockerDiskUsage } from "../types/generated/DockerDiskUsage";
import type { PendingFirewallChange } from "../types/generated/PendingFirewallChange";
import type { ProcessInfo } from "../types/generated/ProcessInfo";
import type { Signal } from "../types/generated/Signal";
import type { SystemdUnitAction } from "../types/generated/SystemdUnitAction";
import type { SystemdUnitInfo } from "../types/generated/SystemdUnitInfo";
import { hubStackWaitMs } from "../api/client";
import { clockTime, commandLine, scopeLabel } from "../lib/format";
import { prunePlan } from "../lib/storage";
import type { DockerPruneTarget } from "../types/generated/DockerPruneTarget";
import { DockerPruneReport } from "./DockerPruneReport";
import { statusClass } from "./AuditLogDrawer";
import { StackReport } from "./StackReport";
import { FirewallReport } from "./FirewallReport";
import { countdownLabel } from "../lib/security";
import { useCountdown, type PendingView } from "../lib/useNow";

/** The time left on a pending change, inside the dialog (Confirm connectivity / Rollback now). */
function ModalCountdown({ view }: { view: PendingView }) {
  const left = useCountdown(view);
  return (
    <div className={`modal-countdown ${left <= 10_000 ? "urgent" : ""}`} data-testid="modal-countdown">
      {left > 0 ? (
        <>
          Time left before the agent rolls it back: <b className="mono">{countdownLabel(left)}</b>
        </>
      ) : (
        "The time is up: the agent is rolling the change back."
      )}
    </div>
  );
}

/** What the operator is about to act on. */
export type ConfirmTarget =
  | { kind: "process"; process: ProcessInfo }
  | {
      kind: "unit";
      unit: SystemdUnitInfo;
      action: SystemdUnitAction;
      /** Set when the unit's scope is read-only for the agent (another uid's user bus). */
      readOnly?: string | null;
    }
  | { kind: "container"; container: DockerContainerInfo; action: DockerContainerAction }
  | { kind: "stack"; stack: ComposeStack; members: DockerContainerInfo[] }
  | {
      /** Phase 3: Fail2ban and firewall actions, built by the Security tab and the countdown bar. */
      kind: "security";
      request: ActionRequest;
      title: string;
      meta: string[];
      placeholder: string;
      /** A firewall change: it rolls back automatically unless confirmed. */
      firewall?: boolean;
      /** Why the guard would refuse it (Confirm disabled). */
      blocked?: string | null;
      /** Confirm connectivity / Rollback now: speed matters, the reason starts filled in (still editable, still required). */
      prefillReason?: string;
      /** The change's live countdown, shown in the dialog. */
      countdown?: { pending: PendingFirewallChange; receivedAt: number };
    }
  | {
      /** Phase 4: Docker reclaim (stopped containers, dangling images, build cache; volumes never). */
      kind: "prune";
      docker: DockerDiskUsage;
    };

interface Props {
  nodeName: string;
  target: ConfirmTarget;
  busy: boolean;
  outcome: AuditEntry | null;
  /** Why the last dispatch has no verdict (network or HTTP error), already worded for the operator. */
  error?: string | null;
  /** Set when the node went offline or the hub became unreachable after the modal opened. */
  unavailableReason?: string | null;
  /** Where focus goes on close when the element that opened the modal is gone (e.g. the stopped row). */
  focusFallback?: () => HTMLElement | null;
  /** Offered after a failed unit or container action: open its logs (the modal closes). */
  onOpenLogs?: () => void;
  onConfirm(choice: { request: ActionRequest; reason: string }): void;
  onClose(): void;
}

const cap = (s: string) => s.charAt(0).toUpperCase() + s.slice(1);

interface View {
  title: string;
  note: ReactNode;
  meta: string[];
  /** Why the agent would refuse this; Confirm is disabled. */
  blocked: string | null;
  placeholder: string;
  extra?: string;
}

function view(target: ConfirmTarget, nodeName: string): View {
  switch (target.kind) {
    case "process": {
      const p = target.process;
      return {
        title: "Confirm Process Signal",
        note: (
          <>
            Agent enforces <code>(pid, start_time_ticks)</code> verification and protected-daemon guardrails before signaling. Hub records{" "}
            <code>audit_log(pending)</code> prior to dispatch.
          </>
        ),
        meta: [`Node: ${nodeName}`, `PID: ${p.pid} (start_time_ticks=${p.start_time_ticks})`, `User: ${p.user}`, `Cmd: ${commandLine(p)}`],
        blocked: p.protected ? "This process is protected on the agent (remote-access, init, kernel or Crabeye itself) and cannot be signaled." : null,
        placeholder: "Demo: stop disposable worker process",
      };
    }
    case "unit": {
      const { unit: u, action } = target;
      const disruptive = action === "stop" || action === "restart";
      return {
        title: `Confirm Unit ${cap(action)}`,
        note: (
          <>
            Agent refuses protected units and scopes it does not manage before calling systemd over D-Bus. Hub records <code>audit_log(pending)</code> prior to
            dispatch.
          </>
        ),
        meta: [
          `Node: ${nodeName}`,
          `Unit: ${u.name} (${scopeLabel(u.scope)})`,
          `State: ${u.active_state} (${u.sub_state})`,
          `MainPID: ${u.main_pid ?? "none"}`,
          `Enabled: ${u.unit_file_state ?? "unknown"}`,
        ],
        blocked: target.readOnly
          ? `This scope is read-only for the agent (${target.readOnly}). No action can be sent.`
          : disruptive && u.protected_reason
            ? `Protected: ${u.protected_reason}. Stop and Restart are refused on the agent; Start and Reload are allowed.`
            : null,
        placeholder: `Why ${action} ${u.name}?`,
      };
    }
    case "container": {
      const { container: c, action } = target;
      return {
        title: `Confirm Container ${cap(action)}`,
        note: (
          <>
            Agent re-inspects the container by its full id, refuses it if the name changed or it is protected, then calls the Docker Engine (stop and restart
            allow 10 s before SIGKILL). Hub records <code>audit_log(pending)</code> prior to dispatch.
          </>
        ),
        meta: [`Node: ${nodeName}`, `Container: ${c.name} (${c.id.slice(0, 12)})`, `Image: ${c.image}`, `State: ${c.status}`],
        blocked: action !== "start" && c.protected_reason ? `Protected: ${c.protected_reason}. Stop and Restart are refused on the agent; Start is allowed.` : null,
        placeholder: `Why ${action} ${c.name}?`,
      };
    }
    case "stack": {
      const { stack, members } = target;
      const sorted = [...members].sort((a, b) => a.name.localeCompare(b.name));
      const skipped = sorted.filter((m) => m.protected_reason);
      const eligible = sorted.filter((m) => !m.protected_reason);
      return {
        title: "Confirm Stack Restart",
        note: (
          <>
            Containers restart one at a time (the hub waits up to {Math.round(hubStackWaitMs(members.filter((m) => !m.protected_reason).length) / 1000)} s). Protected members are skipped and reported. Hub records <code>audit_log(pending)</code>{" "}
            prior to dispatch.
          </>
        ),
        meta: [
          `Node: ${nodeName}`,
          `Stack: ${stack.project} (${stack.running}/${stack.total} running)`,
          `Restarts one at a time: ${eligible.length ? eligible.map((m) => m.name).join(", ") : "none"}`,
          `Skipped (protected): ${skipped.length ? skipped.map((m) => m.name).join(", ") : "none"}`,
        ],
        blocked: eligible.length === 0 ? "Every member is protected: nothing would restart." : null,
        placeholder: `Why restart the ${stack.project} stack?`,
        extra: skipped.length ? `${skipped.length} protected container${skipped.length === 1 ? "" : "s"} will be skipped and listed in the report.` : undefined,
      };
    }
    case "security":
      return {
        title: target.title,
        note:
          target.request.kind === "ConfirmFirewallChange" || target.request.kind === "RollbackFirewallChange" ? (
            <>
              Confirm keeps the change; Rollback restores the rules snapshotted before it. If neither reaches the agent in time, the agent rolls back on its own.
              Hub records <code>audit_log(pending)</code> prior to dispatch.
            </>
          ) : target.firewall ? (
          <>
            This change rolls back automatically unless you confirm connectivity before the agent's window closes (60 s by default). The agent snapshots the
            rules first and enforces the SSH, tailnet and loopback guards. Hub records <code>audit_log(pending)</code> prior to dispatch.
          </>
        ) : (
          <>
            The hub, the agent and the privileged helper each re-check protected addresses (loopback, tailnet, the hub, your own address) before anything
            runs. Hub records <code>audit_log(pending)</code> prior to dispatch.
          </>
        ),
        meta: [`Node: ${nodeName}`, ...target.meta],
        blocked: target.blocked ?? null,
        placeholder: target.placeholder,
      };
    case "prune":
      return {
        title: "Confirm Docker Prune",
        note: (
          <>
            The agent runs the chosen targets in a fixed order: stopped containers one by one (each re-inspected; protected or restarted ones are kept, never
            forced), then dangling images, then unused build cache. Volumes are never pruned. The hub waits up to 120 s for the verdict and records{" "}
            <code>audit_log(pending)</code> prior to dispatch.
          </>
        ),
        meta: [`Node: ${nodeName}`, `Docker disk usage read at ${clockTime(target.docker.ts_unix_ms)}`],
        blocked: target.docker.state !== "Available" ? `Docker is ${target.docker.state.toLowerCase()} on this node: nothing can be pruned.` : null,
        placeholder: `Why reclaim Docker disk space on ${nodeName}?`,
      };
  }
}

const PRUNE_TARGETS: { id: DockerPruneTarget; label: string }[] = [
  { id: "stopped_containers", label: "Stopped containers (unprotected; removed one by one)" },
  { id: "dangling_images", label: "Dangling images (untagged, used by no container)" },
  { id: "build_cache", label: "Build cache (records not in use)" },
];

function request(target: ConfirmTarget, signal: Signal, pruneTargets: DockerPruneTarget[]): ActionRequest {
  switch (target.kind) {
    case "process":
      return { kind: "SignalProcess", pid: target.process.pid, start_time_ticks: target.process.start_time_ticks, signal };
    case "unit":
      return { kind: "SystemdUnit", unit: { scope: target.unit.scope, name: target.unit.name }, action: target.action };
    case "container":
      return { kind: "DockerContainer", id: target.container.id, name: target.container.name, action: target.action };
    case "stack":
      return { kind: "DockerStackRestart", project: target.stack.project };
    case "security":
      return target.request;
    case "prune":
      // Run order, whatever order they were ticked in.
      return { kind: "DockerPrune", targets: PRUNE_TARGETS.map((t) => t.id).filter((t) => pruneTargets.includes(t)) };
  }
}

export function ActionConfirmModal({ nodeName, target, busy, outcome, error = null, unavailableReason = null, focusFallback, onOpenLogs, onConfirm, onClose }: Props) {
  const [signal, setSignal] = useState<Signal>("SIGTERM");
  const [pruneTargets, setPruneTargets] = useState<DockerPruneTarget[]>(() => PRUNE_TARGETS.map((t) => t.id));
  // Starts empty: the reason is the operator's own words (the hub rejects an empty one).
  // Confirm connectivity / Rollback now start filled in (speed matters); still editable and required.
  const [reason, setReason] = useState(() => (target.kind === "security" ? (target.prefillReason ?? "") : ""));
  const v = view(target, nodeName);
  const blocked = v.blocked !== null;
  const noTargets = target.kind === "prune" && pruneTargets.length === 0;
  const canSend = !busy && !blocked && !outcome && !unavailableReason && !noTargets && reason.trim().length > 0;
  const plan = target.kind === "prune" ? prunePlan(target.docker, pruneTargets) : null;
  const dialogRef = useRef<HTMLDivElement>(null);
  const pressedOnBackdrop = useRef(false);
  const releasedOnBackdrop = useRef(false);
  const closeBtnRef = useRef<HTMLButtonElement>(null);
  const confirmRef = useRef<HTMLButtonElement>(null);
  const fallbackRef = useRef(focusFallback);
  fallbackRef.current = focusFallback;
  const busyRef = useRef(busy);
  busyRef.current = busy;
  const closeRef = useRef(onClose);
  closeRef.current = onClose;

  // The modal is the topmost overlay: it handles Escape first (capture phase) and
  // marks it handled so the drawer underneath ignores it, even while dispatching.
  // Tab cycles inside the dialog. Registered once; reads the latest props via refs.
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") {
        if (e.isComposing) return;
        e.preventDefault();
        e.stopPropagation();
        if (!busyRef.current) closeRef.current();
        return;
      }
      if (e.key !== "Tab" || !dialogRef.current) return;
      const items = [...dialogRef.current.querySelectorAll<HTMLElement>("select, input, textarea, button")].filter((el) => !el.hasAttribute("disabled"));
      if (items.length === 0) {
        // Every control is locked (dispatch in flight): hold focus on the dialog.
        e.preventDefault();
        dialogRef.current.focus();
        return;
      }
      const first = items[0]!;
      const last = items[items.length - 1]!;
      const active = document.activeElement;
      // The dialog element itself (focus parked while dispatching) counts as outside,
      // so Tab and Shift+Tab always wrap to a control instead of leaving the modal.
      const inside = active instanceof HTMLElement && active !== dialogRef.current && dialogRef.current.contains(active);
      if (e.shiftKey && (active === first || !inside)) {
        e.preventDefault();
        last.focus();
      } else if (!e.shiftKey && (active === last || !inside)) {
        e.preventDefault();
        first.focus();
      }
    };
    document.addEventListener("keydown", onKey, true);
    return () => document.removeEventListener("keydown", onKey, true);
  }, []);
  // Focus moves into the dialog on open and back to whatever opened it on close.
  useEffect(() => {
    const opener = document.activeElement instanceof HTMLElement ? document.activeElement : null;
    if (target.kind === "security" && target.prefillReason && confirmRef.current && !confirmRef.current.disabled) confirmRef.current.focus();
    else dialogRef.current?.querySelector<HTMLElement>("select, input, button")?.focus();
    return () => {
      // The opener may be gone (its row left the table) or disabled (node offline).
      if (opener?.isConnected && !opener.hasAttribute("disabled")) opener.focus();
      else fallbackRef.current?.()?.focus();
    };
  }, []);
  // Keep focus on a live control as the dialog changes: Close once there is a
  // verdict; the dialog itself while every control is locked for a dispatch;
  // Confirm after a dispatch that came back without one; Cancel when Confirm is
  // unavailable because the node or hub went away.
  useEffect(() => {
    const dialog = dialogRef.current;
    if (!dialog) return;
    if (outcome) {
      closeBtnRef.current?.focus();
      return;
    }
    const active = document.activeElement;
    const onControl = active instanceof HTMLElement && active !== dialog && dialog.contains(active) && !active.hasAttribute("disabled");
    if (busy) {
      if (!onControl) dialog.focus();
      return;
    }
    if (onControl) return;
    if (confirmRef.current && !confirmRef.current.disabled) confirmRef.current.focus();
    else closeBtnRef.current?.focus();
  }, [busy, outcome, unavailableReason]);

  return (
    <div
      className="backdrop open"
      data-testid="modal-backdrop"
      onMouseDown={(e) => {
        // While dispatching, a press on the backdrop must not pull focus off the dialog.
        if (busy && e.target === e.currentTarget) e.preventDefault();
        pressedOnBackdrop.current = e.target === e.currentTarget;
        releasedOnBackdrop.current = false;
      }}
      onMouseUp={(e) => {
        releasedOnBackdrop.current = e.target === e.currentTarget;
      }}
      onClick={(e) => {
        // Only a press that started and ended on the backdrop closes (not a drag in either direction).
        const onBackdrop = pressedOnBackdrop.current && releasedOnBackdrop.current && e.target === e.currentTarget;
        pressedOnBackdrop.current = false;
        releasedOnBackdrop.current = false;
        if (onBackdrop && !busy) onClose();
      }}
    >
      <div className="modal" role="dialog" aria-modal="true" aria-labelledby="confirm-title" aria-busy={busy} ref={dialogRef} tabIndex={-1}>
        <h3 id="confirm-title">{v.title}</h3>
        <div className="modal-note">{v.note}</div>
        <div className="meta-box" data-testid="modal-meta">
          {v.meta.map((line, i) => (
            <span key={i}>
              {i > 0 && <br />}
              {line}
            </span>
          ))}
        </div>
        {target.kind === "security" && target.countdown && !outcome && <ModalCountdown view={target.countdown} />}
        {v.blocked && <div className="prot-note">{v.blocked}</div>}
        {v.extra && !blocked && <div className="modal-note skip-note">{v.extra}</div>}
        {target.kind === "prune" && plan && (
          <div className="prune-pick" data-testid="prune-pick">
            <fieldset className="prune-targets">
              <legend>Prune targets</legend>
              {PRUNE_TARGETS.map((t) => (
                <label key={t.id} className="check-row">
                  <input
                    type="checkbox"
                    checked={pruneTargets.includes(t.id)}
                    disabled={!!outcome || busy}
                    onChange={(e) => setPruneTargets((cur) => (e.target.checked ? [...cur, t.id] : cur.filter((x) => x !== t.id)))}
                  />
                  <span>{t.label}</span>
                </label>
              ))}
            </fieldset>
            {noTargets && <div className="prot-note">Pick at least one target.</div>}
            {/* Once there is a verdict the report below says what happened instead. */}
            <div className="prune-lists" hidden={!!outcome}>
              <div>
                <div className="pl-h ok">Will remove</div>
                <ul aria-label="Will remove" className="pl-list">
                  {plan.will.map((w) => (
                    <li key={w}>{w}</li>
                  ))}
                </ul>
              </div>
              <div>
                <div className="pl-h keep">Will NOT remove</div>
                <ul aria-label="Will NOT remove" className="pl-list">
                  {plan.willNot.map((w) => (
                    <li key={w}>{w}</li>
                  ))}
                </ul>
              </div>
            </div>
            {plan.notes.map((n) => (
              <div key={n} className="modal-note skip-note">
                {n}
              </div>
            ))}
          </div>
        )}
        {target.kind === "process" && (
          <div className="field">
            <label htmlFor="sigSelect">Signal</label>
            <select id="sigSelect" value={signal} onChange={(e) => setSignal(e.target.value as Signal)} disabled={!!outcome || busy}>
              <option value="SIGTERM">SIGTERM (graceful stop)</option>
              <option value="SIGKILL">SIGKILL (immediate terminate)</option>
            </select>
          </div>
        )}
        <div className="field">
          <label htmlFor="reasonInput">Audit reason (persisted to SQLite)</label>
          <input
            id="reasonInput"
            value={reason}
            placeholder={v.placeholder}
            required
            aria-describedby="reasonHint"
            maxLength={500}
            onChange={(e) => setReason(e.target.value)}
            disabled={!!outcome || busy}
          />
          <span id="reasonHint" className="field-hint">
            Required: saved with the audit entry.
          </span>
        </div>
        {unavailableReason && !outcome && (
          <div className="prot-note" role="status">
            {unavailableReason}: nothing can be sent right now.
          </div>
        )}
        {error && !outcome && (
          <div className="prot-note" role="alert">
            {error}
          </div>
        )}
        {outcome && (
          <div className="outcome" data-testid="modal-outcome" role="status">
            <span className={`badge ${statusClass(outcome.status)}`}>{outcome.status.toUpperCase()}</span>
            <div className="outcome-body">
              <span className="mono">{outcome.result_message}</span>
              {outcome.report?.kind === "StackRestart" && <StackReport report={outcome.report} />}
              <FirewallReport report={outcome.report} />
              <DockerPruneReport report={outcome.report} />
              {outcome.status === "failed" && onOpenLogs && (target.kind === "unit" || target.kind === "container") && (
                <div className="outcome-hint" data-testid="outcome-logs-hint">
                  <span>Open the {target.kind === "unit" ? "unit's" : "container's"} logs for details.</span>
                  <button type="button" className="btn btn-sm" onClick={onOpenLogs}>
                    Open logs
                  </button>
                </div>
              )}
            </div>
          </div>
        )}
        <div className="modal-actions">
          <button type="button" className="btn" ref={closeBtnRef} disabled={busy} onClick={onClose}>
            {outcome ? "Close" : "Cancel"}
          </button>
          {!outcome && (
            <button type="button" className="btn btn-danger" ref={confirmRef} disabled={!canSend} onClick={() => onConfirm({ request: request(target, signal, pruneTargets), reason: reason.trim() })}>
              {busy ? "Dispatching…" : "Confirm & Dispatch"}
            </button>
          )}
        </div>
      </div>
    </div>
  );
}
