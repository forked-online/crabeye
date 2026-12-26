import { useEffect, useRef, useState } from "react";
import type { AuditEntry } from "../types/generated/AuditEntry";
import type { ProcessInfo } from "../types/generated/ProcessInfo";
import type { Signal } from "../types/generated/Signal";
import { commandLine } from "../lib/format";
import { statusClass } from "./AuditLogDrawer";

interface Props {
  nodeName: string;
  process: ProcessInfo;
  busy: boolean;
  outcome: AuditEntry | null;
  /** Why the last dispatch has no verdict (network or HTTP error), already worded for the operator. */
  error?: string | null;
  /** Set when the node went offline or the hub became unreachable after the modal opened. */
  unavailableReason?: string | null;
  /** Where focus goes on close when the element that opened the modal is gone (e.g. the stopped row). */
  focusFallback?: () => HTMLElement | null;
  onConfirm(choice: { signal: Signal; reason: string }): void;
  onClose(): void;
}

export function ActionConfirmModal({ nodeName, process, busy, outcome, error = null, unavailableReason = null, focusFallback, onConfirm, onClose }: Props) {
  const [signal, setSignal] = useState<Signal>("SIGTERM");
  const [reason, setReason] = useState("Demo: stop disposable worker process");
  const blocked = process.protected;
  const canSend = !busy && !blocked && !outcome && !unavailableReason && reason.trim().length > 0;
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
    dialogRef.current?.querySelector<HTMLElement>("select, input, button")?.focus();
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
        <h3 id="confirm-title">Confirm Process Signal</h3>
        <div className="modal-note">
          Agent enforces <code>(pid, start_time_ticks)</code> verification and protected-daemon guardrails before signaling. Hub records{" "}
          <code>audit_log(pending)</code> prior to dispatch.
        </div>
        <div className="meta-box" data-testid="modal-meta">
          Node: {nodeName}
          <br />
          PID: {process.pid} (start_time_ticks={process.start_time_ticks})
          <br />
          User: {process.user}
          <br />
          Cmd: {commandLine(process)}
        </div>
        {blocked && <div className="prot-note">This process is protected on the agent (remote-access, init, kernel or Crabeye itself) and cannot be signaled.</div>}
        <div className="field">
          <label htmlFor="sigSelect">Signal</label>
          <select id="sigSelect" value={signal} onChange={(e) => setSignal(e.target.value as Signal)} disabled={!!outcome || busy}>
            <option value="SIGTERM">SIGTERM (graceful stop)</option>
            <option value="SIGKILL">SIGKILL (immediate terminate)</option>
          </select>
        </div>
        <div className="field">
          <label htmlFor="reasonInput">Audit reason (persisted to SQLite)</label>
          <input id="reasonInput" value={reason} maxLength={500} onChange={(e) => setReason(e.target.value)} disabled={!!outcome || busy} />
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
            <span className="mono">{outcome.result_message}</span>
          </div>
        )}
        <div className="modal-actions">
          <button type="button" className="btn" ref={closeBtnRef} disabled={busy} onClick={onClose}>
            {outcome ? "Close" : "Cancel"}
          </button>
          {!outcome && (
            <button type="button" className="btn btn-danger" ref={confirmRef} disabled={!canSend} onClick={() => onConfirm({ signal, reason: reason.trim() })}>
              {busy ? "Dispatching…" : "Confirm & Dispatch"}
            </button>
          )}
        </div>
      </div>
    </div>
  );
}
