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
  onConfirm(choice: { signal: Signal; reason: string }): void;
  onClose(): void;
}

export function ActionConfirmModal({ nodeName, process, busy, outcome, onConfirm, onClose }: Props) {
  const [signal, setSignal] = useState<Signal>("SIGTERM");
  const [reason, setReason] = useState("Demo: stop disposable worker process");
  const blocked = process.protected;
  const canSend = !busy && !blocked && !outcome && reason.trim().length > 0;
  const dialogRef = useRef<HTMLDivElement>(null);

  // Escape closes (never while a dispatch is in flight); focus moves into the dialog on open.
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape" && !busy) onClose();
    };
    document.addEventListener("keydown", onKey);
    return () => document.removeEventListener("keydown", onKey);
  }, [busy, onClose]);
  useEffect(() => {
    dialogRef.current?.querySelector<HTMLElement>("select, input, button")?.focus();
  }, []);

  return (
    <div
      className="backdrop open"
      data-testid="modal-backdrop"
      onClick={(e) => {
        if (e.target === e.currentTarget && !busy) onClose();
      }}
    >
      <div className="modal" role="dialog" aria-modal="true" aria-labelledby="confirm-title" ref={dialogRef}>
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
          <select id="sigSelect" value={signal} onChange={(e) => setSignal(e.target.value as Signal)} disabled={!!outcome}>
            <option value="SIGTERM">SIGTERM (graceful stop)</option>
            <option value="SIGKILL">SIGKILL (immediate terminate)</option>
          </select>
        </div>
        <div className="field">
          <label htmlFor="reasonInput">Audit reason (persisted to SQLite)</label>
          <input id="reasonInput" value={reason} maxLength={500} onChange={(e) => setReason(e.target.value)} disabled={!!outcome} />
        </div>
        {outcome && (
          <div className="outcome" data-testid="modal-outcome">
            <span className={`badge ${statusClass(outcome.status)}`}>{outcome.status.toUpperCase()}</span>
            <span className="mono">{outcome.result_message}</span>
          </div>
        )}
        <div className="modal-actions">
          <button type="button" className="btn" onClick={onClose}>
            {outcome ? "Close" : "Cancel"}
          </button>
          {!outcome && (
            <button type="button" className="btn btn-danger" disabled={!canSend} onClick={() => onConfirm({ signal, reason: reason.trim() })}>
              {busy ? "Dispatching…" : "Confirm & Dispatch"}
            </button>
          )}
        </div>
      </div>
    </div>
  );
}
