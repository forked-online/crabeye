import { useEffect, useRef } from "react";
import type { ActionStatus } from "../types/generated/ActionStatus";
import type { AuditEntry } from "../types/generated/AuditEntry";
import { clockTime } from "../lib/format";

export function statusClass(s: ActionStatus): string {
  switch (s) {
    case "succeeded":
      return "t-Sandboxed";
    case "denied":
      return "t-PublicRoot";
    case "failed":
      return "t-ElevatedCaps";
    case "pending":
      return "t-Root";
  }
}

interface Props {
  open: boolean;
  /** A modal is open on top: the drawer must not take focus or clicks. */
  blocked?: boolean;
  entries: AuditEntry[];
  nodeNames: Record<string, string>;
  onClose(): void;
}

export function AuditLogDrawer({ open, blocked = false, entries, nodeNames, onClose }: Props) {
  const sorted = [...entries].sort((a, b) => b.created_at_ms - a.created_at_ms);
  const closeBtn = useRef<HTMLButtonElement>(null);
  // Read onClose through a ref: the effect must run on open/close only, or a parent
  // re-render (live snapshots every 2s) would yank focus back to Close.
  const closeRef = useRef(onClose);
  closeRef.current = onClose;
  useEffect(() => {
    if (!open) return;
    // Focus Close on open; give focus back to the opener on close.
    const opener = document.activeElement instanceof HTMLElement ? document.activeElement : null;
    closeBtn.current?.focus();
    const onKey = (e: KeyboardEvent) => {
      // An overlay above (the confirm modal) marks Escape as handled.
      if (e.key === "Escape" && !e.defaultPrevented && !e.isComposing) closeRef.current();
    };
    document.addEventListener("keydown", onKey);
    return () => {
      document.removeEventListener("keydown", onKey);
      if (opener?.isConnected) opener.focus();
    };
  }, [open]);
  return (
    <div className={`drawer ${open ? "open" : ""}`} data-testid="audit-drawer" role="dialog" aria-label="Hub audit log" aria-hidden={!open} inert={!open || blocked}>
      <div className="drawer-hdr">
        <h3>Hub Audit Log (SQLite)</h3>
        <button type="button" className="btn" ref={closeBtn} onClick={onClose}>
          Close
        </button>
      </div>
      <div className="drawer-body">
        {sorted.length === 0 && <div className="empty">No audited actions yet.</div>}
        {sorted.map((a) => (
          <div key={a.id} className="audit-item" data-testid={`audit-entry-${a.id}`}>
            <div className="audit-top">
              <span>
                {clockTime(a.created_at_ms)} · {nodeNames[a.node_id] ?? a.node_id}
              </span>
              <span className={`badge ${statusClass(a.status)}`}>{a.status.toUpperCase()}</span>
            </div>
            <div>
              <b>{a.action_type}</b> → <code>{`pid=${a.target.pid} (start_time_ticks=${a.target.start_time_ticks})`}</code>
            </div>
            <div className="audit-reason">Reason: {a.reason}</div>
            <div className="audit-msg">{a.result_message ?? "awaiting agent verdict…"}</div>
            <div className="audit-actor">{a.actor}</div>
          </div>
        ))}
      </div>
    </div>
  );
}
