import { useEffect } from "react";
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
  entries: AuditEntry[];
  nodeNames: Record<string, string>;
  onClose(): void;
}

export function AuditLogDrawer({ open, entries, nodeNames, onClose }: Props) {
  const sorted = [...entries].sort((a, b) => b.created_at_ms - a.created_at_ms);
  useEffect(() => {
    if (!open) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") onClose();
    };
    document.addEventListener("keydown", onKey);
    return () => document.removeEventListener("keydown", onKey);
  }, [open, onClose]);
  return (
    <div className={`drawer ${open ? "open" : ""}`} data-testid="audit-drawer" aria-hidden={!open} inert={!open}>
      <div className="drawer-hdr">
        <h3>Hub Audit Log (SQLite)</h3>
        <button type="button" className="btn" onClick={onClose}>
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
