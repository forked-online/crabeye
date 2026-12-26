import { useEffect, useRef } from "react";
import type { ActionStatus } from "../types/generated/ActionStatus";
import type { AuditEntry } from "../types/generated/AuditEntry";
import { clockTime, describeTarget } from "../lib/format";
import { StackReport } from "./StackReport";
import { FirewallReport } from "./FirewallReport";
import { DockerPruneReport } from "./DockerPruneReport";

/**
 * Badge class per audit state. `rolled_back` arrives with Phase 3 (firewall
 * changes with an automatic rollback); its style exists already, and a state
 * this build does not know gets a neutral badge instead of no style.
 */
export function statusClass(s: ActionStatus | "rolled_back"): string {
  switch (s) {
    case "pending":
    case "succeeded":
    case "denied":
    case "failed":
    case "rolled_back":
      return `st-${s}`;
    default:
      return "st-unknown";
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
              <b>{a.action_type}</b> → <code>{describeTarget(a.target)}</code>
            </div>
            <div className="audit-reason">Reason: {a.reason}</div>
            {(a.result_message || a.report?.kind !== "FirewallPending") && <div className="audit-msg">{a.result_message ?? "awaiting agent verdict…"}</div>}
            {a.report?.kind === "StackRestart" && <StackReport report={a.report} />}
            <FirewallReport report={a.report} />
            <DockerPruneReport report={a.report} />
            <div className="audit-actor">{a.actor}</div>
          </div>
        ))}
      </div>
    </div>
  );
}
