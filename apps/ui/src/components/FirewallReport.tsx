import { countdownLabel, outcomeText } from "../lib/security";
import type { ActionReport } from "../types/generated/ActionReport";

/** The dead-man's switch part of an audit row or a modal outcome. */
export function FirewallReport({ report }: { report: ActionReport | undefined }) {
  if (report?.kind === "FirewallResolution") {
    return (
      <div className={`fw-report fw-${report.outcome.startsWith("rolled_back") ? "rolled" : report.outcome === "confirmed" ? "ok" : "bad"}`} data-testid="fw-report">
        <span>{outcomeText(report.outcome)}</span> <code className="dim">{report.outcome}</code>
      </div>
    );
  }
  if (report?.kind === "FirewallPending") {
    return (
      <div className="fw-report fw-pending" data-testid="fw-report">
        Applied; rolls back unless confirmed within {Math.round(report.timeout_ms / 1000)} s (window opened with {countdownLabel(report.remaining_ms)} left).
      </div>
    );
  }
  return null;
}
