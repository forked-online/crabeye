import type { StackRestartReport } from "../types/generated/StackRestartReport";

/** What a stack restart did to each member (audit drawer and confirm outcome). */
export function StackReport({ report }: { report: StackRestartReport }) {
  return (
    <div className="stack-report" data-testid="stack-report">
      <div className="sr-row ok">
        <span className="sr-lbl">Restarted ({report.restarted.length})</span>
        <span className="sr-list">{report.restarted.length ? report.restarted.map((m) => m.name).join(", ") : "none"}</span>
      </div>
      <div className="sr-row skip">
        <span className="sr-lbl">Skipped, protected ({report.skipped_protected.length})</span>
        <span className="sr-list">{report.skipped_protected.length ? report.skipped_protected.map((m) => m.name).join(", ") : "none"}</span>
      </div>
      <div className="sr-row bad">
        <span className="sr-lbl">Failed ({report.failed.length})</span>
        {report.failed.length ? (
          <ul className="sr-fail">
            {report.failed.map((f) => (
              <li key={f.id}>
                {f.name}: {f.error}
              </li>
            ))}
          </ul>
        ) : (
          <span className="sr-list">none</span>
        )}
      </div>
    </div>
  );
}
