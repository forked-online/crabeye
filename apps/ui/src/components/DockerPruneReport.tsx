import { describePruneTargets, formatBytes } from "../lib/format";
import type { ActionReport } from "../types/generated/ActionReport";
import type { StackMember } from "../types/generated/StackMember";

const names = (ms: StackMember[]) => (ms.length ? ms.map((m) => m.name).join(", ") : "none");

/** What a Docker prune removed and kept (confirm outcome and audit drawer). */
export function DockerPruneReport({ report }: { report: ActionReport | undefined }) {
  if (report?.kind !== "DockerPrune") return null;
  const r = report;
  const total = r.containers_reclaimed_bytes + r.images_reclaimed_bytes + r.build_cache_reclaimed_bytes;
  const ran = (t: (typeof r.targets)[number]) => r.targets.includes(t);
  return (
    <div className="stack-report prune-report" data-testid="prune-report">
      <div className="sr-row">
        <span className="sr-lbl">Targets</span>
        <span className="sr-list">{describePruneTargets(r.targets)}</span>
      </div>
      {ran("stopped_containers") && (
        <>
          <div className="sr-row ok">
            <span className="sr-lbl">Removed containers ({r.removed_containers.length})</span>
            <span className="sr-list">
              {names(r.removed_containers)}
              {r.removed_containers.length > 0 && ` · ${formatBytes(r.containers_reclaimed_bytes)}`}
            </span>
          </div>
          <div className="sr-row skip">
            <span className="sr-lbl">Kept, protected ({r.skipped_protected.length})</span>
            <span className="sr-list">{names(r.skipped_protected)}</span>
          </div>
          {r.skipped_not_stopped.length > 0 && (
            <div className="sr-row skip">
              <span className="sr-lbl">Kept, started meanwhile ({r.skipped_not_stopped.length})</span>
              <span className="sr-list">{names(r.skipped_not_stopped)}</span>
            </div>
          )}
        </>
      )}
      {ran("dangling_images") && (
        <div className="sr-row ok">
          <span className="sr-lbl">Images deleted</span>
          <span className="sr-list">
            {r.images_deleted} · {formatBytes(r.images_reclaimed_bytes)}
          </span>
        </div>
      )}
      {ran("build_cache") && (
        <div className="sr-row ok">
          <span className="sr-lbl">Build cache records</span>
          <span className="sr-list">
            {r.build_cache_records_deleted} · {formatBytes(r.build_cache_reclaimed_bytes)}
          </span>
        </div>
      )}
      {(r.failed.length > 0 || r.target_errors.length > 0) && (
        <div className="sr-row bad">
          <span className="sr-lbl">Failed ({r.failed.length + r.target_errors.length})</span>
          <ul className="sr-fail">
            {r.failed.map((f) => (
              <li key={f.id}>
                {f.name}: {f.error}
              </li>
            ))}
            {r.target_errors.map((e) => (
              <li key={e.target}>
                {describePruneTargets([e.target])}: {e.error}
              </li>
            ))}
          </ul>
        </div>
      )}
      <div className="sr-row">
        <span className="sr-lbl">Reclaimed in all</span>
        <span className="sr-list">{formatBytes(total)}</span>
      </div>
      <div className="sr-row">
        <span className="sr-lbl">Volumes</span>
        <span className="sr-list">never touched</span>
      </div>
    </div>
  );
}
