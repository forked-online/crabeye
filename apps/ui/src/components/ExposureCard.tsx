import { useState } from "react";
import { hostAddr } from "../lib/format";
import { EXPOSURE_CLASSES, exposureInfo } from "../lib/security";
import type { ExposureClass } from "../types/generated/ExposureClass";
import type { ExposureEntry } from "../types/generated/ExposureEntry";

interface Props {
  entries: ExposureEntry[];
  truncated: number;
  /** The firewall could not be read (helper Restricted/Unavailable). */
  firewallUnknown: boolean;
  onPid(pid: number): void;
  onContainer(name: string): void;
  onRule(id: string): void;
}

const entryKey = (e: ExposureEntry) =>
  `${e.proto}-${e.bind_addr}-${e.port}-${e.subject.kind === "Process" ? `p${e.subject.pid}` : `c${e.subject.id}`}`;

export function ExposureCard({ entries, truncated, firewallUnknown, onPid, onContainer, onRule }: Props) {
  const [only, setOnly] = useState<ExposureClass | null>(null);
  const counts = new Map<ExposureClass, number>();
  for (const e of entries) counts.set(e.class, (counts.get(e.class) ?? 0) + 1);
  const shown = only ? entries.filter((e) => e.class === only) : entries;

  return (
    <section className="sec-card" aria-labelledby="exp-h" data-testid="exposure-card">
      <div className="group-hdr">
        <h3 className="group-h" id="exp-h">
          Effective Exposure
          <span className="group-meta">who can reach each listening port, after the firewall and Docker</span>
        </h3>
      </div>
      {firewallUnknown && (
        <div className="dim">The firewall could not be read, so wildcard listeners count as internet-reachable and are marked uncertain.</div>
      )}
      <div className="filters" role="group" aria-label="Filter by exposure class">
        <button type="button" className={`chip ${only === null ? "on" : ""}`} aria-pressed={only === null} onClick={() => setOnly(null)}>
          All ({entries.length})
        </button>
        {EXPOSURE_CLASSES.map((c) => (
          <button
            key={c.cls}
            type="button"
            className={`chip ex-chip ${c.style} ${only === c.cls ? "on" : ""}`}
            aria-pressed={only === c.cls}
            title={c.hint}
            onClick={() => setOnly(only === c.cls ? null : c.cls)}
          >
            {c.label} ({counts.get(c.cls) ?? 0})
          </button>
        ))}
      </div>
      <div className="tbl-wrap cards-sm">
        <table>
          <thead>
            <tr>
              <th>Port</th>
              <th>Listener</th>
              <th>Class</th>
              <th>Why</th>
            </tr>
          </thead>
          <tbody>
            {shown.length === 0 && (
              <tr>
                <td colSpan={4}>
                  <span className="dim">{entries.length === 0 ? "No listening sockets or published ports reported." : "No listener in this class."}</span>
                </td>
              </tr>
            )}
            {shown.map((e) => {
              const info = exposureInfo(e.class);
              return (
                <tr key={entryKey(e)} data-testid={`exp-row-${e.proto}-${e.bind_addr}-${e.port}`} className={`exp-row ${info.style}-row`}>
                  <td className="cell-port mono" data-label="Port">
                    <b>
                      {e.port}/{e.proto.toLowerCase()}
                    </b>
                    <div className="proc-cmd">on {hostAddr(e.bind_addr)}</div>
                  </td>
                  <td data-label="Listener">
                    {e.subject.kind === "Process" ? (
                      <>
                        <span className="proc-name">{e.subject.name}</span>{" "}
                        <button type="button" className="pid-link" onClick={() => e.subject.kind === "Process" && onPid(e.subject.pid)}>
                          PID {e.subject.pid}
                        </button>
                      </>
                    ) : (
                      <>
                        <button type="button" className="link-btn proc-name" title="Open in Docker Stacks" onClick={() => e.subject.kind === "Container" && onContainer(e.subject.name)}>
                          {e.subject.name}
                        </button>
                        <div className="proc-cmd">container port {e.subject.container_port}</div>
                      </>
                    )}
                  </td>
                  <td data-label="Class">
                    <span className={`badge ${info.style}`} data-testid="exp-class" title={info.hint}>
                      {info.label}
                    </span>
                    {!e.certain && (
                      <span className="badge ex-uncertain" title="The firewall has rules Crabeye cannot read, a rule limited to one interface, or its state is unknown: check by hand">
                        uncertain
                      </span>
                    )}
                  </td>
                  <td className="cell-why" data-label="Why">
                    <span>{e.reason}</span>
                    {e.class === "DOCKER_BYPASSES_UFW" && (
                      <div className="exp-explain">
                        Docker's DNAT goes through FORWARD, past the firewall's input rules: publish on 127.0.0.1 or the Tailscale IP, or filter in the DOCKER-USER chain.
                      </div>
                    )}
                    {e.rule_ids.length > 0 && (
                      <div className="rule-ids">
                        {e.rule_ids.map((id) => (
                          <button key={id} type="button" className="cap-more" aria-label={`Show rule ${id}`} onClick={() => onRule(id)}>
                            {id}
                          </button>
                        ))}
                      </div>
                    )}
                  </td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </div>
      {truncated > 0 && (
        <div className="dim" data-testid="exp-truncated">
          {truncated} more listeners were left out (the agent sends at most 2000).
        </div>
      )}
    </section>
  );
}
