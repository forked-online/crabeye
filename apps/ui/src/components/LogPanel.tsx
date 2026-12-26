import { useEffect, useLayoutEffect, useMemo, useRef, useState } from "react";
import { logTime } from "../lib/format";
import { cursorOf, skipSeen, type LogCursor } from "../lib/logDedupe";
import type { StreamHub } from "../lib/streams";
import { useTopic } from "../lib/useTopic";
import type { LogLine } from "../types/generated/LogLine";
import type { LogSource } from "../types/generated/LogSource";

/** Lines kept in the browser per open panel (the agent's ring holds 2000 too). */
export const LOG_BUFFER_LINES = 2000;
/** Notices kept on screen (newest last). */
const MAX_NOTICES = 3;
/** Within this many pixels of the bottom counts as "at the bottom". */
const BOTTOM_SLACK_PX = 24;

interface Props {
  nodeId: string;
  streams: StreamHub;
  source: LogSource;
  title: string;
  subtitle?: string;
  /** The confirm modal is open on top: no focus, no clicks, no Escape. */
  blocked?: boolean;
  /** Set while the hub is unreachable or not responding: no new lines can arrive. */
  staleReason?: string | null;
  onClose(): void;
}

interface Row {
  id: number;
  line: LogLine;
}

function lineClass(l: LogLine): string {
  if (l.stream === "Stderr" || (l.priority !== null && l.priority <= 3)) return "lp-err";
  if (l.priority === 4) return "lp-warn";
  if (l.priority === 7) return "lp-dim";
  return "";
}

export function LogPanel({ nodeId, streams, source, title, subtitle, blocked = false, staleReason = null, onClose }: Props) {
  const [rows, setRows] = useState<Row[]>([]);
  const [trimmed, setTrimmed] = useState(0);
  const [dropped, setDropped] = useState(0);
  const [notices, setNotices] = useState<{ id: number; text: string }[]>([]);
  const [error, setError] = useState<string | null>(null);
  const [paused, setPaused] = useState(false);
  const rowsRef = useRef<Row[]>([]);
  const lastSeq = useRef<number | null>(null);
  const lastEpoch = useRef<number | null>(null);
  /** Set while a restarted stream's (or a replay's) tail overlaps what is shown. */
  const overlap = useRef<LogCursor | null>(null);
  const nextId = useRef(1);
  const bodyRef = useRef<HTMLDivElement>(null);
  const closeRef = useRef<HTMLButtonElement>(null);
  const topic = useMemo(() => ({ kind: "Logs" as const, source }), [source]);

  const notice = (text: string) => setNotices((cur) => [...cur, { id: nextId.current++, text }].slice(-MAX_NOTICES));

  useTopic(streams, nodeId, topic, (m) => {
    if (m.type === "StreamError") {
      setError(m.data.message);
      return;
    }
    if (m.type !== "LogBatch") return;
    const b = m.data.batch;
    const epoch = b.epoch ?? 0;
    const replay = b.replay ?? false;
    const last = lastSeq.current;
    // `fresh`: these lines may repeat lines already on screen (a new stream
    // repeats its 200-line tail; a hub replay repeats its last lines).
    let fresh = false;
    if (last === null) {
      fresh = rowsRef.current.length > 0;
    } else if (replay) {
      // Nothing new in a replay of this very stream up to what we have.
      if (epoch === lastEpoch.current && b.seq <= last) return;
      fresh = true;
    } else if (epoch !== lastEpoch.current || b.seq <= last) {
      fresh = true;
      notice("The log stream restarted (the agent began a new stream); lines already shown are not repeated.");
    } else if (b.seq > last + 1) {
      const missing = b.seq - last - 1;
      notice(`Some lines were lost in transit (${missing} batch${missing === 1 ? "" : "es"} missing).`);
    }
    if (fresh) overlap.current = cursorOf(rowsRef.current.slice(-LOG_BUFFER_LINES).map((r) => r.line));
    lastEpoch.current = epoch;
    lastSeq.current = b.seq;
    setDropped(b.dropped_lines);
    setError(null);
    if (b.notice) notice(b.notice);
    let lines = b.lines;
    if (overlap.current && lines.length > 0) {
      const r = skipSeen(lines, overlap.current);
      lines = r.kept;
      if (r.passed) overlap.current = null;
    }
    if (lines.length === 0) return;
    const all = rowsRef.current.concat(lines.map((line) => ({ id: nextId.current++, line })));
    const over = all.length - LOG_BUFFER_LINES;
    const kept = over > 0 ? all.slice(over) : all;
    rowsRef.current = kept;
    setRows(kept);
    if (over > 0) setTrimmed((t) => t + over);
  });

  // Follow the tail unless the operator scrolled up.
  useLayoutEffect(() => {
    const body = bodyRef.current;
    if (body && !paused) body.scrollTop = body.scrollHeight;
  }, [rows, paused]);

  // Escape closes the panel unless the modal above handled it (or blocks the panel).
  const closeCb = useRef(onClose);
  closeCb.current = onClose;
  const blockedRef = useRef(blocked);
  blockedRef.current = blocked;
  useEffect(() => {
    const opener = document.activeElement instanceof HTMLElement ? document.activeElement : null;
    closeRef.current?.focus();
    const onKey = (e: KeyboardEvent) => {
      if (e.key !== "Escape" || e.defaultPrevented || e.isComposing || blockedRef.current) return;
      e.preventDefault();
      closeCb.current();
    };
    document.addEventListener("keydown", onKey);
    return () => {
      document.removeEventListener("keydown", onKey);
      if (opener?.isConnected && !opener.hasAttribute("disabled")) opener.focus();
    };
  }, []);

  const onScroll = () => {
    const body = bodyRef.current;
    if (!body) return;
    const atBottom = body.scrollHeight - body.scrollTop - body.clientHeight <= BOTTOM_SLACK_PX;
    setPaused(!atBottom);
  };

  return (
    <div className="log-panel" role="dialog" aria-modal="false" aria-label={`Logs: ${title}`} inert={blocked} data-testid="log-panel">
      <div className="lp-hdr">
        <div className="lp-title">
          <h3>Logs: {title}</h3>
          {subtitle && <div className="lp-sub">{subtitle}</div>}
        </div>
        <button type="button" className="btn" ref={closeRef} onClick={onClose} aria-label="Close logs">
          Close
        </button>
      </div>
      <div className="lp-meta">
        <span>
          {rows.length} line{rows.length === 1 ? "" : "s"}
        </span>
        {dropped > 0 && (
          <span className="lp-pill warn" data-testid="log-dropped" title="Dropped by the agent's bounded buffer (oldest first) since this stream started">
            {dropped} lines dropped
          </span>
        )}
        {trimmed > 0 && <span className="lp-pill">{trimmed} older lines trimmed from view</span>}
        {paused && (
          <>
            <span className="lp-pill">Autoscroll paused</span>
            <button
              type="button"
              className="btn btn-sm"
              onClick={() => {
                setPaused(false);
                const body = bodyRef.current;
                if (body) body.scrollTop = body.scrollHeight;
              }}
            >
              Jump to latest
            </button>
          </>
        )}
      </div>
      {staleReason && (
        <div className="restricted-alert lp-alert" role="status" data-testid="log-stale">
          {staleReason}: no new lines arrive until it answers; the lines below are what came before.
        </div>
      )}
      {error && (
        <div className="restricted-alert error lp-alert" role="alert">
          {error}
        </div>
      )}
      {notices.map((n) => (
        <div key={n.id} className="lp-notice" role="status" data-testid="log-notice">
          {n.text}
        </div>
      ))}
      <div className="lp-body" ref={bodyRef} onScroll={onScroll} data-testid="log-body" tabIndex={0} aria-label="Log lines">
        {rows.length === 0 && !error && <div className="empty">Waiting for log lines…</div>}
        {rows.map(({ id, line }) => (
          <div key={id} className={`lp-line ${lineClass(line)}`} data-testid="log-line">
            <span className="lp-ts">{line.ts_unix_ms !== null ? logTime(line.ts_unix_ms) : "—"}</span>
            <span className="lp-text">{line.text}</span>
            {line.truncated && <span className="lp-trunc">[truncated]</span>}
          </div>
        ))}
      </div>
    </div>
  );
}
