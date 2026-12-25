import { fireEvent, render, screen } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import { testStreams } from "../test/streams";
import type { LogBatch } from "../types/generated/LogBatch";
import type { LogLine } from "../types/generated/LogLine";
import type { LogSource } from "../types/generated/LogSource";
import { LOG_BUFFER_LINES, LogPanel } from "./LogPanel";

const SOURCE: LogSource = { kind: "Unit", unit: { scope: { kind: "System" }, name: "nginx.service" } };
const TOPIC = { kind: "Logs", source: SOURCE } as const;

function line(text: string, over: Partial<LogLine> = {}): LogLine {
  return { ts_unix_ms: new Date(2026, 11, 25, 4, 12, 8, 123).getTime(), stream: "Journal", priority: 6, text, truncated: false, ...over };
}

function batch(seq: number, lines: LogLine[], dropped_lines = 0, over: Partial<LogBatch> = {}): LogBatch {
  return { source: SOURCE, epoch: 1, seq, lines, dropped_lines, replay: false, notice: null, ...over };
}

function setup(over: Partial<Parameters<typeof LogPanel>[0]> = {}) {
  const s = testStreams();
  const props = { nodeId: "n-1", streams: s.hub, source: SOURCE, title: "nginx.service", subtitle: "system unit · journal", onClose: vi.fn(), ...over };
  const r = render(<LogPanel {...props} />);
  const send = (b: LogBatch) => s.push({ type: "LogBatch", data: { node_id: "n-1", batch: b } });
  return { ...s, ...r, props, send };
}

const shownLines = () => screen.getAllByTestId("log-line").map((l) => l.querySelector(".lp-text")?.textContent);

describe("LogPanel", () => {
  it("subscribes to the log topic while open and releases it when closed", () => {
    const { holds, unmount } = setup();
    expect(holds("n-1", TOPIC)).toBe(true);
    expect(screen.getByRole("dialog", { name: /Logs: nginx\.service/ })).toBeInTheDocument();
    unmount();
    expect(holds("n-1", TOPIC)).toBe(false);
  });

  it("shows lines with a timestamp and stream/priority styling", () => {
    const { send } = setup();
    expect(screen.getByText(/Waiting for log lines/)).toBeInTheDocument();
    send(
      batch(0, [
        line("started"),
        line("upstream timed out", { priority: 3 }),
        line("deprecated directive", { priority: 4 }),
        line("debug noise", { priority: 7 }),
        line("panic", { stream: "Stderr", priority: null }),
        line("no clock", { ts_unix_ms: null, stream: "Stdout", priority: null, truncated: true }),
      ]),
    );
    const rows = screen.getAllByTestId("log-line");
    expect(shownLines()).toEqual(["started", "upstream timed out", "deprecated directive", "debug noise", "panic", "no clock"]);
    expect(rows[0]).toHaveTextContent("04:12:08.123");
    expect(rows[1]).toHaveClass("lp-err");
    expect(rows[2]).toHaveClass("lp-warn");
    expect(rows[3]).toHaveClass("lp-dim");
    expect(rows[4]).toHaveClass("lp-err");
    expect(rows[5]).toHaveTextContent("[truncated]");
  });

  it("shows the latest cumulative dropped count", () => {
    const { send } = setup();
    send(batch(0, [line("a")]));
    expect(screen.queryByText(/lines dropped/)).toBeNull();
    send(batch(1, [line("b")], 120));
    send(batch(2, [line("c")], 345));
    expect(screen.getByTestId("log-dropped")).toHaveTextContent("345 lines dropped");
  });

  it("says when batches were lost in transit (seq gap) and when the stream restarted (seq back to 0)", () => {
    const { send } = setup();
    send(batch(4, [line("a")]));
    send(batch(5, [line("b")]));
    expect(screen.queryByTestId("log-notice")).toBeNull();
    send(batch(8, [line("c")]));
    expect(screen.getByTestId("log-notice")).toHaveTextContent(/lines were lost in transit \(2 batches missing\)/);
    send(batch(0, [line("d")]));
    expect(screen.getAllByTestId("log-notice").at(-1)).toHaveTextContent(/stream restarted/);
    expect(shownLines()).toEqual(["a", "b", "c", "d"]);
  });

  it("ignores a replayed batch it already has (same seq)", () => {
    const { send } = setup();
    send(batch(3, [line("a"), line("b")]));
    send(batch(3, [line("a"), line("b")], 0, { replay: true }));
    expect(shownLines()).toEqual(["a", "b"]);
    expect(screen.queryByTestId("log-notice")).toBeNull();
  });

  // ---- round 1 (G2-M1 / G3-M1): epochs, replays, de-duplication ----

  const at = (ms: number, text: string) => line(text, { ts_unix_ms: Date.UTC(2026, 11, 25, 4, 0, 0) + ms });
  const tail = (from: number, to: number) => Array.from({ length: to - from }, (_, i) => at((from + i) * 10, `t${from + i}`));

  it("shows the first batch of a restarted stream even when its seq is 0 again (last was 0)", () => {
    const { send } = setup();
    send(batch(0, [at(0, "a")], 0, { epoch: 1 }));
    send(batch(0, [at(0, "a"), at(10, "b")], 0, { epoch: 2 }));
    expect(shownLines()).toEqual(["a", "b"]);
    expect(screen.getByTestId("log-notice")).toHaveTextContent(/stream restarted/);
  });

  it("shows a restarted stream from an older agent (no epoch) instead of dropping it", () => {
    const { send } = setup();
    send(batch(0, [at(0, "a")], 0, { epoch: 0 }));
    send(batch(0, [at(0, "a"), at(10, "b")], 0, { epoch: 0 }));
    expect(shownLines()).toEqual(["a", "b"]);
  });

  it("a reconnect that restarts journalctl with an identical 200-line tail adds no duplicates", () => {
    const { send } = setup();
    send(batch(0, tail(0, 120), 0, { epoch: 1 }));
    send(batch(1, tail(120, 201), 0, { epoch: 1 }));
    expect(shownLines()).toHaveLength(201);
    // The agent restarts the stream: the same last 200 lines, in two batches.
    send(batch(0, tail(1, 100), 0, { epoch: 2 }));
    send(batch(1, tail(100, 201), 0, { epoch: 2 }));
    expect(shownLines()).toHaveLength(201);
    // Again (602 lines in the old UI).
    send(batch(0, tail(1, 201), 0, { epoch: 3 }));
    const shown = shownLines();
    expect(shown).toHaveLength(201);
    expect(new Set(shown).size).toBe(201);
  });

  it("shows the genuinely new lines after the gap, once", () => {
    const { send } = setup();
    send(batch(0, tail(0, 50), 0, { epoch: 1 }));
    send(batch(0, [...tail(0, 50), at(5000, "new 1"), at(5001, "new 2")], 0, { epoch: 2 }));
    send(batch(1, [at(5002, "new 3")], 0, { epoch: 2 }));
    expect(shownLines().slice(-4)).toEqual(["t49", "new 1", "new 2", "new 3"]);
    expect(shownLines()).toHaveLength(53);
  });

  it("a hub replay after missed batches adds only the lines it does not have", () => {
    const { send } = setup();
    send(batch(4, tail(0, 10), 0, { epoch: 1 }));
    // Disconnected for a while; another tab kept the stream; the hub replays.
    send(batch(9, tail(0, 30), 0, { epoch: 1, replay: true }));
    expect(shownLines()).toEqual(tail(0, 30).map((l) => l.text));
    expect(screen.queryByTestId("log-notice")).toBeNull();
    send(batch(10, [at(300, "t30")], 0, { epoch: 1 }));
    expect(shownLines()).toHaveLength(31);
  });

  it("a replay of a newer stream than the one shown is de-duplicated too", () => {
    const { send } = setup();
    send(batch(2, tail(0, 10), 0, { epoch: 1 }));
    send(batch(5, tail(5, 15), 0, { epoch: 2, replay: true }));
    expect(shownLines()).toEqual(tail(0, 15).map((l) => l.text));
  });

  it("shows a stream notice (container stopped) and resumes after the re-attach", () => {
    const { send } = setup();
    send(batch(0, tail(0, 5), 0, { epoch: 1 }));
    send(batch(1, [], 0, { epoch: 1, notice: "container stopped; logs resume when it starts" }));
    expect(screen.getByTestId("log-notice")).toHaveTextContent("container stopped; logs resume when it starts");
    send(batch(0, [...tail(0, 5), at(900, "after restart")], 0, { epoch: 2 }));
    expect(shownLines()).toEqual([...tail(0, 5).map((l) => l.text), "after restart"]);
  });

  it("keeps at most LOG_BUFFER_LINES lines and counts the trimmed ones", () => {
    const { send } = setup();
    const many = Array.from({ length: LOG_BUFFER_LINES + 25 }, (_, i) => line(`l${i}`));
    send(batch(0, many.slice(0, 1000)));
    send(batch(1, many.slice(1000)));
    const shown = shownLines();
    expect(shown).toHaveLength(LOG_BUFFER_LINES);
    expect(shown[0]).toBe("l25");
    expect(shown.at(-1)).toBe(`l${LOG_BUFFER_LINES + 24}`);
    expect(screen.getByText("25 older lines trimmed from view")).toBeInTheDocument();
  });

  it("shows stream errors from the agent", () => {
    const { push } = setup();
    push({ type: "StreamError", data: { node_id: "n-1", topic: TOPIC, message: "journalctl: insufficient permissions; add the agent to systemd-journal" } });
    expect(screen.getByRole("alert")).toHaveTextContent("journalctl: insufficient permissions; add the agent to systemd-journal");
  });

  it("closes on Escape and the Close button, but not when an overlay above handled Escape or a modal blocks it", () => {
    const { props, rerender } = setup();
    fireEvent.keyDown(document, { key: "Escape" });
    expect(props.onClose).toHaveBeenCalledTimes(1);
    fireEvent.click(screen.getByRole("button", { name: "Close logs" }));
    expect(props.onClose).toHaveBeenCalledTimes(2);
    const handled = new KeyboardEvent("keydown", { key: "Escape", bubbles: true, cancelable: true });
    handled.preventDefault();
    document.dispatchEvent(handled);
    expect(props.onClose).toHaveBeenCalledTimes(2);
    rerender(<LogPanel {...props} blocked />);
    fireEvent.keyDown(document, { key: "Escape" });
    expect(props.onClose).toHaveBeenCalledTimes(2);
  });

  it("follows new lines, pauses when scrolled up, and resumes on Jump to latest", () => {
    const { send } = setup();
    send(batch(0, [line("a")]));
    const body = screen.getByTestId("log-body");
    Object.defineProperty(body, "scrollHeight", { configurable: true, value: 1000 });
    Object.defineProperty(body, "clientHeight", { configurable: true, value: 200 });
    send(batch(1, [line("b")]));
    expect(body.scrollTop).toBe(1000);
    body.scrollTop = 300;
    fireEvent.scroll(body);
    expect(screen.getByText(/Autoscroll paused/)).toBeInTheDocument();
    send(batch(2, [line("c")]));
    expect(body.scrollTop).toBe(300);
    fireEvent.click(screen.getByRole("button", { name: "Jump to latest" }));
    expect(body.scrollTop).toBe(1000);
    expect(screen.queryByText(/Autoscroll paused/)).toBeNull();
  });

  it("says when the hub is down or silent (no new lines can arrive)", () => {
    const { rerender, props } = setup();
    expect(screen.queryByTestId("log-stale")).toBeNull();
    rerender(<LogPanel {...props} staleReason="Hub not responding" />);
    expect(screen.getByTestId("log-stale")).toHaveTextContent("Hub not responding: no new lines arrive until it answers");
  });
});
