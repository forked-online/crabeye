import { useEffect, useRef, useState } from "react";
import type { HubApi } from "../api/client";
import type { NodeSummary } from "../types/generated/NodeSummary";
import type { VitalsSample } from "../types/generated/VitalsSample";
import { HISTORY_WINDOW_MS, VitalsScheduler } from "./vitalsHistory";

export interface VitalsHistoryEntry {
  rows: VitalsSample[];
  error: string | null;
}

/** How often the scheduler looks for nodes whose history is due. */
const TICK_MS = 5_000;

/**
 * The sidebar sparklines' history: `GET /api/nodes/:id/vitals` for the last
 * 15 minutes, at most two requests at a time, an online node again every
 * 30 s, an offline node once, and every node again when `epoch` changes (a
 * reconnect). A failed fetch keeps the last rows and records the error.
 */
export function useVitalsHistory(api: HubApi, nodes: NodeSummary[], epoch: number): Record<string, VitalsHistoryEntry> {
  const [history, setHistory] = useState<Record<string, VitalsHistoryEntry>>({});
  const [sched] = useState(() => new VitalsScheduler());
  const nodesRef = useRef(nodes);
  nodesRef.current = nodes;
  const pumpRef = useRef<() => void>(() => {});
  const alive = useRef(true);

  useEffect(() => {
    alive.current = true;
    const pump = () => {
      if (!alive.current) return;
      const list = nodesRef.current.map((n) => ({ id: n.id, online: n.online }));
      sched.forgetExcept(new Set(list.map((n) => n.id)));
      for (const id of sched.due(list, Date.now())) {
        api.nodeVitals(id, Date.now() - HISTORY_WINDOW_MS).then(
          (rows) => {
            sched.done(id, Date.now(), true);
            if (alive.current) setHistory((h) => ({ ...h, [id]: { rows, error: null } }));
            pump();
          },
          (e: unknown) => {
            sched.done(id, Date.now(), false);
            const msg = e instanceof Error ? e.message : String(e);
            if (alive.current) setHistory((h) => ({ ...h, [id]: { rows: h[id]?.rows ?? [], error: msg } }));
            pump();
          },
        );
      }
    };
    pumpRef.current = pump;
    const t = setInterval(pump, TICK_MS);
    return () => {
      alive.current = false;
      clearInterval(t);
    };
  }, [api, sched]);

  // New nodes are fetched at once; a reconnect refetches everyone.
  const ids = nodes.map((n) => `${n.id}:${n.online}`).join(",");
  const lastEpoch = useRef(epoch);
  useEffect(() => {
    if (lastEpoch.current !== epoch) {
      lastEpoch.current = epoch;
      sched.invalidate();
    }
    pumpRef.current();
  }, [ids, epoch, sched]);

  return history;
}
