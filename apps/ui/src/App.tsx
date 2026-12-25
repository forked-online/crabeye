import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { createHubApi, type HubApi, type LiveConnection } from "./api/client";
import { ActionConfirmModal } from "./components/ActionConfirmModal";
import { AuditLogDrawer } from "./components/AuditLogDrawer";
import { ConnectScreen } from "./components/ConnectScreen";
import { FleetOverview } from "./components/FleetOverview";
import { ProcessPermissionsTable } from "./components/ProcessPermissionsTable";
import type { AuditEntry } from "./types/generated/AuditEntry";
import type { NodeSummary } from "./types/generated/NodeSummary";
import type { ProcessInfo } from "./types/generated/ProcessInfo";
import type { Signal } from "./types/generated/Signal";
import type { SocketVisibility } from "./types/generated/SocketVisibility";

const TOKEN_KEY = "crabeye.uiToken";
const HUB_KEY = "crabeye.hubUrl";

/** Token from `#token=...` (demo banner link) moves into localStorage and leaves the address bar. */
function takeTokenFromHash(): void {
  const m = /^#token=([^&]+)/.exec(window.location.hash);
  if (!m?.[1]) return;
  localStorage.setItem(TOKEN_KEY, decodeURIComponent(m[1]));
  window.history.replaceState(null, "", window.location.pathname + window.location.search);
}

export function App({ api: injected }: { api?: HubApi }) {
  const [creds, setCreds] = useState(() => {
    takeTokenFromHash();
    return {
      token: localStorage.getItem(TOKEN_KEY),
      hubUrl: localStorage.getItem(HUB_KEY) ?? window.location.origin,
    };
  });
  const [authError, setAuthError] = useState<string | null>(null);
  const api = useMemo(() => injected ?? (creds.token ? createHubApi(creds.hubUrl, creds.token) : null), [injected, creds]);

  if (!api) {
    return (
      <ConnectScreen
        defaultHubUrl={creds.hubUrl}
        error={authError}
        onConnect={(hubUrl, token) => {
          localStorage.setItem(TOKEN_KEY, token);
          localStorage.setItem(HUB_KEY, hubUrl);
          setAuthError(null);
          setCreds({ token, hubUrl });
        }}
      />
    );
  }
  return (
    <CommandCenter
      api={api}
      hubLabel={new URL(creds.hubUrl, window.location.href).host}
      onSignOut={(reason) => {
        localStorage.removeItem(TOKEN_KEY);
        setAuthError(reason);
        setCreds((c) => ({ ...c, token: null }));
      }}
    />
  );
}

interface Snapshot {
  nodeId: string;
  visibility: SocketVisibility;
  processes: ProcessInfo[];
}

function CommandCenter({ api, hubLabel, onSignOut }: { api: HubApi; hubLabel: string; onSignOut(reason: string | null): void }) {
  const [nodes, setNodes] = useState<NodeSummary[]>([]);
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [snapshot, setSnapshot] = useState<Snapshot | null>(null);
  const [audit, setAudit] = useState<AuditEntry[]>([]);
  const [connected, setConnected] = useState(false);
  const [everConnected, setEverConnected] = useState(false);
  const [drawerOpen, setDrawerOpen] = useState(false);
  const [target, setTarget] = useState<ProcessInfo | null>(null);
  const [busy, setBusy] = useState(false);
  const [outcome, setOutcome] = useState<AuditEntry | null>(null);
  const [toast, setToast] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [dispatchError, setDispatchError] = useState<string | null>(null);
  const live = useRef<LiveConnection | null>(null);
  const selectedRef = useRef<string | null>(null);
  selectedRef.current = selectedId;

  const fail = useCallback(
    (e: unknown) => {
      const status = (e as { status?: number }).status;
      if (status === 401) onSignOut("The Hub rejected this UI token (401). Paste a valid token.");
      else setError(e instanceof Error ? e.message : String(e));
    },
    [onSignOut],
  );

  const refreshAudit = useCallback(() => {
    api.listAudit().then((a) => {
      setAudit(a);
      setError(null); // the hub answered again
    }, fail);
  }, [api, fail]);

  // Initial load + live socket.
  useEffect(() => {
    api.listNodes().then((ns) => {
      setNodes(ns);
      setSelectedId((cur) => cur ?? (ns.find((n) => n.online) ?? ns[0])?.id ?? null);
    }, fail);
    refreshAudit();
    const conn = api.connect({
      onOpen: () => {
        setConnected(true);
        setEverConnected(true);
        // Audit events broadcast while the socket was down were missed.
        refreshAudit();
      },
      onClose: () => setConnected(false),
      onMessage: (msg) => {
        switch (msg.type) {
          case "Fleet":
            setNodes(msg.data.nodes);
            setSelectedId((cur) => cur ?? (msg.data.nodes.find((n) => n.online) ?? msg.data.nodes[0])?.id ?? null);
            break;
          case "ProcessSnapshot":
            if (msg.data.node_id === selectedRef.current) {
              setSnapshot({ nodeId: msg.data.node_id, visibility: msg.data.socket_visibility, processes: msg.data.processes });
            }
            break;
          case "Audit":
            refreshAudit();
            break;
        }
      },
    });
    live.current = conn;
    return () => {
      conn.close();
      live.current = null;
    };
  }, [api, fail, refreshAudit]);

  // One on-demand process stream: the selected node.
  useEffect(() => {
    const conn = live.current;
    if (!conn || !selectedId) return;
    setSnapshot(null);
    conn.subscribe(selectedId);
    return () => conn.unsubscribe(selectedId);
  }, [selectedId]);

  useEffect(() => {
    if (!toast) return;
    const t = setTimeout(() => setToast(null), 3200);
    return () => clearTimeout(t);
  }, [toast]);

  const node = nodes.find((n) => n.id === selectedId) ?? null;
  const online = nodes.filter((n) => n.online).length;
  // Once the socket has dropped, everything below is the last snapshot, not live state.
  const stale = everConnected && !connected;
  const nodeNames = Object.fromEntries(nodes.map((n) => [n.id, n.name]));
  const procs = snapshot && snapshot.nodeId === selectedId ? snapshot : null;

  async function dispatch(choice: { signal: Signal; reason: string }) {
    if (!target || !node) return;
    setBusy(true);
    setDispatchError(null);
    try {
      const entry = await api.submitAction(node.id, {
        request: { kind: "SignalProcess", pid: target.pid, start_time_ticks: target.start_time_ticks, signal: choice.signal },
        reason: choice.reason,
      });
      setOutcome(entry);
      if (entry.status === "succeeded") {
        const gone = target;
        setSnapshot((s) => (s ? { ...s, processes: s.processes.filter((p) => !(p.pid === gone.pid && p.start_time_ticks === gone.start_time_ticks)) } : s));
        setToast(`Audit logged + ${choice.signal} delivered to ${target.name} (#${target.pid})`);
      } else {
        setToast(`Audit logged: ${entry.status.toUpperCase()} — ${entry.result_message ?? ""}`);
      }
      refreshAudit();
    } catch (e) {
      const status = (e as { status?: number }).status;
      if (status === undefined) setDispatchError(e instanceof Error ? e.message : String(e));
      else fail(e);
    } finally {
      setBusy(false);
    }
  }

  const v = node?.latest_vitals;
  return (
    <div className="app">
      <header className="topbar">
        <div className="brand">
          <div className="logo">CE</div>
          <div>
            <h1>Crabeye</h1>
            <span className="tagline">Tailscale Fleet Command Center · </span>
            <span data-testid="hub-conn" role="status" className={`hub-conn ${connected ? "" : "warn"}`}>
              {connected ? "Hub Connected" : everConnected ? "Hub Reconnecting…" : "Connecting to hub…"} ({hubLabel})
            </span>
          </div>
        </div>
        <div className="hdr-right">
          <span className={`pill-status ${online === 0 || stale ? "warn" : ""}`}>
            <span className="dot" />
            {stale ? `Hub offline: last known ${online}/${nodes.length} online` : `${online}/${nodes.length} Nodes Online`}
          </span>
          <button type="button" className="btn" onClick={() => setDrawerOpen(true)}>
            Audit Log ({audit.length})
          </button>
          <button type="button" className="btn" onClick={() => onSignOut(null)}>
            Sign out
          </button>
        </div>
      </header>

      <div className="shell">
        <FleetOverview nodes={nodes} selectedId={selectedId} onSelect={setSelectedId} stale={stale} />
        <main>
          {error && (
            <div className="restricted-alert error" role="status">
              {error}
            </div>
          )}
          {node ? (
            <>
              <div className="node-hdr">
                <div>
                  <h2>{node.name} — Process &amp; Permissions Inspector</h2>
                  <div className="sub">
                    {[
                      node.host_info?.tailscale_ip ?? "no Tailscale IP",
                      node.host_info ? `${node.host_info.os_name} · kernel ${node.host_info.kernel}` : null,
                      v ? `Load ${v.load_1m.toFixed(2)} · ${v.load_5m.toFixed(2)} · ${v.load_15m.toFixed(2)}` : null,
                      stale ? "Hub disconnected: showing the last snapshot" : !everConnected ? "Waiting for the live hub connection" : node.online ? "On-demand stream active (2s)" : "Node offline",
                    ]
                      .filter(Boolean)
                      .join(" · ")}
                  </div>
                </div>
              </div>
              {procs ? (
                <ProcessPermissionsTable processes={procs.processes} visibility={procs.visibility} onStop={(p) => { setOutcome(null); setDispatchError(null); setTarget(p); }} />
              ) : (
                <div className="empty">{node.online ? "Waiting for the first process snapshot from the agent…" : "This node is offline; no live process stream."}</div>
              )}
            </>
          ) : (
            <div className="empty">Select a node.</div>
          )}
        </main>
      </div>

      {target && node && (
        <ActionConfirmModal
          key={`${target.pid}-${target.start_time_ticks}`}
          nodeName={node.name}
          process={target}
          busy={busy}
          outcome={outcome}
          error={dispatchError}
          onConfirm={dispatch}
          onClose={() => {
            setTarget(null);
            setOutcome(null);
            setDispatchError(null);
          }}
        />
      )}
      <AuditLogDrawer open={drawerOpen} entries={audit} nodeNames={nodeNames} onClose={() => setDrawerOpen(false)} />
      {toast && (
        <div className="toast show" role="status">
          {toast}
        </div>
      )}
    </div>
  );
}
