import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { createHubApi, type HubApi, type LiveConnection } from "./api/client";
import { ActionConfirmModal, type ConfirmTarget } from "./components/ActionConfirmModal";
import { AuditLogDrawer } from "./components/AuditLogDrawer";
import { ConnectScreen } from "./components/ConnectScreen";
import { FleetOverview } from "./components/FleetOverview";
import { ProcessPermissionsTable } from "./components/ProcessPermissionsTable";
import type { AuditEntry } from "./types/generated/AuditEntry";
import type { NodeSummary } from "./types/generated/NodeSummary";
import type { ProcessInfo } from "./types/generated/ProcessInfo";
import type { ActionRequest } from "./types/generated/ActionRequest";
import { describeTarget } from "./lib/format";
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
  // Stable, so the live socket in CommandCenter is not torn down by an App re-render.
  const signOut = useCallback((reason: string | null) => {
    localStorage.removeItem(TOKEN_KEY);
    setAuthError(reason);
    setCreds((c) => ({ ...c, token: null }));
  }, []);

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
      onSignOut={signOut}
    />
  );
}

function targetKey(t: ConfirmTarget): string {
  switch (t.kind) {
    case "process":
      return `p-${t.process.pid}-${t.process.start_time_ticks}`;
    case "unit":
      return `u-${t.unit.scope.kind === "User" ? t.unit.scope.uid : "sys"}-${t.unit.name}-${t.action}`;
    case "container":
      return `c-${t.container.id}-${t.action}`;
    case "stack":
      return `s-${t.stack.project}`;
  }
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
  const closeDrawer = useCallback(() => setDrawerOpen(false), []);
  const [target, setTarget] = useState<ConfirmTarget | null>(null);
  // The node the modal was opened for, kept so the modal never depends on the live fleet list.
  const [targetNode, setTargetNode] = useState<{ id: string; name: string } | null>(null);
  const [busy, setBusy] = useState(false);
  const [outcome, setOutcome] = useState<AuditEntry | null>(null);
  const [toast, setToast] = useState<string | null>(null);
  // Page-level errors per source, so one request succeeding clears only its own error.
  // A network failure (no HTTP status) is hidden while the hub is unreachable; HTTP errors never are.
  const [errors, setErrors] = useState<Partial<Record<"nodes" | "audit", { msg: string; network: boolean }>>>({});
  const [dispatchError, setDispatchError] = useState<string | null>(null);
  const live = useRef<LiveConnection | null>(null);
  const selectedRef = useRef<string | null>(null);
  selectedRef.current = selectedId;

  const setErr = useCallback((source: "nodes" | "audit", e: unknown) => {
    setErrors((cur) => {
      const next = { ...cur };
      if (e === null) {
        if (!(source in cur)) return cur;
        delete next[source];
      } else {
        next[source] = { msg: e instanceof Error ? e.message : String(e), network: (e as { status?: number }).status === undefined };
      }
      return next;
    });
  }, []);

  const signOutIf401 = useCallback(
    (e: unknown): boolean => {
      if ((e as { status?: number }).status !== 401) return false;
      onSignOut("The Hub rejected this UI token (401). Paste a valid token.");
      return true;
    },
    [onSignOut],
  );

  const fail = useCallback(
    (source: "nodes" | "audit") => (e: unknown) => {
      if (!signOutIf401(e)) setErr(source, e);
    },
    [signOutIf401, setErr],
  );

  const refreshAudit = useCallback(() => {
    api.listAudit().then((a) => {
      setAudit(a);
      setErr("audit", null);
    }, fail("audit"));
  }, [api, fail, setErr]);

  // Initial load + live socket.
  useEffect(() => {
    api.listNodes().then((ns) => {
      setNodes(ns);
      setErr("nodes", null);
      setSelectedId((cur) => cur ?? (ns.find((n) => n.online) ?? ns[0])?.id ?? null);
    }, fail("nodes"));
    refreshAudit();
    const conn = api.connect({
      onOpen: () => {
        setConnected(true);
        setEverConnected(true);
        // Audit events broadcast while the socket was down were missed.
        refreshAudit();
      },
      onClose: () => {
        setConnected(false);
        // Browsers hide why a WebSocket upgrade failed; ask REST whether the token is still valid.
        api.listNodes().then(
          () => setErr("nodes", null),
          (e: unknown) => {
            // 401: sign out. Other HTTP errors (e.g. 503) are worth showing; network errors are not.
            if (!signOutIf401(e) && (e as { status?: number }).status !== undefined) setErr("nodes", e);
          },
        );
      },
      onMessage: (msg) => {
        switch (msg.type) {
          case "Fleet":
            setNodes(msg.data.nodes);
            setErr("nodes", null);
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
  }, [api, fail, refreshAudit, setErr, signOutIf401]);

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
  const modalNodeLive = targetNode ? nodes.find((n) => n.id === targetNode.id) : undefined;
  const modalUnavailable = stale ? "Hub unreachable" : !modalNodeLive ? "Node removed from the fleet" : modalNodeLive.online ? null : "Node offline";

  async function dispatch(choice: { request: ActionRequest; reason: string }) {
    if (!target || !targetNode) return;
    setBusy(true);
    setDispatchError(null);
    try {
      const entry = await api.submitAction(targetNode.id, { request: choice.request, reason: choice.reason });
      setOutcome(entry);
      const req = choice.request;
      if (entry.status === "succeeded" && req.kind === "SignalProcess" && target.kind === "process") {
        const gone = target.process;
        setSnapshot((s) => (s ? { ...s, processes: s.processes.filter((p) => !(p.pid === gone.pid && p.start_time_ticks === gone.start_time_ticks)) } : s));
        setToast(`Audit logged + ${req.signal} delivered to ${gone.name} (#${gone.pid})`);
      } else if (entry.status === "succeeded") {
        setToast(`Audit logged + ${entry.action_type} succeeded on ${describeTarget(req)}`);
      } else {
        setToast(`Audit logged: ${entry.status.toUpperCase()} — ${entry.result_message ?? ""}`);
      }
      refreshAudit();
    } catch (e) {
      if (!signOutIf401(e)) {
        const msg = e instanceof Error ? e.message : String(e);
        // The hub writes audit_log(pending) and dispatches before it answers, so a
        // missing reply does not mean nothing was sent: never claim that.
        const what = choice.request.kind === "SignalProcess" ? "The signal" : "The action";
        setDispatchError(
          (e as { status?: number }).status === undefined
            ? `No reply from the hub (${msg}). ${what} may or may not have been sent; check the audit log before retrying.`
            : `The hub answered with an error (${msg}). Check the audit log before retrying.`,
        );
        refreshAudit();
      }
    } finally {
      setBusy(false);
    }
  }

  const v = node?.latest_vitals;
  return (
    <div className="app">
      {/* While the modal is open the page behind it is inert: no focus, no clicks. */}
      <header className="topbar" inert={!!target}>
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
          <button type="button" id="audit-btn" className="btn" onClick={() => setDrawerOpen(true)}>
            Audit Log ({audit.length})
          </button>
          <button type="button" className="btn" onClick={() => onSignOut(null)}>
            Sign out
          </button>
        </div>
      </header>

      <div className="shell" inert={!!target}>
        <FleetOverview nodes={nodes} selectedId={selectedId} onSelect={setSelectedId} stale={stale} loadFailed={!!errors.nodes} />
        <main>
          {/* While the hub is unreachable the header already says so: hide network failures, keep HTTP errors. */}
          {[...new Set(Object.values(errors).flatMap((e) => (e && !(stale && e.network) ? [e.msg] : [])))].map((msg) => (
            <div key={msg} className="restricted-alert error" role="status">
              {msg}
            </div>
          ))}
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
                <>
                  {!node.online && !stale && <div className="restricted-alert">Showing the last snapshot before the node went offline. Actions are unavailable until it reconnects.</div>}
                  <ProcessPermissionsTable
                    processes={procs.processes}
                    visibility={procs.visibility}
                    actionsDisabledReason={stale ? "Hub unreachable" : node.online ? null : "Node offline"}
                    onStop={(p) => {
                      // One modal at a time: never re-target it, above all mid-dispatch.
                      if (target || busy) return;
                      setTargetNode({ id: node.id, name: node.name });
                      setOutcome(null);
                      setDispatchError(null);
                      setTarget({ kind: "process", process: p });
                    }}
                  />
                </>
              ) : (
                <div className="empty">{node.online ? "Waiting for the first process snapshot from the agent…" : "This node is offline; no live process stream."}</div>
              )}
            </>
          ) : (
            <div className="empty">Select a node.</div>
          )}
        </main>
      </div>

      {target && targetNode && (
        <ActionConfirmModal
          key={targetKey(target)}
          nodeName={targetNode.name}
          target={target}
          busy={busy}
          outcome={outcome}
          error={dispatchError}
          unavailableReason={modalUnavailable}
          focusFallback={() => document.getElementById("proc-search") ?? document.getElementById("audit-btn")}
          onConfirm={dispatch}
          onClose={() => {
            setTarget(null);
            setTargetNode(null);
            setOutcome(null);
            setDispatchError(null);
          }}
        />
      )}
      <AuditLogDrawer open={drawerOpen} blocked={!!target} entries={audit} nodeNames={nodeNames} onClose={closeDrawer} />
      {toast && (
        <div className="toast show" role="status">
          {toast}
        </div>
      )}
    </div>
  );
}
