import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { createHubApi, type HubApi, type LiveConnection } from "./api/client";
import { ActionConfirmModal, type ConfirmTarget } from "./components/ActionConfirmModal";
import { AuditLogDrawer } from "./components/AuditLogDrawer";
import { ConnectScreen } from "./components/ConnectScreen";
import { DockerTab } from "./components/DockerTab";
import { LogPanel } from "./components/LogPanel";
import { ServicesTab } from "./components/ServicesTab";
import { SecurityTab } from "./components/SecurityTab";
import { StorageTab } from "./components/StorageTab";
import { FirewallCountdown, FirewallResolvedBanner } from "./components/FirewallCountdown";
import { confirmChangeTarget, rollbackChangeTarget } from "./components/securityTargets";
import { countdownLabel, outcomeText } from "./lib/security";
import type { PendingView } from "./lib/useNow";
import type { FirewallChangeResolution } from "./types/generated/FirewallChangeResolution";
import { FleetOverview } from "./components/FleetOverview";
import { ProcessPermissionsTable } from "./components/ProcessPermissionsTable";
import type { AuditEntry } from "./types/generated/AuditEntry";
import type { NodeSummary } from "./types/generated/NodeSummary";
import type { ProcessInfo } from "./types/generated/ProcessInfo";
import type { ActionRequest } from "./types/generated/ActionRequest";
import { describeTarget, scopeLabel } from "./lib/format";
import { StreamHub } from "./lib/streams";
import { useVitalsHistory } from "./lib/useVitalsHistory";
import type { LogSource } from "./types/generated/LogSource";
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

export type TabId = "processes" | "services" | "docker" | "security" | "storage";

export const TABS: { id: TabId; label: string; title: string; searchId?: string }[] = [
  { id: "processes", label: "Processes & Permissions", title: "Process & Permissions Inspector", searchId: "proc-search" },
  { id: "services", label: "Services", title: "Services (systemd)", searchId: "unit-search" },
  { id: "docker", label: "Docker Stacks", title: "Docker Stacks", searchId: "container-search" },
  { id: "security", label: "Security", title: "Security" },
  { id: "storage", label: "Storage & SMART", title: "Storage & SMART", searchId: "storage-search" },
];

/**
 * `#tab=<id>&node=<node id>` keeps the tab and the selected node across a
 * reload. `#token=` (hand-off) is taken before this runs.
 */
function hashParams(): URLSearchParams {
  return new URLSearchParams(window.location.hash.replace(/^#/, ""));
}

function tabFromHash(): TabId {
  const t = hashParams().get("tab");
  return TABS.find((x) => x.id === t)?.id ?? "processes";
}

function nodeFromHash(): string | null {
  const n = hashParams().get("node");
  return n && /^[A-Za-z0-9_-]{1,128}$/.test(n) ? n : null;
}

function writeHash(tab: TabId, nodeId: string | null) {
  const p = new URLSearchParams({ tab });
  if (nodeId) p.set("node", nodeId);
  window.history.replaceState(null, "", `${window.location.pathname}${window.location.search}#${p.toString()}`);
}

/** Phones (one column): the tab content sits below the fleet list. */
function isPhoneLayout(): boolean {
  return typeof window.matchMedia === "function" && window.matchMedia("(max-width: 960px)").matches;
}

/**
 * Phones: after the operator picks a tab or a node, bring the tab strip and
 * its content into view (they sit below the fleet list). Never on page load.
 */
function revealTabs() {
  if (!isPhoneLayout()) return;
  document.getElementById("node-views")?.scrollIntoView?.({ block: "start", behavior: "smooth" });
}

/** A deep-link waiting for the first process list; scrolled into view (R3-M4). */
function LookingForPid({ pid }: { pid: number }) {
  const ref = useRef<HTMLDivElement>(null);
  useEffect(() => {
    ref.current?.scrollIntoView?.({ block: "center" });
  }, []);
  return (
    <div className="restricted-alert" role="status" data-testid="pid-notice" ref={ref}>
      <span>Looking for PID {pid} once the process list arrives…</span>
    </div>
  );
}

/** The node's own reason a Phase 2 tab can show nothing, or null. */
function phase2Unavailable(node: NodeSummary, which: "systemd" | "docker"): string | null {
  if (!node.online) return `This node is offline; no live ${which === "systemd" ? "unit list" : "Docker snapshot"}.`;
  const c = node.capabilities;
  if (!c) return null;
  if (which === "systemd" && c.systemd_system === "Unavailable" && c.systemd_user === "Unavailable") {
    return "systemd is not available to this node's agent (no usable system or user bus, or an agent older than Phase 2).";
  }
  if (which === "docker" && c.docker === "Unavailable") {
    return "Docker is not available to this node's agent (no usable Docker socket, or an agent older than Phase 2).";
  }
  return null;
}

function isTyping(el: EventTarget | null): boolean {
  if (!(el instanceof HTMLElement)) return false;
  return el.tagName === "INPUT" || el.tagName === "TEXTAREA" || el.tagName === "SELECT" || el.isContentEditable;
}

interface OpenLogs {
  nodeId: string;
  source: LogSource;
  title: string;
  subtitle: string;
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
    case "security":
      return `sec-${JSON.stringify(t.request)}`;
    case "prune":
      return "prune";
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
  // Bumped on every (re)open of the live socket: the sidebar history is read again.
  const [connEpoch, setConnEpoch] = useState(0);
  const [everConnected, setEverConnected] = useState(false);
  // The socket is open but the hub has sent nothing for 8 s (hung hub, half-open connection).
  const [silent, setSilent] = useState(false);
  const [drawerOpen, setDrawerOpen] = useState(false);
  const closeDrawer = useCallback(() => setDrawerOpen(false), []);
  const [target, setTarget] = useState<ConfirmTarget | null>(null);
  // The node the modal was opened for, kept so the modal never depends on the live fleet list.
  const [targetNode, setTargetNode] = useState<{ id: string; name: string } | null>(null);
  const [busy, setBusy] = useState(false);
  const [outcome, setOutcome] = useState<AuditEntry | null>(null);
  const [toast, setToast] = useState<string | null>(null);
  // Phase 3 dead-man's switch: the pending firewall change per node (as received) and the last outcome per node.
  const [pendings, setPendings] = useState<Record<string, PendingView>>({});
  const pendingsRef = useRef(pendings);
  pendingsRef.current = pendings;
  const [resolutions, setResolutions] = useState<Record<string, FirewallChangeResolution>>({});
  const [focusConfirm, setFocusConfirm] = useState(0);
  // Page-level errors per source, so one request succeeding clears only its own error.
  // A network failure (no HTTP status) is hidden while the hub is unreachable; HTTP errors never are.
  const [errors, setErrors] = useState<Partial<Record<"nodes" | "audit", { msg: string; network: boolean }>>>({});
  const [dispatchError, setDispatchError] = useState<string | null>(null);
  const live = useRef<LiveConnection | null>(null);
  const selectedRef = useRef<string | null>(null);
  selectedRef.current = selectedId;
  // Routes Phase 2 stream frames to the tab, panel or row that holds the topic.
  const [streams] = useState(() => new StreamHub());
  const [tab, setTab] = useState<TabId>(tabFromHash);
  const [logs, setLogs] = useState<OpenLogs | null>(null);
  const [deepLink, setDeepLink] = useState<{ nodeId: string; pid: number; nonce: number } | null>(null);
  const deepLinkNonce = useRef(0);
  const tabRefs = useRef<Partial<Record<TabId, HTMLButtonElement | null>>>({});

  // `reveal: false` when the caller scrolls to something itself (a PID
  // deep-link scrolls to its row); two smooth scrolls race and the last wins.
  const selectTab = useCallback((id: TabId, opts?: { reveal?: boolean }) => {
    setTab(id);
    writeHash(id, selectedRef.current);
    if (opts?.reveal !== false) revealTabs();
  }, []);
  // The selected node lives in the hash too (a reload keeps it).
  const hashNode = useRef<string | null>(nodeFromHash());
  const pickInitial = useCallback((ns: NodeSummary[]) => {
    const wanted = hashNode.current;
    hashNode.current = null;
    return (wanted ? ns.find((n) => n.id === wanted) : undefined)?.id ?? (ns.find((n) => n.online) ?? ns[0])?.id ?? null;
  }, []);
  // Shortcuts wait while an overlay (modal, audit drawer, log panel) is open.
  const overlayOpen = useRef(false);
  overlayOpen.current = !!target || drawerOpen || !!logs;
  const tabRef = useRef(tab);
  tabRef.current = tab;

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

  /** A pending change arrived (frame or 202 report): it replaces the node's previous one and clears its old outcome. */
  const notePending = useCallback((nodeId: string, pending: PendingView["pending"]) => {
    setPendings((cur) => ({ ...cur, [nodeId]: { pending, receivedAt: Date.now() } }));
    setResolutions((cur) => {
      if (!(nodeId in cur)) return cur;
      const next = { ...cur };
      delete next[nodeId];
      return next;
    });
  }, []);

  const noteResolved = useCallback((nodeId: string, resolution: FirewallChangeResolution) => {
    setPendings((cur) => {
      if (!(nodeId in cur)) return cur;
      const next = { ...cur };
      delete next[nodeId];
      return next;
    });
    setResolutions((cur) => ({ ...cur, [nodeId]: resolution }));
  }, []);

  const refreshAudit = useCallback(() => {
    api.listAudit().then((a) => {
      setAudit(a);
      setErr("audit", null);
      // A FirewallResolved broadcast can be missed (socket down): the change row's final state settles it.
      for (const [nodeId, view] of Object.entries(pendingsRef.current)) {
        const row = a.find((e) => e.id === view.pending.change_id);
        if (!row || row.status === "pending") continue;
        if (row.report?.kind === "FirewallResolution") noteResolved(nodeId, row.report);
        else
          setPendings((cur) => {
            const next = { ...cur };
            delete next[nodeId];
            return next;
          });
      }
    }, fail("audit"));
  }, [api, fail, setErr, noteResolved]);

  // Initial load + live socket.
  useEffect(() => {
    api.listNodes().then((ns) => {
      setNodes(ns);
      setErr("nodes", null);
      setSelectedId((cur) => cur ?? pickInitial(ns));
    }, fail("nodes"));
    refreshAudit();
    const conn = api.connect({
      onOpen: () => {
        setConnected(true);
        setConnEpoch((n) => n + 1);
        setEverConnected(true);
        setSilent(false);
        // Audit events broadcast while the socket was down were missed.
        refreshAudit();
      },
      onSilence: (s) => setSilent(s),
      onClose: () => {
        setConnected(false);
        setSilent(false);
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
        if (streams.dispatch(msg)) return;
        switch (msg.type) {
          case "Fleet":
            setNodes(msg.data.nodes);
            setErr("nodes", null);
            setSelectedId((cur) => cur ?? pickInitial(msg.data.nodes));
            break;
          case "ProcessSnapshot":
            if (msg.data.node_id === selectedRef.current) {
              setSnapshot({ nodeId: msg.data.node_id, visibility: msg.data.socket_visibility, processes: msg.data.processes });
            }
            break;
          case "Audit":
            refreshAudit();
            break;
          case "FirewallPending":
            notePending(msg.data.node_id, msg.data.pending);
            break;
          case "FirewallResolved":
            noteResolved(msg.data.node_id, msg.data.resolution);
            refreshAudit();
            break;
        }
      },
    });
    live.current = conn;
    streams.attach(conn);
    return () => {
      streams.detach(conn);
      conn.close();
      live.current = null;
    };
  }, [api, fail, refreshAudit, setErr, signOutIf401, streams, pickInitial, notePending, noteResolved]);

  const vitalsHistory = useVitalsHistory(api, nodes, connEpoch);

  // The log panel starts below the top bar on wide screens: publish its height.
  useEffect(() => {
    const set = () => {
      const h = document.querySelector("header.topbar")?.getBoundingClientRect().height ?? 0;
      document.documentElement.style.setProperty("--topbar-h", `${Math.round(h)}px`);
    };
    set();
    window.addEventListener("resize", set);
    return () => window.removeEventListener("resize", set);
  }, []);

  // Keyboard: 1-5 pick a tab, / focuses the tab's search (never while typing or under an overlay).
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (e.defaultPrevented || e.isComposing || e.ctrlKey || e.metaKey || e.altKey) return;
      if (overlayOpen.current || isTyping(e.target)) return;
      if (/^[1-5]$/.test(e.key)) {
        e.preventDefault();
        selectTab(TABS[Number(e.key) - 1]!.id);
      } else if (e.key === "/") {
        const id = TABS.find((t) => t.id === tabRef.current)?.searchId;
        const el = id ? document.getElementById(id) : null;
        if (el) {
          e.preventDefault();
          el.focus();
        }
      }
    };
    document.addEventListener("keydown", onKey);
    return () => document.removeEventListener("keydown", onKey);
  }, [selectTab]);

  // On narrow screens the tab strip scrolls sideways: keep the selected tab in it (no page scroll).
  useEffect(() => {
    const el = tabRefs.current[tab];
    const list = el?.parentElement;
    if (!el || !list || list.scrollWidth <= list.clientWidth) return;
    list.scrollLeft = el.offsetLeft - list.offsetLeft - (list.clientWidth - el.offsetWidth) / 2;
  }, [tab, selectedId]);

  // A log panel and a deep-link belong to the node they were opened for.
  useEffect(() => {
    setLogs((l) => (l && l.nodeId !== selectedId ? null : l));
    setDeepLink((d) => (d && d.nodeId !== selectedId ? null : d));
  }, [selectedId]);

  // One on-demand process stream: the selected node.
  useEffect(() => {
    const conn = live.current;
    if (!conn || !selectedId) return;
    setSnapshot(null);
    conn.subscribe(selectedId);
    return () => conn.unsubscribe(selectedId);
  }, [selectedId]);

  // After a 202 apply the modal closes and focus goes to Confirm connectivity (speed matters).
  useEffect(() => {
    if (focusConfirm) document.getElementById("fw-confirm")?.focus();
  }, [focusConfirm]);

  useEffect(() => {
    if (!toast) return;
    const t = setTimeout(() => setToast(null), 3200);
    return () => clearTimeout(t);
  }, [toast]);

  const node = nodes.find((n) => n.id === selectedId) ?? null;
  const online = nodes.filter((n) => n.online).length;
  // Once the socket has dropped, or the hub stopped answering on an open
  // socket, everything below is the last snapshot, not live state.
  const stale = everConnected && (!connected || silent);
  const hubDownReason = silent && connected ? "Hub not responding" : "Hub unreachable";
  const nodeNames = Object.fromEntries(nodes.map((n) => [n.id, n.name]));
  const procs = snapshot && snapshot.nodeId === selectedId ? snapshot : null;
  const modalNodeLive = targetNode ? nodes.find((n) => n.id === targetNode.id) : undefined;
  // G3-L3: Confirm/Rollback for a change that has already ended.
  const endedChange = (() => {
    if (!target || target.kind !== "security" || !targetNode) return null;
    const req = target.request;
    if (req.kind !== "ConfirmFirewallChange" && req.kind !== "RollbackFirewallChange") return null;
    const r = resolutions[targetNode.id];
    return r && r.change_id === req.change_id ? `This change has already ended (${outcomeText(r.outcome).replace(/\.$/, "")})` : null;
  })();
  const modalUnavailable = stale
    ? hubDownReason
    : !modalNodeLive
      ? "Node removed from the fleet"
      : !modalNodeLive.online
        ? "Node offline"
        : endedChange;

  async function dispatch(choice: { request: ActionRequest; reason: string }) {
    if (!target || !targetNode) return;
    setBusy(true);
    setDispatchError(null);
    try {
      const stackMembers = target.kind === "stack" ? target.members.filter((m) => !m.protected_reason).length : undefined;
      const submission = { request: choice.request, reason: choice.reason };
      const entry =
        stackMembers === undefined
          ? await api.submitAction(targetNode.id, submission)
          : await api.submitAction(targetNode.id, submission, { stackMembers });
      const req = choice.request;
      if (entry.status === "pending" && entry.report?.kind === "FirewallPending") {
        // Applied, awaiting confirmation: the countdown bar takes over from the modal.
        const { kind: _kind, ...pending } = entry.report;
        notePending(targetNode.id, pending);
        setTarget(null);
        setTargetNode(null);
        setOutcome(null);
        setFocusConfirm((n) => n + 1);
        setToast(`Audit logged + firewall change applied on ${targetNode.name}: confirm connectivity within ${countdownLabel(pending.remaining_ms)}`);
        refreshAudit();
        return;
      }
      setOutcome(entry);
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

  /** The operator picked a node: it goes into the hash with the tab (a reload keeps both). */
  function selectNode(id: string) {
    setSelectedId(id);
    writeHash(tab, id);
    revealTabs();
  }

  function openModal(t: ConfirmTarget) {
    // One modal at a time: never re-target it, above all mid-dispatch.
    if (target || busy || !node) return;
    setTargetNode({ id: node.id, name: node.name });
    setOutcome(null);
    setDispatchError(null);
    setTarget(t);
  }

  /** After a failed unit/container action: close the modal and open that target's logs. */
  function openLogsFor(t: ConfirmTarget, on: { id: string; name: string }) {
    setTarget(null);
    setTargetNode(null);
    setOutcome(null);
    setDispatchError(null);
    setDrawerOpen(false);
    if (t.kind === "unit") {
      setLogs({
        nodeId: on.id,
        source: { kind: "Unit", unit: { scope: t.unit.scope, name: t.unit.name } },
        title: t.unit.name,
        subtitle: `${scopeLabel(t.unit.scope)} unit · journal · ${on.name}`,
      });
    } else if (t.kind === "container") {
      setLogs({
        nodeId: on.id,
        source: { kind: "Container", id: t.container.id },
        title: t.container.name,
        subtitle: `container ${t.container.id.slice(0, 12)} · ${t.container.image} · ${on.name}`,
      });
    }
  }

  function showPid(pid: number) {
    if (!selectedId) return;
    deepLinkNonce.current += 1;
    setDeepLink({ nodeId: selectedId, pid, nonce: deepLinkNonce.current });
    setLogs(null);
    selectTab("processes", { reveal: false });
  }

  function onTabKey(e: React.KeyboardEvent, i: number) {
    let next: number | null = null;
    if (e.key === "ArrowRight") next = (i + 1) % TABS.length;
    else if (e.key === "ArrowLeft") next = (i - 1 + TABS.length) % TABS.length;
    else if (e.key === "Home") next = 0;
    else if (e.key === "End") next = TABS.length - 1;
    if (next === null) return;
    e.preventDefault();
    const id = TABS[next]!.id;
    selectTab(id);
    tabRefs.current[id]?.focus();
  }

  const actionsDisabledReason = stale ? hubDownReason : node?.online ? null : "Node offline";
  const selectedPending = selectedId ? pendings[selectedId] : undefined;
  const tabInfo = TABS.find((t) => t.id === tab)!;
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
            <span data-testid="hub-conn" role="status" className={`hub-conn ${connected && !silent ? "" : "warn"}`}>
              {connected ? (silent ? "Hub not responding" : "Hub Connected") : everConnected ? "Hub Reconnecting…" : "Connecting to hub…"} ({hubLabel})
            </span>
          </div>
        </div>
        <div className="hdr-right">
          <span className={`pill-status ${online === 0 || stale ? "warn" : ""}`}>
            <span className="dot" />
            {stale ? `${silent && connected ? "Hub not responding" : "Hub offline"}: last known ${online}/${nodes.length} online` : `${online}/${nodes.length} Nodes Online`}
          </span>
          <button
            type="button"
            id="audit-btn"
            className="btn"
            onClick={() => {
              setLogs(null);
              setDrawerOpen(true);
            }}
          >
            Audit Log ({audit.length})
          </button>
          <button type="button" className="btn" onClick={() => onSignOut(null)}>
            Sign out
          </button>
        </div>
      </header>

      {(selectedPending || Object.keys(resolutions).length > 0) && (
        <div className="fw-stack" inert={!!target}>
          {node && selectedPending && (
            <FirewallCountdown
              key={selectedPending.pending.change_id}
              nodeName={node.name}
              view={selectedPending}
              staleReason={stale ? hubDownReason : null}
              disabledReason={actionsDisabledReason}
              onConfirm={() => openModal(confirmChangeTarget(selectedPending))}
              onRollback={() => openModal(rollbackChangeTarget(selectedPending))}
            />
          )}
          {Object.entries(resolutions).map(([nodeId, r]) => (
            <FirewallResolvedBanner
              key={`${nodeId}-${r.change_id}`}
              nodeName={nodeNames[nodeId] ?? nodeId}
              resolution={r}
              onDismiss={() =>
                setResolutions((cur) => {
                  const next = { ...cur };
                  delete next[nodeId];
                  return next;
                })
              }
            />
          ))}
        </div>
      )}
      <div className="shell" inert={!!target}>
        <FleetOverview nodes={nodes} selectedId={selectedId} onSelect={selectNode} stale={stale} loadFailed={!!errors.nodes} pending={pendings} history={vitalsHistory} />
        <main>
          {/* While the hub is unreachable the header already says so: hide network failures, keep HTTP errors. */}
          {[...new Set(Object.values(errors).flatMap((e) => (e && !(stale && e.network) ? [e.msg] : [])))].map((msg) => (
            <div key={msg} className="restricted-alert error" role="status">
              {msg}
            </div>
          ))}
          {node ? (
            <>
              <div className="tabs" role="tablist" aria-label="Node views" id="node-views">
                {TABS.map((t, i) => (
                  <button
                    key={t.id}
                    ref={(el) => {
                      tabRefs.current[t.id] = el;
                    }}
                    type="button"
                    role="tab"
                    id={`tab-${t.id}`}
                    aria-label={t.label}
                    // Only Processes stays rendered; the other panels exist while selected.
                    aria-controls={t.id === "processes" || tab === t.id ? `panel-${t.id}` : undefined}
                    aria-selected={tab === t.id}
                    aria-keyshortcuts={String(i + 1)}
                    tabIndex={tab === t.id ? 0 : -1}
                    className={`tab ${tab === t.id ? "on" : ""}`}
                    onClick={() => selectTab(t.id)}
                    onKeyDown={(e) => onTabKey(e, i)}
                  >
                    {t.label}
                    <kbd aria-hidden="true">{i + 1}</kbd>
                  </button>
                ))}
              </div>
              <div className="node-hdr">
                <div>
                  <h2>
                    {node.name} — {tabInfo.title}
                  </h2>
                  <div className="sub">
                    {[
                      node.host_info?.tailscale_ip ?? "no Tailscale IP",
                      node.host_info ? `${node.host_info.os_name} · kernel ${node.host_info.kernel}` : null,
                      v ? `Load ${v.load_1m.toFixed(2)} · ${v.load_5m.toFixed(2)} · ${v.load_15m.toFixed(2)}` : null,
                      stale
                        ? `${silent && connected ? "Hub not responding" : "Hub disconnected"}: showing the last snapshot`
                        : !everConnected
                          ? "Waiting for the live hub connection"
                          : !node.online
                            ? "Node offline"
                            : tab === "processes"
                              ? "On-demand stream active (2s)"
                              : tab === "services" || tab === "docker" || tab === "security" || tab === "storage"
                                ? "Live while this tab is open"
                                : null,
                    ]
                      .filter(Boolean)
                      .join(" · ")}
                  </div>
                </div>
              </div>

              {/* Processes stays mounted (its stream follows the selected node) so filters survive tab switches. */}
              <div role="tabpanel" id="panel-processes" aria-labelledby="tab-processes" hidden={tab !== "processes"} className="tabpanel">
                {procs ? (
                  <>
                    {!node.online && !stale && <div className="restricted-alert">Showing the last snapshot before the node went offline. Actions are unavailable until it reconnects.</div>}
                    <ProcessPermissionsTable
                      processes={procs.processes}
                      visibility={procs.visibility}
                      actionsDisabledReason={actionsDisabledReason}
                      deepLink={deepLink && deepLink.nodeId === node.id ? deepLink : null}
                      onDeepLinkDone={() => setDeepLink(null)}
                      onStop={(p) => openModal({ kind: "process", process: p })}
                    />
                  </>
                ) : (
                  <>
                    {deepLink && deepLink.nodeId === node.id && <LookingForPid key={deepLink.nonce} pid={deepLink.pid} />}
                    <div className="empty">{node.online ? "Waiting for the first process snapshot from the agent…" : "This node is offline; no live process stream."}</div>
                  </>
                )}
              </div>
              {tab === "services" && (
                <div role="tabpanel" id="panel-services" aria-labelledby="tab-services" className="tabpanel">
                  <ServicesTab
                    key={node.id}
                    nodeId={node.id}
                    streams={streams}
                    actionsDisabledReason={actionsDisabledReason}
                    unavailable={phase2Unavailable(node, "systemd")}
                    onAction={(unit, action, readOnly) => openModal({ kind: "unit", unit, action, readOnly })}
                    onOpenLogs={(u) => {
                      setDrawerOpen(false);
                      setLogs({
                        nodeId: node.id,
                        source: { kind: "Unit", unit: { scope: u.scope, name: u.name } },
                        title: u.name,
                        subtitle: `${scopeLabel(u.scope)} unit · journal · ${node.name}`,
                      });
                    }}
                    onPid={showPid}
                  />
                </div>
              )}
              {tab === "docker" && (
                <div role="tabpanel" id="panel-docker" aria-labelledby="tab-docker" className="tabpanel">
                  <DockerTab
                    key={node.id}
                    nodeId={node.id}
                    streams={streams}
                    actionsDisabledReason={actionsDisabledReason}
                    unavailable={phase2Unavailable(node, "docker")}
                    onAction={(container, action) => openModal({ kind: "container", container, action })}
                    onStackRestart={(stack, members) => openModal({ kind: "stack", stack, members })}
                    onOpenLogs={(c) => {
                      setDrawerOpen(false);
                      setLogs({
                        nodeId: node.id,
                        source: { kind: "Container", id: c.id },
                        title: c.name,
                        subtitle: `container ${c.id.slice(0, 12)} · ${c.image} · ${node.name}`,
                      });
                    }}
                    onPid={showPid}
                  />
                </div>
              )}
              {tab === "security" && (
                <div role="tabpanel" id="panel-security" aria-labelledby="tab-security" className="tabpanel">
                  <SecurityTab
                    key={node.id}
                    nodeId={node.id}
                    nodeName={node.name}
                    streams={streams}
                    actionsDisabledReason={actionsDisabledReason}
                    unavailable={node.online ? null : "This node is offline; no live security snapshot."}
                    pending={pendings[node.id]?.pending ?? null}
                    onAction={openModal}
                    onPid={showPid}
                    onContainer={() => {
                      setLogs(null);
                      selectTab("docker");
                    }}
                  />
                </div>
              )}
              {tab === "storage" && (
                <div role="tabpanel" id="panel-storage" aria-labelledby="tab-storage" className="tabpanel">
                  <StorageTab
                    key={node.id}
                    nodeId={node.id}
                    streams={streams}
                    actionsDisabledReason={actionsDisabledReason}
                    unavailable={node.online ? null : "This node is offline; no live storage snapshot."}
                    onPrune={(docker) => openModal({ kind: "prune", docker })}
                  />
                </div>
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
          focusFallback={() => (tabInfo.searchId ? document.getElementById(tabInfo.searchId) : null) ?? document.getElementById("audit-btn")}
          onOpenLogs={target.kind === "unit" || target.kind === "container" ? () => openLogsFor(target, targetNode) : undefined}
          onConfirm={dispatch}
          onClose={() => {
            setTarget(null);
            setTargetNode(null);
            setOutcome(null);
            setDispatchError(null);
          }}
        />
      )}
      {logs && (
        <LogPanel
          key={`${logs.nodeId}-${JSON.stringify(logs.source)}`}
          nodeId={logs.nodeId}
          streams={streams}
          source={logs.source}
          title={logs.title}
          subtitle={logs.subtitle}
          blocked={!!target}
          staleReason={stale ? hubDownReason : null}
          onClose={() => setLogs(null)}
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
