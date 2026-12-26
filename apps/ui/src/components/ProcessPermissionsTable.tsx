import { useEffect, useLayoutEffect, useMemo, useRef, useState } from "react";
import type { ProcessInfo } from "../types/generated/ProcessInfo";
import type { RiskTier } from "../types/generated/RiskTier";
import type { SocketVisibility } from "../types/generated/SocketVisibility";
import { cgroupLabel, commandLine, formatRss, hasPublicListener, HIGH_PRIVILEGE_CAPS, orderCaps, RISK_TIERS, tierRank } from "../lib/format";

/** Chips shown before the "+N more" toggle, so full-capability root rows stay one line tall. */
export const MAX_CAP_CHIPS = 4;

/** Capabilities that sit behind the "+N more" toggle (never just one). */
export function hiddenCaps(caps: string[]): string[] {
  const ordered = orderCaps(caps);
  return ordered.length > MAX_CAP_CHIPS + 1 ? ordered.slice(MAX_CAP_CHIPS) : [];
}

function CapChips({ caps, reveal }: { caps: string[]; reveal: boolean }) {
  const [open, setOpen] = useState(false);
  if (caps.length === 0) return <span className="dim mono">none</span>;
  const ordered = orderCaps(caps);
  // Never hide a single chip behind "+1 more": it takes the same room as the toggle.
  const collapsible = ordered.length > MAX_CAP_CHIPS + 1;
  const hidden = collapsible ? ordered.slice(MAX_CAP_CHIPS) : [];
  // `reveal`: the search only matches thanks to hidden capabilities, so show them.
  const expanded = open || reveal || !collapsible;
  const shown = expanded ? ordered : ordered.slice(0, MAX_CAP_CHIPS);
  return (
    <>
      {shown.map((c) => (
        <span key={c} className={`cap ${HIGH_PRIVILEGE_CAPS.has(c) ? "hi" : ""}`}>
          {c}
        </span>
      ))}
      {collapsible && !reveal && (
        <button
          type="button"
          className="cap-more"
          aria-expanded={open}
          title={open ? undefined : hidden.join(" ")}
          onClick={() => setOpen((o) => !o)}
        >
          {open ? "Show less" : `+${hidden.length} more`}
          <span className="sr-only"> capabilities</span>
        </button>
      )}
    </>
  );
}

/** The element that scrolls `el` vertically: its nearest scrollable ancestor, else the window. */
function scrollerOf(el: HTMLElement): HTMLElement | Window {
  for (let p = el.parentElement; p; p = p.parentElement) {
    const oy = getComputedStyle(p).overflowY;
    if ((oy === "auto" || oy === "scroll") && p.scrollHeight > p.clientHeight) return p;
  }
  return window;
}

/** The vertical scroll offset of a scroller from {@link scrollerOf}. */
function scrollPos(s: HTMLElement | Window): number {
  return s === window ? window.scrollY : (s as HTMLElement).scrollTop;
}

/** The largest vertical scroll offset a scroller can have right now. */
function scrollMax(s: HTMLElement | Window): number {
  if (s === window) {
    const root = document.scrollingElement ?? document.documentElement;
    return root.scrollHeight - window.innerHeight;
  }
  const el = s as HTMLElement;
  return el.scrollHeight - el.clientHeight;
}

/** True when a scroll event's target is that scroller (the document stands for the window). */
function isScrollOf(target: EventTarget | null, s: HTMLElement | Window): boolean {
  return s === window ? target === document || target === document.documentElement || target === window : target === s;
}

/** A scroll position the pin did not leave is the operator's (fractional offsets on zoomed pages). */
const OWN_SCROLL_SLACK_PX = 2;

type Filter = "All" | RiskTier | "Public";
const FILTERS: Filter[] = ["All", ...RISK_TIERS, "Public"];

interface Props {
  processes: ProcessInfo[];
  visibility: SocketVisibility;
  onStop(p: ProcessInfo): void;
  /** Why actions are unavailable right now (node offline, hub unreachable); disables Stop. */
  actionsDisabledReason?: string | null;
  /** A PID deep-link from Services/Docker: reveal, scroll to and highlight that row. */
  deepLink?: { pid: number; nonce: number } | null;
  /** The deep-link is over (next interaction, or the operator dismissed the notice). */
  onDeepLinkDone?(): void;
}

function haystack(p: ProcessInfo, skipCaps: string[] = []): string {
  return [
    p.pid,
    p.name,
    commandLine(p),
    p.user,
    p.group,
    cgroupLabel(p.cgroup_owner),
    p.risk_tier,
    ...orderCaps(p.cap_eff).filter((c) => !skipCaps.includes(c)),
    ...p.listening_ports.map((l) => `${l.bind_addr}:${l.port} ${l.exposure}`),
  ]
    .join(" ")
    .toLowerCase();
}

export function ProcessPermissionsTable({ processes, visibility, onStop, actionsDisabledReason = null, deepLink = null, onDeepLinkDone }: Props) {
  const [filter, setFilter] = useState<Filter>("All");
  const [query, setQuery] = useState("");
  const wrapRef = useRef<HTMLDivElement>(null);
  const revealed = useRef<number | null>(null);
  const scrolled = useRef<number | null>(null);
  const doneRef = useRef(onDeepLinkDone);
  doneRef.current = onDeepLinkDone;

  const sorted = useMemo(
    () => [...processes].sort((a, b) => tierRank(a.risk_tier) - tierRank(b.risk_tier) || b.cpu_percent - a.cpu_percent || a.pid - b.pid),
    [processes],
  );
  const q = query.trim().toLowerCase();
  const rows = sorted.filter((p) => {
    if (filter === "Public" && !hasPublicListener(p)) return false;
    if (filter !== "All" && filter !== "Public" && p.risk_tier !== filter) return false;
    return !q || haystack(p).includes(q);
  });

  const linked = deepLink ? processes.find((p) => p.pid === deepLink.pid) : undefined;
  const linkedVisible = !!deepLink && rows.some((p) => p.pid === deepLink.pid);
  const nonce = deepLink?.nonce ?? null;

  // A deep-linked row hidden by the filter or search: show everything, once per link.
  useEffect(() => {
    if (nonce === null || !linked || linkedVisible || revealed.current === nonce) return;
    revealed.current = nonce;
    setFilter("All");
    setQuery("");
  }, [nonce, linked, linkedVisible]);

  const linkedRow = () => (deepLink ? (wrapRef.current?.querySelector<HTMLElement>(`[data-testid="proc-row-${deepLink.pid}"]`) ?? null) : null);

  // Bring the row into view once it is rendered. Instant, not smooth: the
  // pinning below scrolls too, and a scroll would cancel a smooth one midway.
  useEffect(() => {
    if (nonce === null || !linkedVisible || scrolled.current === nonce || !deepLink) return;
    scrolled.current = nonce;
    const row = linkedRow();
    row?.scrollIntoView?.({ block: "center", behavior: "instant" });
    pinTop.current = row ? row.getBoundingClientRect().top : null;
    pinPos.current = row ? scrollPos(scrollerOf(row)) : null;
  }, [nonce, linkedVisible, deepLink]);

  // R3-M3: while the highlight lasts, every 2 s snapshot re-sorts the list and
  // the row moves; scroll by exactly its move so it stays where it is on
  // screen. pinTop is the row's viewport top to hold; pinPos is where the
  // pin's own last scroll left the scroller.
  // R4-M1: the pin ends for good (the highlight stays) as soon as the operator
  // scrolls themselves: a wheel or touch, or any scroll of the row's scroller
  // that leaves it somewhere the pin did not put it (a scrollbar drag, a
  // trackpad fling, keys that do not reach the document). Pointer and key
  // presses end the whole highlight below.
  const pinTop = useRef<number | null>(null);
  const pinPos = useRef<number | null>(null);
  const pinEnded = useRef<number | null>(null);
  const pinning = nonce !== null && linkedVisible;
  useLayoutEffect(() => {
    if (!pinning || scrolled.current !== nonce || pinEnded.current === nonce || pinTop.current === null) return;
    const row = linkedRow();
    if (!row) return;
    // The target stays the same: an instant scroll by the move puts the row
    // back on it (clamped at the page ends, the next commit tries again).
    const delta = row.getBoundingClientRect().top - pinTop.current;
    if (Math.abs(delta) < 1) return;
    const scroller = scrollerOf(row);
    scroller.scrollBy({ top: delta, behavior: "instant" });
    pinPos.current = scrollPos(scroller);
  });
  useEffect(() => {
    if (!pinning) {
      pinTop.current = null;
      pinPos.current = null;
      return;
    }
    // The browser's own scroll anchoring moves the page too near its end (it
    // keeps an element below the list in place as rows come and go): that
    // would read as a scroll the pin did not make, and after the operator
    // scrolled away it would still move the page. Off at the root for as
    // long as the deep-link lasts.
    const root = document.documentElement;
    const anchorBefore = root.style.overflowAnchor;
    root.style.overflowAnchor = "none";
    const end = () => {
      pinEnded.current = nonce;
    };
    const onScroll = (e: Event) => {
      if (pinEnded.current === nonce || pinPos.current === null) return;
      const row = linkedRow();
      if (!row) return;
      const scroller = scrollerOf(row);
      if (!isScrollOf(e.target, scroller)) return;
      const pos = scrollPos(scroller);
      if (Math.abs(pos - pinPos.current) <= OWN_SCROLL_SLACK_PX) return;
      // The list got shorter and the browser pulled the page back to its new
      // end: not the operator. The pin goes on from there.
      const max = scrollMax(scroller);
      if (pinPos.current > max + OWN_SCROLL_SLACK_PX && Math.abs(pos - max) <= OWN_SCROLL_SLACK_PX) {
        pinPos.current = pos;
        return;
      }
      end();
    };
    const opts = { capture: true, passive: true } as const;
    window.addEventListener("scroll", onScroll, opts);
    window.addEventListener("wheel", end, opts);
    window.addEventListener("touchstart", end, opts);
    window.addEventListener("touchmove", end, opts);
    return () => {
      root.style.overflowAnchor = anchorBefore;
      window.removeEventListener("scroll", onScroll, opts);
      window.removeEventListener("wheel", end, opts);
      window.removeEventListener("touchstart", end, opts);
      window.removeEventListener("touchmove", end, opts);
    };
  }, [pinning, nonce]);

  // R3-M4: a stale PID's notice sits above the list; bring it into view (the
  // page may still be at the Services or Docker scroll offset).
  const noticeRef = useRef<HTMLDivElement>(null);
  const noticed = useRef<number | null>(null);
  const missing = nonce !== null && !linked;
  useEffect(() => {
    if (!missing || noticed.current === nonce) return;
    noticed.current = nonce;
    noticeRef.current?.scrollIntoView?.({ block: "center" });
  }, [missing, nonce]);

  // The highlight ends with the operator's next interaction.
  const found = !!linked;
  useEffect(() => {
    if (nonce === null || !found) return;
    const end = () => doneRef.current?.();
    const t = setTimeout(() => {
      document.addEventListener("pointerdown", end, { once: true });
      document.addEventListener("keydown", end, { once: true });
    }, 0);
    return () => {
      clearTimeout(t);
      document.removeEventListener("pointerdown", end);
      document.removeEventListener("keydown", end);
    };
  }, [nonce, found]);

  const publicRoot = processes.filter((p) => p.risk_tier === "PublicRoot").length;
  const privileged = processes.filter((p) => p.risk_tier === "PublicRoot" || p.risk_tier === "Root" || p.risk_tier === "ElevatedCaps").length;
  const publicPorts = processes.reduce((acc, p) => acc + p.listening_ports.filter((l) => l.exposure === "Public").length, 0);
  const sandboxed = processes.filter((p) => p.risk_tier === "Sandboxed").length;
  const restricted = visibility === "Restricted";

  return (
    <>
      {restricted && (
        <div className="restricted-alert" role="alert">
          <span>
            <b>SocketVisibility::Restricted</b> — Agent is running unprivileged (<code>EACCES</code> on other users&apos; <code>/proc/&lt;pid&gt;/fd</code>). Process
            metadata &amp; Linux capabilities remain visible; grant <code>CAP_DAC_READ_SEARCH</code> + <code>CAP_SYS_PTRACE</code> via systemd for full port mapping.
          </span>
        </div>
      )}

      <div className="kpis">
        <div className="kpi">
          <div className="kl">Public + Root</div>
          <div className="kv red" data-testid="kpi-public-root">{publicRoot}</div>
          <div className="ks">euid=0 bound to 0.0.0.0/::</div>
        </div>
        <div className="kpi">
          <div className="kl">Privileged / Caps</div>
          <div className="kv amber" data-testid="kpi-privileged">{privileged}</div>
          <div className="ks">Root or high-priv CAP_*</div>
        </div>
        <div className="kpi">
          <div className="kl">Public Listeners</div>
          <div className="kv violet" data-testid="kpi-public-listeners">{publicPorts}</div>
          <div className="ks">{restricted ? "Visible sockets only (EACCES)" : "Exposed outside Tailnet"}</div>
        </div>
        <div className="kpi">
          <div className="kl">Sandboxed</div>
          <div className="kv emerald" data-testid="kpi-sandboxed">{sandboxed}</div>
          <div className="ks">NoNewPrivs + Seccomp</div>
        </div>
      </div>

      {deepLink && !linked && (
        <div className="restricted-alert" role="status" data-testid="pid-notice" ref={noticeRef}>
          <span>
            PID {deepLink.pid} is not in the current process list. It may have exited, be a kernel thread, sit past the 2000-row cap, or run in another PID
            namespace.
          </span>
          <button type="button" className="btn btn-sm" onClick={() => onDeepLinkDone?.()}>
            Dismiss
          </button>
        </div>
      )}

      <div className="toolbar">
        <div className="filters">
          {FILTERS.map((f) => (
            <button key={f} type="button" className={`chip ${filter === f ? "on" : ""}`} onClick={() => setFilter(f)}>
              {f}
            </button>
          ))}
        </div>
        <input
          id="proc-search"
          className="search"
          placeholder="Filter PID, name, user, CAP_*…"
          title="Matches PID, name, command, user, group, cgroup, risk tier, CAP_* and listening ports"
          aria-label="Search processes"
          value={query}
          onChange={(e) => setQuery(e.target.value)}
        />
      </div>

      <div className="tbl-wrap no-anchor" ref={wrapRef}>
        <table>
          <thead>
            <tr>
              <th>Process &amp; Owner Unit</th>
              <th>User</th>
              <th>Risk Tier</th>
              <th>Capabilities &amp; Sandbox</th>
              <th>Listening Ports</th>
              <th>CPU / RSS</th>
              <th>Action</th>
            </tr>
          </thead>
          <tbody>
            {rows.map((p) => {
              const cmd = commandLine(p);
              const sandboxOn = p.no_new_privs && p.seccomp !== "Disabled";
              return (
                <tr
                  key={`${p.pid}-${p.start_time_ticks}`}
                  data-testid={`proc-row-${p.pid}`}
                  className={deepLink?.pid === p.pid ? "hl" : undefined}
                  aria-current={deepLink?.pid === p.pid ? "true" : undefined}
                >
                  <td>
                    <div className="proc-name">
                      {p.name} <span className="pid">#{p.pid}</span>
                    </div>
                    <div className="proc-cmd" title={cmd}>
                      {cmd}
                    </div>
                    <span className="cg">{cgroupLabel(p.cgroup_owner)}</span>
                  </td>
                  <td className="mono">{p.user}</td>
                  <td>
                    <span className={`badge t-${p.risk_tier}`}>{p.risk_tier}</span>
                  </td>
                  <td>
                    <div className="cap-list">
                      <CapChips caps={p.cap_eff} reveal={q !== "" && !haystack(p, hiddenCaps(p.cap_eff)).includes(q)} />
                    </div>
                    <div className={`sbx ${sandboxOn ? "" : "off"}`}>{`Seccomp: ${p.seccomp} · NNP: ${p.no_new_privs ? "on" : "off"}`}</div>
                  </td>
                  <td>
                    {p.socket_visibility === "Restricted" ? (
                      <span className="badge t-Root">Restricted (EACCES)</span>
                    ) : p.listening_ports.length ? (
                      p.listening_ports.map((l) => {
                        const addr = l.bind_addr.includes(":") ? `[${l.bind_addr}]` : l.bind_addr;
                        return (
                          <span key={`${l.proto}-${l.bind_addr}-${l.port}`} className={`port p-${l.exposure}`} title={l.proto.toUpperCase()}>
                            {`${addr === "[::]" ? "::" : addr}:${l.port} · ${l.exposure}`}
                          </span>
                        );
                      })
                    ) : (
                      <span className="dim">none</span>
                    )}
                  </td>
                  <td className="mono nowrap">
                    {p.cpu_percent.toFixed(1)}%
                    <br />
                    <span className="dim">{formatRss(p.rss_bytes)}</span>
                  </td>
                  <td>
                    {p.protected ? (
                      <span className="prot-pill" title="Hard-blocked on the agent to prevent remote lockout">
                        Protected
                      </span>
                    ) : (
                      <button type="button" className="btn btn-danger" disabled={!!actionsDisabledReason} title={actionsDisabledReason ?? undefined} onClick={() => onStop(p)}>
                        Stop
                      </button>
                    )}
                  </td>
                </tr>
              );
            })}
          </tbody>
        </table>
        {rows.length === 0 && <div className="empty sticky-left">No processes match this filter.</div>}
      </div>
    </>
  );
}
