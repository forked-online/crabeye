import { fireEvent, render, screen, within } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import { proc, PROCESSES } from "../test/fixtures";
import { ProcessPermissionsTable } from "./ProcessPermissionsTable";

function rows() {
  return screen.queryAllByTestId(/^proc-row-/).map((r) => r.getAttribute("data-testid"));
}

describe("ProcessPermissionsTable", () => {
  it("renders KPIs for the security posture", () => {
    render(<ProcessPermissionsTable processes={PROCESSES} visibility="Full" onStop={() => {}} />);
    expect(screen.getByTestId("kpi-public-root")).toHaveTextContent("1");
    expect(screen.getByTestId("kpi-privileged")).toHaveTextContent("3");
    expect(screen.getByTestId("kpi-public-listeners")).toHaveTextContent("2");
    expect(screen.getByTestId("kpi-sandboxed")).toHaveTextContent("1");
  });

  it("filters by risk tier pills", () => {
    render(<ProcessPermissionsTable processes={PROCESSES} visibility="Full" onStop={() => {}} />);
    expect(rows()).toHaveLength(6);
    fireEvent.click(screen.getByRole("button", { name: "PublicRoot" }));
    expect(rows()).toEqual(["proc-row-812"]);
    fireEvent.click(screen.getByRole("button", { name: "ElevatedCaps" }));
    expect(rows()).toEqual(["proc-row-1540"]);
    fireEvent.click(screen.getByRole("button", { name: "Public" }));
    expect(rows()).toEqual(["proc-row-812", "proc-row-2310"]);
    fireEvent.click(screen.getByRole("button", { name: "All" }));
    expect(rows()).toHaveLength(6);
  });

  it("searches PID, name, user, cmdline, cgroup, port and CAP_*", () => {
    render(<ProcessPermissionsTable processes={PROCESSES} visibility="Full" onStop={() => {}} />);
    const box = screen.getByPlaceholderText(/Filter PID, name/);
    const search = (q: string) => fireEvent.change(box, { target: { value: q } });
    search("cap_kill");
    expect(rows()).toEqual(["proc-row-1540"]);
    search("443");
    expect(rows()).toEqual(["proc-row-2310"]);
    search("sshd.service");
    expect(rows()).toEqual(["proc-row-812"]);
    search("postgres");
    expect(rows()).toEqual(["proc-row-4102"]);
    search("6819");
    expect(rows()).toEqual(["proc-row-6819"]);
    search("sleep 300");
    expect(rows()).toEqual(["proc-row-6819"]);
    search("nothing-matches-this");
    expect(rows()).toHaveLength(0);
    expect(screen.getByText(/No processes match/)).toBeInTheDocument();
  });

  it("shows CAP chips, sandbox indicators and color-coded exposure badges", () => {
    render(<ProcessPermissionsTable processes={PROCESSES} visibility="Full" onStop={() => {}} />);
    const sshd = screen.getByTestId("proc-row-812");
    expect(within(sshd).getByText("CAP_SETUID")).toHaveClass("cap", "hi");
    expect(within(sshd).getByText("CAP_SYS_CHROOT")).not.toHaveClass("hi");
    expect(within(sshd).getByText("0.0.0.0:22 · Public")).toHaveClass("port", "p-Public");
    expect(within(sshd).getByText("PublicRoot")).toHaveClass("badge", "t-PublicRoot");
    expect(within(sshd).getByText("systemd:sshd.service")).toBeInTheDocument();

    const pg = screen.getByTestId("proc-row-4102");
    expect(within(pg).getByText("Seccomp: Filter · NNP: on")).toHaveClass("sbx");
    expect(within(pg).getByText("Seccomp: Filter · NNP: on")).not.toHaveClass("off");
    expect(within(pg).getByText("100.85.184.35:5432 · Tailscale")).toHaveClass("p-Tailscale");
    expect(within(pg).getByText("docker:c4a91f8b2d3e")).toBeInTheDocument();

    const caddy = screen.getByTestId("proc-row-2310");
    expect(within(caddy).getByText("127.0.0.1:2019 · Loopback")).toHaveClass("p-Loopback");
    expect(within(screen.getByTestId("proc-row-6819")).getByText("Seccomp: Disabled · NNP: off")).toHaveClass("off");
  });

  it("shows a clear banner and per-row note when socket visibility is Restricted", () => {
    const restricted = PROCESSES.map((p) => (p.pid === 812 ? { ...p, socket_visibility: "Restricted" as const, listening_ports: [] } : p));
    render(<ProcessPermissionsTable processes={restricted} visibility="Restricted" onStop={() => {}} />);
    expect(screen.getByRole("alert")).toHaveTextContent("SocketVisibility::Restricted");
    expect(within(screen.getByTestId("proc-row-812")).getByText("Restricted (EACCES)")).toBeInTheDocument();
    expect(screen.queryByText(/SocketVisibility::Restricted/, { selector: "b" })).toBeInTheDocument();
  });

  it("disables protected processes and offers Stop on the rest", () => {
    const onStop = vi.fn();
    render(<ProcessPermissionsTable processes={PROCESSES} visibility="Full" onStop={onStop} />);
    for (const pid of [1, 812, 1540]) {
      const row = screen.getByTestId(`proc-row-${pid}`);
      expect(within(row).getByText("Protected")).toHaveClass("prot-pill");
      expect(within(row).queryByRole("button", { name: "Stop" })).toBeNull();
    }
    fireEvent.click(within(screen.getByTestId("proc-row-6819")).getByRole("button", { name: "Stop" }));
    expect(onStop).toHaveBeenCalledWith(expect.objectContaining({ pid: 6819, start_time_ticks: 244910 }));
  });

  it("keeps a full-capability root row compact: high-privilege caps first, at most 4 chips, +N more toggle", () => {
    // Every Linux capability, in bit order (CAP_CHOWN first), as an unprivileged-root systemd would report.
    const ALL = [
      "CAP_CHOWN", "CAP_DAC_OVERRIDE", "CAP_DAC_READ_SEARCH", "CAP_FOWNER", "CAP_FSETID", "CAP_KILL", "CAP_SETGID", "CAP_SETUID",
      "CAP_SETPCAP", "CAP_LINUX_IMMUTABLE", "CAP_NET_BIND_SERVICE", "CAP_NET_BROADCAST", "CAP_NET_ADMIN", "CAP_NET_RAW", "CAP_IPC_LOCK",
      "CAP_IPC_OWNER", "CAP_SYS_MODULE", "CAP_SYS_RAWIO", "CAP_SYS_CHROOT", "CAP_SYS_PTRACE", "CAP_SYS_PACCT", "CAP_SYS_ADMIN",
      "CAP_SYS_BOOT", "CAP_SYS_NICE", "CAP_SYS_RESOURCE", "CAP_SYS_TIME", "CAP_SYS_TTY_CONFIG", "CAP_MKNOD", "CAP_LEASE",
      "CAP_AUDIT_WRITE", "CAP_AUDIT_CONTROL", "CAP_SETFCAP", "CAP_MAC_OVERRIDE", "CAP_MAC_ADMIN", "CAP_SYSLOG", "CAP_WAKE_ALARM",
      "CAP_BLOCK_SUSPEND", "CAP_AUDIT_READ", "CAP_PERFMON", "CAP_BPF", "CAP_CHECKPOINT_RESTORE",
    ];
    expect(ALL).toHaveLength(41);
    const root = proc({ pid: 1, name: "systemd", euid: 0, risk_tier: "Root", protected: true, cap_eff: ALL, cap_eff_mask: 0x1ffffffffff });
    render(<ProcessPermissionsTable processes={[root]} visibility="Full" onStop={() => {}} />);
    const row = screen.getByTestId("proc-row-1");
    const chips = () => within(row).queryAllByText(/^CAP_/).map((c) => c.textContent);

    // Collapsed: 4 chips, all high-privilege, in the shared HIGH_PRIVILEGE_CAPS order.
    expect(chips()).toEqual(["CAP_SYS_ADMIN", "CAP_NET_ADMIN", "CAP_SYS_PTRACE", "CAP_DAC_OVERRIDE"]);
    for (const c of within(row).getAllByText(/^CAP_/)) expect(c).toHaveClass("cap", "hi");
    const more = within(row).getByRole("button", { name: "+37 more capabilities" });
    expect(more).toHaveTextContent("+37 more");
    expect(more).toHaveAttribute("aria-expanded", "false");

    // Expanded: all 41, high-privilege ones still first, then the rest in bit order.
    fireEvent.click(more);
    const all = chips();
    expect(all).toHaveLength(41);
    expect(all.slice(0, 10)).toEqual([
      "CAP_SYS_ADMIN", "CAP_NET_ADMIN", "CAP_SYS_PTRACE", "CAP_DAC_OVERRIDE", "CAP_DAC_READ_SEARCH",
      "CAP_SETUID", "CAP_SETGID", "CAP_SYS_RAWIO", "CAP_SYS_MODULE", "CAP_BPF",
    ]);
    expect(all[10]).toBe("CAP_CHOWN");
    const less = within(row).getByRole("button", { name: "Show less capabilities" });
    expect(less).toHaveTextContent("Show less");
    expect(less).toHaveAttribute("aria-expanded", "true");
    fireEvent.click(less);
    expect(chips()).toHaveLength(4);
  });

  it("shows every chip with no toggle when a process has 4 or fewer capabilities", () => {
    const p = proc({ pid: 77, cap_eff: ["CAP_KILL", "CAP_NET_BIND_SERVICE", "CAP_SETUID", "CAP_CHOWN"] });
    render(<ProcessPermissionsTable processes={[p]} visibility="Full" onStop={() => {}} />);
    const row = screen.getByTestId("proc-row-77");
    expect(within(row).getAllByText(/^CAP_/).map((c) => c.textContent)).toEqual(["CAP_SETUID", "CAP_KILL", "CAP_NET_BIND_SERVICE", "CAP_CHOWN"]);
    expect(within(row).queryByRole("button", { name: /more/ })).toBeNull();
  });

  it("search finds a capability hidden behind +N more and reveals the matching chip", () => {
    const p = proc({ pid: 88, cap_eff: ["CAP_SYS_ADMIN", "CAP_NET_ADMIN", "CAP_SYS_PTRACE", "CAP_BPF", "CAP_CHOWN", "CAP_SYS_BOOT"] });
    render(<ProcessPermissionsTable processes={[p, ...PROCESSES]} visibility="Full" onStop={() => {}} />);
    const row = () => screen.getByTestId("proc-row-88");
    // Before searching, CAP_SYS_BOOT really is hidden behind the toggle.
    expect(within(row()).queryByText("CAP_SYS_BOOT")).toBeNull();
    expect(within(row()).getByRole("button", { name: "+2 more capabilities" })).toBeInTheDocument();
    fireEvent.change(screen.getByPlaceholderText(/Filter PID, name/), { target: { value: "cap_sys_boot" } });
    expect(rows()).toEqual(["proc-row-88"]);
    expect(within(row()).getByText("CAP_SYS_BOOT")).toBeInTheDocument();
  });

  it("reveals hidden chips when a multi-word search only matches across them", () => {
    const p = proc({ pid: 87, cap_eff: ["CAP_SYS_ADMIN", "CAP_NET_ADMIN", "CAP_SYS_PTRACE", "CAP_BPF", "CAP_CHOWN", "CAP_SYS_BOOT"] });
    render(<ProcessPermissionsTable processes={[p]} visibility="Full" onStop={() => {}} />);
    fireEvent.change(screen.getByPlaceholderText(/Filter PID, name/), { target: { value: "cap_chown cap_sys_bo" } });
    const row = screen.getByTestId("proc-row-87");
    expect(within(row).getByText("CAP_CHOWN")).toBeInTheDocument();
    expect(within(row).getByText("CAP_SYS_BOOT")).toBeInTheDocument();
  });

  it("keeps the row collapsed when the search matches something already visible", () => {
    const p = proc({ pid: 86, cap_eff: ["CAP_SYS_ADMIN", "CAP_NET_ADMIN", "CAP_SYS_PTRACE", "CAP_BPF", "CAP_CHOWN", "CAP_SYS_BOOT"] });
    render(<ProcessPermissionsTable processes={[p]} visibility="Full" onStop={() => {}} />);
    fireEvent.change(screen.getByPlaceholderText(/Filter PID, name/), { target: { value: "cap_sys_admin" } });
    const row = screen.getByTestId("proc-row-86");
    expect(within(row).queryByText("CAP_SYS_BOOT")).toBeNull();
    expect(within(row).getByRole("button", { name: "+2 more capabilities" })).toBeInTheDocument();
  });

  it("matches multi-word searches in the order the chips are shown (high-privilege first)", () => {
    const p = proc({ pid: 85, cap_eff: ["CAP_CHOWN", "CAP_NET_ADMIN", "CAP_NET_RAW", "CAP_SYS_ADMIN"] });
    render(<ProcessPermissionsTable processes={[p]} visibility="Full" onStop={() => {}} />);
    fireEvent.change(screen.getByPlaceholderText(/Filter PID, name/), { target: { value: "cap_sys_admin cap_net_admin" } });
    expect(rows()).toEqual(["proc-row-85"]);
  });

  it("does not hide a single chip behind +1 more", () => {
    const p = proc({ pid: 89, cap_eff: ["CAP_SYS_ADMIN", "CAP_NET_ADMIN", "CAP_SYS_PTRACE", "CAP_BPF", "CAP_CHOWN"] });
    render(<ProcessPermissionsTable processes={[p]} visibility="Full" onStop={() => {}} />);
    const row = screen.getByTestId("proc-row-89");
    expect(within(row).getAllByText(/^CAP_/)).toHaveLength(5);
    expect(within(row).queryByRole("button", { name: /more/ })).toBeNull();
  });

  it("drops duplicate capability names from a misbehaving agent", () => {
    const p = proc({ pid: 90, cap_eff: ["CAP_SYS_ADMIN", "CAP_SYS_ADMIN", "CAP_CHOWN", "CAP_CHOWN"] });
    render(<ProcessPermissionsTable processes={[p]} visibility="Full" onStop={() => {}} />);
    expect(within(screen.getByTestId("proc-row-90")).getAllByText(/^CAP_/).map((c) => c.textContent)).toEqual(["CAP_SYS_ADMIN", "CAP_CHOWN"]);
  });
});

describe("PID deep-link on a live list (round 3, R3-M3/R3-M4)", () => {
  /** Stub layout: the deep-linked row's viewport top is whatever `top.value` says. */
  function stubRowTop(pid: number, top: { value: number }) {
    const orig = HTMLElement.prototype.getBoundingClientRect;
    HTMLElement.prototype.getBoundingClientRect = function (this: HTMLElement) {
      const y = this.dataset.testid === `proc-row-${pid}` ? top.value : 0;
      return { top: y, bottom: y + 40, left: 0, right: 100, width: 100, height: 40, x: 0, y, toJSON() {} } as DOMRect;
    };
    return () => {
      HTMLElement.prototype.getBoundingClientRect = orig;
    };
  }

  function scrolledBy(spy: ReturnType<typeof vi.fn>): number[] {
    return spy.mock.calls.map((c) => (typeof c[0] === "object" && c[0] !== null ? (c[0] as ScrollToOptions).top ?? 0 : Number(c[1] ?? 0)));
  }

  it("keeps the highlighted row where it is on screen when the next snapshot re-sorts the list", () => {
    const top = { value: 300 };
    const restore = stubRowTop(2310, top);
    const siv = vi.fn();
    const scrollBy = vi.fn();
    Element.prototype.scrollIntoView = siv;
    vi.stubGlobal("scrollBy", scrollBy);
    try {
      const link = { pid: 2310, nonce: 1 };
      const { rerender } = render(<ProcessPermissionsTable processes={PROCESSES} visibility="Full" onStop={() => {}} deepLink={link} />);
      expect(siv).toHaveBeenCalledTimes(1);
      // The next 2 s snapshot: CPU changes re-sort the list and the row lands 600 px lower.
      top.value = 900;
      const resorted = PROCESSES.map((p) => (p.pid === 2310 ? p : { ...p, cpu_percent: p.cpu_percent + 50 }));
      rerender(<ProcessPermissionsTable processes={resorted} visibility="Full" onStop={() => {}} deepLink={link} />);
      expect(scrolledBy(scrollBy)).toEqual([600]);
      // The view followed it (the row is back at 300); a snapshot that moves nothing scrolls nothing.
      top.value = 300;
      rerender(<ProcessPermissionsTable processes={[...resorted]} visibility="Full" onStop={() => {}} deepLink={link} />);
      expect(scrolledBy(scrollBy)).toEqual([600]);
      // Once the deep-link is over, the list moves freely again.
      rerender(<ProcessPermissionsTable processes={PROCESSES} visibility="Full" onStop={() => {}} deepLink={null} />);
      top.value = 50;
      rerender(<ProcessPermissionsTable processes={[...PROCESSES]} visibility="Full" onStop={() => {}} deepLink={null} />);
      expect(scrolledBy(scrollBy)).toEqual([600]);
      // The first scroll to the row is instant, so no smooth scroll races the pinning.
      expect(siv.mock.calls[0]?.[0]).not.toMatchObject({ behavior: "smooth" });
    } finally {
      restore();
      vi.unstubAllGlobals();
      delete (Element.prototype as Partial<Element>).scrollIntoView;
    }
  });

  /** Layout stubs for the round 4 pin tests: the window's scrollY, a scrollBy that moves it
   *  (and the row with it), and the row's viewport top. */
  function pinHarness(pid: number) {
    const y = { value: 0 };
    const top = { value: 300 };
    const restoreTop = stubRowTop(pid, top);
    const scrollBy = vi.fn((o: ScrollToOptions) => {
      y.value += o.top ?? 0;
      top.value -= o.top ?? 0;
    });
    // Bringing the row into view scrolls the page 3000 px down a long list.
    const siv = vi.fn(() => {
      y.value = 3000;
    });
    Element.prototype.scrollIntoView = siv;
    vi.stubGlobal("scrollBy", scrollBy);
    Object.defineProperty(window, "scrollY", { configurable: true, get: () => y.value });
    Object.defineProperty(window, "pageYOffset", { configurable: true, get: () => y.value });
    const restore = () => {
      restoreTop();
      vi.unstubAllGlobals();
      delete (Element.prototype as Partial<Element>).scrollIntoView;
      Reflect.deleteProperty(window, "scrollY");
      Reflect.deleteProperty(window, "pageYOffset");
    };
    return { y, top, scrollBy, restore };
  }

  /** The next 2 s snapshot re-sorts the list (every other row's CPU changes). */
  function resort(n: number) {
    return PROCESSES.map((p) => (p.pid === 2310 ? p : { ...p, cpu_percent: p.cpu_percent + n }));
  }

  it("R4-M1: a scroll the pin did not cause (scrollbar, trackpad) ends the pin; later re-sorts scroll nothing", () => {
    const h = pinHarness(2310);
    try {
      const link = { pid: 2310, nonce: 11 };
      const { rerender } = render(<ProcessPermissionsTable processes={PROCESSES} visibility="Full" onStop={() => {}} deepLink={link} />);
      // The operator drags the scrollbar to the top of a long page: the row moves 2000 px down
      // the screen, out of view. No pointerdown or keydown reaches the document.
      h.y.value = 0;
      h.top.value = 2300;
      fireEvent.scroll(document);
      // The next snapshots move the row by 600 and then 900 px: the page must not follow it.
      h.top.value = 2900;
      rerender(<ProcessPermissionsTable processes={resort(50)} visibility="Full" onStop={() => {}} deepLink={link} />);
      h.top.value = 1400;
      rerender(<ProcessPermissionsTable processes={resort(90)} visibility="Full" onStop={() => {}} deepLink={link} />);
      expect(scrolledBy(h.scrollBy)).toEqual([]);
      // The highlight itself stays (only the pinning ended).
      expect(screen.getByTestId("proc-row-2310")).toHaveClass("hl");
    } finally {
      h.restore();
    }
  });

  it.each([
    ["wheel", (t: Element) => fireEvent.wheel(t, { deltaY: -700 })],
    ["touchstart", (t: Element) => fireEvent.touchStart(t)],
    ["touchmove", (t: Element) => fireEvent.touchMove(t)],
  ])("R4-M1: a %s ends the pin before the page has even moved", (_name, fire) => {
    const h = pinHarness(2310);
    try {
      const link = { pid: 2310, nonce: 12 };
      const { rerender } = render(<ProcessPermissionsTable processes={PROCESSES} visibility="Full" onStop={() => {}} deepLink={link} />);
      fire(screen.getByTestId("proc-row-2310"));
      h.top.value = 900;
      rerender(<ProcessPermissionsTable processes={resort(50)} visibility="Full" onStop={() => {}} deepLink={link} />);
      expect(scrolledBy(h.scrollBy)).toEqual([]);
      expect(screen.getByTestId("proc-row-2310")).toHaveClass("hl");
    } finally {
      h.restore();
    }
  });

  it("R4-M1: the pin's own scrolls, and scrolls of other boxes, keep it going", () => {
    const h = pinHarness(2310);
    try {
      const link = { pid: 2310, nonce: 13 };
      const { rerender, container } = render(<ProcessPermissionsTable processes={PROCESSES} visibility="Full" onStop={() => {}} deepLink={link} />);
      // The pin scrolls by the row's move; the browser then fires a scroll event for it.
      h.top.value = 900;
      rerender(<ProcessPermissionsTable processes={resort(50)} visibility="Full" onStop={() => {}} deepLink={link} />);
      expect(scrolledBy(h.scrollBy)).toEqual([600]);
      expect(h.top.value).toBe(300);
      fireEvent.scroll(document);
      // The wide table scrolls sideways (its own box, not the page).
      fireEvent.scroll(container.querySelector(".tbl-wrap") as Element);
      h.top.value = 700;
      rerender(<ProcessPermissionsTable processes={resort(90)} visibility="Full" onStop={() => {}} deepLink={link} />);
      expect(scrolledBy(h.scrollBy)).toEqual([600, 400]);
    } finally {
      h.restore();
    }
  });

  it("R4-M1: the browser clamping the page (the list got shorter) is not the operator's scroll", () => {
    const h = pinHarness(2310);
    const max = { value: 5000 };
    Object.defineProperty(document.documentElement, "scrollHeight", { configurable: true, get: () => max.value + window.innerHeight });
    try {
      const link = { pid: 2310, nonce: 14 };
      const { rerender } = render(<ProcessPermissionsTable processes={PROCESSES} visibility="Full" onStop={() => {}} deepLink={link} />);
      expect(h.y.value).toBe(3000);
      // Rows near the end go away: the page is now only 2800 px scrollable, so the
      // browser pulls scrollY back to its end (and the row 200 px down the screen).
      max.value = 2800;
      h.y.value = 2800;
      h.top.value = 500;
      fireEvent.scroll(document);
      // The pin is still on: the next snapshot's move is followed.
      rerender(<ProcessPermissionsTable processes={resort(50)} visibility="Full" onStop={() => {}} deepLink={link} />);
      expect(scrolledBy(h.scrollBy)).toEqual([200]);
      // A real operator scroll after that still ends it.
      h.y.value = 1000;
      h.top.value = 2100;
      fireEvent.scroll(document);
      h.top.value = 2400;
      rerender(<ProcessPermissionsTable processes={resort(90)} visibility="Full" onStop={() => {}} deepLink={link} />);
      expect(scrolledBy(h.scrollBy)).toEqual([200]);
    } finally {
      Reflect.deleteProperty(document.documentElement, "scrollHeight");
      h.restore();
    }
  });

  it("R4-M1: the page's own scroll anchoring is off while the deep-link lasts, and restored after", () => {
    const h = pinHarness(2310);
    document.documentElement.style.overflowAnchor = "auto";
    try {
      const link = { pid: 2310, nonce: 15 };
      const { rerender } = render(<ProcessPermissionsTable processes={PROCESSES} visibility="Full" onStop={() => {}} deepLink={link} />);
      expect(document.documentElement.style.overflowAnchor).toBe("none");
      // The operator's wheel ends the pin, not the deep-link: anchoring stays off, so
      // the page still never moves by itself while the row is highlighted.
      fireEvent.wheel(screen.getByTestId("proc-row-2310"));
      rerender(<ProcessPermissionsTable processes={[...PROCESSES]} visibility="Full" onStop={() => {}} deepLink={link} />);
      expect(document.documentElement.style.overflowAnchor).toBe("none");
      rerender(<ProcessPermissionsTable processes={PROCESSES} visibility="Full" onStop={() => {}} deepLink={null} />);
      expect(document.documentElement.style.overflowAnchor).toBe("auto");
    } finally {
      document.documentElement.style.overflowAnchor = "";
      h.restore();
    }
  });

  it("opts the list out of browser scroll anchoring, which follows re-sorted rows and jumps the page", () => {
    const { container } = render(<ProcessPermissionsTable processes={PROCESSES} visibility="Full" onStop={() => {}} />);
    expect(container.querySelector(".tbl-wrap")).toHaveClass("no-anchor");
  });

  it("scrolls the 'not in the current process list' notice into view for a stale PID", () => {
    const siv = vi.fn();
    Element.prototype.scrollIntoView = siv;
    try {
      render(<ProcessPermissionsTable processes={PROCESSES} visibility="Full" onStop={() => {}} deepLink={{ pid: 99999, nonce: 4 }} />);
      const notice = screen.getByTestId("pid-notice");
      expect(notice).toHaveTextContent("PID 99999 is not in the current process list");
      expect(siv.mock.contexts).toContain(notice);
    } finally {
      delete (Element.prototype as Partial<Element>).scrollIntoView;
    }
  });
});
