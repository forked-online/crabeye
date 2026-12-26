import { act, fireEvent, render, screen, within } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { firewallStatus, pendingChange, SEC_NOW, securitySnapshot } from "../test/fixtures";
import { testStreams } from "../test/streams";
import type { SecuritySnapshot } from "../types/generated/SecuritySnapshot";
import { SecurityTab } from "./SecurityTab";

const TOPIC = { kind: "Security" } as const;

function setup(over: Partial<Parameters<typeof SecurityTab>[0]> = {}) {
  const s = testStreams();
  const onAction = vi.fn();
  const onPid = vi.fn();
  const onContainer = vi.fn();
  const r = render(
    <SecurityTab
      nodeId="n-1"
      nodeName="vps-showcase"
      streams={s.hub}
      actionsDisabledReason={null}
      pending={null}
      onAction={onAction}
      onPid={onPid}
      onContainer={onContainer}
      {...over}
    />,
  );
  const push = (snap: SecuritySnapshot = securitySnapshot()) => s.push({ type: "SecuritySnapshot", data: { node_id: "n-1", snapshot: snap } });
  return { ...s, ...r, onAction, onPid, onContainer, push };
}

afterEach(() => {
  vi.useRealTimers();
});

describe("SecurityTab: topic and banners", () => {
  it("holds the Security topic while mounted and waits for the first snapshot", () => {
    const t = setup();
    expect(t.holds("n-1", TOPIC)).toBe(true);
    expect(screen.getByTestId("security-waiting")).toHaveTextContent(/Waiting for the security snapshot/);
    t.unmount();
    expect(t.holds("n-1", TOPIC)).toBe(false);
  });

  it("says why nothing can come when the node is offline", () => {
    setup({ unavailable: "This node is offline; no live security snapshot." });
    expect(screen.getByTestId("security-waiting")).toHaveTextContent("This node is offline");
  });

  it("warns prominently when no firewall filters incoming traffic (E77)", () => {
    const t = setup();
    t.push(securitySnapshot({ firewall: firewallStatus({ active: false, default_incoming: "allow", rules: [], warnings: ["no firewall filters incoming traffic"] }) }));
    const alert = screen.getByTestId("no-firewall-banner");
    expect(alert).toHaveAttribute("role", "alert");
    expect(alert).toHaveTextContent(/No firewall is filtering incoming traffic on vps-showcase/);
  });

  it("shows the Docker bypass warning and the helper hint when the firewall state is unknown (E77)", () => {
    const t = setup();
    t.push(securitySnapshot());
    expect(screen.getByTestId("security-warnings")).toHaveTextContent(/Docker-published ports go through Docker's own iptables rules/);
    expect(screen.queryByTestId("no-firewall-banner")).toBeNull();
    t.push(
      securitySnapshot({
        helper: "Restricted",
        helper_detail: "no sudo rights for crabeye-sec-helper (install deploy/sudoers/crabeye-sec)",
        fail2ban: { ...securitySnapshot().fail2ban, state: "Restricted", detail: "no sudo rights", jails: [], whitelist: [] },
        firewall: firewallStatus({ state: "Restricted", detail: "no sudo rights", active: false, rules: [], warnings: ["no firewall filters incoming traffic"] }),
      }),
    );
    const banner = screen.getByTestId("helper-banner");
    expect(banner).toHaveTextContent(/Firewall and Fail2ban state unknown/);
    expect(banner).toHaveTextContent("no sudo rights for crabeye-sec-helper (install deploy/sudoers/crabeye-sec)");
    // An unknown firewall is not reported as "no firewall".
    expect(screen.queryByTestId("no-firewall-banner")).toBeNull();
    expect(screen.getByTestId("helper-chip")).toHaveTextContent(/Restricted/);
  });

  it("states an unavailable helper plainly", () => {
    const t = setup();
    t.push(
      securitySnapshot({
        helper: "Unavailable",
        helper_detail: "crabeye-sec-helper is not installed",
        fail2ban: { ...securitySnapshot().fail2ban, state: "Unavailable", detail: null, jails: [], whitelist: [] },
        firewall: firewallStatus({ state: "Unavailable", rules: [], active: false, warnings: [] }),
      }),
    );
    expect(screen.getByTestId("helper-banner")).toHaveTextContent("crabeye-sec-helper is not installed");
  });
});

describe("SecurityTab: Fail2ban", () => {
  it("lists jails with counts and settings and their banned addresses with times (E23, E27)", () => {
    vi.useFakeTimers({ toFake: ["Date", "setInterval", "clearInterval", "setTimeout", "clearTimeout"] });
    vi.setSystemTime(SEC_NOW);
    const t = setup();
    t.push();
    const jail = screen.getByTestId("jail-sshd");
    expect(jail).toHaveTextContent("sshd");
    expect(jail).toHaveTextContent("4 / 231");
    expect(jail).toHaveTextContent("3 / 42");
    expect(jail).toHaveTextContent("10m");
    expect(jail).toHaveTextContent("5");
    const row = screen.getByTestId("ban-sshd-203.0.113.7");
    expect(row).toHaveTextContent("203.0.113.7");
    expect(row).toHaveTextContent("9m 00s");
    expect(row).toHaveTextContent(/×3/);
    act(() => {
      vi.advanceTimersByTime(5_000);
    });
    expect(screen.getByTestId("ban-sshd-203.0.113.7")).toHaveTextContent("8m 55s");
    expect(screen.getByTestId("ban-sshd-2001:db8::bad")).toHaveTextContent(/overdue/);
    // Permanent ban: a badge, no TTL.
    const perm = screen.getByTestId("ban-recidive-198.51.100.66");
    expect(within(perm).getByText("PERMANENT")).toBeInTheDocument();
    // A banned protected address is flagged, and Unban stays allowed.
    const prot = screen.getByTestId("ban-sshd-100.101.102.103");
    expect(prot).toHaveTextContent(/protected address: 100\.101\.102\.103 is Tailscale/);
    const unban = within(prot).getByRole("button", { name: "Unban 100.101.102.103 from sshd" });
    expect(unban).toBeEnabled();
    fireEvent.click(unban);
    expect(t.onAction).toHaveBeenCalledWith(expect.objectContaining({ kind: "security", request: { kind: "UnbanIp", jail: "sshd", ip: "100.101.102.103" } }));
  });

  it("collapses and expands a jail's banned list", () => {
    const t = setup();
    t.push();
    const toggle = screen.getByRole("button", { name: /banned in sshd/ });
    expect(toggle).toHaveAttribute("aria-expanded", "true");
    fireEvent.click(toggle);
    expect(toggle).toHaveAttribute("aria-expanded", "false");
    expect(screen.queryByTestId("ban-sshd-203.0.113.7")).toBeNull();
  });

  it("validates the Ban IP form and explains protected addresses before anything is sent", () => {
    const t = setup();
    t.push();
    const ip = screen.getByLabelText("Address to ban");
    const ban = screen.getByRole("button", { name: "Ban" });
    expect(ban).toBeDisabled();
    fireEvent.change(ip, { target: { value: "evil.example" } });
    expect(screen.getByTestId("ban-hint")).toHaveTextContent(/not an IP address/);
    expect(ban).toBeDisabled();
    fireEvent.change(ip, { target: { value: "127.0.0.1" } });
    expect(screen.getByTestId("ban-hint")).toHaveTextContent(/protected address: 127\.0\.0\.1 is loopback/);
    expect(ban).toBeDisabled();
    fireEvent.change(ip, { target: { value: "::ffff:100.64.1.2" } });
    expect(screen.getByTestId("ban-hint")).toHaveTextContent(/Tailscale/);
    fireEvent.change(screen.getByLabelText("Jail"), { target: { value: "recidive" } });
    fireEvent.change(ip, { target: { value: "2001:DB8::7" } });
    expect(ban).toBeEnabled();
    fireEvent.click(ban);
    expect(t.onAction).toHaveBeenCalledWith(expect.objectContaining({ kind: "security", request: { kind: "BanIp", jail: "recidive", ip: "2001:db8::7" } }));
  });

  it("clears the ban address once the next snapshot lists it as banned in that jail (G3-L7)", () => {
    const t = setup();
    const snap = securitySnapshot();
    t.push(snap);
    const ip = screen.getByLabelText("Address to ban");
    fireEvent.change(screen.getByLabelText("Jail"), { target: { value: "recidive" } });
    fireEvent.change(ip, { target: { value: "203.0.113.99" } });
    fireEvent.click(screen.getByRole("button", { name: "Ban" }));
    expect(t.onAction).toHaveBeenCalledWith(expect.objectContaining({ request: { kind: "BanIp", jail: "recidive", ip: "203.0.113.99" } }));
    // Banned in another jail only: kept.
    const other = structuredClone(snap);
    other.fail2ban.jails[0]!.banned.push({ ...other.fail2ban.jails[0]!.banned[0]!, ip: "203.0.113.99" });
    t.push(other);
    expect(screen.getByLabelText("Address to ban")).toHaveValue("203.0.113.99");
    const done = structuredClone(snap);
    done.fail2ban.jails[1]!.banned.push({ ...done.fail2ban.jails[1]!.banned[0]!, ip: "203.0.113.99" });
    t.push(done);
    expect(screen.getByLabelText("Address to ban")).toHaveValue("");
  });

  it("keeps the port placeholder short enough for its narrow field (G3-L9)", () => {
    const t = setup();
    t.push();
    const port = screen.getByLabelText("Port or range");
    expect((port.getAttribute("placeholder") ?? "").length).toBeLessThanOrEqual(5);
    expect(screen.getByTestId("fw-add-hint")).toHaveTextContent(/6000:6007/);
  });

  it("manages the whitelist: remove, refusals, host-bits hint, too broad, and the one-click tailnet entry (E10)", () => {
    const t = setup();
    t.push();
    const ok = screen.getByTestId("wl-Global-198.51.100.0/24");
    expect(ok).toHaveTextContent("all jails");
    fireEvent.click(within(ok).getByRole("button", { name: "Remove 198.51.100.0/24 from the whitelist" }));
    expect(t.onAction).toHaveBeenLastCalledWith(expect.objectContaining({ request: { kind: "RemoveWhitelist", scope: { kind: "Global" }, cidr: "198.51.100.0/24" } }));
    const prot = screen.getByTestId("wl-sshd-127.0.0.1/32");
    const remove = within(prot).getByRole("button", { name: "Remove 127.0.0.1/32 from the whitelist" });
    expect(remove).toBeDisabled();
    expect(remove).toHaveAccessibleDescription(/lock out a protected address/);

    const cidr = screen.getByLabelText("Address or block to whitelist");
    const add = screen.getByRole("button", { name: "Add to whitelist" });
    fireEvent.change(cidr, { target: { value: "10.1.2.3/24" } });
    expect(screen.getByTestId("wl-hint")).toHaveTextContent("did you mean 10.1.2.0/24?");
    expect(add).toBeDisabled();
    fireEvent.click(screen.getByRole("button", { name: "Use 10.1.2.0/24" }));
    expect(cidr).toHaveValue("10.1.2.0/24");
    expect(add).toBeEnabled();
    fireEvent.change(cidr, { target: { value: "10.0.0.0/7" } });
    expect(screen.getByTestId("wl-hint")).toHaveTextContent(/too broad/);
    expect(add).toBeDisabled();
    fireEvent.change(screen.getByLabelText("Whitelist scope"), { target: { value: "jail:sshd" } });
    fireEvent.change(cidr, { target: { value: "192.0.2.10" } });
    fireEvent.click(add);
    expect(t.onAction).toHaveBeenLastCalledWith(expect.objectContaining({ request: { kind: "AddWhitelist", scope: { kind: "Jail", jail: "sshd" }, cidr: "192.0.2.10/32" } }));

    fireEvent.click(screen.getByRole("button", { name: "Whitelist the tailnet (100.64.0.0/10)" }));
    expect(t.onAction).toHaveBeenLastCalledWith(expect.objectContaining({ kind: "security", request: { kind: "AddWhitelist", scope: { kind: "Global" }, cidr: "100.64.0.0/10" } }));
  });

  it("disables the tailnet button once the tailnet is whitelisted for every jail", () => {
    const t = setup();
    const snap = securitySnapshot();
    snap.fail2ban.whitelist = [{ scope: { kind: "Global" }, cidr: "100.64.0.0/10" }];
    t.push(snap);
    expect(screen.getByRole("button", { name: "Whitelist the tailnet (100.64.0.0/10)" })).toBeDisabled();
    expect(screen.getByTestId("tailnet-note")).toHaveTextContent(/already whitelisted/);
  });

  it("explains an unavailable Fail2ban", () => {
    const t = setup();
    t.push(securitySnapshot({ fail2ban: { ...securitySnapshot().fail2ban, state: "Unavailable", detail: "fail2ban-client is not installed", jails: [], whitelist: [] } }));
    expect(screen.getByTestId("f2b-banner")).toHaveTextContent(/Fail2ban is unavailable on this node: fail2ban-client is not installed/);
    expect(screen.queryByLabelText("Address to ban")).toBeNull();
  });
});

describe("SecurityTab: firewall", () => {
  it("shows backend, policy, SSH ports and every rule with managed/foreign, protected and raw markers (E79)", () => {
    const t = setup();
    t.push();
    const sum = screen.getByTestId("fw-summary");
    expect(sum).toHaveTextContent("UFW");
    expect(sum).toHaveTextContent(/active/);
    expect(sum).toHaveTextContent(/default incoming deny/);
    expect(sum).toHaveTextContent(/SSH 22, 2222 \(sshd -T\)/);
    const foreign = screen.getByTestId("fw-rule-ufw:1");
    expect(foreign).toHaveTextContent("deny proto tcp from any to any port 9187");
    expect(within(foreign).getByText("FOREIGN")).toBeInTheDocument();
    const del1 = within(foreign).getByRole("button", { name: "Delete rule ufw:1" });
    expect(del1).toBeDisabled();
    expect(del1).toHaveAccessibleDescription(/foreign rule/);
    const prot = screen.getByTestId("fw-rule-ufw:2");
    expect(prot).toHaveTextContent("keeps SSH reachable (port 22/tcp)");
    expect(within(prot).getByRole("button", { name: "Delete rule ufw:2" })).toBeDisabled();
    const raw = screen.getByTestId("fw-rule-ufw:5");
    expect(raw).toHaveTextContent("allow 80,443/tcp");
    expect(within(raw).getByText("RAW ONLY")).toBeInTheDocument();
    const managed = screen.getByTestId("fw-rule-ufw:6");
    expect(within(managed).getByText("CRABEYE")).toBeInTheDocument();
    const del6 = within(managed).getByRole("button", { name: "Delete rule ufw:6" });
    expect(del6).toBeEnabled();
    fireEvent.click(del6);
    expect(t.onAction).toHaveBeenCalledWith(
      expect.objectContaining({
        kind: "security",
        firewall: true,
        request: { kind: "FirewallChange", change: { op: "DeleteRule", rule_id: "ufw:6", rule: { action: "allow", proto: "tcp", port: { start: 5432, end: 5432 }, source: "10.0.0.0/8", interface: null } } },
      }),
    );
  });

  it("refuses an SSH deny in the add-rule form before submit and sends a typed rule otherwise (E79)", () => {
    const t = setup();
    t.push();
    const action = screen.getByLabelText("Action");
    const port = screen.getByLabelText("Port or range");
    const add = screen.getByRole("button", { name: "Add rule" });
    fireEvent.change(action, { target: { value: "deny" } });
    fireEvent.change(port, { target: { value: "22" } });
    expect(screen.getByTestId("fw-add-hint")).toHaveTextContent(/would deny SSH \(port 22\/tcp\)/);
    expect(add).toBeDisabled();
    fireEvent.change(port, { target: { value: "2000:3000" } });
    expect(screen.getByTestId("fw-add-hint")).toHaveTextContent(/port 2222\/tcp/);
    fireEvent.change(port, { target: { value: "8080" } });
    fireEvent.change(screen.getByLabelText("Source"), { target: { value: "100.64.0.0/10" } });
    expect(screen.getByTestId("fw-add-hint")).toHaveTextContent(/protected source/);
    fireEvent.change(screen.getByLabelText("Source"), { target: { value: "10.1.2.3/24" } });
    expect(screen.getByTestId("fw-add-hint")).toHaveTextContent(/did you mean 10\.1\.2\.0\/24/);
    fireEvent.change(screen.getByLabelText("Source"), { target: { value: "" } });
    fireEvent.change(action, { target: { value: "allow" } });
    fireEvent.change(port, { target: { value: "8443" } });
    expect(add).toBeEnabled();
    fireEvent.click(add);
    expect(t.onAction).toHaveBeenCalledWith(
      expect.objectContaining({
        firewall: true,
        request: { kind: "FirewallChange", change: { op: "AddRule", rule: { action: "allow", proto: "tcp", port: { start: 8443, end: 8443 }, source: null, interface: null } } },
      }),
    );
    expect(screen.getByTestId("fw-ssh-note")).toHaveTextContent(/SSH ports 22, 2222 are never denied/);
  });

  it("sets the default incoming policy only when SSH and tailscale0 allows exist", () => {
    const t = setup();
    t.push(securitySnapshot({ firewall: firewallStatus({ default_incoming: "allow", rules: [] }) }));
    const sel = screen.getByLabelText("Default incoming policy");
    fireEvent.change(sel, { target: { value: "deny" } });
    expect(screen.getByTestId("fw-default-hint")).toHaveTextContent(/needs an allow rule for SSH \(22\/tcp from anywhere\)/);
    expect(screen.getByRole("button", { name: "Set default" })).toBeDisabled();
    t.push(securitySnapshot({ firewall: firewallStatus({ default_incoming: "allow" }) }));
    fireEvent.change(screen.getByLabelText("Default incoming policy"), { target: { value: "deny" } });
    fireEvent.click(screen.getByRole("button", { name: "Set default" }));
    expect(t.onAction).toHaveBeenCalledWith(expect.objectContaining({ firewall: true, request: { kind: "FirewallChange", change: { op: "SetDefaultIncoming", policy: "deny" } } }));
  });

  it("holds every firewall change while one is awaiting confirmation", () => {
    const t = setup({ pending: pendingChange() });
    t.push();
    expect(screen.getByTestId("fw-pending-note")).toHaveTextContent(/awaiting confirmation/);
    expect(screen.getByRole("button", { name: "Delete rule ufw:6" })).toBeDisabled();
    fireEvent.change(screen.getByLabelText("Port or range"), { target: { value: "8443" } });
    expect(screen.getByRole("button", { name: "Add rule" })).toBeDisabled();
  });

  it("disables every action while the node is offline or the hub is unreachable", () => {
    const t = setup({ actionsDisabledReason: "Hub unreachable" });
    t.push();
    expect(screen.getByRole("button", { name: "Delete rule ufw:6" })).toBeDisabled();
    expect(screen.getByRole("button", { name: "Whitelist the tailnet (100.64.0.0/10)" })).toBeDisabled();
    expect(screen.getByRole("button", { name: "Unban 203.0.113.7 from sshd" })).toBeDisabled();
  });
});

describe("SecurityTab: Effective Exposure", () => {
  it("shows one row per listener with distinct class badges, reason, uncertain marker and rule ids (E80)", () => {
    const t = setup();
    t.push();
    const rows = screen.getAllByTestId(/^exp-row-/);
    expect(rows).toHaveLength(6);
    const classes = new Set(rows.map((r) => within(r).getByTestId("exp-class").className));
    expect(classes.size).toBe(6);
    const docker = screen.getByTestId("exp-row-Tcp-0.0.0.0-8080");
    expect(docker).toHaveTextContent("Docker bypasses firewall");
    expect(docker).toHaveTextContent("blog-web-1");
    expect(within(docker).getByText("uncertain")).toBeInTheDocument();
    expect(docker).toHaveTextContent(/DOCKER-USER/);
    const local = screen.getByTestId("exp-row-Tcp-127.0.0.1-5432");
    expect(within(local).queryByText("uncertain")).toBeNull();
    const blocked = screen.getByTestId("exp-row-Tcp-0.0.0.0-9187");
    expect(blocked).toHaveTextContent("blocked by 'deny 9187/tcp'");
    expect(within(blocked).getByRole("button", { name: "Show rule ufw:1" })).toBeInTheDocument();
  });

  it("deep-links process PIDs and containers, and filters by class", () => {
    const t = setup();
    t.push();
    fireEvent.click(within(screen.getByTestId("exp-row-Tcp-0.0.0.0-2222")).getByRole("button", { name: "PID 14467" }));
    expect(t.onPid).toHaveBeenCalledWith(14467);
    fireEvent.click(within(screen.getByTestId("exp-row-Tcp-100.88.12.34-3000")).getByRole("button", { name: "monitoring-grafana-1" }));
    expect(t.onContainer).toHaveBeenCalledWith("monitoring-grafana-1");
    fireEvent.click(screen.getByRole("button", { name: /^Tailnet only/ }));
    expect(screen.getAllByTestId(/^exp-row-/)).toHaveLength(1);
    expect(screen.getByRole("button", { name: /^Tailnet only/ })).toHaveAttribute("aria-pressed", "true");
    fireEvent.click(screen.getByRole("button", { name: /^All/ }));
    expect(screen.getAllByTestId(/^exp-row-/)).toHaveLength(6);
  });

  it("says how many listeners were left out", () => {
    const t = setup();
    t.push(securitySnapshot({ exposure_truncated: 12 }));
    expect(screen.getByTestId("exp-truncated")).toHaveTextContent(/12 more listeners/);
  });
});
