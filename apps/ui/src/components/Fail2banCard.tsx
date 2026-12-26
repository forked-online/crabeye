import { Fragment, useEffect, useState } from "react";
import { clockTime, sinceLabel } from "../lib/format";
import { canonicalIp, ipProtectionReason, TAILNET_CIDR, validateCidr, validateIp, whitelistAddRefusal, whitelistRemoveRefusal } from "../lib/security";
import { useNow } from "../lib/useNow";
import type { BannedIp } from "../types/generated/BannedIp";
import type { Fail2banSnapshot } from "../types/generated/Fail2banSnapshot";
import type { WhitelistScope } from "../types/generated/WhitelistScope";
import type { ConfirmTarget } from "./ActionConfirmModal";
import { banTarget, scopeText, unbanTarget, whitelistAddTarget, whitelistRemoveTarget } from "./securityTargets";

interface Props {
  f2b: Fail2banSnapshot;
  /** Local time the snapshot arrived (TTLs count down from it). */
  receivedAt: number;
  disabledReason: string | null;
  onAction(t: ConfirmTarget): void;
}

const pad = (n: number) => String(n).padStart(2, "0");

/** 600 -> "10m", 3600 -> "1h", 604800 -> "7d", -1 -> "permanent". */
export function shortDuration(secs: number | null): string {
  if (secs === null) return "—";
  if (secs < 0) return "permanent";
  if (secs >= 86400 && secs % 86400 === 0) return `${secs / 86400}d`;
  if (secs >= 3600 && secs % 3600 === 0) return `${secs / 3600}h`;
  if (secs >= 60 && secs % 60 === 0) return `${secs / 60}m`;
  return `${secs}s`;
}

/** Time left on a ban: "9m 00s", "2h 05m", "3d 04h". */
function ttlText(ms: number): string {
  const s = Math.ceil(ms / 1000);
  const d = Math.floor(s / 86400);
  const h = Math.floor((s % 86400) / 3600);
  const m = Math.floor((s % 3600) / 60);
  if (d > 0) return `${d}d ${pad(h)}h`;
  if (h > 0) return `${h}h ${pad(m)}m`;
  return `${m}m ${pad(s % 60)}s`;
}

const scopeKey = (s: WhitelistScope) => (s.kind === "Global" ? "Global" : s.jail);

export function Fail2banCard({ f2b, receivedAt, disabledReason, onAction }: Props) {
  const [collapsed, setCollapsed] = useState<Set<string>>(() => new Set());
  const [banJail, setBanJail] = useState("");
  const [banIp, setBanIp] = useState("");
  // G3-L7: the ban asked for here, until a snapshot lists it as banned in
  // its jail (then the ban went through and the field clears).
  const [asked, setAsked] = useState<{ jail: string; ip: string } | null>(null);
  const landed = !!asked && !!f2b.jails.find((j) => j.name === asked.jail)?.banned.some((b) => b.ip === asked.ip);
  useEffect(() => {
    if (!landed) return;
    setAsked(null);
    setBanIp((cur) => (asked && canonicalIp(cur.trim()) === asked.ip ? "" : cur));
  }, [landed, asked]);
  const [wlScope, setWlScope] = useState("global");
  const [wlCidr, setWlCidr] = useState("");
  const counting = f2b.jails.some((j) => j.banned.some((b) => !b.permanent && (b.remaining_secs ?? 0) > 0));
  const now = useNow(1000, counting);

  const available = f2b.state === "Available";
  const jail = banJail || f2b.jails[0]?.name || "";
  const ipCheck = banIp.trim() ? validateIp(banIp) : null;
  const ipRefusal = ipCheck?.ok ? ipProtectionReason(ipCheck.ip) : null;
  const canBan = !!ipCheck?.ok && !ipRefusal && !!jail && !disabledReason;

  const cidrCheck = wlCidr ? validateCidr(wlCidr) : null;
  const cidrRefusal = cidrCheck?.ok ? whitelistAddRefusal(cidrCheck.cidr) : null;
  const scope: WhitelistScope = wlScope.startsWith("jail:") ? { kind: "Jail", jail: wlScope.slice(5) } : { kind: "Global" };
  const canAdd = !!cidrCheck?.ok && !cidrRefusal && !disabledReason;
  const tailnetDone = f2b.whitelist.some((e) => e.scope.kind === "Global" && e.cidr === TAILNET_CIDR);

  const toggle = (name: string) =>
    setCollapsed((cur) => {
      const next = new Set(cur);
      if (next.has(name)) next.delete(name);
      else next.add(name);
      return next;
    });

  const ttl = (b: BannedIp) => {
    if (b.permanent) return <span className="badge st-denied">PERMANENT</span>;
    if (b.remaining_secs === null) return <span className="dim">unknown</span>;
    const left = b.remaining_secs * 1000 - Math.max(0, now - receivedAt);
    if (left <= 0)
      return (
        <span className="dim" title="The ban time has passed; Fail2ban lifts it on its next check">
          overdue
        </span>
      );
    return <span className="mono">{ttlText(left)}</span>;
  };

  return (
    <section className="sec-card" aria-labelledby="f2b-h" data-testid="f2b-card">
      <div className="group-hdr">
        <h3 className="group-h" id="f2b-h">
          Fail2ban
          <span className="group-meta">
            {[f2b.version, available ? `${f2b.jails.length} jails` : null, f2b.ban_times === "Unavailable" && available ? "ban times unavailable (database unreadable)" : null]
              .filter(Boolean)
              .join(" · ")}
          </span>
        </h3>
      </div>
      {!available && (
        <div className={`restricted-alert ${f2b.state === "Unavailable" ? "muted" : ""}`} role="status" data-testid="f2b-banner">
          <span>
            {f2b.state === "Unavailable"
              ? `Fail2ban is unavailable on this node${f2b.detail ? `: ${f2b.detail}` : ""}.`
              : `Fail2ban access is restricted${f2b.detail ? `: ${f2b.detail}` : ""}.`}
          </span>
        </div>
      )}
      {available && (
        <>
          {f2b.jails.length === 0 && <div className="empty">No jails are running.</div>}
          {f2b.jails.length > 0 && (
            <div className="tbl-wrap cards-sm">
              <table>
                <thead>
                  <tr>
                    <th>Jail</th>
                    <th title="currently failed / total failed">Failed</th>
                    <th title="currently banned / total banned">Banned</th>
                    <th title="bantime · findtime · maxretry">Ban · find · retry</th>
                  </tr>
                </thead>
                <tbody>
                  {f2b.jails.map((j) => {
                    const open = !collapsed.has(j.name);
                    return (
                      <Fragment key={j.name}>
                        <tr data-testid={`jail-${j.name}`}>
                          <td className="cell-main">
                            <span className="proc-name">{j.name}</span>
                            {j.banned.length > 0 && (
                              <div>
                                <button type="button" className="link-btn jail-toggle" aria-expanded={open} aria-label={`${open ? "Hide" : "Show"} ${j.banned.length} banned in ${j.name}`} onClick={() => toggle(j.name)}>
                                  {open ? "▾" : "▸"} {j.banned.length} banned
                                </button>
                              </div>
                            )}
                          </td>
                          <td data-label="Failed" className="mono">
                            {j.currently_failed} / {j.total_failed}
                          </td>
                          <td data-label="Banned" className="mono">
                            {j.currently_banned} / {j.total_banned}
                          </td>
                          <td data-label="Ban · find · retry" className="mono nowrap" title="bantime · findtime · maxretry">
                            {shortDuration(j.bantime_secs)} · {shortDuration(j.findtime_secs)} · {j.maxretry ?? "—"}
                          </td>
                        </tr>
                        {open && j.banned.length > 0 && (
                          <tr className="sub-row">
                            <td colSpan={4}>
                              <ul className="ban-list" aria-label={`Banned in ${j.name}`}>
                                {j.banned.map((b) => (
                                  <li key={b.ip} className="ban-item" data-testid={`ban-${j.name}-${b.ip}`}>
                                    <div className="ban-main">
                                      <span className="mono ban-ip">{b.ip}</span>
                                      {b.ban_count !== null && <span className="dim mono">×{b.ban_count}</span>}
                                      {b.protected_reason && (
                                        <div className="prot-reason">
                                          <span className="prot-pill">⚠ Protected</span> {b.protected_reason} (unban allowed)
                                        </div>
                                      )}
                                    </div>
                                    <div className="ban-when">
                                      <span className="dim">banned</span>{" "}
                                      {b.banned_at_unix_ms !== null ? (
                                        <span title={new Date(b.banned_at_unix_ms).toLocaleString()}>
                                          {clockTime(b.banned_at_unix_ms)} <span className="dim">({sinceLabel(b.banned_at_unix_ms, now)})</span>
                                        </span>
                                      ) : (
                                        "unknown"
                                      )}
                                    </div>
                                    <div className="ban-ttl">
                                      <span className="dim">left</span> {ttl(b)}
                                    </div>
                                    <button
                                      type="button"
                                      className="btn btn-sm"
                                      aria-label={`Unban ${b.ip} from ${j.name}`}
                                      disabled={!!disabledReason}
                                      title={disabledReason ?? undefined}
                                      onClick={() => onAction(unbanTarget(j.name, b))}
                                    >
                                      Unban
                                    </button>
                                  </li>
                                ))}
                                {j.banned_truncated > 0 && <li className="dim">{j.banned_truncated} more banned addresses not listed</li>}
                              </ul>
                            </td>
                          </tr>
                        )}
                      </Fragment>
                    );
                  })}
                </tbody>
              </table>
            </div>
          )}
          {f2b.jails_truncated > 0 && <div className="dim">{f2b.jails_truncated} more jails not listed.</div>}

          <form
            className="sec-form"
            aria-labelledby="ban-h"
            onSubmit={(e) => {
              e.preventDefault();
              if (canBan && ipCheck?.ok) {
                setAsked({ jail, ip: ipCheck.ip });
                onAction(banTarget(jail, ipCheck.ip));
              }
            }}
          >
            <h4 id="ban-h">Ban an address</h4>
            <div className="form-row">
              <div className="field">
                <label htmlFor="ban-jail">Jail</label>
                <select id="ban-jail" value={jail} onChange={(e) => setBanJail(e.target.value)}>
                  {f2b.jails.map((j) => (
                    <option key={j.name} value={j.name}>
                      {j.name}
                    </option>
                  ))}
                </select>
              </div>
              <div className="field grow">
                <label htmlFor="ban-ip">Address to ban</label>
                <input id="ban-ip" className="mono" value={banIp} placeholder="203.0.113.7 or 2001:db8::7" autoComplete="off" spellCheck={false} aria-describedby="ban-hint" onChange={(e) => setBanIp(e.target.value)} />
              </div>
              <button type="submit" className="btn btn-danger form-btn" disabled={!canBan} title={disabledReason ?? undefined}>
                Ban
              </button>
            </div>
            <div id="ban-hint" className={`field-hint ${ipCheck && (!ipCheck.ok || ipRefusal) ? "bad" : ""}`} data-testid="ban-hint" role="status">
              {ipCheck && !ipCheck.ok
                ? ipCheck.error
                : ipRefusal
                  ? `Refused: ${ipRefusal}`
                  : "The hub also refuses its own address and the address your browser connects from."}
            </div>
          </form>
        </>
      )}

      {available && (
        <div className="sec-sub" aria-labelledby="wl-h">
          <h4 id="wl-h">Whitelist (ignoreip, managed by Crabeye)</h4>
          {f2b.whitelist.length === 0 ? (
            <div className="dim">No Crabeye-managed entries. Jails keep their own ignoreip ({f2b.jails[0]?.ignore_ips.join(" ") || "none"}).</div>
          ) : (
            <ul className="wl-list">
              {f2b.whitelist.map((e) => {
                const refusal = whitelistRemoveRefusal(e.cidr);
                const why = disabledReason ?? refusal;
                const id = `wl-why-${scopeKey(e.scope)}-${e.cidr}`;
                return (
                  <li key={`${scopeKey(e.scope)}-${e.cidr}`} data-testid={`wl-${scopeKey(e.scope)}-${e.cidr}`} className="wl-item">
                    <span className="mono">{e.cidr}</span>
                    <span className="badge t-Standard">{scopeText(e.scope)}</span>
                    {refusal && (
                      <span id={id} className="why">
                        {refusal}
                      </span>
                    )}
                    <button
                      type="button"
                      className="btn btn-sm"
                      aria-label={`Remove ${e.cidr} from the whitelist`}
                      aria-describedby={refusal ? id : undefined}
                      disabled={!!why}
                      title={why ?? undefined}
                      onClick={() => onAction(whitelistRemoveTarget(e, refusal))}
                    >
                      Remove
                    </button>
                  </li>
                );
              })}
            </ul>
          )}
          <form
            className="sec-form"
            aria-label="Add a whitelist entry"
            onSubmit={(e) => {
              e.preventDefault();
              if (canAdd && cidrCheck?.ok) onAction(whitelistAddTarget(scope, cidrCheck.cidr));
            }}
          >
            <div className="form-row">
              <div className="field">
                <label htmlFor="wl-scope">Whitelist scope</label>
                <select id="wl-scope" value={wlScope} onChange={(e) => setWlScope(e.target.value)}>
                  <option value="global">All jails</option>
                  {f2b.jails.map((j) => (
                    <option key={j.name} value={`jail:${j.name}`}>
                      Jail {j.name}
                    </option>
                  ))}
                </select>
              </div>
              <div className="field grow">
                <label htmlFor="wl-cidr">Address or block to whitelist</label>
                <input id="wl-cidr" className="mono" value={wlCidr} placeholder="198.51.100.0/24" autoComplete="off" spellCheck={false} aria-describedby="wl-hint" onChange={(e) => setWlCidr(e.target.value.trim())} />
              </div>
              <button type="submit" className="btn form-btn" disabled={!canAdd} title={disabledReason ?? undefined}>
                Add to whitelist
              </button>
            </div>
            <div id="wl-hint" className={`field-hint ${cidrCheck && (!cidrCheck.ok || cidrRefusal) ? "bad" : ""}`} data-testid="wl-hint" role="status">
              {cidrCheck && !cidrCheck.ok ? (
                <>
                  {cidrCheck.error}
                  {cidrCheck.canonical && (
                    <button type="button" className="btn btn-sm hint-fix" onClick={() => setWlCidr(cidrCheck.canonical!)}>
                      Use {cidrCheck.canonical}
                    </button>
                  )}
                </>
              ) : cidrRefusal ? (
                `Refused: ${cidrRefusal}`
              ) : (
                "A bare address is a host block (/32 or /128). Blocks wider than /8 (IPv4) or /32 (IPv6) are refused."
              )}
            </div>
          </form>
          <div className="tailnet-row">
            <button
              type="button"
              className="btn"
              disabled={tailnetDone || !!disabledReason}
              title={disabledReason ?? undefined}
              aria-describedby="tailnet-note"
              onClick={() => onAction(whitelistAddTarget({ kind: "Global" }, TAILNET_CIDR, true))}
            >
              Whitelist the tailnet ({TAILNET_CIDR})
            </button>
            <span id="tailnet-note" className="dim" data-testid="tailnet-note">
              {tailnetDone ? "The tailnet is already whitelisted for every jail." : "Fail2ban then never bans a Tailscale peer (you, the hub, other nodes)."}
            </span>
          </div>
        </div>
      )}
    </section>
  );
}
