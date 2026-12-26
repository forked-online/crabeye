//! Firewall: backend detection (UFW when active, else Crabeye's own nftables
//! table, else none), the status read, and every change behind the
//! dead-man's switch: snapshot + pending record (fsynced) BEFORE anything
//! changes, apply, verify, restore on failure. Confirm keeps a change;
//! rollback (operator, timeout, hub lost, agent restart, sweeper) restores
//! the snapshot. Resolutions stay in `resolved/` until the agent acks them.

pub mod nft;
pub mod ssh;
pub mod ufw;

use std::io::Write;
use std::os::unix::fs::DirBuilderExt;
use std::path::{Path, PathBuf};
use std::time::Duration;

use crabeye_proto::firewall::{
    firewall_change_refusal, ChangeId, FirewallBackend, FirewallChain, FirewallChange,
    FirewallChangeOutcome, FirewallChangeResolution, FirewallPolicy, FirewallRule,
    FirewallRuleSpec, FirewallStatus, IpFamily, PendingFirewallChange,
    NFT_MANAGED_FAMILY, NFT_MANAGED_TABLE, TAILSCALE_INTERFACE, UFW_MANAGED_COMMENT_PREFIX,
};
use crabeye_proto::sec_helper::{
    HelperErrorKind, HelperResult, RollbackCause, MAX_EXTRA_SSH_PORTS,
    SEC_HELPER_RESTORE_RESERVE_MS, SEC_STATE_DIR, UFW_USER6_RULES_PATH, UFW_USER_RULES_PATH,
};
use crabeye_proto::security::{Cidr, ProtectedIps, TAILNET_RANGES};
use crabeye_proto::ModuleState;

use crate::ctx::Ctx;
use crate::fail2ban::tool_failure;
use crate::tool::{self, ToolError, ToolOutput};
use crate::whitelist::{atomic_write, atomic_write_with};
use crate::{err, HelperFailure};

/// The answer when an apply runs out of its forward time before changing anything.
const NO_TIME: &str = "the helper ran out of time before changing anything (a firewall tool was slow); nothing changed";

/// Confirm is still accepted this long after the deadline.
pub const CONFIRM_GRACE_MS: i64 = 2_000;
/// The sweeper restores a change this long after its deadline.
pub const SWEEP_GRACE_MS: i64 = 5_000;
/// Accepted `timeout_ms` (the agent allows 10 s to 300 s).
pub const MIN_TIMEOUT_MS: u64 = 1_000;
pub const MAX_TIMEOUT_MS: u64 = 600_000;

const NFT_ABSENT: &str = "No such file or directory";

fn ufw(ctx: &Ctx, args: &[String]) -> Result<ToolOutput, ToolError> {
    tool::run(ctx.tools.ufw.as_deref(), "ufw", args, ctx.deadline)
}

fn nft(ctx: &Ctx, args: &[String]) -> Result<ToolOutput, ToolError> {
    tool::run(ctx.tools.nft.as_deref(), "nft", args, ctx.deadline)
}

fn denied_text(o: &ToolOutput) -> bool {
    let t = format!("{}\n{}", o.stdout, o.stderr).to_ascii_lowercase();
    t.contains("need to be root") || t.contains("operation not permitted") || t.contains("permission denied")
}

/// Everything one read found (the status plus what a change needs).
#[derive(Debug, Clone)]
pub struct Read {
    pub status: FirewallStatus,
    pub ufw_rules: Vec<ufw::UfwRule>,
    pub ufw_show_added: String,
    pub ruleset: Option<nft::Ruleset>,
}

fn access_reason(spec: &FirewallRuleSpec, ssh_ports: &[u16]) -> Option<String> {
    if spec.action.blocks() {
        return None;
    }
    if spec
        .interface
        .as_ref()
        .is_some_and(|i| i.as_str() == TAILSCALE_INTERFACE)
    {
        return Some(format!("keeps tailnet access ({TAILSCALE_INTERFACE})"));
    }
    let tailnet = spec.source.is_some_and(|s| {
        TAILNET_RANGES
            .iter()
            .filter_map(|r| Cidr::parse(r).ok())
            .any(|r| r.overlaps(&s))
    });
    if tailnet {
        return Some("keeps tailnet access (tailnet source)".to_string());
    }
    ssh_ports
        .iter()
        .find(|p| spec.covers_tcp_port(**p))
        .map(|p| format!("keeps SSH reachable (port {p}/tcp)"))
}

fn family_of(spec: Option<&FirewallRuleSpec>, table_family: &str) -> IpFamily {
    match spec {
        Some(s) if s.source.is_some() => s.family(),
        _ => match table_family {
            "ip" => IpFamily::V4,
            "ip6" => IpFamily::V6,
            _ => IpFamily::Both,
        },
    }
}

/// Read the firewall (no lock taken here; callers hold it).
pub fn read(ctx: &Ctx) -> Read {
    let (ssh_ports, ssh_source) = ssh::detect(ctx);
    let mut status = FirewallStatus::unavailable(ModuleState::Unavailable, "");
    status.detail = None;
    status.ssh_ports = ssh_ports.clone();
    status.ssh_port_source = ssh_source;
    let mut out = Read {
        status: status.clone(),
        ufw_rules: Vec::new(),
        ufw_show_added: String::new(),
        ruleset: None,
    };

    // UFW.
    let mut ufw_present = false;
    let mut restricted: Option<String> = None;
    let mut ufw_state = None;
    // A UFW host whose `ufw status` fails (xtables lock, iptables error,
    // timeout, refusal) never falls back to nft: iptables-nft answers
    // `nft -j list ruleset` there, and a change would create a table UFW
    // does not know (P3R2-M3).
    let mut ufw_failed: Option<String> = None;
    match ufw(ctx, &tool::argv(["status", "verbose"])) {
        Ok(o) if o.ok() => {
            ufw_present = true;
            ufw_state = Some(ufw::parse_status(&o.stdout));
        }
        Ok(o) => {
            ufw_present = true;
            if denied_text(&o) {
                restricted = Some(format!("ufw: {}", o.why()));
            }
            ufw_failed = Some(format!("ufw status failed: {}", o.why()));
        }
        Err(ToolError::Missing(_)) => {}
        Err(ToolError::Denied(m)) => {
            ufw_present = true;
            ufw_failed = Some(format!("ufw status failed: {m}"));
            restricted = Some(m);
        }
        Err(e) => {
            ufw_present = true;
            ufw_failed = Some(format!("ufw status failed: {e}"));
            out.status.warnings.push(format!("ufw status: {e}"));
        }
    }
    // nftables.
    let mut nft_present = false;
    match nft(ctx, &tool::argv(["-j", "list", "ruleset"])) {
        Ok(o) if o.ok() => {
            nft_present = true;
            match nft::parse_ruleset(&o.stdout) {
                Ok(rs) => out.ruleset = Some(rs),
                Err(e) => out.status.warnings.push(e),
            }
        }
        Ok(o) => {
            nft_present = true;
            if denied_text(&o) && restricted.is_none() && ufw_state.is_none() {
                restricted = Some(format!("nft: {}", o.why()));
            }
        }
        Err(ToolError::Missing(_)) => {}
        Err(ToolError::Denied(m)) => {
            nft_present = true;
            if restricted.is_none() && ufw_state.is_none() {
                restricted = Some(m);
            }
        }
        Err(e) => {
            nft_present = true;
            out.status.warnings.push(format!("nft list ruleset: {e}"));
        }
    }
    if let Some(rs) = &out.ruleset {
        out.status.nft_tables = rs.tables.iter().map(|(f, n)| format!("{f} {n}")).collect();
        out.status.docker_chains = rs.docker_chains();
    }

    let ufw_active = ufw_state.as_ref().is_some_and(|s| s.active);
    if ufw_active {
        let st = ufw_state.clone().unwrap_or(ufw::UfwStatus {
            active: true,
            default_incoming: None,
        });
        out.status.state = ModuleState::Available;
        out.status.backend = FirewallBackend::Ufw;
        out.status.active = true;
        out.status.default_incoming = st.default_incoming;
        out.status.chains = vec![FirewallChain {
            id: "ufw".into(),
            policy: st.default_incoming.unwrap_or(FirewallPolicy::Allow),
            managed: false,
        }];
        match ufw(ctx, &tool::argv(["show", "added"])) {
            Ok(o) if o.ok() => {
                out.ufw_show_added = o.stdout.clone();
                out.ufw_rules = ufw::parse_show_added(&o.stdout);
            }
            Ok(o) => out.status.warnings.push(format!("ufw show added: {}", o.why())),
            Err(e) => out.status.warnings.push(format!("ufw show added: {e}")),
        }
        for (n, r) in out.ufw_rules.iter().enumerate() {
            let pos = u32::try_from(n + 1).unwrap_or(u32::MAX);
            out.status.rules.push(FirewallRule {
                id: format!("ufw:{pos}"),
                chain: "ufw".into(),
                position: pos,
                family: family_of(r.spec.as_ref(), "inet"),
                raw: r.line.clone(),
                managed: r.managed(),
                protected_reason: r.spec.as_ref().and_then(|s| access_reason(s, &ssh_ports)),
                spec: r.spec.clone(),
            });
        }
    } else if let Some(rs) = out.ruleset.clone().filter(|_| ufw_failed.is_none()) {
        out.status.state = ModuleState::Available;
        out.status.backend = FirewallBackend::Nftables;
        let mut any_drop = false;
        for c in rs.input_chains() {
            let managed = c.family == NFT_MANAGED_FAMILY && c.table == NFT_MANAGED_TABLE;
            let policy = if c.policy.as_deref() == Some("drop") {
                any_drop = true;
                FirewallPolicy::Deny
            } else {
                FirewallPolicy::Allow
            };
            let chain_id = format!("nft:{}:{}:{}", c.family, c.table, c.name);
            out.status.chains.push(FirewallChain {
                id: chain_id.clone(),
                policy,
                managed,
            });
            for (n, r) in rs
                .rules
                .iter()
                .filter(|r| r.family == c.family && r.table == c.table && r.chain == c.name)
                .enumerate()
            {
                let pos = u32::try_from(n + 1).unwrap_or(u32::MAX);
                let preamble = managed && r.comment.as_deref() == Some(nft::PREAMBLE_COMMENT);
                let protected_reason = if preamble {
                    Some("Crabeye's lockout preamble (loopback, established, tailnet, SSH)".to_string())
                } else {
                    r.spec.as_ref().and_then(|s| access_reason(s, &ssh_ports))
                };
                out.status.rules.push(FirewallRule {
                    id: format!("{chain_id}:{}", r.handle),
                    chain: chain_id.clone(),
                    position: pos,
                    family: family_of(r.spec.as_ref(), &r.family),
                    raw: r.raw.clone(),
                    managed: managed && !preamble && r.comment.as_deref().is_some_and(|c| c.starts_with(UFW_MANAGED_COMMENT_PREFIX)),
                    protected_reason,
                    spec: r.spec.clone(),
                });
            }
        }
        out.status.active = any_drop || !out.status.rules.is_empty();
        out.status.default_incoming = if out.status.chains.is_empty() {
            None
        } else if any_drop {
            Some(FirewallPolicy::Deny)
        } else {
            Some(FirewallPolicy::Allow)
        };
    } else if let Some(why) = restricted {
        let mut st = FirewallStatus::unavailable(ModuleState::Restricted, why);
        st.ssh_ports = ssh_ports;
        st.ssh_port_source = ssh_source;
        out.status = st;
        return out;
    } else {
        out.status.state = ModuleState::Unavailable;
        out.status.detail = Some(if let Some(why) = ufw_failed {
            why
        } else if ufw_present {
            "UFW is installed but inactive and nft is not installed".to_string()
        } else if nft_present {
            "nft could not list the ruleset".to_string()
        } else {
            "neither ufw nor nft is installed".to_string()
        });
    }
    out.status.unparsed_rules =
        u32::try_from(out.status.rules.iter().filter(|r| r.spec.is_none()).count()).unwrap_or(u32::MAX);
    if !out.status.active {
        out.status.warnings.push("no firewall filters incoming traffic".into());
    } else if out.status.docker_chains {
        out.status.warnings.push(
            "Docker-published ports go through Docker's own iptables rules (DNAT, FORWARD), past the input rules"
                .into(),
        );
    }
    out.status.pending = pending_records(ctx).into_iter().next().map(|p| fresh(p, ctx.now_ms()));
    out
}

/// `(state, detail, backend)` for `Probe`.
pub fn probe(ctx: &Ctx) -> (ModuleState, Option<String>, FirewallBackend) {
    let r = read(ctx);
    (r.status.state, r.status.detail, r.status.backend)
}

pub fn status(ctx: &Ctx) -> FirewallStatus {
    read(ctx).status
}

// ---- state directory -------------------------------------------------------

fn state_dir(ctx: &Ctx) -> PathBuf {
    ctx.path(SEC_STATE_DIR)
}

fn pending_dir(ctx: &Ctx) -> PathBuf {
    state_dir(ctx).join("pending")
}

fn resolved_dir(ctx: &Ctx) -> PathBuf {
    state_dir(ctx).join("resolved")
}

fn mkdir_private(path: &Path) -> std::io::Result<()> {
    std::fs::DirBuilder::new().recursive(true).mode(0o700).create(path)
}

/// Create the state directories (0700) and check them: each must be a real
/// directory (no symlink) owned by the helper's effective user and writable
/// by nobody else. The helper restores snapshots from here as root, so a
/// directory another user can write (one `StateDirectory=` made for the
/// agent's user, say) could hold forged snapshots: refused (fail closed).
pub fn ensure_state_dirs(ctx: &Ctx) -> Result<PathBuf, HelperFailure> {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    let dir = state_dir(ctx);
    let euid = nix::unistd::geteuid().as_raw();
    for d in [dir.clone(), pending_dir(ctx), resolved_dir(ctx)] {
        mkdir_private(&d).map_err(|e| err(HelperErrorKind::Failed, format!("{}: {e}", d.display())))?;
        let meta = std::fs::symlink_metadata(&d)
            .map_err(|e| err(HelperErrorKind::Failed, format!("{}: {e}", d.display())))?;
        if !meta.is_dir() || meta.uid() != euid || meta.permissions().mode() & 0o022 != 0 {
            return Err(err(
                HelperErrorKind::Failed,
                format!(
                    "state directory {} must be a directory owned by uid {euid} that no other user can write (install -d -m 0700 -o root -g root {SEC_STATE_DIR}); refusing to use it",
                    d.display()
                ),
            ));
        }
    }
    Ok(dir)
}

fn fsync_dir(dir: &Path) -> std::io::Result<()> {
    std::fs::File::open(dir)?.sync_all()
}

fn write_synced(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let mut f = std::fs::File::create(path)?;
    f.write_all(bytes)?;
    f.sync_all()
}

/// Put `bytes` into `path` for a restore. Identical content is left alone
/// (no write at all). Otherwise temp file + rename in the same directory;
/// where the directory is read-only or the file is a bind mount (the agent's
/// systemd sandbox: `ProtectSystem=strict` with `ReadWritePaths=` naming only
/// the file, P3-B2) the file is rewritten in place (open without following a
/// symlink, write, truncate, fsync), as `ufw` itself writes it.
pub fn replace_file(path: &Path, bytes: &[u8], mode: u32) -> std::io::Result<()> {
    use std::io::ErrorKind;
    use std::os::unix::fs::OpenOptionsExt;
    if std::fs::symlink_metadata(path).is_ok_and(|m| m.file_type().is_symlink()) {
        return Err(std::io::Error::other(format!("{} is a symlink; refusing to follow it", path.display())));
    }
    if std::fs::read(path).is_ok_and(|cur| cur == bytes) {
        return Ok(());
    }
    match atomic_write(path, bytes, mode) {
        Ok(()) => Ok(()),
        Err(e)
            if path.exists()
                && matches!(
                    e.kind(),
                    ErrorKind::PermissionDenied
                        | ErrorKind::ReadOnlyFilesystem
                        | ErrorKind::ResourceBusy
                        | ErrorKind::CrossesDevices
                ) =>
        {
            let mut f = std::fs::OpenOptions::new()
                .write(true)
                .custom_flags(nix::libc::O_NOFOLLOW)
                .open(path)?;
            f.write_all(bytes)?;
            f.set_len(u64::try_from(bytes.len()).unwrap_or(u64::MAX))?;
            f.sync_all()
        }
        Err(e) => Err(e),
    }
}

fn io_fail(what: &str) -> impl Fn(std::io::Error) -> HelperFailure + '_ {
    move |e| err(HelperErrorKind::Failed, format!("{what}: {e}"))
}

/// A pending directory's record as read back.
#[derive(Debug, Clone)]
enum Slot {
    /// `record.json` parsed.
    Record(PendingFirewallChange),
    /// `record.json` exists but does not parse (P3-M3: fail closed). It was
    /// written after the complete snapshot, so the change may be applied:
    /// it is pending with its time up, rolled back from its snapshot.
    Damaged(PendingFirewallChange),
    /// No `record.json`: the run that made the directory stopped before the
    /// record (written before anything changes), so nothing was applied.
    Empty,
}

impl Slot {
    fn pending(&self) -> Option<&PendingFirewallChange> {
        match self {
            Slot::Record(p) | Slot::Damaged(p) => Some(p),
            Slot::Empty => None,
        }
    }
}

const RECORD: &str = "record.json";
/// The requested change, written before the snapshot (names a damaged record's change).
const CHANGE: &str = "change.json";

/// The backend a snapshot directory was taken for (a damaged record's).
fn snapshot_backend(dir: &Path) -> FirewallBackend {
    if dir.join(SNAP_NFT).exists() || dir.join(SNAP_NFT_ABSENT).exists() {
        FirewallBackend::Nftables
    } else if dir.join(SNAP_SHOW).exists() {
        FirewallBackend::Ufw
    } else {
        FirewallBackend::None
    }
}

fn read_slot(dir: &Path, id: &ChangeId) -> Slot {
    match std::fs::read(dir.join(RECORD)) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Slot::Empty,
        Ok(bytes) => match serde_json::from_slice::<PendingFirewallChange>(&bytes) {
            Ok(rec) if &rec.change_id == id => Slot::Record(rec),
            _ => Slot::Damaged(damaged_record(dir, id)),
        },
        Err(_) => Slot::Damaged(damaged_record(dir, id)),
    }
}

fn damaged_record(dir: &Path, id: &ChangeId) -> PendingFirewallChange {
    let change = std::fs::read(dir.join(CHANGE))
        .ok()
        .and_then(|b| serde_json::from_slice::<FirewallChange>(&b).ok())
        .unwrap_or(FirewallChange::SetDefaultIncoming { policy: FirewallPolicy::Allow });
    PendingFirewallChange {
        change_id: id.clone(),
        change,
        backend: snapshot_backend(dir),
        applied_at_unix_ms: 0,
        deadline_unix_ms: 0,
        timeout_ms: 0,
        remaining_ms: 0,
    }
}

/// Every pending directory with a parseable id, read only (no lock needed).
fn slots(ctx: &Ctx) -> Vec<(PathBuf, ChangeId, Slot)> {
    let Ok(rd) = std::fs::read_dir(pending_dir(ctx)) else {
        return Vec::new();
    };
    rd.filter_map(Result::ok)
        .filter(|e| e.file_type().is_ok_and(|t| t.is_dir()))
        .filter_map(|e| {
            let id = ChangeId::parse(&e.file_name().to_string_lossy()).ok()?;
            let path = e.path();
            let slot = read_slot(&path, &id);
            Some((path, id, slot))
        })
        .collect()
}

/// Every pending change (damaged records included, as expired), oldest
/// first. A directory whose resolution exists is the leftover of a crash
/// after the resolution was written (no longer pending).
pub fn pending_records(ctx: &Ctx) -> Vec<PendingFirewallChange> {
    let mut out: Vec<PendingFirewallChange> = slots(ctx)
        .into_iter()
        .filter(|(_, id, _)| !resolved_dir(ctx).join(format!("{id}.json")).exists())
        .filter_map(|(_, _, slot)| slot.pending().cloned())
        .collect();
    out.sort_by_key(|p| p.applied_at_unix_ms);
    out
}

/// Under the state lock: remove what a crashed run left behind and nothing
/// else: directories whose resolution exists, and directories without a
/// record (nothing was applied before the record).
pub fn tidy(ctx: &Ctx) {
    for (path, id, slot) in slots(ctx) {
        let resolved = resolved_dir(ctx).join(format!("{id}.json")).exists();
        if resolved || matches!(slot, Slot::Empty) {
            let _ = std::fs::remove_dir_all(&path);
        }
    }
}

fn fresh(mut p: PendingFirewallChange, now: i64) -> PendingFirewallChange {
    p.remaining_ms = u64::try_from(p.deadline_unix_ms.saturating_sub(now).max(0)).unwrap_or(0);
    p
}

fn load_slot(ctx: &Ctx, id: &ChangeId) -> Slot {
    let dir = pending_dir(ctx).join(id.as_str());
    if !dir.is_dir() || resolved_dir(ctx).join(format!("{id}.json")).exists() {
        return Slot::Empty;
    }
    read_slot(&dir, id)
}

fn load_resolution(ctx: &Ctx, id: &ChangeId) -> Option<FirewallChangeResolution> {
    let text = std::fs::read_to_string(resolved_dir(ctx).join(format!("{id}.json"))).ok()?;
    serde_json::from_str(&text).ok()
}

fn resolutions(ctx: &Ctx) -> Vec<FirewallChangeResolution> {
    let Ok(rd) = std::fs::read_dir(resolved_dir(ctx)) else {
        return Vec::new();
    };
    let mut out: Vec<FirewallChangeResolution> = rd
        .filter_map(Result::ok)
        .filter_map(|e| serde_json::from_str(&std::fs::read_to_string(e.path()).ok()?).ok())
        .collect();
    out.sort_by_key(|r| r.finished_at_ms);
    out
}

fn write_resolution(ctx: &Ctx, r: &FirewallChangeResolution) -> Result<(), HelperFailure> {
    let dir = resolved_dir(ctx);
    let text = serde_json::to_vec(r).map_err(|e| err(HelperErrorKind::Failed, e.to_string()))?;
    atomic_write(&dir.join(format!("{}.json", r.change_id)), &text, 0o600)
        .map_err(io_fail("writing the resolution"))
}

// ---- snapshot and restore --------------------------------------------------

/// Where UFW keeps its default policies (`DEFAULT_INPUT_POLICY`).
pub const UFW_DEFAULTS_PATH: &str = "/etc/default/ufw";

const SNAP_USER: &str = "ufw-user.rules";
const SNAP_DEFAULTS: &str = "ufw-defaults";
const SNAP_USER6: &str = "ufw-user6.rules";
const SNAP_SHOW: &str = "ufw-show-added.txt";
const SNAP_NFT: &str = "nft-table.nft";
const SNAP_NFT_ABSENT: &str = "nft-absent";
/// Suffix of the marker that says a snapshotted file did not exist.
const ABSENT: &str = ".absent";

fn take_snapshot(ctx: &Ctx, backend: FirewallBackend, dir: &Path, read: &Read) -> Result<(), HelperFailure> {
    match backend {
        FirewallBackend::Ufw => {
            for (sys, name) in [
                (UFW_USER_RULES_PATH, SNAP_USER),
                (UFW_USER6_RULES_PATH, SNAP_USER6),
                (UFW_DEFAULTS_PATH, SNAP_DEFAULTS),
            ] {
                match std::fs::read(ctx.path(sys)) {
                    Ok(bytes) => write_synced(&dir.join(name), &bytes).map_err(io_fail("snapshot"))?,
                    // An explicit marker: a lost snapshot file must never read
                    // as "the file did not exist" (the restore would delete it).
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                        write_synced(&dir.join(format!("{name}{ABSENT}")), b"").map_err(io_fail("snapshot"))?
                    }
                    Err(e) => return Err(err(HelperErrorKind::Failed, format!("snapshot of {sys}: {e}"))),
                }
            }
            write_synced(&dir.join(SNAP_SHOW), read.ufw_show_added.as_bytes()).map_err(io_fail("snapshot"))?;
        }
        FirewallBackend::Nftables => {
            let o = nft(ctx, &tool::argv(["list", "table", NFT_MANAGED_FAMILY, NFT_MANAGED_TABLE]))
                .map_err(tool_failure)?;
            if o.ok() {
                write_synced(&dir.join(SNAP_NFT), o.stdout.as_bytes()).map_err(io_fail("snapshot"))?;
            } else if o.stderr.contains(NFT_ABSENT) || o.stdout.contains(NFT_ABSENT) {
                write_synced(&dir.join(SNAP_NFT_ABSENT), b"").map_err(io_fail("snapshot"))?;
            } else {
                return Err(err(HelperErrorKind::Failed, format!("snapshot of the managed table: {}", o.why())));
            }
        }
        FirewallBackend::None => {
            return Err(err(HelperErrorKind::Unavailable, "no firewall backend to change"))
        }
    }
    fsync_dir(dir).map_err(io_fail("snapshot"))
}

fn rule_lines(text: &str) -> Vec<String> {
    ufw::parse_show_added(text).into_iter().map(|r| r.line).collect()
}

/// Put the snapshot in `dir` back and check that it took.
pub fn restore(ctx: &Ctx, backend: FirewallBackend, dir: &Path) -> Result<(), String> {
    match backend {
        FirewallBackend::Ufw => {
            // Check the whole snapshot before touching anything.
            if !dir.join(SNAP_SHOW).is_file() {
                return Err("the snapshot is incomplete (ufw-show-added.txt is missing); nothing restored".into());
            }
            let mut plan: Vec<(&str, PathBuf, Option<Vec<u8>>)> = Vec::new();
            for (sys, name) in [
                (UFW_USER_RULES_PATH, SNAP_USER),
                (UFW_USER6_RULES_PATH, SNAP_USER6),
                (UFW_DEFAULTS_PATH, SNAP_DEFAULTS),
            ] {
                let content = match std::fs::read(dir.join(name)) {
                    Ok(bytes) => Some(bytes),
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                        if !dir.join(format!("{name}{ABSENT}")).exists() {
                            return Err(format!(
                                "the snapshot of {sys} is missing (and was not recorded as absent); nothing restored"
                            ));
                        }
                        None
                    }
                    Err(e) => return Err(format!("reading the snapshot of {sys}: {e}")),
                };
                plan.push((sys, ctx.path(sys), content));
            }
            for (sys, target, content) in &plan {
                let mode = if *sys == UFW_DEFAULTS_PATH { 0o644 } else { 0o640 };
                match content {
                    Some(bytes) => replace_file(target, bytes, mode).map_err(|e| format!("restoring {sys}: {e}"))?,
                    None => match std::fs::remove_file(target) {
                        Ok(()) => {}
                        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                        Err(e) => return Err(format!("removing {sys}: {e}")),
                    },
                }
            }
            ctx.crash_point("restore:files");
            let o = ufw(ctx, &tool::argv(["reload"])).map_err(|e| e.to_string())?;
            if !o.ok() {
                return Err(format!("ufw reload failed: {}", o.why()));
            }
            ctx.crash_point("restore:reloaded");
            let saved = std::fs::read_to_string(dir.join(SNAP_SHOW)).unwrap_or_default();
            let now = ufw(ctx, &tool::argv(["show", "added"])).map_err(|e| e.to_string())?;
            if !now.ok() || rule_lines(&now.stdout) != rule_lines(&saved) {
                return Err("after the restore, UFW's rules differ from the snapshot".into());
            }
            // The default policy is part of the snapshot too.
            let want = plan
                .iter()
                .find(|(sys, _, _)| *sys == UFW_DEFAULTS_PATH)
                .and_then(|(_, _, c)| c.as_deref())
                .and_then(|b| ufw::defaults_input_policy(&String::from_utf8_lossy(b)));
            if let Some(want) = want {
                let st = ufw(ctx, &tool::argv(["status", "verbose"])).map_err(|e| e.to_string())?;
                let got = ufw::parse_status(&st.stdout).default_incoming;
                if st.ok() && got.is_some() && got != Some(want) {
                    return Err(format!(
                        "after the restore, UFW's default incoming policy is {got:?}, the snapshot says {want:?}"
                    ));
                }
            }
            Ok(())
        }
        FirewallBackend::Nftables => {
            let saved = std::fs::read_to_string(dir.join(SNAP_NFT)).ok();
            if saved.is_none() && !dir.join(SNAP_NFT_ABSENT).exists() {
                return Err("the snapshot of the managed table is missing".into());
            }
            let file = dir.join("restore.nft");
            write_synced(&file, nft::restore_text(saved.as_deref()).as_bytes())
                .map_err(|e| format!("writing restore.nft: {e}"))?;
            let path = file.to_string_lossy().into_owned();
            ctx.crash_point("restore:files");
            let o = nft(ctx, &tool::argv(["-f", path.as_str()])).map_err(|e| e.to_string())?;
            if !o.ok() {
                return Err(format!("nft -f restore.nft failed: {}", o.why()));
            }
            ctx.crash_point("restore:reloaded");
            let now = nft(ctx, &tool::argv(["list", "table", NFT_MANAGED_FAMILY, NFT_MANAGED_TABLE]))
                .map_err(|e| e.to_string())?;
            let same = match &saved {
                Some(t) => now.ok() && now.stdout == *t,
                None => !now.ok(),
            };
            if !same {
                return Err("after the restore, the managed table differs from the snapshot".into());
            }
            Ok(())
        }
        FirewallBackend::None => Err("no firewall backend".into()),
    }
}

// ---- apply -----------------------------------------------------------------

fn apply_change(ctx: &Ctx, r: &Read, change: &FirewallChange, id: &ChangeId, dir: &Path) -> Result<(), String> {
    match r.status.backend {
        FirewallBackend::Ufw => {
            let argv = match change {
                FirewallChange::AddRule { rule } => ufw::add_argv(rule, id.as_str()),
                FirewallChange::DeleteRule { rule_id, rule } => {
                    let n: usize = rule_id
                        .strip_prefix("ufw:")
                        .and_then(|n| n.parse().ok())
                        .ok_or_else(|| format!("{rule_id} is not a UFW rule id"))?;
                    let current = r
                        .ufw_rules
                        .get(n.wrapping_sub(1))
                        .ok_or_else(|| format!("rule {rule_id} no longer exists"))?;
                    ufw::delete_argv(rule, current.comment.as_deref())
                }
                FirewallChange::SetDefaultIncoming { policy } => ufw::default_argv(*policy),
            };
            let o = ufw(ctx, &argv).map_err(|e| e.to_string())?;
            if !o.ok() {
                return Err(format!("ufw {} failed: {}", argv.join(" "), o.why()));
            }
            Ok(())
        }
        FirewallBackend::Nftables => {
            let rs = r.ruleset.clone().unwrap_or_default();
            let (current, mut policy) = nft::managed_state(&rs);
            let mut rules: Vec<(Option<u64>, nft::ManagedRule)> =
                current.into_iter().map(|(h, m)| (Some(h), m)).collect();
            match change {
                FirewallChange::AddRule { rule } => {
                    let m = nft::ManagedRule {
                        spec: rule.clone(),
                        comment: format!("{UFW_MANAGED_COMMENT_PREFIX}{id}"),
                    };
                    if rule.action.blocks() {
                        rules.insert(0, (None, m));
                    } else {
                        rules.push((None, m));
                    }
                }
                FirewallChange::DeleteRule { rule_id, .. } => {
                    let prefix = format!("nft:{NFT_MANAGED_FAMILY}:{NFT_MANAGED_TABLE}:{}:", nft::MANAGED_CHAIN);
                    let handle: u64 = rule_id
                        .strip_prefix(&prefix)
                        .and_then(|h| h.parse().ok())
                        .ok_or_else(|| format!("{rule_id} is not a rule of Crabeye's table"))?;
                    let before = rules.len();
                    rules.retain(|(h, _)| *h != Some(handle));
                    if rules.len() == before {
                        return Err(format!("rule {rule_id} no longer exists"));
                    }
                }
                FirewallChange::SetDefaultIncoming { policy: p } => policy = *p,
            }
            let list: Vec<nft::ManagedRule> = rules.into_iter().map(|(_, m)| m).collect();
            let ssh = if r.status.ssh_ports.is_empty() { vec![22] } else { r.status.ssh_ports.clone() };
            let text = nft::render_table(&list, policy, &ssh)?;
            let file = dir.join("apply.nft");
            write_synced(&file, text.as_bytes()).map_err(|e| format!("writing apply.nft: {e}"))?;
            let path = file.to_string_lossy().into_owned();
            let check = nft(ctx, &tool::argv(["-c", "-f", path.as_str()])).map_err(|e| e.to_string())?;
            if !check.ok() {
                return Err(format!("nft -c rejected the managed table: {}", check.why()));
            }
            let o = nft(ctx, &tool::argv(["-f", path.as_str()])).map_err(|e| e.to_string())?;
            if !o.ok() {
                return Err(format!("nft -f failed: {}", o.why()));
            }
            Ok(())
        }
        FirewallBackend::None => Err("no firewall backend".into()),
    }
}

fn verify(ctx: &Ctx, before: &Read, change: &FirewallChange, id: &ChangeId) -> Result<(), String> {
    let after = read(ctx);
    let comment = format!("{UFW_MANAGED_COMMENT_PREFIX}{id}");
    let ok = match (before.status.backend, change) {
        (FirewallBackend::Ufw, FirewallChange::AddRule { .. }) => {
            after.ufw_rules.iter().any(|r| r.comment.as_deref() == Some(comment.as_str()))
        }
        (FirewallBackend::Ufw, FirewallChange::DeleteRule { rule_id, rule }) => {
            let n: usize = rule_id.strip_prefix("ufw:").and_then(|n| n.parse().ok()).unwrap_or(0);
            let old = before.ufw_rules.get(n.wrapping_sub(1)).map(|r| r.comment.clone());
            !after
                .ufw_rules
                .iter()
                .any(|r| r.spec.as_ref() == Some(rule) && Some(r.comment.clone()) == old)
        }
        (FirewallBackend::Nftables, FirewallChange::AddRule { .. }) => after
            .ruleset
            .as_ref()
            .is_some_and(|rs| rs.rules.iter().any(|r| r.table == NFT_MANAGED_TABLE && r.comment.as_deref() == Some(comment.as_str()))),
        (FirewallBackend::Nftables, FirewallChange::DeleteRule { rule_id, .. }) => {
            // By the rule's `crabeye:<id>` comment, not its handle: applying
            // recreates the table, so every handle is renumbered (P3R2-M2).
            let handle = rule_id.rsplit(':').next().and_then(|h| h.parse::<u64>().ok());
            let old_comment = before.ruleset.as_ref().and_then(|rs| {
                rs.rules
                    .iter()
                    .find(|r| r.table == NFT_MANAGED_TABLE && Some(r.handle) == handle)
                    .and_then(|r| r.comment.clone())
            });
            match old_comment {
                Some(c) => !after
                    .ruleset
                    .as_ref()
                    .is_some_and(|rs| rs.rules.iter().any(|r| r.table == NFT_MANAGED_TABLE && r.comment.as_deref() == Some(c.as_str()))),
                None => false,
            }
        }
        (FirewallBackend::Ufw, FirewallChange::SetDefaultIncoming { policy }) => {
            after.status.default_incoming == Some(*policy)
        }
        (FirewallBackend::Nftables, FirewallChange::SetDefaultIncoming { policy }) => {
            let (_, p) = nft::managed_state(&after.ruleset.unwrap_or_default());
            p.blocks() == policy.blocks()
        }
        (FirewallBackend::None, _) => false,
    };
    if ok {
        Ok(())
    } else {
        Err("the change is not visible after applying it".into())
    }
}

fn resolution(change_id: &ChangeId, change: &FirewallChange, outcome: FirewallChangeOutcome, message: String, now: i64) -> FirewallChangeResolution {
    FirewallChangeResolution {
        change_id: change_id.clone(),
        change: change.clone(),
        outcome,
        message,
        finished_at_ms: now,
    }
}

pub fn apply(
    ctx: &Ctx,
    id: &ChangeId,
    change: &FirewallChange,
    protected: &ProtectedIps,
    timeout_ms: u64,
    extra_ssh_ports: &[u16],
) -> Result<HelperResult, HelperFailure> {
    if !(MIN_TIMEOUT_MS..=MAX_TIMEOUT_MS).contains(&timeout_ms) {
        return Err(err(
            HelperErrorKind::Invalid,
            format!("timeout_ms must be {MIN_TIMEOUT_MS}..={MAX_TIMEOUT_MS}"),
        ));
    }
    if extra_ssh_ports.len() > MAX_EXTRA_SSH_PORTS || extra_ssh_ports.contains(&0) {
        return Err(err(
            HelperErrorKind::Invalid,
            format!("extra_ssh_ports: at most {MAX_EXTRA_SSH_PORTS} ports, none 0"),
        ));
    }
    if let FirewallChange::AddRule { rule } = change {
        rule.validate()
            .map_err(|e| err(HelperErrorKind::Invalid, e.to_string()))?;
    }
    ensure_state_dirs(ctx)?;
    // The forward part (read, snapshot, change, verify) ends early enough to
    // leave time for a restore inside this run (P3-M4): a change never starts
    // when it could not be undone before the helper's deadline.
    let reserve = Duration::from_millis(SEC_HELPER_RESTORE_RESERVE_MS).min(ctx.time_left() / 2);
    let full = ctx;
    let fwd = ctx.with_deadline(ctx.deadline.checked_sub(reserve).unwrap_or(ctx.deadline));
    let ctx = &fwd;
    let mut r = read(ctx);
    if ctx.out_of_time() {
        return Err(err(HelperErrorKind::Failed, NO_TIME));
    }
    // The agent's ports only add to the helper's own (guard + nft preamble).
    for p in extra_ssh_ports {
        if !r.status.ssh_ports.contains(p) {
            r.status.ssh_ports.push(*p);
        }
    }
    match r.status.state {
        ModuleState::Available => {}
        ModuleState::Restricted => {
            return Err(err(HelperErrorKind::Restricted, r.status.detail.clone().unwrap_or_default()))
        }
        ModuleState::Unavailable => {
            return Err(err(
                HelperErrorKind::Unavailable,
                r.status.detail.clone().unwrap_or_else(|| "no firewall backend".into()),
            ))
        }
    }
    if r.status.backend == FirewallBackend::None {
        return Err(err(HelperErrorKind::Unavailable, "no firewall backend (install ufw or nftables)"));
    }
    if let Some(why) = firewall_change_refusal(change, &r.status, protected) {
        return Err(err(HelperErrorKind::Denied, why));
    }
    let dir = pending_dir(ctx).join(id.as_str());
    if dir.exists() || load_resolution(ctx, id).is_some() {
        return Err(err(HelperErrorKind::Invalid, format!("change id {id} was already used")));
    }
    mkdir_private(&dir).map_err(io_fail("pending directory"))?;
    ctx.crash_point("apply:dir");
    let change_text = serde_json::to_vec(change).map_err(|e| err(HelperErrorKind::Failed, e.to_string()))?;
    if let Err(e) = atomic_write(&dir.join(CHANGE), &change_text, 0o600) {
        let _ = std::fs::remove_dir_all(&dir);
        return Err(io_fail("pending directory")(e));
    }
    if let Err(e) = take_snapshot(ctx, r.status.backend, &dir, &r) {
        let _ = std::fs::remove_dir_all(&dir);
        return Err(e);
    }
    ctx.crash_point("apply:snapshot");
    let now = ctx.now_ms();
    let timeout = i64::try_from(timeout_ms).unwrap_or(i64::MAX);
    let mut record = PendingFirewallChange {
        change_id: id.clone(),
        change: change.clone(),
        backend: r.status.backend,
        applied_at_unix_ms: now,
        deadline_unix_ms: now.saturating_add(timeout),
        timeout_ms,
        remaining_ms: timeout_ms,
    };
    // Atomic (temp -> fsync -> rename -> fsync dir), P3-M3: record.json is
    // always the previous or the new record, never a torn one.
    let write_record = |rec: &PendingFirewallChange, step: &str| -> Result<(), HelperFailure> {
        let text = serde_json::to_vec(rec).map_err(|e| err(HelperErrorKind::Failed, e.to_string()))?;
        atomic_write_with(&dir.join(RECORD), &text, 0o600, |tmp, target| {
            ctx.crash_point(step);
            tmp.persist(target).map(|_| ()).map_err(|e| e.error)
        })
        .map_err(io_fail("pending record"))
    };
    if let Err(e) = write_record(&record, "record1:write") {
        let _ = std::fs::remove_dir_all(&dir);
        return Err(e);
    }
    let _ = fsync_dir(&pending_dir(ctx));
    ctx.crash_point("apply:record");
    if ctx.out_of_time() {
        // Nothing changed yet: the record and snapshot go.
        let _ = std::fs::remove_dir_all(&dir);
        return Err(err(HelperErrorKind::Failed, NO_TIME));
    }

    let applied = apply_change(ctx, &r, change, id, &dir).and_then(|()| {
        ctx.crash_point("apply:changed");
        verify(ctx, &r, change, id)
    });
    match applied {
        Ok(()) => {
            ctx.crash_point("apply:verified");
            let now = ctx.now_ms();
            let mut fresh_record = record.clone();
            fresh_record.applied_at_unix_ms = now;
            fresh_record.deadline_unix_ms = now.saturating_add(timeout);
            // The change is applied: never answer an error now. If the
            // rewrite fails, the first record (an earlier deadline) stands.
            match write_record(&fresh_record, "record2:write") {
                Ok(()) => record = fresh_record,
                Err(e) => eprintln!("crabeye-sec-helper: keeping the first pending record of {id}: {}", e.message),
            }
            Ok(HelperResult::Applied(record))
        }
        Err(why) => match restore(full, r.status.backend, &dir) {
            Ok(()) => {
                let _ = std::fs::remove_dir_all(&dir);
                Ok(HelperResult::Resolved(resolution(
                    id,
                    change,
                    FirewallChangeOutcome::ApplyFailed,
                    format!("apply failed: {why}; previous rules restored"),
                    ctx.now_ms(),
                )))
            }
            Err(e2) => Ok(HelperResult::Resolved(resolution(
                id,
                change,
                FirewallChangeOutcome::RollbackFailed,
                format!("apply failed: {why}; restoring the previous rules also failed: {e2}; manual check needed"),
                ctx.now_ms(),
            ))),
        },
    }
}

fn already_resolved(ctx: &Ctx, id: &ChangeId) -> HelperFailure {
    match load_resolution(ctx, id) {
        Some(r) => err(
            HelperErrorKind::NotFound,
            format!("change {id} was already resolved ({:?}): {}", r.outcome, r.message),
        ),
        None => err(HelperErrorKind::NotFound, format!("no pending firewall change {id}")),
    }
}

pub fn confirm(ctx: &Ctx, id: &ChangeId) -> Result<HelperResult, HelperFailure> {
    let rec = match load_slot(ctx, id) {
        Slot::Record(rec) => rec,
        Slot::Damaged(_) => {
            return Err(err(
                HelperErrorKind::Expired,
                format!("the pending record of change {id} is unreadable: it is rolled back, never kept"),
            ))
        }
        Slot::Empty => return Err(already_resolved(ctx, id)),
    };
    let now = ctx.now_ms();
    if now > rec.deadline_unix_ms.saturating_add(CONFIRM_GRACE_MS) {
        return Err(err(
            HelperErrorKind::Expired,
            format!("too late: the confirmation deadline of change {id} has passed"),
        ));
    }
    let res = resolution(
        id,
        &rec.change,
        FirewallChangeOutcome::Confirmed,
        "confirmed: the change is kept".into(),
        now,
    );
    write_resolution(ctx, &res)?;
    let _ = std::fs::remove_dir_all(pending_dir(ctx).join(id.as_str()));
    Ok(HelperResult::Resolved(res))
}

fn outcome_of(cause: RollbackCause) -> (FirewallChangeOutcome, &'static str) {
    match cause {
        RollbackCause::Timeout => (FirewallChangeOutcome::RolledBackTimeout, "no confirmation before the deadline"),
        RollbackCause::Operator => (FirewallChangeOutcome::RolledBackByOperator, "rolled back by the operator"),
        RollbackCause::HubLost => (FirewallChangeOutcome::RolledBackHubLost, "the agent lost its hub connection"),
        RollbackCause::AgentRestart => (FirewallChangeOutcome::RolledBackAgentRestart, "the agent restarted"),
    }
}

fn roll_back(ctx: &Ctx, slot: &Slot, outcome: FirewallChangeOutcome, why: &str) -> Result<FirewallChangeResolution, HelperFailure> {
    let (rec, damaged) = match slot {
        Slot::Record(r) => (r, false),
        Slot::Damaged(r) => (r, true),
        Slot::Empty => return Err(err(HelperErrorKind::NotFound, "no pending firewall change")),
    };
    let dir = pending_dir(ctx).join(rec.change_id.as_str());
    restore(ctx, rec.backend, &dir)
        .map_err(|e| err(HelperErrorKind::Failed, format!("rollback failed: {e}")))?;
    let note = if damaged { "; its pending record was unreadable, so the snapshot decided" } else { "" };
    let res = resolution(
        &rec.change_id,
        &rec.change,
        outcome,
        format!("rolled back ({why}); previous rules restored{note}"),
        ctx.now_ms(),
    );
    write_resolution(ctx, &res)?;
    ctx.crash_point("rollback:resolved");
    let _ = std::fs::remove_dir_all(&dir);
    Ok(res)
}

pub fn rollback(ctx: &Ctx, id: &ChangeId, cause: RollbackCause) -> Result<HelperResult, HelperFailure> {
    let slot = load_slot(ctx, id);
    if matches!(slot, Slot::Empty) {
        return Err(already_resolved(ctx, id));
    }
    let (outcome, why) = outcome_of(cause);
    roll_back(ctx, &slot, outcome, why).map(HelperResult::Resolved)
}

pub fn pending_list(ctx: &Ctx) -> HelperResult {
    let now = ctx.now_ms();
    HelperResult::PendingList {
        pending: pending_records(ctx).into_iter().map(|p| fresh(p, now)).collect(),
        resolved: resolutions(ctx),
    }
}

pub fn ack(ctx: &Ctx, id: &ChangeId) -> Result<HelperResult, HelperFailure> {
    let path = resolved_dir(ctx).join(format!("{id}.json"));
    match std::fs::remove_file(&path) {
        Ok(()) => Ok(HelperResult::Done {
            message: format!("resolution of {id} acknowledged"),
        }),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(HelperResult::Done {
            message: format!("resolution of {id} was already acknowledged"),
        }),
        Err(e) => Err(err(HelperErrorKind::Failed, format!("{}: {e}", path.display()))),
    }
}

/// Root sweeper: restore every change whose deadline passed more than
/// [`SWEEP_GRACE_MS`] ago (the agent died and did not come back).
pub fn sweep(ctx: &Ctx) -> HelperResult {
    let now = ctx.now_ms();
    tidy(ctx);
    for rec in pending_records(ctx) {
        if now > rec.deadline_unix_ms.saturating_add(SWEEP_GRACE_MS) {
            let slot = load_slot(ctx, &rec.change_id);
            if let Err(e) = roll_back(ctx, &slot, FirewallChangeOutcome::RolledBackBySweeper, "the agent never confirmed it; restored by the sweeper") {
                eprintln!("crabeye-sec-helper --sweep: {}: {}", rec.change_id, e.message);
            }
        }
    }
    pending_list(ctx)
}
