//! The managed Fail2ban whitelist file
//! (`/etc/fail2ban/jail.d/99-crabeye-whitelist.local`). Crabeye edits only
//! this file, only in its own format (header first), and writes it
//! atomically: temp file in the same directory, fsync, rename, fsync the
//! directory. `%(known/ignoreip)s` keeps the user's own `ignoreip`.

use std::collections::BTreeMap;
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;

use tempfile::NamedTempFile;

use crabeye_proto::fail2ban::{
    whitelist_add_refusal, whitelist_remove_refusal, JailName, WhitelistEntry, WhitelistScope,
    MANAGED_WHITELIST_PATH, MAX_WHITELIST_ENTRIES,
};
use crabeye_proto::sec_helper::{HelperErrorKind, HelperResult};
use crabeye_proto::security::{Cidr, ProtectedIps};

use crate::ctx::Ctx;
use crate::fail2ban;
use crate::{err, HelperFailure};

pub const HEADER: &str = "# Managed by Crabeye (crabeye-sec-helper). Do not edit by hand: Crabeye rewrites this file.\n# crabeye-whitelist-version: 1\n";
const KNOWN: &str = "%(known/ignoreip)s";

/// The file text for `entries` (sections sorted, `DEFAULT` first; entries
/// sorted and de-duplicated).
pub fn render(entries: &[WhitelistEntry]) -> String {
    let mut sections: BTreeMap<(u8, String), Vec<Cidr>> = BTreeMap::new();
    for e in entries {
        let key = match &e.scope {
            WhitelistScope::Global => (0, "DEFAULT".to_string()),
            WhitelistScope::Jail { jail } => (1, jail.as_str().to_string()),
        };
        let list = sections.entry(key).or_default();
        if !list.contains(&e.cidr) {
            list.push(e.cidr);
        }
    }
    let mut out = String::from(HEADER);
    for ((_, name), mut list) in sections {
        list.sort_by_key(|c| c.net());
        out.push_str(&format!("\n[{name}]\nignoreip = {KNOWN}"));
        for c in list {
            out.push(' ');
            out.push_str(&c.to_string());
        }
        out.push('\n');
    }
    out
}

/// Parse a file in Crabeye's format (refuses anything else).
pub fn parse(text: &str) -> Result<Vec<WhitelistEntry>, String> {
    let Some(body) = text.strip_prefix(HEADER) else {
        return Err("99-crabeye-whitelist.local exists but is not Crabeye's (header missing); left untouched".into());
    };
    let mut scope: Option<WhitelistScope> = None;
    let mut out = Vec::new();
    for line in body.lines().map(str::trim) {
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some(name) = line.strip_prefix('[').and_then(|l| l.strip_suffix(']')) {
            scope = Some(if name == "DEFAULT" {
                WhitelistScope::Global
            } else {
                WhitelistScope::Jail {
                    jail: JailName::parse(name).map_err(|e| format!("bad section [{name}]: {e}"))?,
                }
            });
            continue;
        }
        let Some(rest) = line.strip_prefix("ignoreip") else {
            return Err(format!("unexpected line in 99-crabeye-whitelist.local: {line}"));
        };
        let Some(scope) = &scope else {
            return Err("ignoreip outside a section in 99-crabeye-whitelist.local".into());
        };
        let rest = rest.trim_start().strip_prefix('=').ok_or("ignoreip line without '='")?;
        let rest = rest.trim().strip_prefix(KNOWN).ok_or("ignoreip line without %(known/ignoreip)s")?;
        for tok in rest.split_whitespace() {
            let cidr = Cidr::parse(tok).map_err(|e| format!("bad entry {tok}: {e}"))?;
            out.push(WhitelistEntry {
                scope: scope.clone(),
                cidr,
            });
        }
    }
    Ok(out)
}

/// The managed file's entries (absent file = none).
pub fn read(ctx: &Ctx) -> Result<Vec<WhitelistEntry>, HelperFailure> {
    let path = ctx.path(MANAGED_WHITELIST_PATH);
    match std::fs::symlink_metadata(&path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(err(HelperErrorKind::Failed, format!("{}: {e}", path.display()))),
        Ok(m) if m.file_type().is_symlink() => {
            return Err(err(
                HelperErrorKind::Failed,
                "99-crabeye-whitelist.local is a symlink; refusing to follow it",
            ))
        }
        Ok(m) if !m.is_file() => {
            return Err(err(HelperErrorKind::Failed, "99-crabeye-whitelist.local is not a regular file"))
        }
        Ok(_) => {}
    }
    let text = std::fs::read_to_string(&path)
        .map_err(|e| err(HelperErrorKind::Failed, format!("{}: {e}", path.display())))?;
    parse(&text).map_err(|m| err(HelperErrorKind::Failed, m))
}

fn fsync_dir(dir: &Path) -> std::io::Result<()> {
    std::fs::File::open(dir)?.sync_all()
}

/// Atomic replace with an injectable final step (tests make it fail).
pub fn atomic_write_with(
    path: &Path,
    bytes: &[u8],
    mode: u32,
    persist: impl FnOnce(NamedTempFile, &Path) -> std::io::Result<()>,
) -> std::io::Result<()> {
    let dir = path
        .parent()
        .ok_or_else(|| std::io::Error::other("target has no parent directory"))?;
    if std::fs::symlink_metadata(path).is_ok_and(|m| m.file_type().is_symlink()) {
        return Err(std::io::Error::other(format!("{} is a symlink; refusing to follow it", path.display())));
    }
    let mut tmp = NamedTempFile::new_in(dir)?;
    tmp.write_all(bytes)?;
    tmp.as_file().sync_all()?;
    tmp.as_file().set_permissions(std::fs::Permissions::from_mode(mode))?;
    persist(tmp, path)?;
    fsync_dir(dir)
}

/// Temp file in the same directory -> fsync -> rename -> fsync the directory.
pub fn atomic_write(path: &Path, bytes: &[u8], mode: u32) -> std::io::Result<()> {
    atomic_write_with(path, bytes, mode, |tmp, target| {
        tmp.persist(target).map(|_| ()).map_err(|e| e.error)
    })
}

fn write(ctx: &Ctx, entries: &[WhitelistEntry]) -> Result<(), HelperFailure> {
    let path = ctx.path(MANAGED_WHITELIST_PATH);
    if let Some(dir) = path.parent() {
        if !dir.exists() {
            if !dir.parent().is_some_and(Path::is_dir) {
                return Err(err(
                    HelperErrorKind::Unavailable,
                    "/etc/fail2ban does not exist (Fail2ban not installed)",
                ));
            }
            std::fs::create_dir(dir)
                .map_err(|e| err(HelperErrorKind::Failed, format!("{}: {e}", dir.display())))?;
        }
    }
    atomic_write(&path, render(entries).as_bytes(), 0o644)
        .map_err(|e| err(HelperErrorKind::Failed, format!("writing {}: {e}", path.display())))
}

fn check_version(ctx: &Ctx) -> Result<(), HelperFailure> {
    if let Some((major, minor)) = fail2ban::version(ctx).as_deref().and_then(fail2ban::parse_version) {
        if major == 0 && minor < 10 {
            return Err(err(
                HelperErrorKind::Unavailable,
                "Fail2ban 0.9 cannot extend ignoreip from jail.d (%(known/ignoreip)s needs 0.10+)",
            ));
        }
    }
    Ok(())
}

/// The jails a scope reaches (`Global` = every jail).
fn targets(scope: &WhitelistScope, all: &[JailName]) -> Result<Vec<JailName>, HelperFailure> {
    match scope {
        WhitelistScope::Global => Ok(all.to_vec()),
        WhitelistScope::Jail { jail } if all.contains(jail) => Ok(vec![jail.clone()]),
        WhitelistScope::Jail { jail } => Err(err(
            HelperErrorKind::Failed,
            format!("unknown jail {jail} (not in fail2ban-client status)"),
        )),
    }
}

fn live_apply(ctx: &Ctx, jails: &[JailName], add: bool, cidr: &Cidr) -> Result<(), HelperFailure> {
    for jail in jails {
        if let Err(e) = fail2ban::set_ignoreip(ctx, jail, add, &cidr.to_string()) {
            return Err(err(
                HelperErrorKind::Failed,
                format!("saved; live apply failed for jail {jail}: {}", e.message),
            ));
        }
    }
    Ok(())
}

pub fn add(ctx: &Ctx, scope: &WhitelistScope, cidr: &Cidr) -> Result<HelperResult, HelperFailure> {
    if let Some(why) = whitelist_add_refusal(cidr) {
        return Err(err(HelperErrorKind::Denied, why));
    }
    let all = fail2ban::jails(ctx)?;
    let jails = targets(scope, &all)?;
    check_version(ctx)?;
    let mut entries = read(ctx)?;
    let entry = WhitelistEntry {
        scope: scope.clone(),
        cidr: *cidr,
    };
    if !entries.contains(&entry) {
        if entries.len() >= MAX_WHITELIST_ENTRIES {
            return Err(err(
                HelperErrorKind::Failed,
                format!("the managed whitelist already holds {MAX_WHITELIST_ENTRIES} entries"),
            ));
        }
        entries.push(entry);
    }
    write(ctx, &entries)?;
    live_apply(ctx, &jails, true, cidr)?;
    Ok(HelperResult::Done {
        message: format!("whitelisted {cidr} for {scope}"),
    })
}

pub fn remove(
    ctx: &Ctx,
    scope: &WhitelistScope,
    cidr: &Cidr,
    protected: &ProtectedIps,
) -> Result<HelperResult, HelperFailure> {
    if let Some(why) = whitelist_remove_refusal(cidr, protected) {
        return Err(err(HelperErrorKind::Denied, why));
    }
    let all = fail2ban::jails(ctx)?;
    let jails = targets(scope, &all)?;
    let mut entries = read(ctx)?;
    let before = entries.len();
    entries.retain(|e| !(e.scope == *scope && e.cidr == *cidr));
    if entries.len() == before {
        return Err(err(
            HelperErrorKind::NotFound,
            format!("{cidr} is not in Crabeye's whitelist for {scope}"),
        ));
    }
    write(ctx, &entries)?;
    live_apply(ctx, &jails, false, cidr)?;
    Ok(HelperResult::Done {
        message: format!("removed {cidr} from the whitelist for {scope}"),
    })
}
