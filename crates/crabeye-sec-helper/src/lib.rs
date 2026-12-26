//! `crabeye-sec-helper`: the only Crabeye code that runs as root.
//!
//! The agent (user `crabeye`) runs `/usr/bin/sudo -n
//! /usr/local/libexec/crabeye-sec-helper` with no arguments, writes ONE typed
//! JSON request ([`HelperRequest`]) to stdin and reads ONE JSON response from
//! stdout (exit 0 for `ok`, 1 for `error`). Every field is validated by its
//! type; the guards of `crabeye-proto` run again here with a fresh read
//! (protected ranges hold even when the request carries no hub/operator
//! addresses). External tools run at fixed absolute paths with typed argv and
//! a cleared environment; there is no shell anywhere.

pub mod ctx;
pub mod fail2ban;
pub mod firewall;
pub mod smart;
pub mod tool;
pub mod whitelist;

use std::io::Read;
use std::time::{Duration, Instant};

use crabeye_proto::sec_helper::{
    decode_request, HelperError, HelperErrorKind, HelperOp, HelperProbe, HelperResponse,
    HelperResult, SEC_HELPER_MAX_REQUEST_BYTES, SEC_HELPER_TEST_CONFIG_ENV,
};
use crabeye_proto::ModuleState;

use crate::ctx::Ctx;

/// A helper error (kind + message), the `Err` side of every operation.
pub type HelperFailure = HelperError;

pub fn err(kind: HelperErrorKind, message: impl Into<String>) -> HelperFailure {
    HelperError {
        kind,
        message: message.into(),
    }
}

/// How long a run waits for the state lock before answering `busy`.
pub const LOCK_WAIT: Duration = Duration::from_secs(5);

/// The exclusive state lock (`<state dir>/lock`), held for the whole run.
pub struct StateLock {
    _file: std::fs::File,
}

pub fn lock(ctx: &Ctx) -> Result<StateLock, HelperFailure> {
    let dir = firewall::ensure_state_dirs(ctx)?;
    let path = dir.join("lock");
    let file = std::fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(&path)
        .map_err(|e| err(HelperErrorKind::Failed, format!("{}: {e}", path.display())))?;
    let deadline = (Instant::now() + LOCK_WAIT).min(ctx.deadline);
    loop {
        match file.try_lock() {
            Ok(()) => return Ok(StateLock { _file: file }),
            Err(std::fs::TryLockError::WouldBlock) if Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(50));
            }
            Err(std::fs::TryLockError::WouldBlock) => {
                return Err(err(HelperErrorKind::Busy, "another crabeye-sec-helper run holds the state lock"))
            }
            Err(std::fs::TryLockError::Error(e)) => {
                return Err(err(HelperErrorKind::Failed, format!("locking {}: {e}", path.display())))
            }
        }
    }
}

const NOT_ROOT: &str = "crabeye-sec-helper is not running as root (install deploy/sudoers/crabeye-sec)";

/// `Probe`: privilege and what this host has.
pub fn probe(ctx: &Ctx) -> HelperProbe {
    if !ctx.can_act {
        return HelperProbe {
            helper_version: env!("CARGO_PKG_VERSION").to_string(),
            privileged: false,
            test_mode: false,
            fail2ban: ModuleState::Restricted,
            fail2ban_detail: Some(NOT_ROOT.into()),
            firewall: ModuleState::Restricted,
            firewall_detail: Some(NOT_ROOT.into()),
            backend: crabeye_proto::firewall::FirewallBackend::None,
            smart: ModuleState::Restricted,
            smart_detail: Some(NOT_ROOT.into()),
        };
    }
    let (fail2ban, fail2ban_detail) = fail2ban::probe(ctx);
    let (firewall, firewall_detail, backend) = firewall::probe(ctx);
    let (smart, smart_detail) = smart::probe(ctx);
    HelperProbe {
        helper_version: env!("CARGO_PKG_VERSION").to_string(),
        privileged: ctx.privileged,
        test_mode: ctx.test_mode,
        fail2ban,
        fail2ban_detail,
        firewall,
        firewall_detail,
        backend,
        smart,
        smart_detail,
    }
}

/// Run one operation in `ctx`.
pub fn execute(ctx: &Ctx, op: &HelperOp) -> Result<HelperResult, HelperFailure> {
    if let HelperOp::Probe = op {
        return Ok(HelperResult::Probe(probe(ctx)));
    }
    if !ctx.can_act {
        return Err(err(HelperErrorKind::Restricted, NOT_ROOT));
    }
    if let HelperOp::Fail2banStatus { settings_for } = op {
        return Ok(HelperResult::Fail2ban(fail2ban::snapshot(ctx, settings_for)));
    }
    // Read-only: never waits for (or holds) the state lock.
    if let HelperOp::SmartRead { device } = op {
        return smart::read(ctx, device);
    }
    let _lock = lock(ctx)?;
    // What a crashed run left behind (only under the lock).
    firewall::tidy(ctx);
    match op {
        HelperOp::Probe | HelperOp::Fail2banStatus { .. } | HelperOp::SmartRead { .. } => {
            unreachable_op()
        }
        HelperOp::Fail2banBan { jail, ip, protected } => fail2ban::ban(ctx, jail, *ip, protected),
        HelperOp::Fail2banUnban { jail, ip } => fail2ban::unban(ctx, jail, *ip),
        HelperOp::WhitelistAdd { scope, cidr } => whitelist::add(ctx, scope, cidr),
        HelperOp::WhitelistRemove {
            scope,
            cidr,
            protected,
        } => whitelist::remove(ctx, scope, cidr, protected),
        HelperOp::FirewallStatus => Ok(HelperResult::Firewall(firewall::status(ctx))),
        HelperOp::FirewallApply {
            change_id,
            change,
            protected,
            timeout_ms,
            extra_ssh_ports,
        } => firewall::apply(ctx, change_id, change, protected, *timeout_ms, extra_ssh_ports),
        HelperOp::FirewallConfirm { change_id } => firewall::confirm(ctx, change_id),
        HelperOp::FirewallRollback { change_id, cause } => firewall::rollback(ctx, change_id, *cause),
        HelperOp::FirewallPendingList => Ok(firewall::pending_list(ctx)),
        HelperOp::FirewallAck { change_id } => firewall::ack(ctx, change_id),
    }
}

fn unreachable_op() -> Result<HelperResult, HelperFailure> {
    Err(err(HelperErrorKind::Invalid, "operation handled earlier"))
}

/// Decode and run one request text.
pub fn handle(ctx: &Ctx, text: &str) -> HelperResponse {
    let req = match decode_request(text) {
        Ok(r) => r,
        Err(e) => return HelperResponse::Error { v: 1, error: e },
    };
    match execute(ctx, &req.call) {
        Ok(r) => HelperResponse::ok(r),
        Err(e) => HelperResponse::Error { v: 1, error: e },
    }
}

/// Read stdin (capped), answer on stdout; returns the exit code.
pub fn main_with_args(args: &[String]) -> i32 {
    tool::watch_sigterm();
    let env_cfg = std::env::var_os(SEC_HELPER_TEST_CONFIG_ENV);
    let euid = nix::unistd::geteuid().as_raw();
    let uid = nix::unistd::getuid().as_raw();
    let response = match Ctx::from_env(env_cfg, euid, uid) {
        Err(e) => HelperResponse::Error { v: 1, error: e },
        Ok(ctx) => match args {
            [] => {
                let mut buf = Vec::new();
                let read = std::io::stdin()
                    .lock()
                    .take(SEC_HELPER_MAX_REQUEST_BYTES as u64 + 1)
                    .read_to_end(&mut buf);
                match read {
                    Err(e) => HelperResponse::error(HelperErrorKind::Invalid, format!("reading stdin: {e}")),
                    Ok(_) if buf.len() > SEC_HELPER_MAX_REQUEST_BYTES => HelperResponse::error(
                        HelperErrorKind::Invalid,
                        format!("request exceeds {SEC_HELPER_MAX_REQUEST_BYTES} bytes"),
                    ),
                    Ok(_) => match String::from_utf8(buf) {
                        Ok(text) => handle(&ctx, &text),
                        Err(_) => HelperResponse::error(HelperErrorKind::Invalid, "request is not UTF-8"),
                    },
                }
            }
            [flag] if flag == "--sweep" => {
                if ctx.can_act {
                    match lock(&ctx) {
                        Ok(_l) => HelperResponse::ok(firewall::sweep(&ctx)),
                        Err(e) => HelperResponse::Error { v: 1, error: e },
                    }
                } else {
                    HelperResponse::error(HelperErrorKind::Restricted, NOT_ROOT)
                }
            }
            _ => HelperResponse::error(
                HelperErrorKind::Invalid,
                "crabeye-sec-helper takes no arguments (one JSON request on stdin), or --sweep",
            ),
        },
    };
    let text = serde_json::to_string(&response).unwrap_or_else(|_| {
        r#"{"status":"error","v":1,"error":{"kind":"failed","message":"could not encode the response"}}"#.to_string()
    });
    println!("{text}");
    match response {
        HelperResponse::Ok { .. } => 0,
        HelperResponse::Error { .. } => 1,
    }
}
