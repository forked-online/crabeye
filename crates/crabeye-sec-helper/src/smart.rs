//! Phase 4 `SmartRead`: `smartctl --json=c -n standby -a <device>` at the
//! fixed path (or the test config's stand-in), read-only, without the state
//! lock (a SMART read never makes a firewall change wait).
//!
//! The device is a validated [`SmartDevice`] and must be a whole disk under
//! `/sys/block` (not a partition, not an NVMe controller), checked again
//! here as root before anything runs. smartctl gets a cleared environment,
//! no stdin, stderr discarded, stdout capped at [`SMARTCTL_MAX_STDOUT`] and
//! a deadline ([`SMARTCTL_TIMEOUT`]; killed past it, exit status -1). The
//! output is classified here ([`smart_health_from_smartctl`]); raw output
//! never leaves the helper. smartctl's exit status is data, not an error.

use std::io::Read;
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use crabeye_proto::sec_helper::{HelperErrorKind, HelperResult};
use crabeye_proto::{smart_health_from_smartctl, smartctl_args, ModuleState, SmartDevice};

use crate::ctx::Ctx;
use crate::tool::TOOL_PATH_ENV;
use crate::{err, HelperFailure};

/// Longest smartctl may run.
pub const SMARTCTL_TIMEOUT: Duration = Duration::from_secs(15);
/// smartctl stdout kept (anything longer is cut, so it no longer parses).
pub const SMARTCTL_MAX_STDOUT: usize = 1024 * 1024;

pub const SMARTCTL_MISSING: &str = "smartctl is not installed (package smartmontools)";
pub const NOT_A_WHOLE_DISK: &str = "not a whole disk";

/// `(smart, smart_detail)` for `Probe` (the caller handles "not root").
pub fn probe(ctx: &Ctx) -> (ModuleState, Option<String>) {
    let installed = ctx.tools.smartctl.as_deref().is_some_and(|p| p.is_file());
    if !installed {
        return (ModuleState::Unavailable, Some(SMARTCTL_MISSING.into()));
    }
    if !ctx.privileged {
        return (
            ModuleState::Restricted,
            Some("crabeye-sec-helper is not running as root (install deploy/sudoers/crabeye-sec)".into()),
        );
    }
    (ModuleState::Available, None)
}

/// `Ok` when `/sys/block/<name>` (under the helper's root) is a whole disk:
/// a directory (the kernel's link into `/sys/devices`, followed), without a
/// `partition` file. Partitions and NVMe controllers are not listed there.
pub fn whole_disk(ctx: &Ctx, device: &SmartDevice) -> Result<(), HelperFailure> {
    let name = device.kernel_name();
    let dir = ctx.path(&format!("/sys/block/{name}"));
    let is_dir = std::fs::metadata(&dir).is_ok_and(|m| m.is_dir());
    if !is_dir || dir.join("partition").exists() {
        return Err(err(
            HelperErrorKind::Invalid,
            format!("{device}: {NOT_A_WHOLE_DISK} listed in /sys/block"),
        ));
    }
    Ok(())
}

/// Run `path` with the smartctl argv for `device`: `(exit status, stdout)`,
/// exit -1 when it was killed (deadline or signal).
pub fn run_smartctl(path: &Path, device: &SmartDevice, timeout: Duration, max_stdout: usize) -> Result<(i32, String), HelperFailure> {
    if !path.is_absolute() {
        return Err(err(HelperErrorKind::Failed, "smartctl path is not absolute"));
    }
    let mut child = match Command::new(path)
        .args(smartctl_args(device))
        .env_clear()
        .env("PATH", TOOL_PATH_ENV)
        .env("LC_ALL", "C")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
    {
        Ok(c) => c,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Err(err(HelperErrorKind::Unavailable, SMARTCTL_MISSING))
        }
        Err(e) => return Err(err(HelperErrorKind::Failed, format!("smartctl: {e}"))),
    };
    let reader = child.stdout.take().map(|mut s| {
        std::thread::spawn(move || {
            let mut buf = Vec::new();
            let _ = s.by_ref().take(max_stdout as u64).read_to_end(&mut buf);
            // Drain the rest so smartctl never blocks on a full pipe.
            let _ = std::io::copy(&mut s, &mut std::io::sink());
            buf
        })
    });
    let deadline = Instant::now() + timeout;
    let code = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status.code().unwrap_or(-1),
            Ok(None) if crate::tool::terminated() || Instant::now() >= deadline => {
                let _ = child.kill();
                let _ = child.wait();
                break -1;
            }
            Ok(None) => std::thread::sleep(Duration::from_millis(10)),
            Err(e) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(err(HelperErrorKind::Failed, format!("smartctl: {e}")));
            }
        }
    };
    let out = reader.and_then(|h| h.join().ok()).unwrap_or_default();
    Ok((code, String::from_utf8_lossy(&out).into_owned()))
}

/// The `SmartRead` operation.
pub fn read(ctx: &Ctx, device: &SmartDevice) -> Result<HelperResult, HelperFailure> {
    whole_disk(ctx, device)?;
    let Some(path) = ctx.tools.smartctl.as_deref().filter(|p| p.is_file()) else {
        return Err(err(HelperErrorKind::Unavailable, SMARTCTL_MISSING));
    };
    // Inside the run's own budget (SEC_HELPER_DEADLINE_MS): the agent stops
    // waiting a little after that.
    let timeout = SMARTCTL_TIMEOUT.min(ctx.time_left());
    if ctx.out_of_time() || timeout.is_zero() {
        return Err(err(HelperErrorKind::Failed, "smartctl: the helper ran out of time"));
    }
    let (code, out) = run_smartctl(path, device, timeout, SMARTCTL_MAX_STDOUT)?;
    Ok(HelperResult::Smart(smart_health_from_smartctl(device, &out, code, ctx.now_ms())))
}
