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

use std::path::Path;
use std::time::Duration;

use crabeye_proto::sec_helper::{HelperErrorKind, HelperResult};
use crabeye_proto::{ModuleState, SmartDevice};

use crate::ctx::Ctx;
use crate::{err, HelperFailure};

/// Longest smartctl may run.
pub const SMARTCTL_TIMEOUT: Duration = Duration::from_secs(15);
/// smartctl stdout kept (anything longer is cut, so it no longer parses).
pub const SMARTCTL_MAX_STDOUT: usize = 1024 * 1024;

pub const SMARTCTL_MISSING: &str = "smartctl is not installed (package smartmontools)";
pub const NOT_A_WHOLE_DISK: &str = "not a whole disk";

/// `(smart, smart_detail)` for `Probe` (the caller handles "not root").
pub fn probe(ctx: &Ctx) -> (ModuleState, Option<String>) {
    let _ = ctx;
    todo!("P4-M3 smart::probe")
}

/// `Ok` when `/sys/block/<name>` (under the helper's root) is a whole disk.
pub fn whole_disk(ctx: &Ctx, device: &SmartDevice) -> Result<(), HelperFailure> {
    let _ = (ctx, device);
    todo!("P4-M3 smart::whole_disk")
}

/// Run `path` with the smartctl argv for `device`: `(exit status, stdout)`,
/// exit -1 when it was killed (deadline or signal).
pub fn run_smartctl(path: &Path, device: &SmartDevice, timeout: Duration, max_stdout: usize) -> Result<(i32, String), HelperFailure> {
    let _ = (path, device, timeout, max_stdout);
    todo!("P4-M3 smart::run_smartctl")
}

/// The `SmartRead` operation.
pub fn read(ctx: &Ctx, device: &SmartDevice) -> Result<HelperResult, HelperFailure> {
    let _ = (ctx, device, err(HelperErrorKind::Invalid, NOT_A_WHOLE_DISK));
    todo!("P4-M3 smart::read")
}
