//! Phase 4 SMART in the agent (plan section 5.4, decisions D6/D8, Q3):
//! results per disk cached for `SMART_CACHE_TTL_MS` (a `Standby` result
//! too, so a sleeping drive is never polled faster), read through the
//! helper's `SmartRead` one disk at a time, only while the Storage topic is
//! on; `RefreshSmart` re-reads disks whose result is at least
//! `SMART_REFRESH_MIN_INTERVAL_MS` old. Virtual disks and devices smartctl
//! is not run for are decided here without the helper.

use crabeye_proto::sec_helper::HelperOp;
use crabeye_proto::{DiskInfo, ModuleState, SmartDiskHealth, SmartState};

use crate::security::helper::CallError;

pub const SMART_NO_HELPER: &str = "SMART needs crabeye-sec-helper (not configured on this agent)";
pub const SMART_HELPER_TOO_OLD: &str = "helper too old for SMART (update crabeye-sec-helper)";
pub const SMART_VIRTIO: &str = "virtio disk: no SMART passthrough";
pub const SMART_NOT_FOR_DEVICE: &str = "SMART is not read for this kind of device";

/// The disk's result when no helper read is needed (or possible), else `None`.
pub fn decide_without_helper(
    disk: &DiskInfo,
    helper: ModuleState,
    helper_detail: Option<&str>,
    now_ms: i64,
) -> Option<SmartDiskHealth> {
    let _ = (disk, helper, helper_detail, now_ms, SmartState::Unavailable);
    todo!("P4-M3 decide_without_helper")
}

/// A `SmartRead` call error as a disk result.
pub fn call_error_health(device: &str, e: &CallError, now_ms: i64) -> SmartDiskHealth {
    let _ = (device, e, now_ms, HelperOp::Probe);
    todo!("P4-M3 call_error_health")
}
