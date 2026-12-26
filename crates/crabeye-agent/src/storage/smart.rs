//! Phase 4 SMART in the agent (plan section 5.4, decisions D6/D8, Q3):
//! results per disk cached for `SMART_CACHE_TTL_MS` (a `Standby` result
//! too, so a sleeping drive is never polled faster), read through the
//! helper's `SmartRead` one disk at a time, only while the Storage topic is
//! on; `RefreshSmart` re-reads disks whose result is at least
//! `SMART_REFRESH_MIN_INTERVAL_MS` old. Virtual disks and devices smartctl
//! is not run for are decided here without the helper.

use crabeye_proto::sec_helper::HelperErrorKind;
use crabeye_proto::{DiskInfo, DiskTransport, ModuleState, SmartDevice, SmartDiskHealth, SmartState};

use crate::security::helper::CallError;

pub const SMART_NO_HELPER: &str = "SMART needs crabeye-sec-helper (not configured on this agent)";
pub const SMART_HELPER_TOO_OLD: &str = "helper too old for SMART (update crabeye-sec-helper)";
pub const SMART_VIRTIO: &str = "virtio disk: no SMART passthrough";
pub const SMART_XEN: &str = "Xen disk: no SMART passthrough";
pub const SMART_NOT_FOR_DEVICE: &str = "SMART is not read for this kind of device";
pub const SMART_NOT_PROBED: &str = "the SMART helper has not been probed yet";

/// The disk's result when no helper read is needed (or possible), else `None`.
pub fn decide_without_helper(
    disk: &DiskInfo,
    helper: ModuleState,
    helper_detail: Option<&str>,
    now_ms: i64,
) -> Option<SmartDiskHealth> {
    let name = disk.name.as_str();
    let without = |state, detail: String| Some(SmartDiskHealth::without_check(name, state, detail, now_ms));
    match disk.transport {
        DiskTransport::Virtio => return without(SmartState::UnsupportedVirtual, SMART_VIRTIO.into()),
        DiskTransport::Xen => return without(SmartState::UnsupportedVirtual, SMART_XEN.into()),
        _ => {}
    }
    if disk.virtual_disk {
        let what = disk
            .model
            .as_deref()
            .or(disk.vendor.as_deref())
            .unwrap_or("hypervisor disk");
        return without(
            SmartState::UnsupportedVirtual,
            format!("virtual disk ({what}): there is no physical drive to read SMART from"),
        );
    }
    if SmartDevice::from_kernel_name(name).is_err() {
        return without(SmartState::Unavailable, SMART_NOT_FOR_DEVICE.into());
    }
    if helper != ModuleState::Available {
        let detail = helper_detail.unwrap_or("SMART helper unavailable").to_string();
        return without(SmartState::Unavailable, detail);
    }
    None
}

/// A `SmartRead` call error as a disk result.
pub fn call_error_health(device: &str, e: &CallError, now_ms: i64) -> SmartDiskHealth {
    let detail = match e {
        CallError::Helper(h) if h.kind == HelperErrorKind::Invalid && h.message.contains("unknown variant") => {
            SMART_HELPER_TOO_OLD.to_string()
        }
        other => other.message(),
    };
    SmartDiskHealth::without_check(device, SmartState::Unavailable, detail, now_ms)
}
